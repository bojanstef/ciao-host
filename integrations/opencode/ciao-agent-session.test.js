// Tests for Ciao's OpenCode terminal plugin (`ciao-agent-session/tui.js`).
//
// Lives beside the plugin directory, not in it: `ciao agent install opencode` ships only the
// embedded `tui.js`, so nothing here reaches an OpenCode config.
import { afterEach, expect, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import {
	CiaoOpencodeBridge,
	FrameDecoder,
	SessionBridge,
	TESTED_OPENCODE_VERSION,
	WHEREABOUTS_DESCRIPTION,
	WHEREABOUTS_METADATA,
	defaultBridgeSocketPath,
	encodeBridgeFrame,
	fitEntryFrame,
	isCompatibleOpencodeVersion,
	jsonPreview,
	mapMessage,
	mapSessionMessages,
} from "./ciao-agent-session/tui.js";

const HOST = path.resolve(import.meta.dir, "../..");
const FIXTURE = JSON.parse(
	fs.readFileSync(path.join(HOST, "protocol/fixtures/phase9/opencode-bridge-v1.json"), "utf8"),
);

const resources = [];
afterEach(async () => {
	while (resources.length > 0) await resources.pop()();
});

/// OpenCode's TUI hands plugins a Solid store: every read goes through a proxy whose
/// `getOwnPropertyDescriptor` reports data as an accessor, so it can track the read. This is the
/// same trap, so the tests see what a live TUI sees rather than plain JSON.
function storeProxy(value) {
	if (value === null || typeof value !== "object") return value;
	return new Proxy(value, {
		get(target, key) {
			return storeProxy(Reflect.get(target, key));
		},
		getOwnPropertyDescriptor(target, key) {
			const descriptor = Reflect.getOwnPropertyDescriptor(target, key);
			if (!descriptor || !("value" in descriptor) || !descriptor.configurable) return descriptor;
			return { configurable: true, enumerable: descriptor.enumerable, get: () => storeProxy(target[key]) };
		},
	});
}

async function eventually(predicate, timeout = 2_000) {
	const deadline = Date.now() + timeout;
	while (!predicate()) {
		if (Date.now() >= deadline) throw new Error("timed_out");
		await Bun.sleep(5);
	}
}

test("the plugin is grounded at the host's pin", () => {
	const source = fs.readFileSync(path.join(HOST, "crates/ciao-host/src/opencode_adapter.rs"), "utf8");
	const pinned = source.match(/pub\(crate\) const PINNED_OPENCODE_VERSION: &str = "([^"]+)";/)?.[1];
	expect(pinned).toBeDefined();
	expect(TESTED_OPENCODE_VERSION).toBe(pinned);
	expect(FIXTURE.opencode_version).toBe(pinned);
});

test("the version band is the host's floor: this major, at or past the tested build", () => {
	for (const version of ["2.4.2", "v2.4.2", "2.4.3", "2.5.0", "2.10.0"]) {
		expect(isCompatibleOpencodeVersion(version)).toBe(true);
	}
	for (const version of ["2.4.1", "2.3.9", "1.19.6", "3.0.0", "2.4.2-beta.1", "2.4", "dev", undefined]) {
		expect(isCompatibleOpencodeVersion(version)).toBe(false);
	}
});

test("the socket follows Ciao's per-user layout and no arbitrary override", () => {
	expect(defaultBridgeSocketPath("darwin", { XDG_STATE_HOME: "/elsewhere" }, "/Users/u")).toBe(
		"/Users/u/Library/Application Support/Ciao/run/agent.sock",
	);
	expect(defaultBridgeSocketPath("linux", { XDG_STATE_HOME: "/state" }, "/home/u")).toBe("/state/ciao/run/agent.sock");
	expect(defaultBridgeSocketPath("linux", { XDG_STATE_HOME: "relative" }, "/home/u")).toBe(
		"/home/u/.local/state/ciao/run/agent.sock",
	);
	expect(defaultBridgeSocketPath("linux", {}, "/home/u")).toBe("/home/u/.local/state/ciao/run/agent.sock");
});

test("real 2.4.2 sessions, native and on a Claude Code provider, map to the shared fixture's frames", () => {
	for (const name of ["native", "claude_code"]) {
		const frames = mapSessionMessages(FIXTURE.messages[name]).map((entry) =>
			fitEntryFrame("snapshot_entry", { ...entry, source_revision: 1 }),
		);
		expect(frames).toEqual(FIXTURE.snapshot_frames[name]);
		const kinds = frames.map((frame) => frame.entry.kind);
		const turn = ["user_message", "tool", "assistant_message"];
		expect(kinds).toEqual(name === "native" ? turn : [...turn, ...turn]);
		expect(frames.some((frame) => frame.entry.body.type === "unsupported")).toBe(false);
	}
});

test("a live store's tool input reaches the phone as its JSON, not as placeholders", () => {
	// Before the fix every key of a live input read `[accessor]`, so the phone said
	// "Ran [accessor]" for every OpenCode tool call.
	for (const name of ["native", "claude_code"]) {
		const live = mapSessionMessages(storeProxy(FIXTURE.messages[name])).map((entry) =>
			fitEntryFrame("snapshot_entry", { ...entry, source_revision: 1 }),
		);
		expect(live).toEqual(FIXTURE.snapshot_frames[name]);
	}
	const tool = mapSessionMessages(storeProxy(FIXTURE.messages.native)).find((entry) => entry.kind === "tool");
	expect(JSON.parse(tool.body.tool.input_preview)).toEqual({ command: "echo hello-ciao" });
	expect(tool.truncation).toEqual({ truncated: false });
});

test("a preview stays bounded data: functions, instances, cycles, depth and throwing reads become placeholders", () => {
	const cycle = { name: "loop" };
	cycle.self = cycle;
	const deep = {};
	let cursor = deep;
	for (let index = 0; index < 12; index += 1) cursor = cursor.next = {};
	const throwing = Object.defineProperty({}, "boom", {
		enumerable: true,
		get() {
			throw new Error("no");
		},
	});
	const preview = (value) => JSON.parse(jsonPreview(value, 16 * 1024).text);
	expect(preview({ run: () => 1 })).toEqual({ run: "[unsupported]" });
	expect(preview({ when: new Date(0) })).toEqual({ when: "[unsupported]" });
	expect(preview(cycle)).toEqual({ name: "loop", self: "[cycle]" });
	expect(JSON.stringify(preview(deep))).toContain("[bounded]");
	expect(preview(throwing)).toEqual({ boom: "[unsupported]" });
	// One unreadable element costs that element, not its siblings or the whole preview.
	const throwingArray = new Proxy(["a", "b"], {
		get(target, key) {
			if (key === "1") throw new Error("no");
			return Reflect.get(target, key);
		},
	});
	expect(preview({ command: "echo hi", args: throwingArray })).toEqual({ command: "echo hi", args: ["a", "[unsupported]"] });
	expect(preview({ n: Number.NaN })).toEqual({ n: "[number]" });
	expect(jsonPreview({ run: () => 1 }, 1024).truncated).toBe(true);

	const wide = Object.fromEntries(Array.from({ length: 80 }, (_, index) => [`k${String(index).padStart(2, "0")}`, index]));
	const widePreview = jsonPreview(wide, 16 * 1024);
	expect(Object.keys(JSON.parse(widePreview.text))).toHaveLength(64);
	expect(widePreview.truncated).toBe(true);

	const long = jsonPreview({ text: "x".repeat(10_000) }, 1_024);
	expect(long.truncated).toBe(true);
	expect(Buffer.byteLength(long.text, "utf8")).toBeLessThanOrEqual(1_024);
	expect(long.originalBytes).toBeGreaterThan(10_000);
});

test("every entry frame fits the bound a daemon reads before it grants more", () => {
	const [user] = mapMessage({ id: "msg_big", type: "user", text: "é".repeat(200_000), time: { created: 1 } });
	const frame = fitEntryFrame("snapshot_entry", { ...user, source_revision: 1 });
	expect(encodeBridgeFrame(frame).length - 4).toBeLessThanOrEqual(64 * 1024);
	expect(frame.entry.truncation.truncated).toBe(true);

	const [tool] = mapMessage({
		id: "msg_tool",
		type: "assistant",
		time: { created: 1, completed: 2 },
		content: [{
			type: "tool",
			id: "call_1",
			name: "shell",
			state: { status: "completed", input: { command: "cat big" }, content: [{ type: "text", text: "y".repeat(500_000) }] },
		}],
	});
	const toolFrame = fitEntryFrame("snapshot_entry", { ...tool, source_revision: 1 });
	expect(encodeBridgeFrame(toolFrame).length - 4).toBeLessThanOrEqual(64 * 1024);
	expect(toolFrame.entry.body.tool.input_preview).toBe('{"command":"cat big"}');

	// A result that doubles when JSON-escaped overflows the frame even at its preview cap; the
	// tool sheds the result first and keeps what it ran.
	const [quoted] = mapMessage({
		id: "msg_quotes",
		type: "assistant",
		time: { created: 1, completed: 2 },
		content: [{
			type: "tool",
			id: "call_2",
			name: "shell",
			state: { status: "completed", input: { command: "cat quotes" }, content: [{ type: "text", text: '"'.repeat(40_000) }] },
		}],
	});
	expect(Buffer.byteLength(JSON.stringify(quoted), "utf8")).toBeGreaterThan(64 * 1024);
	const shed = fitEntryFrame("snapshot_entry", { ...quoted, source_revision: 1 });
	expect(encodeBridgeFrame(shed).length - 4).toBeLessThanOrEqual(64 * 1024);
	expect(shed.entry.body.tool.result_preview).toBeUndefined();
	expect(shed.entry.body.tool.input_preview).toBe('{"command":"cat quotes"}');
	expect(shed.entry.truncation.truncated).toBe(true);
});

test("selection records are not conversation, and the spelling 2.4.2 stores is the one recognized", () => {
	// A provider plugin that switches the model writes a `model-switched` record each time; the
	// real fixture session starts with one.
	expect(FIXTURE.messages.claude_code[0].type).toBe("model-switched");
	for (const type of ["model-switched", "agent-switched", "location-switched"]) {
		expect(mapMessage({ id: `msg_${type}`, type, time: { created: 1 } })).toEqual([]);
	}
	const [unknown] = mapMessage({ id: "msg_guess", type: "model-selected", time: { created: 1 } });
	expect(unknown.body).toEqual({ type: "unsupported", reason_code: "opencode_message_unknown" });
});

test("Ciao's own whereabouts note is never mirrored back; other synthetic messages are", () => {
	expect(mapMessage({
		id: "msg_note",
		type: "synthetic",
		text: "The person is away from the Mac.",
		description: WHEREABOUTS_DESCRIPTION,
		metadata: { ...WHEREABOUTS_METADATA },
		time: { created: 1 },
	})).toEqual([]);
	const [other] = mapMessage({ id: "msg_other", type: "synthetic", text: "x", description: "Plugin note", time: { created: 1 } });
	expect(other.kind).toBe("system");
	expect(other.body).toEqual({ type: "text", text: "Plugin note" });
	const [unknown] = mapMessage({ id: "msg_future", type: "future-kind", time: { created: 1 } });
	expect(unknown.body).toEqual({ type: "unsupported", reason_code: "opencode_message_unknown" });
});

/// A fake daemon on a real Unix socket: it records every frame the plugin sends and lets the test
/// answer as the host would.
async function fakeDaemon() {
	const directory = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-oc-"));
	const socketPath = path.join(directory, "agent.sock");
	const frames = [];
	const peers = [];
	let peer;
	const server = net.createServer((socket) => {
		peer = socket;
		peers.push(socket);
		const decoder = new FrameDecoder();
		socket.on("data", (chunk) => frames.push(...decoder.push(chunk)));
		socket.on("error", () => {});
	});
	await new Promise((resolve) => server.listen(socketPath, resolve));
	resources.push(async () => {
		for (const socket of peers) socket.destroy();
		await new Promise((resolve) => server.close(resolve));
		fs.rmSync(directory, { recursive: true, force: true });
	});
	return {
		socketPath,
		frames,
		peers,
		ofType: (type) => frames.filter((frame) => frame.type === type),
		send: (value) => peer.write(encodeBridgeFrame(value)),
		sendTo: (index, value) => peers[index].write(encodeBridgeFrame(value)),
	};
}

/// What a TUI-wide plugin is handed: no `api.location` (that is for per-location plugins), the
/// TUI's own directory from `data.location.default()`, and a store that may not hold the shown
/// session yet. `loadAfterMs` delays everything about the session (its record, run status and
/// pending permissions) until `session.sync` has run that long; `never` keeps it empty, and
/// `hang` makes `session.sync` never settle. `running` and `permissions` describe the loaded
/// session; `directory` is its stored location.
function fakeApi(
	sessionID,
	messages,
	route = { type: "session", sessionID },
	{ loadAfterMs = 0, never = false, hang = false, running = false, statusEarly = false, permissions = [], directory = "/Users/u/work" } = {},
) {
	const synthetic = [];
	const calls = { sync: 0 };
	let loaded = loadAfterMs === 0 && !never && !hang;
	const api = {
		app: { version: "2.4.2" },
		location: undefined,
		route,
		ui: { router: { current: () => api.route } },
		client: { session: { synthetic: async (input) => synthetic.push(input) } },
		data: {
			location: { default: () => ({ directory: "/Users/u/tui-cwd" }) },
			session: {
				get: () => (loaded ? storeProxy({ location: { directory } }) : undefined),
				sync: async () => {
					calls.sync += 1;
					if (hang) await new Promise(() => {});
					if (never) return;
					await Bun.sleep(loadAfterMs);
					loaded = true;
				},
				status: () => ((loaded || statusEarly) && running ? "running" : "idle"),
				root: (id) => id,
				family: () => [],
				permission: { list: () => (loaded ? permissions.map((id) => storeProxy({ id })) : []) },
				form: { list: () => [] },
				message: { list: (id) => (id === sessionID ? storeProxy(messages) : []), sync: async () => {} },
			},
		},
	};
	return { api, synthetic, calls };
}

test("an excluded launch stops before snapshot and does not reconnect", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_dce052b09ffejNoENRJmxfs0GL";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send({ v: 1, type: "shutdown", reason_code: "excluded_launch" });
	await eventually(() => bridge.stopped);
	expect(bridge.reconnectTimer).toBeUndefined();
	expect(daemon.frames.map((frame) => frame.type)).toEqual(["register"]);
});

test("the bridge registers read-only, snapshots the store, reports turns, relays a note, and says goodbye", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_dce052b09ffejNoENRJmxfs0GL";
	const { api, synthetic } = fakeApi(sessionID, FIXTURE.messages.native);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();

	await eventually(() => daemon.ofType("register").length === 1);
	const [register] = daemon.ofType("register");
	expect(Object.keys(register).sort()).toEqual(Object.keys(FIXTURE.register).sort());
	expect(register).toMatchObject({
		adapter: "opencode",
		adapter_version: "2.4.2",
		mode: "tui",
		session_id: sessionID,
		process_id: process.pid,
		workspace_display: "work",
		workspace_path: "/Users/u/work",
		whereabouts: true,
	});
	// Read-only: nothing on the wire offers a command, a permission answer, or a form answer.
	expect(JSON.stringify(register)).not.toMatch(/command|permission|form|interaction/);

	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("snapshot_end").length === 1 && daemon.ofType("turn").length === 1);
	expect(daemon.ofType("snapshot_entry")).toEqual(FIXTURE.snapshot_frames.native);
	expect(daemon.ofType("snapshot_end")[0]).toEqual({ v: 1, type: "snapshot_end", history_complete: true });
	expect(daemon.ofType("turn")[0]).toEqual({ v: 1, type: "turn", state: "idle" });

	bridge.observe({ type: "session.execution.started", id: "evt_1", data: { sessionID } });
	await eventually(() => daemon.ofType("whereabouts_query").length === 1);
	const running = daemon.ofType("turn").at(-1);
	expect(running).toMatchObject({ state: "running", activity: "responding" });
	expect(running.run_id).toMatch(/^run-/);
	const [query] = daemon.ofType("whereabouts_query");
	daemon.send({ v: 1, type: "whereabouts", query_id: query.query_id, note: "The person is away from the Mac." });
	await eventually(() => synthetic.length === 1);
	expect(synthetic[0]).toEqual({
		sessionID,
		text: "The person is away from the Mac.",
		description: WHEREABOUTS_DESCRIPTION,
		metadata: { ...WHEREABOUTS_METADATA },
		delivery: "steer",
		resume: false,
	});

	bridge.observe({ type: "permission.asked", data: { sessionID, id: "per_1" } });
	await eventually(() => daemon.ofType("turn").at(-1).state === "awaiting_interaction");
	bridge.observe({ type: "permission.replied", data: { sessionID, requestID: "per_1" } });
	await eventually(() => daemon.ofType("turn").at(-1).state === "running");

	bridge.observe({ type: "session.execution.succeeded", data: { sessionID } });
	await eventually(() => daemon.ofType("turn").at(-1).state === "completed");
	expect(daemon.ofType("turn").at(-1)).toEqual({ v: 1, type: "turn", state: "completed", run_id: running.run_id });

	bridge.stop("session_switched");
	await eventually(() => daemon.ofType("shutdown").length === 1);
	expect(daemon.ofType("shutdown")[0]).toEqual({ v: 1, type: "shutdown", reason: "session_switched" });
});

test("a reply that changes after the snapshot arrives as a higher revision, and new messages as upserts", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_streaming";
	const messages = [
		{ id: "msg_user", type: "user", text: "Say hello.", time: { created: 1_000 } },
		{ id: "msg_reply", type: "assistant", time: { created: 1_001 }, content: [{ type: "text", text: "Hel" }] },
	];
	const { api } = fakeApi(sessionID, messages);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("snapshot_end").length === 1);
	const streaming = daemon.ofType("snapshot_entry").find((frame) => frame.entry.kind === "assistant_message");
	expect(streaming.entry).toMatchObject({ state: "streaming", source_revision: 1, body: { type: "text", text: "Hel" } });

	// The store changes underneath; any event for the session schedules one coalesced flush.
	messages[1].content[0].text = "Hello there.";
	messages[1].time.completed = 1_002;
	messages.push({ id: "msg_idle", type: "idle", outcome: "succeeded", time: { created: 1_003 } });
	messages.push({ id: "msg_next", type: "user", text: "Again.", time: { created: 1_004 } });
	bridge.observe({ type: "session.next.text.delta", data: { sessionID } });
	await eventually(() => daemon.ofType("upsert_entry").length === 2);
	const [revised, added] = daemon.ofType("upsert_entry");
	expect(revised.entry).toMatchObject({
		source_id: streaming.entry.source_id,
		source_revision: 2,
		state: "complete",
		body: { type: "text", text: "Hello there." },
	});
	expect(added.entry).toMatchObject({ kind: "user_message", source_revision: 1, body: { type: "text", text: "Again." } });

	// Nothing changed since: another event sends nothing.
	bridge.observe({ type: "session.next.text.delta", data: { sessionID } });
	await Bun.sleep(250);
	expect(daemon.ofType("upsert_entry")).toHaveLength(2);
});

test("a conversation opened by ID registers under its own directory once the store holds it", async () => {
	// `opencode -s <id>` routes to the session about 200 ms before `session.get` can answer.
	const daemon = await fakeDaemon();
	const sessionID = "ses_reopened";
	const { api } = fakeApi(sessionID, FIXTURE.messages.claude_code, undefined, { loadAfterMs: 200 });
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	expect(daemon.ofType("register")[0]).toMatchObject({ workspace_display: "work", workspace_path: "/Users/u/work" });
});

test("a session the store never places is named after the TUI's own directory", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_unplaced";
	const { api } = fakeApi(sessionID, FIXTURE.messages.claude_code, undefined, { never: true });
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	expect(daemon.ofType("register")[0]).toMatchObject({ workspace_display: "tui-cwd", workspace_path: "/Users/u/tui-cwd" });
});

test("a conversation opened mid-run reports the run and its pending question once the store loads", async () => {
	// The turn used to be read once, from the empty store, so the phone said idle for the whole run.
	const daemon = await fakeDaemon();
	const sessionID = "ses_midrun";
	const { api, calls } = fakeApi(sessionID, FIXTURE.messages.native, undefined, {
		loadAfterMs: 150,
		running: true,
		permissions: ["per_pending"],
	});
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("turn").length === 1);
	const [turn] = daemon.ofType("turn");
	expect(turn.state).toBe("awaiting_interaction");
	expect(turn.run_id).toMatch(/^run-attach-/);
	// `start()` twice is one bridge: one wait on the store, one connection, one registration.
	await Bun.sleep(150);
	expect(calls.sync).toBe(1);
	expect(daemon.ofType("register")).toHaveLength(1);
});

test("a run status that loads before the session's questions still reports the question", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_status_first";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native, undefined, {
		loadAfterMs: 150,
		running: true,
		statusEarly: true,
		permissions: ["per_pending"],
	});
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("turn").length === 1);
	expect(daemon.ofType("turn")[0].state).toBe("awaiting_interaction");
});

test("a bridge stopped while it waits on the store never connects", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_stopped_early";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native, undefined, { loadAfterMs: 100 });
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	bridge.start();
	bridge.stop("session_switched");
	await Bun.sleep(300);
	expect(daemon.frames).toEqual([]);
});

test("a store that never answers delays registration by the bound, then names the TUI's directory", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_hung";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native, undefined, { hang: true });
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	const began = Date.now();
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1, 6_000);
	expect(Date.now() - began).toBeGreaterThanOrEqual(2_900);
	expect(daemon.ofType("register")[0]).toMatchObject({ workspace_display: "tui-cwd", workspace_path: "/Users/u/tui-cwd" });
}, 10_000);

test("a stored directory that is empty or relative is not a workspace; the TUI's directory is", async () => {
	for (const directory of ["", ".", "work"]) {
		const daemon = await fakeDaemon();
		const sessionID = `ses_dir_${directory.length}`;
		const { api } = fakeApi(sessionID, FIXTURE.messages.native, undefined, { directory });
		const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
		resources.push(() => bridge.stop("process_exit"));
		bridge.start();
		await eventually(() => daemon.ofType("register").length === 1, 4_000);
		expect(daemon.ofType("register")[0]).toMatchObject({ workspace_display: "tui-cwd", workspace_path: "/Users/u/tui-cwd" });
	}
}, 15_000);

test("every turn and control frame in the shared fixture is one the plugin sends", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_frames";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("snapshot_end").length === 1);
	const run = (end) => {
		bridge.observe({ type: "session.execution.started", data: { sessionID } });
		bridge.observe({ type: "permission.asked", data: { sessionID, id: "per_1" } });
		bridge.observe({ type: "permission.replied", data: { sessionID, requestID: "per_1" } });
		bridge.observe({ type: `session.execution.${end}`, data: { sessionID } });
	};
	run("succeeded");
	run("interrupted");
	run("failed");
	bridge.observe({ type: "session.compaction.ended", data: { sessionID } });
	await eventually(() => daemon.ofType("context_reset").length === 1);
	bridge.stop("session_switched");
	await eventually(() => daemon.ofType("shutdown").length === 1);

	// Run IDs are minted per run; compare everything else exactly.
	const anyRun = (frame) => ("run_id" in frame ? { ...frame, run_id: "run" } : frame);
	const sent = daemon.frames.map((frame) => JSON.stringify(anyRun(frame)));
	for (const frame of [...FIXTURE.turn_frames, ...FIXTURE.other_frames]) {
		if (frame.type === "shutdown" && frame.reason === "process_exit") continue;
		expect(sent).toContain(JSON.stringify(anyRun(frame)));
	}
	// One query per run start, each shaped exactly like the fixture's (the host refuses unknown keys).
	const queries = daemon.ofType("whereabouts_query");
	expect(queries).toHaveLength(3);
	const fixtureQuery = FIXTURE.other_frames.find((frame) => frame.type === "whereabouts_query");
	for (const [index, query] of queries.entries()) {
		expect(query).toEqual({ ...fixtureQuery, query_id: `whereabouts-${index + 1}` });
	}
});

test("a refused registration sends nothing but another registration later", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_refused";
	const { api } = fakeApi(sessionID, FIXTURE.messages.native);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();
	await eventually(() => daemon.ofType("register").length === 1);
	// A `registered` with a field the plugin does not know is a protocol failure, not consent.
	daemon.send({ ...FIXTURE.registered, extra: true });
	// The plugin drops the connection and retries with backoff; it never snapshots or reports a turn.
	await eventually(() => daemon.ofType("register").length >= 2);
	expect(new Set(daemon.frames.map((frame) => frame.type))).toEqual(new Set(["register"]));
});

test("the TUI bridge follows the shown conversation and ends the one it leaves", async () => {
	const daemon = await fakeDaemon();
	const { api } = fakeApi("ses_a", FIXTURE.messages.native, { type: "home" });
	const tui = new CiaoOpencodeBridge(api, daemon.socketPath);
	resources.push(() => tui.dispose());
	tui.sync();
	await Bun.sleep(100);
	expect(daemon.frames).toEqual([]);

	api.route = { type: "session", sessionID: "ses_a" };
	tui.sync();
	await eventually(() => daemon.ofType("register").length === 1);
	expect(daemon.ofType("register")[0].session_id).toBe("ses_a");

	api.route = { type: "session", sessionID: "ses_b" };
	tui.sync();
	await eventually(() => daemon.ofType("shutdown").length === 1);
	expect(daemon.ofType("shutdown")[0]).toEqual(FIXTURE.other_frames.find((frame) => frame.reason === "session_switched"));

	// The TUI exiting ends the bridge it holds with the fixture's `process_exit`.
	await eventually(() => daemon.ofType("register").length === 2);
	tui.dispose();
	await eventually(() => daemon.ofType("shutdown").length === 2);
	expect(daemon.ofType("shutdown")[1]).toEqual(FIXTURE.other_frames.find((frame) => frame.reason === "process_exit"));
});

test("switching tabs while a conversation is mid-run keeps it streaming until it settles", async () => {
	const daemon = await fakeDaemon();
	const messagesA = [...FIXTURE.messages.native];
	const { api } = fakeApi("ses_a", messagesA, { type: "session", sessionID: "ses_a" });
	const tui = new CiaoOpencodeBridge(api, daemon.socketPath);
	resources.push(() => tui.dispose());
	tui.sync();

	await eventually(() => daemon.ofType("register").length === 1);
	daemon.sendTo(0, FIXTURE.registered);
	await eventually(() => daemon.ofType("snapshot_end").length === 1);

	// Start a run on ses_a, then switch the TUI to ses_b while ses_a is still running.
	tui.observe({ type: "session.execution.started", id: "evt_bg", data: { sessionID: "ses_a" } });
	api.route = { type: "session", sessionID: "ses_b" };
	tui.sync();

	await eventually(() => daemon.ofType("register").length === 2);
	// ses_a must NOT be shut down on tab switch while its run is still active.
	expect(daemon.ofType("shutdown")).toEqual([]);
	daemon.sendTo(1, { ...FIXTURE.registered, session_id: "ciao_ses_b" });
	await eventually(() => daemon.ofType("snapshot_end").length === 2);

	// Switching back to ses_a while it is still active reclaims the same live bridge with zero reconnect.
	api.route = { type: "session", sessionID: "ses_a" };
	tui.sync();
	await eventually(() => daemon.ofType("shutdown").length === 1); // ses_b was idle, so leaving it ended ses_b
	expect(daemon.ofType("register")).toHaveLength(2);

	// Switch away to ses_c again; when ses_a finishes in the background, it delivers `completed` and retires cleanly.
	api.route = { type: "session", sessionID: "ses_c" };
	tui.sync();
	await eventually(() => daemon.ofType("register").length === 3);
	expect(daemon.ofType("shutdown")).toHaveLength(1);

	messagesA.push({
		id: "msg_bg_reply",
		type: "assistant",
		time: { created: 100, completed: 101 },
		content: [{ type: "text", text: "Background turn finished." }],
	});
	tui.observe({ type: "session.execution.succeeded", data: { sessionID: "ses_a" } });

	await eventually(() => daemon.ofType("shutdown").length === 2);
	expect(daemon.ofType("upsert_entry").some((frame) => frame.entry.body.text === "Background turn finished.")).toBe(true);
	expect(daemon.ofType("turn").some((frame) => frame.state === "completed")).toBe(true);
	expect(daemon.ofType("shutdown")[1]).toEqual({ v: 1, type: "shutdown", reason: "session_switched" });
});

test("an active run streams unsettled store text deltas without waiting for execution to finish", async () => {
	const daemon = await fakeDaemon();
	const sessionID = "ses_streaming";
	const messages = [
		{ id: "msg_u1", type: "user", text: "Stream something", time: { created: 1 } },
	];
	const { api } = fakeApi(sessionID, messages);
	const bridge = new SessionBridge(api, sessionID, daemon.socketPath);
	resources.push(() => bridge.stop("process_exit"));
	bridge.start();

	await eventually(() => daemon.ofType("register").length === 1);
	daemon.send(FIXTURE.registered);
	await eventually(() => daemon.ofType("snapshot_end").length === 1);

	bridge.observe({ type: "session.execution.started", id: "evt_stream", data: { sessionID } });
	// Mutate the Solid-proxied message list in place without emitting an explicit sessionID event,
	// mirroring how OpenCode's reactive store appends streaming assistant chunks mid-run.
	messages.push({
		id: "msg_a1",
		type: "assistant",
		time: { created: 2 },
		content: [{ type: "text", text: "First chunk..." }],
	});
	await eventually(() => daemon.ofType("upsert_entry").length >= 1);
	expect(daemon.ofType("upsert_entry").at(-1).entry).toMatchObject({
		kind: "assistant_message",
		state: "streaming",
		body: { type: "text", text: "First chunk..." },
	});

	messages[1] = {
		id: "msg_a1",
		type: "assistant",
		time: { created: 2, completed: 3 },
		content: [{ type: "text", text: "First chunk... complete!" }],
	};
	bridge.observe({ type: "session.execution.succeeded", data: { sessionID } });
	await eventually(() => daemon.ofType("turn").at(-1)?.state === "completed");
	expect(daemon.ofType("upsert_entry").at(-1).entry).toMatchObject({
		kind: "assistant_message",
		state: "complete",
		body: { type: "text", text: "First chunk... complete!" },
	});
});
