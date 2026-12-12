import { afterEach, describe, expect, mock, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
mock.module("@earendil-works/pi-coding-agent", () => ({ VERSION: "1.8.0" }));
const {
	CiaoAgentBridge,
	defaultBridgeSocketPath,
	encodeBridgeFrame,
	fitEntryFrame,
	detectPiCommandSurface,
	isPiMajorCompatible,
	isTestedPiVersion,
	mapSessionBranch,
	registerCiaoAgentExtension,
	truncateUtf8,
	WHEREABOUTS_MESSAGE_TYPE,
} = await import("./ciao-agent-session.ts");

const resources: Array<() => void | Promise<void>> = [];
afterEach(async () => {
	while (resources.length > 0) await resources.pop()?.();
});

function decodeFrames(onValue: (value: Record<string, unknown>) => void) {
	let buffer = Buffer.alloc(0);
	return (chunk: Buffer) => {
		buffer = Buffer.concat([buffer, chunk]);
		while (buffer.length >= 4) {
			const length = buffer.readUInt32BE(0);
			if (buffer.length < length + 4) return;
			const value = JSON.parse(buffer.subarray(4, length + 4).toString("utf8"));
			buffer = buffer.subarray(length + 4);
			onValue(value);
		}
	};
}

async function eventually(predicate: () => boolean, timeout = 2_000): Promise<void> {
	const deadline = Date.now() + timeout;
	while (!predicate()) {
		if (Date.now() >= deadline) throw new Error("timed_out");
		await Bun.sleep(10);
	}
}

test("a tested build is the conformance minor, not every build that works", () => {
	expect(isTestedPiVersion("1.8.0")).toBe(true);
	// The routine upgrade that used to strand native control.
	expect(isTestedPiVersion("1.8.9")).toBe(true);
	// Builds before this grounding are not reported as tested.
	expect(isTestedPiVersion("1.7.9")).toBe(false);
	expect(isTestedPiVersion("1.9.0")).toBe(false);
	expect(isTestedPiVersion("1.8.1-rc1")).toBe(false);
});

test("only a declared breaking change closes the door", () => {
	expect(isPiMajorCompatible("1.8.0")).toBe(true);
	expect(isPiMajorCompatible("1.9.0")).toBe(true);
	expect(isPiMajorCompatible("0.99.1")).toBe(false);
	expect(isPiMajorCompatible("2.0.0")).toBe(false);
	expect(isPiMajorCompatible("garbage")).toBe(false);
});

test("the command surface is detected, so a rename disables what it removed", () => {
	const pi = { sendUserMessage() {} };
	const ctx = { mode: "tui" as const, isIdle: () => true, abort() {} };
	const present = detectPiCommandSurface(pi, ctx);
	expect(present.send).toBe(true);
	expect(present.abort).toBe(true);

	// A future Pi that renames the send API keeps interrupt working and loses messaging,
	// which a version pin could only express as "all of it, off".
	const renamed = detectPiCommandSurface({} as never, ctx);
	expect(renamed.send).toBe(false);
	expect(renamed.abort).toBe(true);

	// Losing abort leaves messaging intact.
	expect(detectPiCommandSurface(pi, { ...ctx, abort: undefined } as never).send).toBe(true);
	expect(detectPiCommandSurface(pi, { ...ctx, abort: undefined } as never).abort).toBe(false);

	// Outside a TUI nothing is offered, whatever exists.
	expect(detectPiCommandSurface(pi, { ...ctx, mode: "headless" } as never).send).toBe(false);
	expect(detectPiCommandSurface(undefined, undefined).send).toBe(false);
});

describe("bounded Pi mapping", () => {
	test("UTF-8 bounds never split a scalar", () => {
		expect(truncateUtf8("éé", 3)).toEqual({ text: "é", truncated: true, originalBytes: 4 });
		expect(truncateUtf8("ok", 2)).toEqual({ text: "ok", truncated: false, originalBytes: 2 });
	});

	test("platform paths use only Ciao's documented per-user layout", () => {
		expect(defaultBridgeSocketPath("darwin", {}, "/Users/tester")).toBe(
			"/Users/tester/Library/Application Support/Ciao/run/agent.sock",
		);
		// The state directory, never XDG_RUNTIME_DIR, matching `CiaoPaths::for_linux_home`. This
		// used to assert the opposite and so pinned the bug: a supervised daemon has no
		// XDG_RUNTIME_DIR while the operator's shell does, and the two dialled different sockets.
		expect(defaultBridgeSocketPath("linux", { XDG_RUNTIME_DIR: "/run/user/42" }, "/home/tester")).toBe(
			"/home/tester/.local/state/ciao/run/agent.sock",
		);
		expect(
			defaultBridgeSocketPath(
				"linux",
				{ XDG_RUNTIME_DIR: "/run/user/42", XDG_STATE_HOME: "/custom/state" },
				"/home/tester",
			),
		).toBe("/custom/state/ciao/run/agent.sock");
		expect(defaultBridgeSocketPath("linux", { XDG_STATE_HOME: "relative" }, "/home/tester")).toBe(
			"/home/tester/.local/state/ciao/run/agent.sock",
		);
	});

	test("snapshot mapping omits thinking and metadata, merges tools, and never invokes getters", () => {
		let getterInvoked = false;
		const hostileArgs = Object.create(null);
		Object.defineProperty(hostileArgs, "secret", {
			enumerable: true,
			get() {
				getterInvoked = true;
				return "must-not-run";
			},
		});
		const branch = [
			{
				type: "message",
				id: "m1",
				parentId: null,
				timestamp: "2026-07-23T00:00:00Z",
				message: { role: "user", content: "hello", timestamp: 1_753_228_800_000 },
			},
			{
				type: "message",
				id: "m2",
				parentId: "m1",
				timestamp: "2026-07-23T00:00:01Z",
				message: {
					role: "assistant",
					content: [
						{ type: "thinking", thinking: "hidden" },
						{ type: "text", text: "visible" },
						{ type: "toolCall", id: "tool-1", name: "read", arguments: hostileArgs },
					],
					stopReason: "toolUse",
					timestamp: 1_753_228_801_000,
				},
			},
			{
				type: "message",
				id: "m3",
				parentId: "m2",
				timestamp: "2026-07-23T00:00:02Z",
				message: {
					role: "toolResult",
					toolCallId: "tool-1",
					toolName: "read",
					content: [{ type: "text", text: "result" }],
					isError: false,
					timestamp: 1_753_228_802_000,
				},
			},
			{
				type: "model_change",
				id: "meta",
				parentId: "m3",
				timestamp: "2026-07-23T00:00:03Z",
				provider: "private",
				modelId: "private",
			},
		] as any;

		const mapped = mapSessionBranch(branch);
		expect(getterInvoked).toBe(false);
		expect(mapped.map((entry) => entry.kind)).toEqual(["user_message", "assistant_message", "tool"]);
		expect(JSON.stringify(mapped)).not.toContain("hidden");
		expect(JSON.stringify(mapped)).not.toContain("private");
		const tool = mapped.find((entry) => entry.kind === "tool");
		expect(tool?.body.type).toBe("tool");
		if (tool?.body.type === "tool") {
			expect(tool.body.tool.result_preview).toBe("result");
			expect(tool.body.tool.input_preview).toContain("[accessor]");
		}
	});
});

test("malformed daemon response reconnects without affecting the TUI context", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-reconnect-"));
	const socketPath = path.join(root, "agent.sock");
	let connections = 0;
	const server = net.createServer((socket) => {
		connections += 1;
		socket.on(
			"data",
			decodeFrames((frame) => {
				if (frame.type !== "register") return;
				if (connections === 1) {
					socket.write(Buffer.from([0, 0, 0, 1, 0xff]));
				} else {
					socket.write(
						encodeBridgeFrame({
							v: 1,
							type: "registered",
							session_id: "0123456789abcdef0123456789abcdef",
							process_generation: 1,
							snapshot_epoch: 2,
						}),
					);
				}
			}),
		);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(socketPath, resolve);
	});
	const bridge = new CiaoAgentBridge({} as any, socketPath);
	resources.push(async () => {
		bridge.stop(true);
		await new Promise<void>((resolve) => server.close(() => resolve()));
		fs.rmSync(root, { recursive: true, force: true });
	});
	bridge.start({
		mode: "tui",
		cwd: "/synthetic/workspace",
		isIdle: () => true,
		sessionManager: {
			getSessionId: () => "synthetic-session",
			getBranch: () => [],
		},
	} as any);

	await eventually(() => bridge.status() === "connected");
	expect(connections).toBe(2);
});

test("real framed socket correlates prompt receipts and deduplicates commands", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-bridge-"));
	const socketPath = path.join(root, "agent.sock");
	const frames: Record<string, unknown>[] = [];
	let peer: net.Socket | undefined;
	const server = net.createServer((socket) => {
		peer = socket;
		socket.on(
			"data",
			decodeFrames((frame) => {
				frames.push(frame);
				if (frame.type === "register") {
					socket.write(
						encodeBridgeFrame({
							v: 1,
							type: "registered",
							session_id: "0123456789abcdef0123456789abcdef",
							process_generation: 1,
							snapshot_epoch: 1,
						}),
					);
				}
			}),
		);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(socketPath, resolve);
	});
	resources.push(async () => {
		peer?.destroy();
		await new Promise<void>((resolve) => server.close(() => resolve()));
		fs.rmSync(root, { recursive: true, force: true });
	});

	const handlers = new Map<string, Array<(event: any, ctx: any) => unknown>>();
	const sent: Array<{ text: string; options?: { deliverAs?: "steer" | "followUp" } }> = [];
	let context: any;
	let idle = true;
	let aborts = 0;
	const pi: any = {
		on(name: string, handler: (event: any, ctx: any) => unknown) {
			const values = handlers.get(name) ?? [];
			values.push(handler);
			handlers.set(name, values);
		},
		registerCommand() {},
		sendUserMessage(text: string, options?: { deliverAs?: "steer" | "followUp" }) {
			sent.push({ text, options });
			for (const handler of handlers.get("input") ?? []) {
				handler(
					{
						type: "input",
						text,
						source: "extension",
						streamingBehavior: options?.deliverAs,
					},
					context,
				);
			}
		},
	};
	const bridge = registerCiaoAgentExtension(pi, socketPath);
	resources.push(() => bridge.stop(true));
	context = {
		mode: "tui",
		cwd: "/private/workspace",
		isIdle: () => idle,
		abort() {
			aborts += 1;
		},
		sessionManager: {
			getSessionId: () => "upstream-session-id",
			getBranch: () => [
				{
					type: "message",
					id: "m1",
					parentId: null,
					timestamp: "2026-07-23T00:00:00Z",
					message: { role: "user", content: "fixture", timestamp: 1_753_228_800_000 },
				},
			],
		},
		ui: { notify() {} },
	};
	for (const handler of handlers.get("session_start") ?? []) {
		handler({ type: "session_start", reason: "startup" }, context);
	}
	await eventually(() => frames.some((frame) => frame.type === "snapshot_end"));
	const registration = frames.find((frame) => frame.type === "register");
	expect(registration?.adapter).toBe("pi");
	expect(registration?.mode).toBe("tui");
	expect(registration?.workspace_display).toBe("workspace");
	expect(JSON.stringify(registration)).not.toContain("/private/workspace");

	const command = {
		v: 1,
		type: "command",
		command_id: "11111111111111111111111111111111",
		kind: "prompt",
		text: "native prompt",
	};
	peer?.write(encodeBridgeFrame(command));
	await eventually(
		() =>
			frames.filter(
				(frame) => frame.type === "command_receipt" && frame.command_id === command.command_id,
			).length >= 2,
	);
	const receipts = frames.filter(
		(frame) => frame.type === "command_receipt" && frame.command_id === command.command_id,
	);
	expect(receipts.map((receipt) => receipt.state)).toEqual(["accepted", "applied"]);
	expect(receipts[1].evidence).toBe("pi_input_event");
	expect(sent).toEqual([{ text: "native prompt", options: undefined }]);

	peer?.write(encodeBridgeFrame(command));
	await eventually(
		() =>
			frames.filter(
				(frame) => frame.type === "command_receipt" && frame.command_id === command.command_id,
			).length >= 3,
	);
	expect(sent).toHaveLength(1);
	expect(
		frames.filter((frame) => frame.type === "command_receipt" && frame.command_id === command.command_id).at(-1)
			?.state,
	).toBe("applied");

	async function sendAndWait(
		next: Record<string, unknown>,
		count = 1,
	): Promise<Record<string, unknown>[]> {
		peer?.write(encodeBridgeFrame({ v: 1, type: "command", ...next }));
		await eventually(
			() =>
				frames.filter(
					(frame) => frame.type === "command_receipt" && frame.command_id === next.command_id,
				).length >= count,
		);
		return frames.filter(
			(frame) => frame.type === "command_receipt" && frame.command_id === next.command_id,
		);
	}

	idle = false;
	const steer = await sendAndWait(
		{
			command_id: "22222222222222222222222222222222",
			kind: "steer",
			text: "synthetic steer",
		},
		2,
	);
	const followUp = await sendAndWait(
		{
			command_id: "33333333333333333333333333333333",
			kind: "follow_up",
			text: "synthetic follow-up",
		},
		2,
	);
	const interrupt = await sendAndWait(
		{
			command_id: "44444444444444444444444444444444",
			kind: "interrupt",
		},
		2,
	);
	const busyPrompt = await sendAndWait({
		command_id: "55555555555555555555555555555555",
		kind: "prompt",
		text: "synthetic busy prompt",
	});
	idle = true;
	const idleSteer = await sendAndWait({
		command_id: "66666666666666666666666666666666",
		kind: "steer",
		text: "synthetic idle steer",
	});

	expect(steer.map((receipt) => receipt.state)).toEqual(["accepted", "applied"]);
	expect(followUp.map((receipt) => receipt.state)).toEqual(["accepted", "applied"]);
	expect(interrupt.map((receipt) => receipt.state)).toEqual(["accepted", "applied"]);
	expect(busyPrompt.at(-1)?.reason_code).toBe("agent_busy");
	expect(idleSteer.at(-1)?.reason_code).toBe("agent_not_active");
	expect(sent.slice(1)).toEqual([
		{ text: "synthetic steer", options: { deliverAs: "steer" } },
		{ text: "synthetic follow-up", options: { deliverAs: "followUp" } },
	]);
	expect(aborts).toBe(1);

	// Only the native settled event closes a turn; an idle flag cannot distinguish its outcome.
	const turns = () => frames.filter((frame) => frame.type === "turn");
	const fire = (name: string, event: Record<string, unknown>) => {
		for (const handler of handlers.get(name) ?? []) handler({ type: name, ...event }, context);
	};

	const settled = turns().length;
	idle = false;
	fire("agent_start", {});
	await eventually(() => turns().length > settled);
	const running = turns().at(-1);
	expect(running?.state).toBe("running");
	expect(running?.activity).toBe("thinking");
	expect(typeof running?.run_id).toBe("string");

	// A hook that fires while the agent is still working is not another edge; a chatty stream
	// must not churn revisions on the host.
	const afterRunning = turns().length;
	fire("message_update", { message: {} });
	expect(turns()).toHaveLength(afterRunning);

	idle = true;
	fire("agent_settled", { aborted: false });
	await eventually(() => turns().length > afterRunning);
	const completed = turns().at(-1);
	expect(completed?.state).toBe("completed");
	// The run that ended is the run that started, so the phone can tell turns apart.
	expect(completed?.run_id).toBe(running?.run_id);
});
describe("whole messages, sized for the daemon they reach", () => {
	const textEntry = (text: string) => ({
		source_id: "pi.message.fixture",
		source_revision: 1,
		timestamp: 1,
		state: "complete" as const,
		kind: "assistant_message" as const,
		body: { type: "text" as const, text },
		truncation: { truncated: false },
	});
	const frameBytes = (frame: unknown) => Buffer.byteLength(JSON.stringify(frame));

	test("a granting daemon gets the whole message; one that granted nothing gets a named cut", () => {
		const long = "Synthetic long reply, café 🦀. ".repeat(8_000);
		expect(Buffer.byteLength(long)).toBeGreaterThan(64 * 1024);
		const whole = fitEntryFrame("upsert_entry", textEntry(long), 2 * 1024 * 1024) as any;
		expect(whole.entry.body.text).toBe(long);
		expect(whole.entry.truncation).toEqual({ truncated: false });

		const legacy = fitEntryFrame("upsert_entry", textEntry(long)) as any;
		expect(Buffer.byteLength(legacy.entry.body.text)).toBeLessThanOrEqual(48 * 1024);
		expect(long.startsWith(legacy.entry.body.text)).toBe(true);
		expect(legacy.entry.truncation).toEqual({
			truncated: true,
			reason_code: "adapter_bound",
			original_bytes: Buffer.byteLength(long),
		});
		expect(frameBytes(legacy)).toBeLessThanOrEqual(64 * 1024);
	});

	test("an escape-heavy message is cut to what fits the frame instead of failing it", () => {
		const hostile = "\u0001".repeat(48 * 1024);
		const frame = fitEntryFrame("snapshot_entry", textEntry(hostile)) as any;
		expect(frameBytes(frame)).toBeLessThanOrEqual(64 * 1024);
		// As long as the frame allows, not cut to nothing.
		expect(frame.entry.body.text.length * 6).toBeGreaterThan(64 * 1024 - 1024);
		expect(frame.entry.truncation.reason_code).toBe("adapter_bound");
		expect(frame.entry.truncation.original_bytes).toBe(hostile.length);

		const tool = {
			...textEntry(""),
			kind: "tool" as const,
			body: {
				type: "tool" as const,
				tool: {
					name: "bash",
					status: "complete",
					input_preview: "\u0001".repeat(16 * 1024),
					result_preview: "\u0001".repeat(32 * 1024),
				},
			},
		};
		const shed = fitEntryFrame("upsert_entry", tool) as any;
		expect(frameBytes(shed)).toBeLessThanOrEqual(64 * 1024);
		expect(shed.entry.truncation.reason_code).toBe("preview_bounded");
	});

	test("a tool argument that fits its budget is sent whole, and a larger one still parses", () => {
		const content = "y".repeat(3 * 1024);
		const huge = "z".repeat(40 * 1024);
		const branch = [
			{
				type: "message",
				id: "m1",
				parentId: null,
				timestamp: "2026-09-23T00:00:00Z",
				message: {
					role: "assistant",
					content: [
						{ type: "toolCall", id: "tool-fits", name: "write", arguments: { path: "/tmp/a", content } },
						{ type: "toolCall", id: "tool-big", name: "write", arguments: { path: "/tmp/b", content: huge } },
					],
					stopReason: "toolUse",
					timestamp: 1_758_585_600_000,
				},
			},
		] as any;
		const tools = mapSessionBranch(branch).filter((entry) => entry.body.type === "tool") as any[];
		const fits = tools.find((entry) => JSON.parse(entry.body.tool.input_preview).path === "/tmp/a");
		expect(JSON.parse(fits.body.tool.input_preview).content).toBe(content);
		expect(fits.truncation).toEqual({ truncated: false });

		const big = tools.find((entry) => JSON.parse(entry.body.tool.input_preview).path === "/tmp/b");
		const parsed = JSON.parse(big.body.tool.input_preview);
		expect(Buffer.byteLength(parsed.content)).toBeLessThanOrEqual(2048);
		expect(big.truncation.reason_code).toBe("preview_bounded");
		expect(big.truncation.original_bytes).toBeGreaterThan(40 * 1024);
	});

	test("an extension falls back through turn and frame grants when an old daemon refuses", async () => {
		const long = "Synthetic long user message, naïve. ".repeat(4_000);
		for (const daemon of ["current", "old"] as const) {
			const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-grant-"));
			const socketPath = path.join(root, "agent.sock");
			const registrations: Record<string, unknown>[] = [];
			const entries: any[] = [];
			const server = net.createServer((socket) => {
				socket.on(
					"data",
					decodeFrames((frame) => {
						if (frame.type === "snapshot_entry") entries.push(frame.entry);
						if (frame.type !== "register") return;
						registrations.push(frame);
						const asked = "frame_bytes" in frame;
						// An old daemon's strict register decoder refuses the field and hangs up.
						if (daemon === "old" && asked) return socket.destroy();
						socket.write(
							encodeBridgeFrame({
								v: 1,
								type: "registered",
								session_id: "0123456789abcdef0123456789abcdef",
								process_generation: 1,
								snapshot_epoch: 1,
								...(daemon === "current" && asked ? { frame_bytes: 2 * 1024 * 1024 } : {}),
							}),
						);
					}),
				);
			});
			await new Promise<void>((resolve, reject) => {
				server.once("error", reject);
				server.listen(socketPath, resolve);
			});
			const bridge = new CiaoAgentBridge({} as any, socketPath);
			resources.push(async () => {
				bridge.stop(true);
				await new Promise<void>((resolve) => server.close(() => resolve()));
				fs.rmSync(root, { recursive: true, force: true });
			});
			bridge.start({
				mode: "tui",
				cwd: "/synthetic/workspace",
				isIdle: () => true,
				sessionManager: {
					getSessionId: () => `synthetic-${daemon}`,
					getBranch: () => [
						{
							type: "message",
							id: "m1",
							parentId: null,
							timestamp: "2026-09-23T00:00:00Z",
							message: { role: "user", content: long, timestamp: 1_758_585_600_000 },
						},
					],
				},
			} as any);
			await eventually(() => entries.length > 0);
			expect(registrations[0].frame_bytes).toBe(2 * 1024 * 1024);
			if (daemon === "current") {
				expect(registrations).toHaveLength(1);
				expect(entries[0].body.text).toBe(long);
			} else {
				expect(registrations).toHaveLength(3);
				expect("turn_states" in registrations[1]).toBe(false);
				expect("frame_bytes" in registrations[2]).toBe(false);
				expect(Buffer.byteLength(entries[0].body.text)).toBeLessThanOrEqual(48 * 1024);
				expect(entries[0].truncation.reason_code).toBe("adapter_bound");
			}
		}
	});
});

/// A stand-in daemon on a Unix socket that can go away and come back on the same path, the way a
/// `ciao update` or `ciao setup` restart does. It grants the bridge bound to any register that
/// asks, as a current daemon does.
async function restartableDaemon(socketPath: string, excluded = false) {
	const registrations: Record<string, unknown>[] = [];
	const snapshotEnds: Record<string, unknown>[] = [];
	const sockets = new Set<net.Socket>();
	let server: net.Server | undefined;
	const start = async () => {
		server = net.createServer((socket) => {
			sockets.add(socket);
			socket.on("close", () => sockets.delete(socket));
			socket.on(
				"data",
				decodeFrames((frame) => {
					if (frame.type === "snapshot_end") snapshotEnds.push(frame);
					if (frame.type !== "register") return;
					registrations.push(frame);
					if (excluded) {
						socket.end(encodeBridgeFrame({ v: 1, type: "shutdown", reason_code: "excluded_launch" }));
						return;
					}
					socket.write(
						encodeBridgeFrame({
							v: 1,
							type: "registered",
							session_id: "0123456789abcdef0123456789abcdef",
							process_generation: registrations.length,
							snapshot_epoch: 1,
							...("frame_bytes" in frame ? { frame_bytes: 2 * 1024 * 1024 } : {}),
						}),
					);
				}),
			);
		});
		await new Promise<void>((resolve, reject) => {
			server!.once("error", reject);
			server!.listen(socketPath, resolve);
		});
	};
	const stop = async () => {
		for (const socket of sockets) socket.destroy();
		await new Promise<void>((resolve) => server?.close(() => resolve()));
	};
	await start();
	return { registrations, snapshotEnds, start, stop };
}

function piContext(branch: unknown[] = []) {
	return {
		mode: "tui",
		cwd: "/synthetic/workspace",
		isIdle: () => true,
		sessionManager: {
			getSessionId: () => "synthetic-restart",
			getBranch: () => branch,
		},
	} as any;
}

test("an excluded launch stops before snapshot and does not reconnect", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-excluded-"));
	const socketPath = path.join(root, "agent.sock");
	const daemon = await restartableDaemon(socketPath, true);
	const bridge = new CiaoAgentBridge({} as any, socketPath);
	resources.push(async () => {
		bridge.stop(true);
		await daemon.stop();
		fs.rmSync(root, { recursive: true, force: true });
	});
	bridge.start(piContext());
	await eventually(() => bridge.status() === "inactive");
	expect(daemon.registrations).toHaveLength(1);
	expect(daemon.snapshotEnds).toHaveLength(0);
});

test("a daemon restart does not cost the extension its grant", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-restart-"));
	const socketPath = path.join(root, "agent.sock");
	const daemon = await restartableDaemon(socketPath);
	const bridge = new CiaoAgentBridge({} as any, socketPath);
	resources.push(async () => {
		bridge.stop(true);
		await daemon.stop();
		fs.rmSync(root, { recursive: true, force: true });
	});
	bridge.start(piContext());
	await eventually(() => bridge.status() === "connected");
	expect(daemon.registrations[0].frame_bytes).toBe(2 * 1024 * 1024);

	// The daemon goes away. Every reconnect attempt while it is gone fails before a socket ever
	// connects — that is not a daemon refusing the ask, and must not be read as one.
	await daemon.stop();
	await eventually(() => bridge.status() === "connecting");
	await Bun.sleep(450);
	await daemon.start();
	await eventually(() => daemon.registrations.length >= 2, 5_000);
	expect(daemon.registrations[1].frame_bytes).toBe(2 * 1024 * 1024);
});

/// A branch of `count` user messages of `bytes` each, in order.
function longBranch(count: number, bytes: number) {
	return Array.from({ length: count }, (_, index) => ({
		type: "message",
		id: `m${index}`,
		parentId: index === 0 ? null : `m${index - 1}`,
		timestamp: "2026-09-23T00:00:00Z",
		message: {
			role: "user",
			content: `${index}:`.padEnd(bytes, "x"),
			timestamp: 1_758_585_600_000 + index * 1_000,
		},
	}));
}

test("a snapshot trimmed to its bound says so, to a daemon that granted the frame to hear it", async () => {
	// Five whole megabyte messages overflow the 4 MiB snapshot bound; the host must not be told
	// the conversation is whole when its first messages were never sent.
	for (const [branch, complete] of [
		[longBranch(5, 1024 * 1024), false],
		[longBranch(3, 1024), true],
	] as const) {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-trim-"));
		const socketPath = path.join(root, "agent.sock");
		const daemon = await restartableDaemon(socketPath);
		const bridge = new CiaoAgentBridge({} as any, socketPath);
		resources.push(async () => {
			bridge.stop(true);
			await daemon.stop();
			fs.rmSync(root, { recursive: true, force: true });
		});
		bridge.start(piContext(branch as unknown[]));
		await eventually(() => daemon.snapshotEnds.length > 0, 5_000);
		expect(daemon.snapshotEnds[0].history_complete).toBe(complete);
	}
});

test("a daemon that granted nothing never sees the field, and its bound counts what it is sent", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-trim-old-"));
	const socketPath = path.join(root, "agent.sock");
	const snapshotEnds: Record<string, unknown>[] = [];
	let entries = 0;
	const server = net.createServer((socket) => {
		socket.on(
			"data",
			decodeFrames((frame) => {
				if (frame.type === "snapshot_entry") entries += 1;
				if (frame.type === "snapshot_end") snapshotEnds.push(frame);
				if (frame.type !== "register") return;
				// A daemon from before the grant: registers, but never grants.
				socket.write(
					encodeBridgeFrame({
						v: 1,
						type: "registered",
						session_id: "0123456789abcdef0123456789abcdef",
						process_generation: 1,
						snapshot_epoch: 1,
					}),
				);
			}),
		);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(socketPath, resolve);
	});
	const bridge = new CiaoAgentBridge({} as any, socketPath);
	resources.push(async () => {
		bridge.stop(true);
		await new Promise<void>((resolve) => server.close(() => resolve()));
		fs.rmSync(root, { recursive: true, force: true });
	});
	bridge.start(piContext(longBranch(6, 1024 * 1024)));
	await eventually(() => snapshotEnds.length > 0, 5_000);
	// Its strict decoder would refuse an unknown key on `snapshot_end`.
	expect(Object.keys(snapshotEnds[0]).sort()).toEqual(["type", "v"]);
	// Each message reaches it as a 48 KiB head, so all six fit its 4 MiB bound.
	expect(entries).toBe(6);
});

/// A stand-in daemon that confirms whereabouts to a register that asked, and answers each query
/// with whatever `answer` says at the time.
async function whereaboutsDaemon(socketPath: string, confirm: boolean) {
	const frames: Record<string, unknown>[] = [];
	let answer: string | undefined;
	let peer: net.Socket | undefined;
	const server = net.createServer((socket) => {
		peer = socket;
		socket.on(
			"data",
			decodeFrames((frame) => {
				frames.push(frame);
				if (frame.type === "register") {
					socket.write(
						encodeBridgeFrame({
							v: 1,
							type: "registered",
							session_id: "0123456789abcdef0123456789abcdef",
							process_generation: 1,
							snapshot_epoch: 1,
							...("frame_bytes" in frame ? { frame_bytes: 2 * 1024 * 1024 } : {}),
							...(confirm && frame.whereabouts === true ? { whereabouts: true } : {}),
						}),
					);
				}
				if (frame.type === "whereabouts_query") {
					socket.write(
						encodeBridgeFrame({
							v: 1,
							type: "whereabouts",
							query_id: frame.query_id,
							...(answer === undefined ? {} : { note: answer }),
						}),
					);
				}
			}),
		);
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(socketPath, resolve);
	});
	return {
		frames,
		setAnswer(note: string | undefined) {
			answer = note;
		},
		async close() {
			peer?.destroy();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

function whereaboutsPi() {
	const handlers = new Map<string, Array<(event: any, ctx: any) => unknown>>();
	const pi: any = {
		on(name: string, handler: (event: any, ctx: any) => unknown) {
			handlers.set(name, [...(handlers.get(name) ?? []), handler]);
		},
		registerCommand() {},
	};
	const emit = async (name: string, event: Record<string, unknown>, ctx: any) => {
		const results = [];
		for (const handler of handlers.get(name) ?? []) results.push(await handler({ type: name, ...event }, ctx));
		return results;
	};
	return { pi, emit };
}

async function turnFixture(options: { legacy?: boolean; missingIdle?: boolean; initiallyBusy?: boolean; promptBeforeStart?: boolean } = {}) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-turn-"));
	const socketPath = path.join(root, "agent.sock");
	const frames: Record<string, any>[] = [];
	const peers = new Set<net.Socket>();
	const server = net.createServer((socket) => {
		peers.add(socket);
		socket.on("close", () => peers.delete(socket));
		socket.on("data", decodeFrames((frame) => {
			frames.push(frame);
			if (frame.type !== "register") return;
			// The old decoder is deny_unknown_fields. It closes before registered, rather than
			// silently tolerating the ask as the other protocol fixtures intentionally do.
			if (options.legacy && "turn_states" in frame) return socket.destroy();
			socket.write(encodeBridgeFrame({
				v: 1, type: "registered", session_id: "fixture-session",
				process_generation: 1, snapshot_epoch: 1,
				...(frame.frame_bytes ? { frame_bytes: frame.frame_bytes } : {}),
				...(frame.whereabouts ? { whereabouts: true } : {}),
				...(!options.legacy && frame.turn_states ? { turn_states: true } : {}),
			}));
		}));
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(socketPath, resolve);
	});
	const { pi, emit } = whereaboutsPi();
	pi.sendUserMessage = () => {};
	let idle = !options.initiallyBusy;
	let identity = "turn-fixture";
	const ctx = {
		...piContext(), abort() {},
		isIdle: options.missingIdle ? undefined : () => idle,
		sessionManager: { getSessionId: () => identity, getBranch: () => [] },
	};
	const bridge = registerCiaoAgentExtension(pi, socketPath);
	resources.push(async () => {
		bridge.stop(true);
		for (const socket of peers) socket.destroy();
		await new Promise<void>((resolve) => server.close(() => resolve()));
		fs.rmSync(root, { recursive: true, force: true });
	});
	const fire = (name: string, event: Record<string, unknown> = {}) => emit(name, event, ctx);
	const flush = async () => {
		const before = frames.filter((f) => f.type === "snapshot_end").length;
		bridge.reconcile(ctx);
		await eventually(() => frames.filter((f) => f.type === "snapshot_end").length > before);
	};
	if (options.promptBeforeStart) await fire("ui_prompt_start", { kind: "confirm" });
	await fire("session_start", { reason: "startup" });
	await eventually(() => bridge.status() === "connected");
	await flush();
	return {
		bridge, frames, ctx, fire, flush,
		turns: () => frames.filter((f) => f.type === "turn"),
		setIdle(value: boolean) { idle = value; },
		setIdentity(value: string) { identity = value; },
		async reconnect() {
			const before = frames.filter((f) => f.type === "register").length;
			bridge.reconnect();
			await eventually(() => frames.filter((f) => f.type === "register").length > before && bridge.status() === "connected");
			await flush();
		},
	};
}

const assistant = (stopReason: string) => ({
	role: "assistant", content: [{ type: "text", text: "Synthetic response" }],
	stopReason, timestamp: 1,
});

describe("native Pi waiting and settlement", () => {
	test("a native end delivered before its delayed start does not strand waiting", async () => {
		const f = await turnFixture();
		await f.fire("ui_prompt_end", { kind: "confirm" });
		await f.fire("ui_prompt_start", { kind: "confirm" });
		await f.flush();
		expect(f.turns().map((t) => t.state)).toEqual(["idle"]);
		await f.fire("ui_prompt_start", { kind: "input" });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("awaiting_interaction");
		await f.fire("ui_prompt_end", { kind: "input" });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("idle");
	});

	test("UI opened by an earlier session_start extension stays balanced through Ciao startup", async () => {
		const f = await turnFixture({ promptBeforeStart: true });
		expect(f.turns().at(-1)?.state).toBe("awaiting_interaction");
		await f.fire("ui_prompt_end", { kind: "confirm" });
		await f.fire("ui_prompt_start", { kind: "input" });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("awaiting_interaction");
		await f.fire("ui_prompt_end", { kind: "input" });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("idle");
	});

	test("startup during manual compaction does not invent an agent run or a completed outcome", async () => {
		const f = await turnFixture({ initiallyBusy: true });
		expect(f.turns().at(-1)?.state).toBe("unknown");
		f.setIdle(true);
		await f.fire("session_compact_failed", { aborted: false, reason: "manual" });
		await f.flush();
		expect(f.turns().map((t) => t.state)).toEqual(["unknown", "idle"]);
	});

	test("idle registration, failed preparation and a missing idle API never invent a completed run", async () => {
		const f = await turnFixture();
		expect(f.turns().map((t) => t.state)).toEqual(["idle"]);
		f.setIdle(false);
		await f.fire("before_agent_start");
		f.setIdle(true); // _prepareRun can fail without agent_start or agent_settled.
		await f.flush();
		expect(f.turns().map((t) => t.state)).toEqual(["idle"]);
		const missing = await turnFixture({ missingIdle: true });
		expect(missing.bridge.status()).toBe("connected");
		expect(missing.frames.find((frame) => frame.type === "register").commands.prompt).toBe(false);
	});

	test("all native UI prompt kinds report a wait, preserve progress, and restore the same run", async () => {
		const f = await turnFixture();
		f.setIdle(false);
		await f.fire("agent_start");
		await f.flush();
		const runID = f.turns().at(-1)?.run_id;
		expect(runID).toBeString();
		for (const kind of ["select", "confirm", "input", "editor", "custom", "future_kind"]) {
			await f.fire("ui_prompt_start", { reason: "ui_prompt", kind, title: "DO_NOT_EXPORT_DIALOG_TITLE" });
			await f.fire("message_update", { message: assistant("pending") });
			await f.fire("tool_execution_start", { toolCallId: "fixture-tool", toolName: "fixture", args: {} });
			await f.flush();
			expect(f.turns().at(-1)).toMatchObject({ state: "awaiting_interaction", run_id: runID });
			await f.fire("ui_prompt_end", { reason: "ui_prompt", kind });
			await f.flush();
			expect(f.turns().at(-1)).toMatchObject({ state: "running", run_id: runID });
		}
		expect(JSON.stringify(f.frames)).not.toContain("DO_NOT_EXPORT_DIALOG_TITLE");
		expect(f.frames.some((frame) => /interaction|notification/.test(frame.type))).toBe(false);
	});

	test("settlement distinguishes abort and failure, and a successful retry replaces its earlier error", async () => {
		const f = await turnFixture();
		const cases = [
			{ reasons: ["stop"], aborted: false, expected: "completed" },
			{ reasons: ["error"], aborted: false, expected: "failed" },
			{ reasons: ["error", "stop"], aborted: false, expected: "completed" },
			{ reasons: ["error"], aborted: true, expected: "interrupted" },
			{ reasons: ["aborted"], aborted: false, expected: "interrupted" },
			{ reasons: ["deferred"], aborted: false, expected: "completed" },
			{ reasons: ["pending"], aborted: false, expected: "unknown" },
		];
		for (const { reasons, aborted, expected } of cases) {
			f.setIdle(false);
			await f.fire("agent_start");
			await f.flush();
			const runID = f.turns().at(-1)?.run_id;
			for (const stopReason of reasons) {
				await f.fire("message_end", { message: assistant(stopReason) });
				await f.fire("agent_end");
				await f.flush();
				expect(f.turns().at(-1)).toMatchObject({ state: "running", run_id: runID });
				// Native retries open another low-level agent loop in the same unsettled run.
				await f.fire("agent_start");
			}
			f.setIdle(true);
			await f.fire("agent_settled", { aborted });
			await f.flush();
			expect(f.turns().at(-1)?.state).toBe(expected);
			if (expected !== "unknown") expect(f.turns().at(-1)?.run_id).toBe(runID);
			if (expected === "failed") expect(f.turns().at(-1)?.category).toBe("agent_error");
		}
		expect(f.frames.some((frame) => frame.entry?.body?.reason_code === "pi_stop_reason_unknown")).toBe(false);
	});

	test("a cancelled native run never reports successful completion", async () => {
		const f = await turnFixture();
		f.setIdle(false);
		await f.fire("agent_start");
		await f.fire("message_end", { message: assistant("stop") });
		f.setIdle(true);
		await f.fire("agent_settled", { aborted: true });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("interrupted");
		expect(f.turns().some((turn) => turn.state === "completed" && turn.run_id)).toBe(false);
	});

	test("failed recovery compaction is not success and a later response can recover it", async () => {
		const f = await turnFixture();
		for (const [aborted, recovers, expected] of [[false, false, "failed"], [true, false, "interrupted"], [false, true, "completed"]] as const) {
			f.setIdle(false);
			await f.fire("agent_start");
			await f.fire("message_end", { message: assistant("stop") });
			await f.fire("session_compact_failed", { reason: "overflow", aborted, willRetry: false, errorMessage: "PRIVATE_ERROR" });
			if (recovers) await f.fire("message_end", { message: assistant("stop") });
			f.setIdle(true);
			await f.fire("agent_settled", { aborted: false });
			await f.flush();
			expect(f.turns().at(-1)?.state).toBe(expected);
		}
		expect(JSON.stringify(f.turns())).not.toContain("PRIVATE_ERROR");
	});

	test("waiting survives settlement and reconnect; idle replay and later dialogs do not repeat completion alerts", async () => {
		const f = await turnFixture();
		f.setIdle(false);
		await f.fire("agent_start");
		await f.fire("ui_prompt_start", { kind: "custom" });
		await f.flush();
		const runID = f.turns().at(-1)?.run_id;
		await f.reconnect();
		expect(f.turns().at(-1)).toMatchObject({ state: "awaiting_interaction", run_id: runID });
		const waitingEdges = f.turns().filter((t) => t.state === "awaiting_interaction").length;
		await f.fire("message_end", { message: assistant("stop") });
		f.setIdle(true);
		await f.fire("agent_settled", { aborted: false });
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("awaiting_interaction");
		expect(f.turns().filter((t) => t.state === "awaiting_interaction")).toHaveLength(waitingEdges);
		expect(f.turns().filter((t) => t.state === "completed")).toHaveLength(0);
		await f.fire("ui_prompt_end", { kind: "custom" });
		await f.flush();
		expect(f.turns().at(-1)).toMatchObject({ state: "completed", run_id: runID });
		await f.reconnect();
		expect(f.turns().at(-1)).toEqual({ v: 1, type: "turn", state: "completed" });
		await f.fire("ui_prompt_start", { kind: "input" });
		await f.fire("ui_prompt_end", { kind: "input" });
		await f.flush();
		expect(f.turns().filter((t) => t.state === "completed" && t.run_id)).toHaveLength(1);
	});

	test("session replacement clears waiting and run outcomes and refuses late old-context events", async () => {
		const f = await turnFixture();
		f.setIdle(false);
		await f.fire("agent_start");
		await f.fire("ui_prompt_start", { kind: "custom" });
		await f.flush();
		const oldContext = { ...f.ctx, sessionManager: { ...f.ctx.sessionManager, getSessionId: () => "turn-fixture" } };
		f.setIdentity("replacement-fixture");
		f.setIdle(true);
		await f.fire("session_start", { reason: "switch" });
		await eventually(() => f.bridge.status() === "connected");
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("idle");
		f.bridge.observeUIPrompt(oldContext, true);
		f.bridge.settleRun(oldContext, true);
		await f.flush();
		expect(f.turns().at(-1)?.state).toBe("idle");
	});

	test("an older strict daemon keeps frame/whereabouts grants while refusing new turns", async () => {
		const f = await turnFixture({ legacy: true });
		const registrations = f.frames.filter((frame) => frame.type === "register");
		expect(registrations).toHaveLength(2);
		expect(registrations[0].turn_states).toBe(true);
		expect(registrations[1]).not.toHaveProperty("turn_states");
		expect(registrations[1].whereabouts).toBe(true);
		expect(registrations[1].frame_bytes).toBe(2 * 1024 * 1024);
		f.setIdle(false);
		await f.fire("agent_start");
		f.setIdle(true);
		await f.fire("agent_settled", { aborted: true });
		await f.flush();
		expect(f.turns().at(-1)).toEqual({ v: 1, type: "turn", state: "completed" });
		expect(f.turns().some((t) => t.state === "completed" && t.run_id)).toBe(false);
	});

	test("future final outcomes remain unknown and report only a categorical drift marker", async () => {
		const f = await turnFixture();
		f.setIdle(false);
		await f.fire("agent_start");
		await f.fire("message_end", { message: assistant("PRIVATE_FUTURE_STOP_REASON") });
		f.setIdle(true);
		await f.fire("agent_settled", { aborted: false });
		await f.flush();
		expect(f.turns().at(-1)).toEqual({ v: 1, type: "turn", state: "unknown", reason_code: "pi_turn_outcome_unknown" });
		expect(f.frames.filter((frame) => frame.entry?.body?.reason_code === "pi_stop_reason_unknown")).toHaveLength(1);
		expect(JSON.stringify(f.frames)).not.toContain("PRIVATE_FUTURE_STOP_REASON");
	});

	test("missing or malformed native cancellation evidence never becomes successful completion", async () => {
		const f = await turnFixture();
		for (const aborted of [undefined, "PRIVATE_ABORTED_VALUE", null]) {
			f.setIdle(false);
			await f.fire("agent_start");
			await f.fire("message_end", { message: assistant("stop") });
			f.setIdle(true);
			await f.fire("agent_settled", { aborted });
			await f.flush();
			expect(f.turns().at(-1)?.state).toBe("unknown");
		}
		expect(f.frames.filter((frame) => frame.entry?.body?.reason_code === "pi_settled_aborted_unknown")).toHaveLength(3);
		expect(JSON.stringify(f.frames)).not.toContain("PRIVATE_ABORTED_VALUE");
	});
});

describe("Spec 025: the run hears where its person is", () => {
	test("asked with the grant, queried before each run, and reset after a compaction", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-whereabouts-"));
		const socketPath = path.join(root, "agent.sock");
		const daemon = await whereaboutsDaemon(socketPath, true);
		const { pi, emit } = whereaboutsPi();
		const bridge = registerCiaoAgentExtension(pi, socketPath);
		resources.push(async () => {
			bridge.stop(true);
			await daemon.close();
			fs.rmSync(root, { recursive: true, force: true });
		});
		const ctx = piContext();
		await emit("session_start", { reason: "startup" }, ctx);
		await eventually(() => bridge.status() === "connected");
		const registration = daemon.frames.find((frame) => frame.type === "register");
		expect(registration?.whereabouts).toBe(true);

		// Nothing to say: the run starts untouched.
		expect(await emit("before_agent_start", { prompt: "hello" }, ctx)).toEqual([undefined]);

		daemon.setAnswer("Where the user is: away from this Mac.");
		const [result] = await emit("before_agent_start", { prompt: "hello again" }, ctx);
		expect(result).toEqual({
			message: {
				customType: WHEREABOUTS_MESSAGE_TYPE,
				content: "Where the user is: away from this Mac.",
				display: false,
			},
		});
		const queries = daemon.frames.filter((frame) => frame.type === "whereabouts_query");
		expect(queries.map((frame) => frame.query_id)).toEqual(["whereabouts-1", "whereabouts-2"]);

		await emit("session_compact", { reason: "threshold" }, ctx);
		await eventually(() => daemon.frames.some((frame) => frame.type === "context_reset"));
	});

	test("a daemon that never confirmed is never asked, and the run never waits", async () => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "ciao-pi-whereabouts-"));
		const socketPath = path.join(root, "agent.sock");
		const daemon = await whereaboutsDaemon(socketPath, false);
		const { pi, emit } = whereaboutsPi();
		const bridge = registerCiaoAgentExtension(pi, socketPath);
		resources.push(async () => {
			bridge.stop(true);
			await daemon.close();
			fs.rmSync(root, { recursive: true, force: true });
		});
		const ctx = piContext();
		await emit("session_start", { reason: "startup" }, ctx);
		await eventually(() => bridge.status() === "connected");
		daemon.setAnswer("Where the user is: away from this Mac.");
		const began = Date.now();
		expect(await emit("before_agent_start", { prompt: "hello" }, ctx)).toEqual([undefined]);
		expect(Date.now() - began).toBeLessThan(100);
		await emit("session_compact", { reason: "manual" }, ctx);
		await Bun.sleep(50);
		expect(daemon.frames.some((frame) => frame.type === "whereabouts_query")).toBe(false);
		expect(daemon.frames.some((frame) => frame.type === "context_reset")).toBe(false);
	});

	test("a hidden custom message never reaches the phone; a shown one is a system line", () => {
		const bridge = new CiaoAgentBridge({} as any, "/nonexistent.sock");
		const published: unknown[] = [];
		(bridge as any).publishEntry = (entry: unknown) => published.push(entry);
		bridge.publishMessage({
			role: "custom",
			customType: WHEREABOUTS_MESSAGE_TYPE,
			content: "Where the user is: away from this Mac.",
			display: false,
			timestamp: 1,
		});
		expect(published).toEqual([]);
		bridge.publishMessage({
			role: "custom",
			customType: "another-extension",
			content: "Shown to the person.",
			display: true,
			timestamp: 1,
		});
		expect(published).toHaveLength(1);
		expect((published[0] as any).kind).toBe("system");
	});
});
