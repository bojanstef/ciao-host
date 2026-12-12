// Ciao attached Agent Session bridge for OpenCode 2.4.2.
//
// Installed by `ciao agent install opencode`; Ciao owns this file and rewrites it on update.
//
// An OpenCode 2.x terminal (TUI) plugin. It runs inside the `opencode` TUI process, follows the
// root session that TUI is showing, and mirrors it to the local Ciao daemon over one persistent
// bridge connection: a bounded snapshot of the conversation from OpenCode's own session store,
// then live upserts and the session's turn state. It is read-only: it sends nothing to OpenCode
// except the Spec 025 whereabouts note, which it hands the model as one synthetic message when a
// run starts and the daemon has something to say. It never touches terminal input, credentials,
// files, or OpenCode configuration, and it never writes to stdout or stderr.

import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";

const BRIDGE_VERSION = 1;
export const TESTED_OPENCODE_VERSION = "2.4.2";

/// Every daemon reads a frame this size; a larger one is sent only once `registered` grants it.
const MAX_FRAME_BYTES = 64 * 1024;
/// What this plugin asks the daemon to read (`MAX_BRIDGE_FRAME_BYTES` host-side).
const MAX_BRIDGE_FRAME_BYTES = 2 * 1024 * 1024;
const MAX_PENDING_BYTES = 8 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRIES = 4096;
/// A message's text as a daemon that granted nothing larger validates it.
const MAX_TEXT_BYTES = 48 * 1024;
/// A message's text as a granting daemon keeps it (`MAX_RETAINED_TEXT_BYTES` host-side).
const MAX_RETAINED_TEXT_BYTES = 1024 * 1024;
const MAX_INPUT_PREVIEW_BYTES = 16 * 1024;
const MAX_RESULT_PREVIEW_BYTES = 32 * 1024;
/// The per-string caps a JSON preview retreats to when the whole document does not fit.
const PREVIEW_STRING_CAPS = [2048, 512];
const MAX_OPAQUE_ID_BYTES = 128;
const LIVE_EMISSION_INTERVAL_MS = 100;
const ROUTE_POLL_INTERVAL_MS = 250;
const MAX_BACKGROUND_BRIDGES = 4;
const MAX_RECONNECT_DELAY_MS = 5_000;
/// A daemon that keeps refusing this TUI (an argv it cannot classify, an unsupported host) is
/// asked again only this often, so a refusal never becomes a log line every five seconds.
const REFUSED_RECONNECT_DELAY_MS = 60_000;
const SYNC_TIMEOUT_MS = 3_000;
/// How long a run waits to hear where its person is (Spec 025). The daemon answers in
/// milliseconds; this only bounds a wedged daemon, and a run that times out goes on unchanged.
const WHEREABOUTS_TIMEOUT_MS = 500;
/// The synthetic message the note travels in. OpenCode's TUI shows only its description, as one
/// line; the plugin never mirrors it back to the phone.
export const WHEREABOUTS_DESCRIPTION = "Ciao";
export const WHEREABOUTS_METADATA = Object.freeze({ ciao: "whereabouts" });
const PROCESS_NONCE_PROPERTY = "__ciaoOpencodeAgentSessionProcessNonceV1";
const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

function parseVersion(text) {
	if (typeof text !== "string") return undefined;
	const parts = text.trim().replace(/^v/, "").split(".");
	if (parts.length !== 3 || !parts.every((part) => /^\d+$/.test(part))) return undefined;
	return parts.map(Number);
}

/// The same band the host admits (`classify_vendor_version` against the pin): this major, at or
/// above the tested build. Outside it the plugin still registers, so the host can say the version
/// is unsupported, but it maps nothing from a store whose shapes it was not grounded against.
export function isCompatibleOpencodeVersion(version) {
	const running = parseVersion(version);
	const tested = parseVersion(TESTED_OPENCODE_VERSION);
	if (!running || !tested || running[0] !== tested[0]) return false;
	for (let index = 1; index < 3; index += 1) {
		if (running[index] !== tested[index]) return running[index] > tested[index];
	}
	return true;
}

function processNonce() {
	const existing = globalThis[PROCESS_NONCE_PROPERTY];
	if (typeof existing === "string" && /^[0-9a-f]{32}$/.test(existing)) return existing;
	const nonce = randomBytes(16).toString("hex");
	globalThis[PROCESS_NONCE_PROPERTY] = nonce;
	return nonce;
}

function isAbsoluteEnvironmentPath(value) {
	return typeof value === "string" && value.length > 0 && path.isAbsolute(value);
}

/// Mirrors Ciao's per-user runtime layout (`CiaoPaths`) without accepting an arbitrary override,
/// the same rule the Pi extension follows: on Linux the socket follows the state directory and
/// never `XDG_RUNTIME_DIR`.
export function defaultBridgeSocketPath(platform = process.platform, environment = process.env, home = os.homedir()) {
	if (platform === "linux") {
		const stateRoot = isAbsoluteEnvironmentPath(environment.XDG_STATE_HOME)
			? environment.XDG_STATE_HOME
			: path.join(home, ".local", "state");
		return path.join(stateRoot, "ciao", "run", "agent.sock");
	}
	return path.join(home, "Library", "Application Support", "Ciao", "run", "agent.sock");
}

function utf8Bytes(value) {
	return Buffer.byteLength(value, "utf8");
}

export function truncateUtf8(value, maximumBytes) {
	const originalBytes = utf8Bytes(value);
	if (originalBytes <= maximumBytes) return { text: value, truncated: false, originalBytes };
	const bytes = Buffer.from(value, "utf8");
	let end = maximumBytes;
	while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1;
	return { text: bytes.subarray(0, end).toString("utf8"), truncated: true, originalBytes };
}

/// A directory the daemon accepts as a workspace path (absolute, no NUL, at most 4 KiB), read from a
/// source that may be missing, a proxy, or a getter that throws.
function usableDirectory(read) {
	let directory;
	try {
		directory = read();
	} catch {
		return undefined;
	}
	return typeof directory === "string" && path.isAbsolute(directory) && !directory.includes("\0") && utf8Bytes(directory) <= 4096
		? directory
		: undefined;
}

function isRecord(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeToken(value, fallback) {
	if (typeof value !== "string" || value.length === 0) return fallback;
	const normalized = value.replace(/[^0-9A-Za-z._-]/g, "_");
	const truncated = truncateUtf8(normalized, 64).text;
	return truncated.length > 0 ? truncated : fallback;
}

/// A host opaque ID from a vendor ID: kept when it already is one, digested when it is not.
function opaqueID(prefix, value) {
	const text = typeof value === "string" ? value : "";
	const candidate = `${prefix}${text}`;
	if (text.length > 0 && /^[0-9A-Za-z._-]+$/.test(text) && utf8Bytes(candidate) <= MAX_OPAQUE_ID_BYTES) {
		return candidate;
	}
	return `${prefix}${createHash("sha256").update(text).digest("hex").slice(0, 40)}`;
}

function sourceID(namespace, identity) {
	const digest = createHash("sha256").update(namespace).update("\0").update(String(identity)).digest("hex");
	return `opencode.${namespace}.${digest.slice(0, 40)}`;
}

function timestampSeconds(value) {
	const number = typeof value === "number" && Number.isFinite(value) ? Math.floor(value) : Date.now();
	return Math.max(1, number > 10_000_000_000 ? Math.floor(number / 1_000) : number);
}

function noTruncation() {
	return { truncated: false };
}

/// `adapter_bound` for prose that was cut, `preview_bounded` for a tool preview — the tokens every
/// other adapter uses, so the phone reads one vocabulary whichever agent is running.
function truncation(previews, reasonCode) {
	if (!previews.some((preview) => preview.truncated)) return noTruncation();
	const knownBytes = previews.reduce((total, preview) => total + (preview.originalBytes ?? 0), 0);
	return { truncated: true, reason_code: reasonCode, ...(knownBytes > 0 ? { original_bytes: knownBytes } : {}) };
}

function textPreview(text, maximumBytes) {
	if (typeof text !== "string" || text.length === 0) return { truncated: false };
	return truncateUtf8(text, maximumBytes);
}

/// A preview from bounded data. Prototypes, functions, cycles, and deep or large structures become
/// categorical placeholders.
///
/// Values are read with ordinary property access, not from property descriptors: the TUI's
/// `api.data` is a Solid store whose proxy reports every property as an accessor (reads are
/// tracked), so a descriptor-only walk turned each live tool input into `[accessor]`. Observed on
/// 2.4.2 for a native `shell` call and a provider plugin's `bash` call alike. A read that throws
/// becomes a placeholder.
export function jsonPreview(value, maximumBytes) {
	let nodes = 0;
	let structurallyTruncated = false;
	const seen = new WeakSet();
	const copy = (candidate, depth) => {
		nodes += 1;
		if (nodes > 1_024 || depth > 8) {
			structurallyTruncated = true;
			return "[bounded]";
		}
		if (candidate === null || typeof candidate === "string" || typeof candidate === "boolean") return candidate;
		if (typeof candidate === "number") return Number.isFinite(candidate) ? candidate : "[number]";
		if (typeof candidate !== "object") {
			structurallyTruncated = true;
			return "[unsupported]";
		}
		if (seen.has(candidate)) {
			structurallyTruncated = true;
			return "[cycle]";
		}
		seen.add(candidate);
		if (Array.isArray(candidate)) {
			const length = Math.min(candidate.length, 64);
			if (candidate.length > 64) structurallyTruncated = true;
			const items = [];
			for (let index = 0; index < length; index += 1) {
				let item;
				try {
					item = candidate[index];
				} catch {
					structurallyTruncated = true;
					items.push("[unsupported]");
					continue;
				}
				items.push(copy(item, depth + 1));
			}
			return items;
		}
		const prototype = Object.getPrototypeOf(candidate);
		if (prototype !== Object.prototype && prototype !== null) {
			structurallyTruncated = true;
			return "[unsupported]";
		}
		const keys = Object.keys(candidate).sort();
		if (keys.length > 64) structurallyTruncated = true;
		const result = Object.create(null);
		for (const key of keys.slice(0, 64)) {
			let field;
			try {
				field = candidate[key];
			} catch {
				structurallyTruncated = true;
				result[key] = "[unsupported]";
				continue;
			}
			result[key] = copy(field, depth + 1);
		}
		return result;
	};
	try {
		const copied = copy(value, 0);
		const whole = JSON.stringify(copied);
		if (typeof whole !== "string") return { truncated: structurallyTruncated };
		const originalBytes = utf8Bytes(whole);
		if (originalBytes <= maximumBytes) return { text: whole, truncated: structurallyTruncated, originalBytes };
		for (const cap of PREVIEW_STRING_CAPS) {
			const encoded = JSON.stringify(capStrings(copied, cap));
			if (utf8Bytes(encoded) <= maximumBytes) return { text: encoded, truncated: true, originalBytes };
		}
		return { truncated: true, originalBytes };
	} catch {
		return { text: "[unsupported]", truncated: true };
	}
}

function capStrings(value, cap) {
	if (typeof value === "string") return truncateUtf8(value, cap).text;
	if (Array.isArray(value)) return value.map((item) => capStrings(item, cap));
	if (value !== null && typeof value === "object") {
		const result = Object.create(null);
		for (const [key, field] of Object.entries(value)) result[key] = capStrings(field, cap);
		return result;
	}
	return value;
}

/// Bytes one character occupies inside a JSON string, as `JSON.stringify` writes it.
function jsonEscapedBytes(character) {
	const point = character.codePointAt(0) ?? 0;
	if (character === '"' || character === "\\" || "\b\f\n\r\t".includes(character)) return 2;
	if (point < 0x20 || (point >= 0xd800 && point <= 0xdfff)) return 6;
	return utf8Bytes(character);
}

function jsonPrefixWithin(text, budget) {
	let encoded = 0;
	let end = 0;
	for (const character of text) {
		encoded += jsonEscapedBytes(character);
		if (encoded > budget) break;
		end += character.length;
	}
	return text.slice(0, end);
}

function jsonTextBytes(text) {
	let bytes = 0;
	for (const character of text) bytes += jsonEscapedBytes(character);
	return bytes;
}

function namedCut(previous, originalBytes) {
	const known = Math.max(previous.original_bytes ?? 0, originalBytes ?? 0);
	return { truncated: true, reason_code: "adapter_bound", ...(known > 0 ? { original_bytes: known } : {}) };
}

/// The most of one message a daemon receives: whole bodies once it granted a larger frame.
function textBytesFor(frameBytes) {
	return frameBytes > MAX_FRAME_BYTES ? MAX_RETAINED_TEXT_BYTES : MAX_TEXT_BYTES;
}

/// An entry frame the daemon will read: text cut to what it keeps (a named loss, never a silent
/// one), then to what fits the frame; a tool sheds its previews instead, result first.
export function fitEntryFrame(type, entry, frameBytes = MAX_FRAME_BYTES) {
	const textBytes = textBytesFor(frameBytes);
	let fitted = entry;
	if (fitted.body.type === "text" && utf8Bytes(fitted.body.text) > textBytes) {
		const cut = truncateUtf8(fitted.body.text, textBytes);
		fitted = { ...fitted, body: { type: "text", text: cut.text }, truncation: namedCut(fitted.truncation, cut.originalBytes) };
	}
	for (;;) {
		const frame = { v: BRIDGE_VERSION, type, entry: fitted };
		const size = utf8Bytes(JSON.stringify(frame));
		if (size <= frameBytes) return frame;
		const body = fitted.body;
		if (body.type === "text" && body.text.length > 0) {
			const budget = frameBytes - (size - jsonTextBytes(body.text));
			const prefix = jsonPrefixWithin(body.text, Math.max(0, budget));
			const whole = entry.body.type === "text" ? utf8Bytes(entry.body.text) : 0;
			fitted = {
				...fitted,
				body: { type: "text", text: prefix.length < body.text.length ? prefix : "" },
				truncation: namedCut(fitted.truncation, whole),
			};
			continue;
		}
		if (body.type === "tool" && (body.tool.result_preview !== undefined || body.tool.input_preview !== undefined)) {
			const tool = { ...body.tool };
			if (tool.result_preview !== undefined) delete tool.result_preview;
			else delete tool.input_preview;
			fitted = {
				...fitted,
				body: { type: "tool", tool },
				truncation: fitted.truncation.truncated ? fitted.truncation : { truncated: true, reason_code: "preview_bounded" },
			};
			continue;
		}
		return frame;
	}
}

function unsupportedEntry(identity, reasonCode, timestamp) {
	return {
		source_id: sourceID("unsupported", identity),
		source_revision: 1,
		timestamp: timestampSeconds(timestamp),
		state: "complete",
		kind: "unsupported",
		body: { type: "unsupported", reason_code: safeToken(reasonCode, "unsupported_item") },
		truncation: noTruncation(),
	};
}

function textEntry(identity, kind, text, timestamp, state = "complete") {
	const preview = textPreview(text, MAX_RETAINED_TEXT_BYTES);
	if (preview.text === undefined || preview.text.length === 0) return undefined;
	return {
		source_id: sourceID("message", identity),
		source_revision: 1,
		timestamp: timestampSeconds(timestamp),
		state,
		kind,
		body: { type: "text", text: preview.text },
		truncation: truncation([preview], "adapter_bound"),
	};
}

function toolTextContent(content) {
	if (!Array.isArray(content)) return "";
	return content
		.filter((item) => isRecord(item) && item.type === "text" && typeof item.text === "string")
		.map((item) => item.text)
		.join("\n");
}

function errorText(error) {
	if (!isRecord(error)) return "";
	if (typeof error.message === "string" && error.message.length > 0) return error.message;
	return typeof error.type === "string" ? error.type : "";
}

function toolEntry(identity, { name, status, input, result, timestamp }) {
	const inputPreview = input === undefined
		? { truncated: false }
		: typeof input === "string"
			? textPreview(input, MAX_INPUT_PREVIEW_BYTES)
			: jsonPreview(input, MAX_INPUT_PREVIEW_BYTES);
	const resultPreview = textPreview(result, MAX_RESULT_PREVIEW_BYTES);
	const state = status === "running" ? "streaming" : status;
	return {
		source_id: sourceID("tool", identity),
		source_revision: 1,
		timestamp: timestampSeconds(timestamp),
		state,
		kind: "tool",
		body: {
			type: "tool",
			tool: {
				name: safeToken(name, "unnamed_tool"),
				status,
				...(inputPreview.text === undefined ? {} : { input_preview: inputPreview.text }),
				...(resultPreview.text === undefined ? {} : { result_preview: resultPreview.text }),
			},
		},
		truncation: truncation([inputPreview, resultPreview], "preview_bounded"),
	};
}

function assistantToolEntry(messageID, part, fallbackTimestamp) {
	const identity = `${messageID}:${typeof part.id === "string" ? part.id : "tool"}`;
	const state = isRecord(part.state) ? part.state : {};
	const timestamp = part.time?.created ?? fallbackTimestamp;
	switch (state.status) {
		case "streaming":
		case "running":
			return toolEntry(identity, { name: part.name, status: "running", input: state.input, timestamp });
		case "completed":
			return toolEntry(identity, { name: part.name, status: "complete", input: state.input, result: toolTextContent(state.content), timestamp });
		case "error": {
			const detail = [errorText(state.error), toolTextContent(state.content)].filter((text) => text.length > 0).join("\n");
			return toolEntry(identity, { name: part.name, status: "failed", input: state.input, result: detail, timestamp });
		}
		default:
			return unsupportedEntry(identity, "opencode_tool_state_unknown", timestamp);
	}
}

function isWhereaboutsNote(message) {
	return isRecord(message.metadata) && message.metadata.ciao === WHEREABOUTS_METADATA.ciao;
}

/// One stored OpenCode message as canonical entries. Grounded on 2.4.2's `SessionMessageInfo`:
/// selection records and reasoning are not conversation content; anything unrecognized becomes a
/// categorical card whose reason the host tallies (Spec 017), never the vendor's value.
export function mapMessage(message) {
	if (!isRecord(message) || typeof message.type !== "string") {
		return [unsupportedEntry("unknown-message", "opencode_message_unknown", Date.now())];
	}
	const id = typeof message.id === "string" ? message.id : `${message.type}:${message.time?.created ?? "unknown"}`;
	const created = message.time?.created;
	const entries = [];
	const push = (entry) => {
		if (entry) entries.push(entry);
	};
	switch (message.type) {
		case "user":
			push(textEntry(id, "user_message", message.text, created));
			break;
		case "assistant": {
			const state = message.time?.completed === undefined ? "streaming" : "complete";
			const content = Array.isArray(message.content) ? message.content : [];
			content.forEach((part, index) => {
				if (!isRecord(part)) return;
				switch (part.type) {
					case "text":
						push(textEntry(`${id}:${index}`, "assistant_message", part.text, created, state));
						break;
					case "reasoning":
						break;
					case "tool":
						push(assistantToolEntry(id, part, created));
						break;
					default:
						push(unsupportedEntry(`${id}:${index}`, "opencode_content_unknown", created));
				}
			});
			if (state === "complete" && message.finish === "error") {
				push(textEntry(`${id}:error`, "error", errorText(message.error) || "The model returned an error.", message.time?.completed ?? created));
			}
			break;
		}
		case "synthetic":
			if (!isWhereaboutsNote(message)) {
				push(textEntry(id, "system", typeof message.description === "string" && message.description.length > 0 ? message.description : message.text, created));
			}
			break;
		case "system":
			push(textEntry(id, "system", message.text, created));
			break;
		case "skill":
			push(textEntry(id, "system", typeof message.name === "string" ? `Skill: ${message.name}` : "Skill", created));
			break;
		case "shell": {
			const status = message.status === "running"
				? "running"
				: message.status === "exited" && (message.exit === 0 || message.exit === undefined)
					? "complete"
					: "failed";
			push(toolEntry(id, {
				name: "shell",
				status,
				input: typeof message.command === "string" ? { command: message.command } : undefined,
				result: isRecord(message.output) && typeof message.output.output === "string" ? message.output.output : undefined,
				timestamp: created,
			}));
			break;
		}
		case "compaction":
			switch (message.status) {
				case "running":
					break;
				case "completed":
					push(textEntry(id, "system", "Context compacted", created));
					break;
				case "failed":
					push(textEntry(id, "warning", errorText(message.error) || "Context compaction failed", created));
					break;
				default:
					push(unsupportedEntry(id, "opencode_compaction_status_unknown", created));
			}
			break;
		case "idle":
			switch (message.outcome) {
				case "succeeded":
				case "interrupted":
					break;
				case "failed":
					push(textEntry(id, "error", errorText(message.error) || "The run failed.", created));
					break;
				default:
					push(unsupportedEntry(id, "opencode_idle_outcome_unknown", created));
			}
			break;
		// Selection records. 2.4.2 spells the model one `model-switched` (its TypeScript type is
		// `SessionMessageModelSelected`); a provider plugin that switches models writes one each time.
		case "agent-switched":
		case "model-switched":
		case "location-switched":
			break;
		default:
			push(unsupportedEntry(id, "opencode_message_unknown", created));
	}
	return entries;
}

/// Whether a stored message can still change. Only the unsettled tail is re-read on each live
/// emission; a completed assistant message is settled once every tool in it has finished too,
/// because OpenCode marks the step complete before the tool it called returns.
export function isSettled(message) {
	if (!isRecord(message)) return true;
	switch (message.type) {
		case "assistant":
			return message.time?.completed !== undefined
				&& (Array.isArray(message.content) ? message.content : []).every(
					(part) => !isRecord(part) || part.type !== "tool" || !["streaming", "running"].includes(part.state?.status),
				);
		case "shell":
		case "compaction":
			return message.status !== "running";
		default:
			return true;
	}
}

export function mapSessionMessages(messages) {
	if (!Array.isArray(messages)) return [];
	return messages.flatMap((message) => mapMessage(message));
}

function entryContentBytes(entry, textBytes) {
	if (entry.body.type === "text") return Math.min(utf8Bytes(entry.body.text), textBytes);
	if (entry.body.type === "tool") {
		return utf8Bytes(entry.body.tool.name) + utf8Bytes(entry.body.tool.status)
			+ utf8Bytes(entry.body.tool.input_preview ?? "") + utf8Bytes(entry.body.tool.result_preview ?? "");
	}
	return utf8Bytes(entry.body.reason_code);
}

/// The newest entries that fit the snapshot bound, and whether that is the whole conversation:
/// the host advertises full history only when it holds the conversation from its first message.
export function boundSnapshot(entries, textBytes) {
	let total = 0;
	const kept = [];
	for (let index = entries.length - 1; index >= 0 && kept.length < MAX_SNAPSHOT_ENTRIES; index -= 1) {
		const bytes = entryContentBytes(entries[index], textBytes);
		if (total + bytes > MAX_SNAPSHOT_BYTES) break;
		total += bytes;
		kept.push(entries[index]);
	}
	return { entries: kept.reverse(), complete: kept.length === entries.length };
}

function workspaceDisplay(directory) {
	const leaf = path.basename(typeof directory === "string" ? directory.trim() : "");
	const candidate = leaf.length > 0 && leaf !== path.sep ? leaf : "Workspace";
	const sanitized = Array.from(candidate).filter((character) => character >= " " && character !== "\u007f").join("").trim();
	return truncateUtf8(sanitized.length > 0 ? sanitized : "Workspace", 256).text;
}

export function encodeBridgeFrame(value, maximumBytes = MAX_FRAME_BYTES) {
	const body = Buffer.from(JSON.stringify(value), "utf8");
	if (body.length === 0 || body.length > maximumBytes) throw new Error("bridge_frame_bound");
	const frame = Buffer.allocUnsafe(body.length + 4);
	frame.writeUInt32BE(body.length, 0);
	body.copy(frame, 4);
	return frame;
}

export class FrameDecoder {
	buffer = Buffer.alloc(0);

	push(chunk) {
		if (chunk.length === 0) return [];
		if (this.buffer.length + chunk.length > MAX_PENDING_BYTES) throw new Error("bridge_frame_bound");
		this.buffer = Buffer.concat([this.buffer, chunk]);
		const values = [];
		while (this.buffer.length >= 4) {
			const length = this.buffer.readUInt32BE(0);
			if (length === 0 || length > MAX_FRAME_BYTES) throw new Error("bridge_frame_bound");
			if (this.buffer.length < length + 4) break;
			const body = this.buffer.subarray(4, length + 4);
			this.buffer = this.buffer.subarray(length + 4);
			values.push(JSON.parse(STRICT_UTF8_DECODER.decode(body)));
		}
		return values;
	}
}

function strictKeys(value, expected) {
	const keys = Object.keys(value);
	return keys.length === expected.length && keys.every((key) => expected.includes(key));
}

function validOpaqueID(value) {
	return typeof value === "string" && value.length > 0 && utf8Bytes(value) <= MAX_OPAQUE_ID_BYTES && /^[0-9A-Za-z._-]+$/.test(value);
}

function entryDigest(entry) {
	return JSON.stringify({ ...entry, source_revision: 0 });
}

function withTimeout(promise, milliseconds) {
	return new Promise((resolve) => {
		const timer = setTimeout(() => resolve(undefined), milliseconds);
		timer.unref?.();
		Promise.resolve(promise).then(
			(value) => {
				clearTimeout(timer);
				resolve(value);
			},
			() => {
				clearTimeout(timer);
				resolve(undefined);
			},
		);
	});
}

/// One bridge connection for one OpenCode root session, owned by one TUI process. A TUI that
/// moves to another conversation stops this bridge and starts another; the daemon keeps each
/// conversation's Ciao identity, so returning to it is the same row on the phone.
export class SessionBridge {
	constructor(api, sessionID, socketPath, onSettled = undefined) {
		this.api = api;
		this.sessionID = sessionID;
		this.socketPath = socketPath;
		this.onSettled = onSettled;
		this.version = typeof api.app?.version === "string" ? api.app.version : "0.0.0";
		this.compatible = isCompatibleOpencodeVersion(this.version);
		this.started = false;
		this.stopped = false;
		this.socket = undefined;
		this.registered = false;
		this.frameBytes = MAX_FRAME_BYTES;
		this.whereaboutsAnswered = false;
		this.whereaboutsSerial = 0;
		this.whereaboutsQueries = new Map();
		this.connectionSerial = 0;
		this.reconnectAttempt = 0;
		this.reconnectTimer = undefined;
		this.sent = new Map();
		this.flushTimer = undefined;
		this.runPollTimer = undefined;
		/// The leading messages that can no longer change, and the last one's ID: a list that no
		/// longer starts the same way (a revert) is re-sent whole.
		this.settledCount = 0;
		this.settledLastID = undefined;
		this.refusals = 0;
		this.restingDelivered = false;
		this.openRunID = undefined;
		this.restingTurn = { state: "idle" };
		this.blockers = new Set();
		this.lastTurn = undefined;
		this.runSerial = 0;
	}

	isActive() {
		return !this.stopped && this.openRunID !== undefined;
	}

	syncRunPoll() {
		if (this.isActive() && this.registered && this.compatible) {
			if (!this.runPollTimer) {
				this.runPollTimer = setInterval(() => this.flush(), ROUTE_POLL_INTERVAL_MS);
				this.runPollTimer.unref?.();
			}
			return;
		}
		if (this.runPollTimer) {
			clearInterval(this.runPollTimer);
			this.runPollTimer = undefined;
		}
	}

	start() {
		if (this.started) return;
		this.started = true;
		if (this.sessionDirectory() !== undefined) {
			this.hydrateTurn();
			this.connect();
			return;
		}
		// A conversation the TUI opened by ID (`-s`, a restored tab) is routed before the store holds
		// it: on 2.4.2 `session.get` answered undefined for about 200 ms, and a registration sent then
		// named the row "Workspace". Its directory is worth that short, bounded wait.
		let loading;
		try {
			loading = this.api.data.session.sync?.(this.sessionID);
		} catch {
			loading = undefined;
		}
		void withTimeout(loading, SYNC_TIMEOUT_MS).then(() => {
			if (this.stopped) return;
			// Read the turn only now, from a store that holds the session: its status can load before
			// its permissions, and a run read early would hide the question it waits on. A run that
			// ended during the wait keeps its ending; one that started keeps its ID and gains any
			// question already pending.
			if (this.restingTurn.state === "idle") this.hydrateTurn();
			this.connect();
		});
	}

	sessionDirectory() {
		return usableDirectory(() => this.api.data.session.get(this.sessionID)?.location?.directory);
	}

	/// The session's own directory, else where this TUI runs: a TUI-wide plugin has no `api.location`.
	workspaceDirectory() {
		return this.sessionDirectory()
			?? usableDirectory(() => this.api.location?.directory)
			?? usableDirectory(() => this.api.data.location?.default?.()?.directory);
	}

	stop(reason) {
		if (this.stopped) return;
		this.stopped = true;
		this.connectionSerial += 1;
		clearTimeout(this.reconnectTimer);
		clearTimeout(this.flushTimer);
		this.syncRunPoll();
		this.settleWhereabouts();
		const socket = this.socket;
		this.socket = undefined;
		this.registered = false;
		if (socket && !socket.destroyed) {
			try {
				socket.end(encodeBridgeFrame({ v: BRIDGE_VERSION, type: "shutdown", reason }));
			} catch {
				socket.destroy();
			}
		}
	}

	belongs(sessionID) {
		if (typeof sessionID !== "string") return false;
		if (sessionID === this.sessionID) return true;
		try {
			return this.api.data.session.root(sessionID) === this.sessionID;
		} catch {
			return false;
		}
	}

	eventSessionID(data) {
		if (typeof data.sessionID === "string") return data.sessionID;
		if (isRecord(data.message) && typeof data.message.sessionID === "string") return data.message.sessionID;
		if (isRecord(data.info) && typeof data.info.sessionID === "string") return data.info.sessionID;
		if (isRecord(data.part) && typeof data.part.sessionID === "string") return data.part.sessionID;
		return undefined;
	}

	/// Every OpenCode event, already filtered to this TUI's process. The turn moves only on the
	/// root session's own execution events; a subagent's run is part of its parent's.
	observe(event) {
		if (this.stopped || !isRecord(event) || typeof event.type !== "string") return;
		const data = isRecord(event.data) ? event.data : {};
		switch (event.type) {
			case "session.execution.started":
				if (data.sessionID !== this.sessionID) break;
				if (!this.openRunID) this.openRunID = opaqueID("run-", typeof event.id === "string" ? event.id : `${processNonce()}-${++this.runSerial}`);
				this.blockers.clear();
				this.syncRunPoll();
				this.publishTurn();
				this.deliverWhereabouts();
				break;
			case "session.execution.succeeded":
			case "session.execution.interrupted":
			case "session.execution.failed": {
				if (data.sessionID !== this.sessionID) break;
				const runID = this.openRunID;
				this.openRunID = undefined;
				this.blockers.clear();
				this.syncRunPoll();
				const state = event.type.slice("session.execution.".length);
				this.restingDelivered = false;
				this.restingTurn = state === "succeeded"
					? { state: "completed", ...(runID ? { run_id: runID } : {}) }
					: state === "interrupted"
						? { state: "interrupted", ...(runID ? { run_id: runID } : {}) }
						: { state: "failed", ...(runID ? { run_id: runID } : {}), category: "agent_error" };
				this.scheduleFlush(true);
				this.publishTurn();
				this.onSettled?.(this);
				return;
			}
			case "permission.asked":
				if (this.belongs(data.sessionID) && typeof data.id === "string") this.blockers.add(`permission:${data.id}`);
				this.publishTurn();
				break;
			case "permission.replied":
				this.blockers.delete(`permission:${data.requestID}`);
				this.publishTurn();
				break;
			case "form.created":
				if (isRecord(data.form) && this.belongs(data.form.sessionID) && typeof data.form.id === "string") {
					this.blockers.add(`form:${data.form.id}`);
				}
				this.publishTurn();
				break;
			case "form.replied":
			case "form.cancelled":
				this.blockers.delete(`form:${data.id}`);
				this.publishTurn();
				break;
			case "session.compaction.ended":
				if (data.sessionID === this.sessionID) this.resetContext();
				break;
			case "session.revert.commit":
			case "session.revert.clear":
			case "session.moved":
				if (data.sessionID === this.sessionID && this.registered && this.compatible) void this.sendSnapshot();
				return;
			default:
				break;
		}
		const targetSessionID = this.eventSessionID(data);
		if (targetSessionID === this.sessionID || (targetSessionID !== undefined && this.belongs(targetSessionID))) {
			this.scheduleFlush(false);
		}
	}

	/// A TUI that opens a conversation mid-run: OpenCode's own store says it is running, which is
	/// the authority this dialect has, so the run is reported under an attach-scoped ID.
	hydrateTurn() {
		let running = false;
		try {
			running = this.api.data.session.status(this.sessionID) === "running";
		} catch {
			running = false;
		}
		if (running && !this.openRunID) this.openRunID = opaqueID("run-attach-", `${processNonce()}-${++this.runSerial}`);
		try {
			const members = new Set([this.sessionID, ...(this.api.data.session.family(this.sessionID) ?? [])]);
			for (const member of members) {
				for (const request of this.api.data.session.permission.list(member) ?? []) {
					if (isRecord(request) && typeof request.id === "string") this.blockers.add(`permission:${request.id}`);
				}
				for (const form of this.api.data.session.form.list(member) ?? []) {
					if (isRecord(form) && typeof form.id === "string") this.blockers.add(`form:${form.id}`);
				}
			}
		} catch {
			// A store that cannot answer yet leaves the turn to the next event.
		}
		if (!this.openRunID) this.blockers.clear();
	}

	/// A run's end is reported once. A reconnect after the daemon already heard it says `idle`, so
	/// a restarted daemon never alerts twice for one completion.
	turnFrame(reconnecting = false) {
		if (this.openRunID) {
			return this.blockers.size > 0
				? { v: BRIDGE_VERSION, type: "turn", state: "awaiting_interaction", run_id: this.openRunID }
				: { v: BRIDGE_VERSION, type: "turn", state: "running", run_id: this.openRunID, activity: "responding" };
		}
		if (reconnecting && this.restingDelivered) return { v: BRIDGE_VERSION, type: "turn", state: "idle" };
		return { v: BRIDGE_VERSION, type: "turn", ...this.restingTurn };
	}

	publishTurn(force = false) {
		if (!this.registered || !this.compatible) return;
		const frame = this.turnFrame(force);
		const key = JSON.stringify(frame);
		if (!force && key === this.lastTurn) return;
		this.lastTurn = key;
		this.enqueue(frame);
		if (!this.openRunID) this.restingDelivered = true;
	}

	messages() {
		try {
			return this.api.data.session.message.list(this.sessionID) ?? [];
		} catch {
			return [];
		}
	}

	async sendSnapshot() {
		const serial = this.connectionSerial;
		try {
			await withTimeout(this.api.data.session.message.sync(this.sessionID), SYNC_TIMEOUT_MS);
		} catch {
			// The store answers from what it holds.
		}
		if (serial !== this.connectionSerial || !this.registered || this.stopped) return;
		clearTimeout(this.flushTimer);
		this.flushTimer = undefined;
		this.sent.clear();
		const messages = this.messages();
		this.settledCount = 0;
		while (this.settledCount < messages.length && isSettled(messages[this.settledCount])) this.settledCount += 1;
		this.settledLastID = this.settledCount > 0 ? messages[this.settledCount - 1]?.id : undefined;
		const history = boundSnapshot(mapSessionMessages(messages), textBytesFor(this.frameBytes));
		this.enqueue({ v: BRIDGE_VERSION, type: "snapshot_start" });
		for (const entry of history.entries) {
			this.sent.set(entry.source_id, { revision: 1, digest: entryDigest(entry) });
			this.enqueue(fitEntryFrame("snapshot_entry", { ...entry, source_revision: 1 }, this.frameBytes));
		}
		this.enqueue({ v: BRIDGE_VERSION, type: "snapshot_end", history_complete: history.complete });
		this.publishTurn(true);
	}

	scheduleFlush(immediate) {
		if (!this.registered || !this.compatible) return;
		if (immediate) {
			clearTimeout(this.flushTimer);
			this.flushTimer = undefined;
			this.flush();
			return;
		}
		if (this.flushTimer) return;
		this.flushTimer = setTimeout(() => {
			this.flushTimer = undefined;
			this.flush();
		}, LIVE_EMISSION_INTERVAL_MS);
		this.flushTimer.unref?.();
	}

	/// Sends every entry of the unsettled tail whose content changed since it was last sent, under
	/// a higher revision. History that no longer starts the way it did is re-sent as a snapshot.
	flush() {
		if (!this.registered || !this.compatible) return;
		const messages = this.messages();
		if (
			this.settledCount > messages.length ||
			(this.settledCount > 0 && messages[this.settledCount - 1]?.id !== this.settledLastID)
		) {
			void this.sendSnapshot();
			return;
		}
		for (let index = this.settledCount; index < messages.length; index += 1) {
			const message = messages[index];
			for (const entry of mapMessage(message)) {
				const digest = entryDigest(entry);
				const previous = this.sent.get(entry.source_id);
				if (previous?.digest === digest) continue;
				const revision = (previous?.revision ?? 0) + 1;
				this.sent.set(entry.source_id, { revision, digest });
				this.enqueue(fitEntryFrame("upsert_entry", { ...entry, source_revision: revision }, this.frameBytes));
			}
			if (index === this.settledCount && isSettled(message)) {
				this.settledCount = index + 1;
				this.settledLastID = message.id;
			}
		}
	}

	/// Spec 025: asked at the moment the root session starts a run, because only OpenCode knows
	/// it. The note rides one synthetic message the model reads at its next step. Fail-open: no
	/// daemon, no answer in time, or a refused write means the run goes on unchanged.
	deliverWhereabouts() {
		if (!this.registered || !this.whereaboutsAnswered || !this.socket || !this.compatible) return;
		const queryID = `whereabouts-${++this.whereaboutsSerial}`;
		const sessionID = this.sessionID;
		const answer = new Promise((resolve) => {
			const timer = setTimeout(() => {
				this.whereaboutsQueries.delete(queryID);
				resolve(undefined);
			}, WHEREABOUTS_TIMEOUT_MS);
			timer.unref?.();
			this.whereaboutsQueries.set(queryID, (note) => {
				clearTimeout(timer);
				resolve(note);
			});
		});
		this.enqueue({ v: BRIDGE_VERSION, type: "whereabouts_query", query_id: queryID });
		answer.then((note) => {
			if (typeof note !== "string" || note.length === 0 || this.stopped) return;
			try {
				Promise.resolve(this.api.client.session.synthetic({
					sessionID,
					text: note,
					description: WHEREABOUTS_DESCRIPTION,
					metadata: { ...WHEREABOUTS_METADATA },
					delivery: "steer",
					resume: false,
				})).catch(() => {});
			} catch {
				// Fail-open.
			}
		});
	}

	resetContext() {
		if (!this.registered || !this.whereaboutsAnswered) return;
		this.enqueue({ v: BRIDGE_VERSION, type: "context_reset" });
	}

	settleWhereabouts() {
		this.whereaboutsAnswered = false;
		for (const resolve of this.whereaboutsQueries.values()) resolve(undefined);
		this.whereaboutsQueries.clear();
	}

	registration() {
		const workspacePath = this.workspaceDirectory();
		return {
			v: BRIDGE_VERSION,
			type: "register",
			adapter: "opencode",
			adapter_version: safeToken(this.version, "unknown"),
			mode: "tui",
			session_id: this.sessionID,
			process_nonce: processNonce(),
			process_id: process.pid,
			workspace_display: workspaceDisplay(workspacePath ?? ""),
			...(workspacePath === undefined ? {} : { workspace_path: workspacePath }),
			frame_bytes: MAX_BRIDGE_FRAME_BYTES,
			whereabouts: true,
		};
	}

	connect() {
		if (this.stopped || this.socket) return;
		const serial = ++this.connectionSerial;
		const socket = net.createConnection({ path: this.socketPath });
		const decoder = new FrameDecoder();
		this.socket = socket;
		socket.unref?.();
		socket.setTimeout(5_000, () => socket.destroy());
		let connected = false;
		socket.once("connect", () => {
			if (serial !== this.connectionSerial || this.stopped) return socket.destroy();
			connected = true;
			socket.setTimeout(0);
			this.reconnectAttempt = 0;
			this.registered = false;
			this.frameBytes = MAX_FRAME_BYTES;
			this.lastTurn = undefined;
			this.settleWhereabouts();
			this.enqueue(this.registration(), true);
		});
		socket.on("data", (chunk) => {
			if (serial !== this.connectionSerial) return;
			try {
				for (const value of decoder.push(chunk)) this.receive(value);
			} catch {
				socket.destroy();
			}
		});
		socket.once("error", () => {
			// Daemon absence and protocol failures are silent in the TUI.
		});
		socket.once("close", () => {
			if (serial !== this.connectionSerial) return;
			// A daemon that answered the connection and closed it before `registered` refused it.
			// One that never answered says nothing about this TUI: it is restarting.
			if (connected && !this.registered) this.refusals += 1;
			this.socket = undefined;
			this.registered = false;
			this.syncRunPoll();
			this.settleWhereabouts();
			this.scheduleReconnect();
		});
	}

	scheduleReconnect() {
		if (this.stopped || this.reconnectTimer) return;
		const base = this.refusals >= 3
			? REFUSED_RECONNECT_DELAY_MS
			: Math.min(MAX_RECONNECT_DELAY_MS, 100 * 2 ** this.reconnectAttempt);
		this.reconnectAttempt = Math.min(this.reconnectAttempt + 1, 8);
		const jitter = Math.floor(Math.random() * Math.max(1, base / 4));
		this.reconnectTimer = setTimeout(() => {
			this.reconnectTimer = undefined;
			this.connect();
		}, base + jitter);
		this.reconnectTimer.unref?.();
	}

	receive(value) {
		if (!isRecord(value) || value.v !== BRIDGE_VERSION || typeof value.type !== "string") {
			this.socket?.destroy();
			return;
		}
		// The daemon excluded this launch before registration. Do not retry
		// on every successful socket connection or send a history snapshot.
		if (!this.registered && value.type === "shutdown" && value.reason_code === "excluded_launch"
			&& strictKeys(value, ["v", "type", "reason_code"])) {
			this.socket?.destroy();
			this.stop("session_switched");
			return;
		}
		if (value.type === "registered") {
			const granted = "frame_bytes" in value;
			const answers = "whereabouts" in value;
			if (
				!strictKeys(value, [
					"v",
					"type",
					"session_id",
					"process_generation",
					"snapshot_epoch",
					...(granted ? ["frame_bytes"] : []),
					...(answers ? ["whereabouts"] : []),
				]) ||
				!validOpaqueID(value.session_id) ||
				typeof value.process_generation !== "number" ||
				typeof value.snapshot_epoch !== "number" ||
				(granted && !Number.isSafeInteger(value.frame_bytes)) ||
				(answers && value.whereabouts !== true)
			) {
				this.socket?.destroy();
				return;
			}
			this.frameBytes = granted ? Math.min(MAX_BRIDGE_FRAME_BYTES, Math.max(MAX_FRAME_BYTES, value.frame_bytes)) : MAX_FRAME_BYTES;
			this.whereaboutsAnswered = answers;
			this.registered = true;
			this.refusals = 0;
			this.syncRunPoll();
			if (this.compatible) void this.sendSnapshot();
			return;
		}
		if (value.type === "whereabouts") {
			const noted = "note" in value;
			if (
				!this.whereaboutsAnswered ||
				!strictKeys(value, ["v", "type", "query_id", ...(noted ? ["note"] : [])]) ||
				!validOpaqueID(value.query_id) ||
				(noted && (typeof value.note !== "string" || value.note.length === 0))
			) {
				this.socket?.destroy();
				return;
			}
			const resolve = this.whereaboutsQueries.get(value.query_id);
			this.whereaboutsQueries.delete(value.query_id);
			resolve?.(noted ? value.note : undefined);
			return;
		}
		// `shutdown` and anything this read-only bridge does not speak end the connection; the
		// reconnect loop decides whether to try again.
		this.socket?.destroy();
	}

	enqueue(value, registering = false) {
		const socket = this.socket;
		if (!socket || socket.destroyed || (!registering && !this.registered)) return;
		let frame;
		try {
			frame = encodeBridgeFrame(value, registering ? MAX_FRAME_BYTES : this.frameBytes);
		} catch {
			return;
		}
		if (socket.writableLength + frame.length > MAX_PENDING_BYTES) {
			// A daemon this far behind resynchronizes from a fresh snapshot after reconnecting.
			socket.destroy();
			return;
		}
		socket.write(frame);
	}
}

/// Follows the root session this TUI shows. Home and plugin pages keep the conversation the TUI
/// last showed, the way a terminal keeps showing its last program. Conversations that are still
/// mid-run when the user switches tabs stay bridged in a bounded background set until their run
/// settles, so live streaming, permission blockers, and completion alerts survive tab switches.
export class CiaoOpencodeBridge {
	constructor(api, socketPath = defaultBridgeSocketPath()) {
		this.api = api;
		this.socketPath = socketPath;
		this.bridge = undefined;
		this.background = new Map();
		this.disposed = false;
	}

	currentRoot() {
		try {
			const route = this.api.ui.router.current();
			if (!isRecord(route) || route.type !== "session" || typeof route.sessionID !== "string") return undefined;
			const root = this.api.data.session.root(route.sessionID);
			return typeof root === "string" && root.length > 0 ? root : route.sessionID;
		} catch {
			return undefined;
		}
	}

	retireBackground(settled) {
		if (this.background.get(settled.sessionID) !== settled) return;
		this.background.delete(settled.sessionID);
		settled.stop("session_switched");
	}

	sync() {
		if (this.disposed) return;
		const root = this.currentRoot();
		if (!validOpaqueID(root) || root === this.bridge?.sessionID) return;
		const previous = this.bridge;
		this.bridge = undefined;
		if (previous) {
			if (previous.isActive()) {
				this.background.delete(previous.sessionID);
				this.background.set(previous.sessionID, previous);
				while (this.background.size > MAX_BACKGROUND_BRIDGES) {
					const oldestKey = this.background.keys().next().value;
					const oldest = this.background.get(oldestKey);
					this.background.delete(oldestKey);
					oldest?.stop("session_switched");
				}
			} else {
				previous.stop("session_switched");
			}
		}
		const resumed = this.background.get(root);
		if (resumed) {
			this.background.delete(root);
			this.bridge = resumed;
			return;
		}
		this.bridge = new SessionBridge(this.api, root, this.socketPath, (settled) => this.retireBackground(settled));
		this.bridge.start();
	}

	observe(event) {
		if (this.disposed) return;
		this.sync();
		this.bridge?.observe(event);
		for (const background of [...this.background.values()]) {
			background.observe(event);
		}
	}

	dispose() {
		if (this.disposed) return;
		this.disposed = true;
		this.bridge?.stop("process_exit");
		this.bridge = undefined;
		for (const background of this.background.values()) {
			background.stop("process_exit");
		}
		this.background.clear();
	}
}

function setup(api) {
	const bridge = new CiaoOpencodeBridge(api);
	let unsubscribe = () => {};
	try {
		unsubscribe = api.data.listen(({ details }) => bridge.observe(details));
	} catch {
		// A TUI without the event surface still mirrors what the route shows on each poll.
	}
	const poll = setInterval(() => bridge.sync(), ROUTE_POLL_INTERVAL_MS);
	poll.unref?.();
	bridge.sync();
	return () => {
		clearInterval(poll);
		try {
			unsubscribe();
		} catch {
			// Disposal is best-effort.
		}
		bridge.dispose();
	};
}

export default {
	id: "ciao.agent-session",
	setup,
};
