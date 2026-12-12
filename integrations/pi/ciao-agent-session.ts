/**
 * Ciao attached Agent Session bridge for Pi 1.8.0.
 *
 * This extension observes only documented Pi session/lifecycle events and accepts only four
 * fixed native operations. It never intercepts extension UI, terminal input, arbitrary commands,
 * files, environment data, credentials, or terminal bytes.
 */

import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import {
	VERSION,
	type ExtensionAPI,
	type ExtensionContext,
	type SessionEntry,
} from "@earendil-works/pi-coding-agent";

const BRIDGE_VERSION = 1;
const TESTED_PI_VERSION = "1.8.0";

/// Whether the build is one conformance actually covered: the same minor, at or after the
/// tested patch. Reported to the host so it can say so; no longer what gates control.
export function isTestedPiVersion(version: string): boolean {
	const running = parseVersion(version);
	const tested = parseVersion(TESTED_PI_VERSION);
	if (!running || !tested) return false;
	return running[0] === tested[0] && running[1] === tested[1] && running[2] >= tested[2];
}

/// The vendor has not declared a breaking change. Detection below cannot see a surface that
/// still exists and has quietly changed meaning, which is what a major bump announces.
export function isPiMajorCompatible(version: string): boolean {
	const running = parseVersion(version);
	const tested = parseVersion(TESTED_PI_VERSION);
	return !!running && !!tested && running[0] === tested[0];
}

function parseVersion(text: string): [number, number, number] | undefined {
	const parts = text.split(".");
	if (parts.length !== 3) return undefined;
	const numbers = parts.map((part) => (/^\d+$/.test(part) ? Number(part) : Number.NaN));
	return numbers.some(Number.isNaN) ? undefined : (numbers as [number, number, number]);
}

/// What the bridge can actually do with the harness in front of it, found by looking rather
/// than by comparing a version string. A rename or removal is caught here on any build; a
/// version pin only ever caught it on a build someone had already tested.
///
/// Presence is checked, not behaviour. A surface that still exists and now means something
/// different is invisible to this, which is why `isPiMajorCompatible` still bounds it.
export function detectPiCommandSurface(
	pi: Pick<ExtensionAPI, "sendUserMessage"> | undefined,
	ctx: Pick<ExtensionContext, "mode" | "isIdle" | "abort"> | undefined,
): { send: boolean; deliverAs: boolean; abort: boolean; idle: boolean } {
	const idle = typeof ctx?.isIdle === "function";
	const send = typeof pi?.sendUserMessage === "function" && ctx?.mode === "tui" && idle;
	return {
		send,
		// `deliverAs` is a second argument. Pi declaring it with a default would report an
		// arity of one, so a narrower reading would strand steer and follow-up on a build
		// that supports them; presence of the function is the honest signal available.
		deliverAs: send,
		abort: typeof ctx?.abort === "function" && ctx?.mode === "tui" && idle,
		idle,
	};
}
/// Every daemon reads a frame this size, and this is all a daemon from before the bridge grant
/// reads: anything larger is refused and the connection dropped, silently.
const MAX_FRAME_BYTES = 64 * 1024;
/// What this extension asks the daemon to read (`MAX_BRIDGE_FRAME_BYTES` host-side). It sends
/// frames this large only after `registered` grants them.
const MAX_BRIDGE_FRAME_BYTES = 2 * 1024 * 1024;
// The socket writer is bounded independently from the host's per-phone 1 MiB Agent queue.
// It must accommodate one legal 4 MiB reconciliation snapshot plus bounded JSON overhead.
const MAX_PENDING_BYTES = 8 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRIES = 4096;
/// A message's text as a daemon that granted nothing larger validates it.
const MAX_TEXT_BYTES = 48 * 1024;
/// A message's text as a granting daemon keeps it (`MAX_RETAINED_TEXT_BYTES` host-side): whole,
/// with only the phone's copy cut to a head the phone can fetch past.
const MAX_RETAINED_TEXT_BYTES = 1024 * 1024;
const MAX_INPUT_PREVIEW_BYTES = 16 * 1024;
const MAX_RESULT_PREVIEW_BYTES = 32 * 1024;
/// The per-string caps a JSON preview retreats to when the whole document does not fit its
/// budget — `GENEROUS_PREVIEW_STRING_BYTES` and `MAX_PREVIEW_STRING_BYTES` host-side.
const PREVIEW_STRING_CAPS = [2048, 512];
const MAX_PROMPT_BYTES = 32 * 1024;
const MAX_RECEIPTS = 128;
const LIVE_EMISSION_INTERVAL_MS = 50;
const MAX_RECONNECT_DELAY_MS = 5_000;
/// How long a run waits to hear where its person is (Spec 025). The daemon answers in
/// milliseconds; this only bounds a daemon that is wedged, and a run that times out starts
/// exactly as it would have without Ciao.
const WHEREABOUTS_TIMEOUT_MS = 500;
/// The custom message the note travels in. Hidden in Pi's TUI and never mirrored to the phone:
/// it is for the model, which reads every custom message as user-side context.
export const WHEREABOUTS_MESSAGE_TYPE = "ciao-whereabouts";
const PROCESS_NONCE_PROPERTY = "__ciaoAgentSessionProcessNonceV1";
const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

interface BridgeCommands {
	prompt: boolean;
	steer: boolean;
	follow_up: boolean;
	interrupt: boolean;
}

interface Truncation {
	truncated: boolean;
	reason_code?: string;
	original_bytes?: number;
}

interface ToolBody {
	name: string;
	status: string;
	input_preview?: string;
	result_preview?: string;
}

export interface BridgeEntry {
	source_id: string;
	source_revision: number;
	timestamp: number;
	state: "streaming" | "complete" | "failed";
	kind:
		| "user_message"
		| "assistant_message"
		| "tool"
		| "system"
		| "warning"
		| "error"
		| "unsupported";
	body:
		| { type: "text"; text: string }
		| { type: "tool"; tool: ToolBody }
		| { type: "unsupported"; reason_code: string };
	truncation: Truncation;
}

type WireObject = Record<string, unknown>;

type CommandKind = "prompt" | "steer" | "follow_up" | "interrupt";

interface BridgeCommand {
	v: 1;
	type: "command";
	command_id: string;
	kind: CommandKind;
	text?: string;
}

interface PendingApplication {
	commandId: string;
	text: string;
	expectedBehavior: "steer" | "followUp" | undefined;
	accepted: boolean;
	observed: boolean;
}

interface CachedReceipt {
	state: "accepted" | "applied" | "rejected";
	evidence?: string;
	reasonCode?: string;
}

interface Preview {
	text?: string;
	truncated: boolean;
	originalBytes?: number;
}

interface ToolState {
	name: string;
	input?: unknown;
	result?: unknown;
	isError: boolean;
	timestamp: number;
	complete: boolean;
}

interface PendingWrite {
	bytes: Buffer;
	onFlushed?: () => void;
}

function processNonce(): string {
	const root = globalThis as typeof globalThis & Record<string, unknown>;
	const existing = root[PROCESS_NONCE_PROPERTY];
	if (typeof existing === "string" && /^[0-9a-f]{32}$/.test(existing)) return existing;
	const nonce = randomBytes(16).toString("hex");
	root[PROCESS_NONCE_PROPERTY] = nonce;
	return nonce;
}

function isAbsoluteEnvironmentPath(value: string | undefined): value is string {
	return typeof value === "string" && value.length > 0 && path.isAbsolute(value);
}

/**
 * Mirrors Ciao's documented per-user runtime layout without accepting an arbitrary override.
 *
 * On Linux the socket follows the *state* directory and never `XDG_RUNTIME_DIR`, matching
 * `CiaoPaths::for_linux_home` — see the reasoning recorded there. This file used to prefer
 * `XDG_RUNTIME_DIR`, which is exactly the rule the host side had already abandoned: a daemon
 * supervised by cron or a non-lingering unit has no `XDG_RUNTIME_DIR` while the operator's
 * interactive shell does, so Pi dialled `/run/user/<uid>/ciao/agent.sock` while the daemon was
 * listening on `~/.local/state/ciao/run/agent.sock`. Nothing was there, the extension never
 * registered, and the phone showed the host with no agents running — with no error anywhere,
 * because a socket that does not exist is indistinguishable from a host that is simply idle.
 */
export function defaultBridgeSocketPath(
	platform = process.platform,
	environment: NodeJS.ProcessEnv = process.env,
	home = os.homedir(),
): string {
	if (platform === "linux") {
		const stateRoot = isAbsoluteEnvironmentPath(environment.XDG_STATE_HOME)
			? environment.XDG_STATE_HOME
			: path.join(home, ".local", "state");
		return path.join(stateRoot, "ciao", "run", "agent.sock");
	}
	return path.join(home, "Library", "Application Support", "Ciao", "run", "agent.sock");
}

function utf8Bytes(value: string): number {
	return Buffer.byteLength(value, "utf8");
}

export function truncateUtf8(value: string, maximumBytes: number): Preview {
	const originalBytes = utf8Bytes(value);
	if (originalBytes <= maximumBytes) {
		return { text: value, truncated: false, originalBytes };
	}
	const bytes = Buffer.from(value, "utf8");
	let end = maximumBytes;
	while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1;
	return {
		text: bytes.subarray(0, end).toString("utf8"),
		truncated: true,
		originalBytes,
	};
}

function safeToken(value: unknown, fallback: string): string {
	if (typeof value !== "string" || value.length === 0) return fallback;
	const normalized = value.replace(/[^0-9A-Za-z._-]/g, "_");
	const truncated = truncateUtf8(normalized, 64).text ?? "";
	return truncated.length > 0 ? truncated : fallback;
}

function sourceID(namespace: string, value: unknown): string {
	const source = typeof value === "string" || typeof value === "number" ? String(value) : "unknown";
	const digest = createHash("sha256").update(namespace).update("\0").update(source).digest("hex");
	return `pi.${namespace}.${digest.slice(0, 40)}`;
}

function timestampSeconds(value: unknown): number {
	const number = typeof value === "number" && Number.isFinite(value) ? Math.floor(value) : Date.now();
	return Math.max(1, number > 10_000_000_000 ? Math.floor(number / 1_000) : number);
}

function noTruncation(): Truncation {
	return { truncated: false };
}

/// `adapter_bound` for prose that was cut, `preview_bounded` for a tool preview — the tokens the
/// host's own adapters use, so the phone reads one vocabulary whichever agent is running.
function truncation(previews: Preview[], reasonCode: "adapter_bound" | "preview_bounded"): Truncation {
	const truncated = previews.some((preview) => preview.truncated);
	if (!truncated) return noTruncation();
	const knownBytes = previews.reduce((total, preview) => total + (preview.originalBytes ?? 0), 0);
	return {
		truncated: true,
		reason_code: reasonCode,
		...(knownBytes > 0 ? { original_bytes: knownBytes } : {}),
	};
}

function textParts(content: unknown): string[] {
	if (typeof content === "string") return [content];
	if (!Array.isArray(content)) return [];
	const parts: string[] = [];
	for (const item of content) {
		if (isRecord(item) && item.type === "text" && typeof item.text === "string") {
			parts.push(item.text);
		}
	}
	return parts;
}

function textPreview(content: unknown, maximumBytes: number): Preview {
	const text = textParts(content).join("\n");
	if (text.length === 0) return { truncated: false };
	return truncateUtf8(text, maximumBytes);
}

/**
 * Produces a preview from bounded plain data only. Accessors, prototypes, functions, symbols,
 * cycles, and deep/large structures become categorical placeholders rather than being invoked.
 */
function jsonPreview(value: unknown, maximumBytes: number): Preview {
	let nodes = 0;
	let structurallyTruncated = false;
	const seen = new WeakSet<object>();

	const copy = (candidate: unknown, depth: number): unknown => {
		nodes += 1;
		if (nodes > 1_024 || depth > 8) {
			structurallyTruncated = true;
			return "[bounded]";
		}
		if (
			candidate === null ||
			typeof candidate === "string" ||
			typeof candidate === "boolean"
		) {
			return candidate;
		}
		if (typeof candidate === "number") return Number.isFinite(candidate) ? candidate : "[number]";
		if (typeof candidate === "bigint") return "[bigint]";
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
			if (candidate.length > 64) structurallyTruncated = true;
			return candidate.slice(0, 64).map((item) => copy(item, depth + 1));
		}
		const prototype = Object.getPrototypeOf(candidate);
		if (prototype !== Object.prototype && prototype !== null) {
			structurallyTruncated = true;
			return "[unsupported]";
		}
		const descriptors = Object.getOwnPropertyDescriptors(candidate);
		const keys = Object.keys(descriptors).sort();
		if (keys.length > 64) structurallyTruncated = true;
		const result: Record<string, unknown> = Object.create(null);
		for (const key of keys.slice(0, 64)) {
			const descriptor = descriptors[key];
			if (!("value" in descriptor)) {
				structurallyTruncated = true;
				result[key] = "[accessor]";
			} else {
				result[key] = copy(descriptor.value, depth + 1);
			}
		}
		return result;
	};

	try {
		const copied = copy(value, 0);
		const whole = JSON.stringify(copied);
		if (typeof whole !== "string") return { truncated: structurallyTruncated };
		const originalBytes = utf8Bytes(whole);
		// Whole first: a document that fits its budget is sent as it is. Only one that does not
		// has its strings capped, generous before tight — and never a byte cut through the
		// serialized text, which leaves a document the phone cannot parse to name the step. The
		// host's `bounded_preview` makes the same three attempts.
		if (originalBytes <= maximumBytes) {
			return { text: whole, truncated: structurallyTruncated, originalBytes };
		}
		for (const cap of PREVIEW_STRING_CAPS) {
			const encoded = JSON.stringify(capStrings(copied, cap));
			if (utf8Bytes(encoded) <= maximumBytes) return { text: encoded, truncated: true, originalBytes };
		}
		// Thousands of short strings can overflow even at the tight cap. Omitting beats sending
		// something the reader cannot parse.
		return { truncated: true, originalBytes };
	} catch {
		return { text: "[unsupported]", truncated: true };
	}
}

/// Every string in a plain JSON value cut to `cap` UTF-8 bytes, on a character boundary.
function capStrings(value: unknown, cap: number): unknown {
	if (typeof value === "string") return truncateUtf8(value, cap).text ?? "";
	if (Array.isArray(value)) return value.map((item) => capStrings(item, cap));
	if (value !== null && typeof value === "object") {
		const result: Record<string, unknown> = Object.create(null);
		for (const [key, field] of Object.entries(value)) result[key] = capStrings(field, cap);
		return result;
	}
	return value;
}

/// Bytes one character occupies inside a JSON string, as `JSON.stringify` writes it: two for
/// the short escapes, six for any other control character or a lone surrogate, and the UTF-8
/// bytes of anything else. Mirrors the host's `json_escaped_len`.
function jsonEscapedBytes(character: string): number {
	const point = character.codePointAt(0) ?? 0;
	if (character === '"' || character === "\\" || "\b\f\n\r\t".includes(character)) return 2;
	if (point < 0x20 || (point >= 0xd800 && point <= 0xdfff)) return 6;
	return utf8Bytes(character);
}

/// The longest prefix of `text`, in whole characters, whose JSON encoding fits `budget` bytes.
function jsonPrefixWithin(text: string, budget: number): string {
	let encoded = 0;
	let end = 0;
	for (const character of text) {
		encoded += jsonEscapedBytes(character);
		if (encoded > budget) break;
		end += character.length;
	}
	return text.slice(0, end);
}

/// An entry frame this bridge's daemon will read: text cut to what that daemon keeps (a named
/// loss, never a silent one), then — for the rare escape-heavy body — to what fits the frame;
/// a tool sheds its previews instead, result first. Fitting here, rather than refusing, is what
/// keeps one hostile message from failing the frame, closing the socket, and failing again on
/// every reconnect's snapshot.
export function fitEntryFrame(
	type: "snapshot_entry" | "upsert_entry",
	entry: BridgeEntry,
	frameBytes = MAX_FRAME_BYTES,
): WireObject {
	const textBytes = textBytesFor(frameBytes);
	let fitted: BridgeEntry = entry;
	if (fitted.body.type === "text" && utf8Bytes(fitted.body.text) > textBytes) {
		const cut = truncateUtf8(fitted.body.text, textBytes);
		fitted = {
			...fitted,
			body: { type: "text", text: cut.text ?? "" },
			truncation: namedCut(fitted.truncation, cut.originalBytes),
		};
	}
	for (;;) {
		const frame = { v: BRIDGE_VERSION, type, entry: fitted };
		const size = utf8Bytes(JSON.stringify(frame));
		if (size <= frameBytes) return frame;
		const body = fitted.body;
		if (body.type === "text" && body.text.length > 0) {
			// Everything but the text is fixed while it shrinks, so its budget is exact.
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

/// The most of one message a daemon receives: whole bodies once it granted a larger frame, the
/// phone's head before that.
function textBytesFor(frameBytes: number): number {
	return frameBytes > MAX_FRAME_BYTES ? MAX_RETAINED_TEXT_BYTES : MAX_TEXT_BYTES;
}

function jsonTextBytes(text: string): number {
	let bytes = 0;
	for (const character of text) bytes += jsonEscapedBytes(character);
	return bytes;
}

function namedCut(previous: Truncation, originalBytes: number | undefined): Truncation {
	const known = Math.max(previous.original_bytes ?? 0, originalBytes ?? 0);
	return {
		truncated: true,
		reason_code: "adapter_bound",
		...(known > 0 ? { original_bytes: known } : {}),
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unsupportedEntry(identity: string, reasonCode: string, timestamp: unknown): BridgeEntry {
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

function textEntry(
	identity: string,
	kind: BridgeEntry["kind"],
	content: unknown,
	timestamp: unknown,
	state: BridgeEntry["state"] = "complete",
): BridgeEntry | undefined {
	// The whole message, up to what a granting daemon keeps; `fitEntryFrame` cuts it further for
	// a daemon that granted nothing larger, when it is sent.
	const preview = textPreview(content, MAX_RETAINED_TEXT_BYTES);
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

function toolEntry(identity: string, tool: ToolState): BridgeEntry {
	const input = tool.input === undefined ? { truncated: false } : jsonPreview(tool.input, MAX_INPUT_PREVIEW_BYTES);
	const result = tool.result === undefined
		? { truncated: false }
		: isRecord(tool.result) && "content" in tool.result
			? textPreview(tool.result.content, MAX_RESULT_PREVIEW_BYTES)
			: textPreview(tool.result, MAX_RESULT_PREVIEW_BYTES);
	return {
		source_id: sourceID("tool", identity),
		source_revision: 1,
		timestamp: timestampSeconds(tool.timestamp),
		state: tool.complete ? (tool.isError ? "failed" : "complete") : "streaming",
		kind: "tool",
		body: {
			type: "tool",
			tool: {
				name: safeToken(tool.name, "unnamed_tool"),
				status: tool.complete ? (tool.isError ? "failed" : "complete") : "running",
				...(input.text === undefined ? {} : { input_preview: input.text }),
				...(result.text === undefined ? {} : { result_preview: result.text }),
			},
		},
		truncation: truncation([input, result], "preview_bounded"),
	};
}

function messageIdentity(message: Record<string, unknown>): string {
	return `${String(message.role ?? "unknown")}:${String(message.timestamp ?? "unknown")}`;
}

function mapMessage(message: unknown, stateOverride?: BridgeEntry["state"]): BridgeEntry[] {
	if (!isRecord(message) || typeof message.role !== "string") {
		return [unsupportedEntry("unknown-message", "unknown_message", Date.now())];
	}
	const identity = messageIdentity(message);
	if (message.role === "user") {
		const entry = textEntry(identity, "user_message", message.content, message.timestamp, stateOverride);
		return entry ? [entry] : [unsupportedEntry(identity, "non_text_message", message.timestamp)];
	}
	if (message.role === "assistant") {
		const entries: BridgeEntry[] = [];
		const text = textEntry(
			identity,
			"assistant_message",
			message.content,
			message.timestamp,
			stateOverride ?? (message.stopReason === "error" ? "failed" : "complete"),
		);
		if (text) entries.push(text);
		if (Array.isArray(message.content)) {
			for (const item of message.content) {
				if (isRecord(item) && item.type === "toolCall" && typeof item.id === "string") {
					entries.push(
						toolEntry(item.id, {
							name: typeof item.name === "string" ? item.name : "unnamed_tool",
							input: item.arguments,
							isError: false,
							timestamp: timestampSeconds(message.timestamp),
							complete: false,
						}),
					);
				} else if (isRecord(item) && item.type !== "text" && item.type !== "thinking") {
					entries.push(
						unsupportedEntry(`${identity}:${entries.length}`, "unknown_message_part", message.timestamp),
					);
				}
			}
		}
		if (entries.length === 0 && message.stopReason === "error") {
			const error = textEntry(identity, "error", "Pi reported an agent error.", message.timestamp, "failed");
			if (error) entries.push(error);
		}
		// Thinking-only messages are intentionally omitted; hidden reasoning is never requested.
		return entries;
	}
	// The live mirror of `custom_message` in a stored branch: shown only when Pi shows it. A
	// hidden one — Ciao's own whereabouts note among them — is context for the model, not
	// something anyone said, and used to arrive on the phone as an unsupported card.
	if (message.role === "custom") {
		if (message.display !== true) return [];
		const entry = textEntry(identity, "system", message.content, message.timestamp, stateOverride);
		return entry ? [entry] : [];
	}
	if (message.role === "toolResult" && typeof message.toolCallId === "string") {
		return [
			toolEntry(message.toolCallId, {
				name: typeof message.toolName === "string" ? message.toolName : "unnamed_tool",
				result: message,
				isError: message.isError === true,
				timestamp: timestampSeconds(message.timestamp),
				complete: true,
			}),
		];
	}
	return [unsupportedEntry(identity, "unknown_message", message.timestamp)];
}

function entryTimestamp(entry: Record<string, unknown>): number {
	if (typeof entry.timestamp === "string") {
		const parsed = Date.parse(entry.timestamp);
		if (Number.isFinite(parsed)) return parsed;
	}
	return Date.now();
}

/** Maps only documented displayable session records. Non-display metadata is omitted. */
export function mapSessionBranch(entries: readonly SessionEntry[]): BridgeEntry[] {
	return mapSessionHistory(entries, MAX_RETAINED_TEXT_BYTES).entries;
}

/// The branch as a snapshot within its bound, and whether that is the whole branch. `textBytes`
/// is the most of one message the daemon will receive, which is what the bound has to count: a
/// daemon that granted nothing larger gets 48 KiB heads, so counting whole bodies against it
/// would drop messages it could have held.
export function mapSessionHistory(
	entries: readonly SessionEntry[],
	textBytes: number,
): { entries: BridgeEntry[]; complete: boolean } {
	const mapped: BridgeEntry[] = [];
	const tools = new Map<string, BridgeEntry>();
	for (const raw of entries as readonly unknown[]) {
		if (!isRecord(raw) || typeof raw.type !== "string") {
			mapped.push(unsupportedEntry(`entry:${mapped.length}`, "unknown_session_entry", Date.now()));
			continue;
		}
		if (raw.type === "message") {
			for (const entry of mapMessage(raw.message)) {
				if (entry.kind === "tool") {
					const previous = tools.get(entry.source_id);
					if (previous?.body.type === "tool" && entry.body.type === "tool") {
						entry.body.tool.input_preview ??= previous.body.tool.input_preview;
						entry.timestamp = Math.min(previous.timestamp, entry.timestamp);
						if (previous.truncation.truncated && !entry.truncation.truncated) {
							entry.truncation = previous.truncation;
						}
					}
					tools.set(entry.source_id, entry);
				} else mapped.push(entry);
			}
			continue;
		}
		if (raw.type === "custom_message") {
			if (raw.display === true) {
				const entry = textEntry(
					`custom:${String(raw.id ?? mapped.length)}`,
					"system",
					raw.content,
					entryTimestamp(raw),
				);
				if (entry) mapped.push(entry);
			}
			continue;
		}
		if (raw.type === "compaction" || raw.type === "branch_summary") {
			const entry = textEntry(
				`${raw.type}:${String(raw.id ?? mapped.length)}`,
				"system",
				raw.summary,
				entryTimestamp(raw),
			);
			if (entry) mapped.push(entry);
			continue;
		}
		if (
			raw.type === "custom" ||
			raw.type === "session_info" ||
			raw.type === "model_change" ||
			raw.type === "thinking_level_change" ||
			raw.type === "label"
		) {
			continue;
		}
		mapped.push(
			unsupportedEntry(
				`${raw.type}:${String(raw.id ?? mapped.length)}`,
				"unknown_session_entry",
				entryTimestamp(raw),
			),
		);
	}

	// Tool-result records replace the matching call record rather than adding token/result rows.
	mapped.push(...tools.values());
	mapped.sort((left, right) => left.timestamp - right.timestamp || left.source_id.localeCompare(right.source_id));
	return boundSnapshot(mapped, textBytes);
}

function entryContentBytes(entry: BridgeEntry, textBytes: number): number {
	if (entry.body.type === "text") return Math.min(utf8Bytes(entry.body.text), textBytes);
	if (entry.body.type === "tool") {
		return (
			utf8Bytes(entry.body.tool.name) +
			utf8Bytes(entry.body.tool.status) +
			utf8Bytes(entry.body.tool.input_preview ?? "") +
			utf8Bytes(entry.body.tool.result_preview ?? "")
		);
	}
	return utf8Bytes(entry.body.reason_code);
}

/// The newest entries that fit the snapshot bound. `complete` is false when the oldest were left
/// out, which the host must hear: it advertises `full` history only when it holds the
/// conversation from its first message.
function boundSnapshot(entries: BridgeEntry[], textBytes: number): { entries: BridgeEntry[]; complete: boolean } {
	let total = 0;
	const kept: BridgeEntry[] = [];
	for (let index = entries.length - 1; index >= 0 && kept.length < MAX_SNAPSHOT_ENTRIES; index -= 1) {
		const bytes = entryContentBytes(entries[index], textBytes);
		if (total + bytes > MAX_SNAPSHOT_BYTES) break;
		total += bytes;
		kept.push(entries[index]);
	}
	return { entries: kept.reverse(), complete: kept.length === entries.length };
}

function workspaceDisplay(cwd: string): string {
	const leaf = path.basename(cwd.trim());
	const candidate = leaf.length > 0 && leaf !== path.sep ? leaf : "Workspace";
	return truncateUtf8(candidate, 256).text || "Workspace";
}

function upstreamSessionIdentity(ctx: ExtensionContext): string {
	const id = ctx.sessionManager.getSessionId();
	return `pi-${createHash("sha256").update(id).digest("hex").slice(0, 40)}`;
}

function validOpaqueID(value: unknown): value is string {
	return typeof value === "string" && /^[0-9A-Za-z._-]{1,64}$/.test(value);
}

function strictKeys(value: WireObject, expected: readonly string[]): boolean {
	const actual = Object.keys(value).sort();
	const wanted = [...expected].sort();
	return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
}

function decodeCommand(value: unknown): BridgeCommand | undefined {
	if (!isRecord(value) || value.v !== 1 || value.type !== "command") return undefined;
	if (!validOpaqueID(value.command_id)) return undefined;
	if (!(["prompt", "steer", "follow_up", "interrupt"] as unknown[]).includes(value.kind)) return undefined;
	const kind = value.kind as CommandKind;
	if (kind === "interrupt") {
		if (!strictKeys(value, ["v", "type", "command_id", "kind"])) return undefined;
		return value as unknown as BridgeCommand;
	}
	if (!strictKeys(value, ["v", "type", "command_id", "kind", "text"])) return undefined;
	if (typeof value.text !== "string" || value.text.length === 0 || utf8Bytes(value.text) > MAX_PROMPT_BYTES) {
		return undefined;
	}
	return value as unknown as BridgeCommand;
}

export function encodeBridgeFrame(value: unknown, maximumBytes = MAX_FRAME_BYTES): Buffer {
	const body = Buffer.from(JSON.stringify(value), "utf8");
	if (body.length === 0 || body.length > maximumBytes) throw new Error("bridge_frame_bound");
	const frame = Buffer.allocUnsafe(body.length + 4);
	frame.writeUInt32BE(body.length, 0);
	body.copy(frame, 4);
	return frame;
}

class FrameDecoder {
	private buffer = Buffer.alloc(0);

	push(chunk: Buffer): unknown[] {
		if (chunk.length === 0) return [];
		if (this.buffer.length + chunk.length > MAX_PENDING_BYTES) throw new Error("bridge_frame_bound");
		this.buffer = Buffer.concat([this.buffer, chunk]);
		const values: unknown[] = [];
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

export class CiaoAgentBridge {
	private readonly pi: ExtensionAPI;
	private readonly socketPath: string;
	private socket?: net.Socket;
	private decoder = new FrameDecoder();
	private context?: ExtensionContext;
	private sessionIdentity?: string;
	private stopped = true;
	private registered = false;
	/// The largest frame this connection's daemon granted. Until it grants more, the bound every
	/// daemon reads.
	private frameBytes = MAX_FRAME_BYTES;
	/// Whether the next `register` asks for the larger bound. A daemon from before the grant
	/// refuses an unknown register field and closes without a word, so a socket that connected,
	/// asked, and never registered is followed by one that does not ask — and one that connected
	/// without asking and failed is followed by one that does, so an upgraded daemon is noticed.
	/// A socket that never connected says nothing about the daemon: a restart refuses every
	/// attempt until it listens again, and reading those as refusals cost the grant for good.
	private askForGrant = true;
	/// A separate ask lets a daemon with the older frame/whereabouts grants keep those grants.
	private askForTurnStates = true;
	private turnStatesGranted = false;
	/// Whether this connection's daemon confirmed it answers whereabouts queries (Spec 025).
	/// Asked for with the grant, so a daemon too old for either is asked for neither next time.
	private whereaboutsAnswered = false;
	private whereaboutsSerial = 0;
	private whereaboutsQueries = new Map<string, (note: string | undefined) => void>();
	private connectionSerial = 0;
	private reconnectAttempt = 0;
	private reconnectTimer?: NodeJS.Timeout;
	private writeQueue: PendingWrite[] = [];
	private queuedBytes = 0;
	private writing = false;
	private revisions = new Map<string, number>();
	private coalescedEntries = new Map<string, BridgeEntry>();
	private coalesceTimers = new Map<string, NodeJS.Timeout>();
	private tools = new Map<string, ToolState>();
	private receipts = new Map<string, CachedReceipt>();
	private pendingApplications: PendingApplication[] = [];
	private lastCapabilities?: string;
	private lastTurn?: string;
	private turnSequence = 0;
	private openRunID?: string;
	private runOutcome: "completed" | "interrupted" | "failed" | "unknown" = "completed";
	private restingTurn: { state: "idle" | "completed" | "interrupted" | "failed" | "unknown"; run_id?: string; category?: string; reason_code?: string } = { state: "idle" };
	private completionAnnounced = false;
	private uiPromptBalance = 0;
	private uiPromptRunID?: string;
	private uiPromptSessionIdentity?: string;

	constructor(pi: ExtensionAPI, socketPath = defaultBridgeSocketPath()) {
		this.pi = pi;
		this.socketPath = socketPath;
	}

	start(ctx: ExtensionContext): void {
		if (ctx.mode !== "tui") {
			this.stop(false);
			return;
		}
		const identity = upstreamSessionIdentity(ctx);
		// An earlier extension's session_start handler may already have opened a prompt. Its
		// native start event can reach us before our own session_start handler does.
		const promptBalance = identity === this.uiPromptSessionIdentity ? this.uiPromptBalance : 0;
		this.stop(false);
		this.context = ctx;
		this.sessionIdentity = identity;
		this.uiPromptSessionIdentity = identity;
		this.uiPromptBalance = promptBalance;
		this.stopped = false;
		// Busy can also mean manual compaction. Only agent_start identifies an actual run.
		if (typeof ctx.isIdle !== "function" || !ctx.isIdle()) {
			this.restingTurn = { state: "unknown", reason_code: "pi_turn_unobserved" };
		}
		this.connect();
	}

	stop(processExited = false): void {
		this.stopped = true;
		this.context = undefined;
		this.sessionIdentity = undefined;
		this.registered = false;
		this.turnStatesGranted = false;
		this.lastTurn = undefined;
		this.openRunID = undefined;
		this.runOutcome = "completed";
		this.restingTurn = { state: "idle" };
		this.completionAnnounced = false;
		this.uiPromptBalance = 0;
		this.uiPromptRunID = undefined;
		this.uiPromptSessionIdentity = undefined;
		this.settleWhereabouts();
		this.connectionSerial += 1;
		if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
		this.reconnectTimer = undefined;
		for (const timer of this.coalesceTimers.values()) clearTimeout(timer);
		this.coalesceTimers.clear();
		this.coalescedEntries.clear();
		this.pendingApplications = [];
		this.clearWrites();
		const socket = this.socket;
		this.socket = undefined;
		if (socket && !socket.destroyed) {
			try {
				socket.end(
					encodeBridgeFrame({
						v: BRIDGE_VERSION,
						type: "shutdown",
						reason: processExited ? "process_exit" : "session_replaced",
					}),
				);
			} catch {
				socket.destroy();
			}
		}
	}

	status(): "inactive" | "connecting" | "connected" {
		if (this.stopped) return "inactive";
		return this.registered ? "connected" : "connecting";
	}

	reconnect(): void {
		if (this.stopped) return;
		this.socket?.destroy();
		this.scheduleReconnect(true);
	}

	updateContext(ctx: ExtensionContext): boolean {
		if (ctx.mode !== "tui" || this.stopped || upstreamSessionIdentity(ctx) !== this.sessionIdentity) return false;
		this.context = ctx;
		if (!this.openRunID && this.restingTurn.reason_code === "pi_turn_unobserved"
			&& typeof ctx.isIdle === "function" && ctx.isIdle()) {
			this.restingTurn = { state: "idle" };
		}
		this.publishCapabilities();
		this.publishTurn();
		return true;
	}

	reconcile(ctx: ExtensionContext): void {
		if (!this.updateContext(ctx)) return;
		this.sendSnapshot();
	}

	beginRun(ctx: ExtensionContext): void {
		if (!this.updateContext(ctx)) return;
		if (!this.openRunID) {
			this.openRunID = `run-${++this.turnSequence}`;
			this.runOutcome = "completed";
			this.completionAnnounced = false;
		}
		this.publishTurn();
	}

	settleRun(ctx: ExtensionContext, aborted: unknown): void {
		if (!this.updateContext(ctx)) return;
		if (!this.openRunID) return;
		const state = typeof aborted !== "boolean" ? "unknown" : aborted ? "interrupted" : this.runOutcome;
		if (typeof aborted !== "boolean") {
			this.publishEntry(unsupportedEntry("agent_settled.aborted", "pi_settled_aborted_unknown", Date.now()), false);
		}
		this.restingTurn = {
			state,
			...(state === "unknown" ? { reason_code: "pi_turn_outcome_unknown" } : { run_id: this.openRunID }),
			...(state === "failed" ? { category: "agent_error" } : {}),
		};
		this.openRunID = undefined;
		this.publishTurn();
	}

	observeUIPrompt(ctx: ExtensionContext, active: boolean): void {
		if (ctx.mode !== "tui") return;
		if (this.stopped) {
			const identity = upstreamSessionIdentity(ctx);
			if (identity !== this.uiPromptSessionIdentity) this.uiPromptBalance = 0;
			this.uiPromptSessionIdentity = identity;
		} else if (!this.updateContext(ctx)) return;
		// Pi emits only the outermost pair, but independent async dispatch can deliver end first
		// if another extension delays start. Preserve that credit so a late start cannot strand
		// Needs input. No title/kind infers permission semantics or remote response capability.
		const previous = this.uiPromptBalance;
		this.uiPromptBalance += active ? 1 : -1;
		if (previous <= 0 && this.uiPromptBalance > 0) this.uiPromptRunID = this.openRunID;
		if (this.uiPromptBalance <= 0) this.uiPromptRunID = undefined;
		this.publishTurn();
	}

	observeCompactionFailure(ctx: ExtensionContext, aborted: unknown): void {
		if (!this.updateContext(ctx) || !this.openRunID) return;
		this.runOutcome = typeof aborted !== "boolean" ? "unknown" : aborted ? "interrupted" : "failed";
		if (typeof aborted !== "boolean") {
			this.publishEntry(unsupportedEntry("session_compact_failed.aborted", "pi_compaction_aborted_unknown", Date.now()), false);
		}
	}

	publishMessage(message: unknown, state?: BridgeEntry["state"]): void {
		if (state !== "streaming" && this.openRunID && isRecord(message) && message.role === "assistant") {
			// Match Pi's reporter: a successful retry replaces the previous failed response.
			switch (message.stopReason) {
				case "error": this.runOutcome = "failed"; break;
				case "aborted": this.runOutcome = "interrupted"; break;
				case "stop":
				case "length":
				case "toolUse":
				case "deferred": this.runOutcome = "completed"; break;
				// In the pinned vocabulary, but only an in-progress response. It cannot establish
				// a terminal outcome; this is uncertainty, not novel vendor input.
				case "pending": this.runOutcome = "unknown"; break;
				default:
					this.runOutcome = "unknown";
					// The host tallies this categorical unsupported entry at the adapter boundary.
					// Never carry an unrecognized field value: it might contain private content.
					this.publishEntry(unsupportedEntry("stopReason", "pi_stop_reason_unknown", message.timestamp), false);
			}
		}
		if (
			isRecord(message) &&
			message.role === "toolResult" &&
			typeof message.toolCallId === "string"
		) {
			const tool = this.tools.get(message.toolCallId) ?? {
				name: typeof message.toolName === "string" ? message.toolName : "unnamed_tool",
				isError: message.isError === true,
				timestamp: timestampSeconds(message.timestamp),
				complete: true,
			};
			tool.result = message;
			tool.isError = message.isError === true;
			tool.complete = true;
			this.tools.set(message.toolCallId, tool);
			this.publishEntry(toolEntry(message.toolCallId, tool), false);
			return;
		}
		for (const entry of mapMessage(message, state)) this.publishEntry(entry, state === "streaming");
	}

	publishToolStart(toolCallId: string, toolName: string, args: unknown): void {
		const state: ToolState = {
			name: toolName,
			input: args,
			isError: false,
			timestamp: Date.now(),
			complete: false,
		};
		this.tools.set(toolCallId, state);
		this.publishEntry(toolEntry(toolCallId, state), false);
	}

	publishToolUpdate(toolCallId: string, toolName: string, args: unknown, result: unknown): void {
		const state = this.tools.get(toolCallId) ?? {
			name: toolName,
			input: args,
			isError: false,
			timestamp: Date.now(),
			complete: false,
		};
		state.result = result;
		this.tools.set(toolCallId, state);
		this.publishEntry(toolEntry(toolCallId, state), true);
	}

	publishToolEnd(toolCallId: string, toolName: string, result: unknown, isError: boolean): void {
		const state = this.tools.get(toolCallId) ?? {
			name: toolName,
			isError,
			timestamp: Date.now(),
			complete: true,
		};
		state.result = result;
		state.isError = isError;
		state.complete = true;
		this.tools.set(toolCallId, state);
		this.flushCoalesced(toolEntry(toolCallId, state).source_id);
		this.publishEntry(toolEntry(toolCallId, state), false);
	}

	observeInput(event: { text: string; source: string; streamingBehavior?: "steer" | "followUp" }): void {
		if (event.source !== "extension") return;
		const pending = this.pendingApplications.find(
			(candidate) =>
				!candidate.observed &&
				candidate.text === event.text &&
				candidate.expectedBehavior === event.streamingBehavior,
		);
		if (!pending) return;
		pending.observed = true;
		if (pending.accepted) this.applyPending(pending);
	}

	private connect(): void {
		if (this.stopped || this.socket || !this.context || !this.sessionIdentity) return;
		const serial = ++this.connectionSerial;
		const socket = net.createConnection({ path: this.socketPath });
		this.socket = socket;
		// Set only once a daemon is on the other end: whether this socket asked, and so whether
		// its closing before `registered` can be a refusal of the ask.
		let asked: boolean | undefined;
		let askedTurns = false;
		this.decoder = new FrameDecoder();
		socket.unref();
		socket.setTimeout(5_000, () => socket.destroy());
		socket.once("connect", () => {
			if (serial !== this.connectionSerial || this.stopped) return socket.destroy();
			socket.setTimeout(0);
			this.reconnectAttempt = 0;
			this.registered = false;
			this.turnStatesGranted = false;
			this.lastTurn = undefined;
			this.frameBytes = MAX_FRAME_BYTES;
			this.settleWhereabouts();
			asked = this.askForGrant;
			askedTurns = asked && this.askForTurnStates;
			this.lastCapabilities = undefined;
			this.enqueue({
				v: BRIDGE_VERSION,
				type: "register",
				adapter: "pi",
				adapter_version: VERSION,
				mode: "tui",
				session_id: this.sessionIdentity,
				process_nonce: processNonce(),
				process_id: process.pid,
				workspace_display: workspaceDisplay(this.context?.cwd ?? ""),
				commands: this.commands(),
				...(asked ? { frame_bytes: MAX_BRIDGE_FRAME_BYTES, whereabouts: true } : {}),
				...(askedTurns ? { turn_states: true } : {}),
			});
		});
		socket.on("data", (chunk: Buffer) => {
			if (serial !== this.connectionSerial) return;
			try {
				for (const value of this.decoder.push(chunk)) this.receive(value);
			} catch {
				socket.destroy();
			}
		});
		socket.once("error", () => {
			// Daemon absence and protocol failures are intentionally silent in the normal TUI.
		});
		socket.once("close", () => {
			if (serial !== this.connectionSerial) return;
			if (!this.registered && asked !== undefined) {
				if (askedTurns) this.askForTurnStates = false;
				else this.askForGrant = !asked;
			}
			this.socket = undefined;
			this.registered = false;
			this.settleWhereabouts();
			this.clearWrites();
			this.scheduleReconnect(false);
		});
	}

	private scheduleReconnect(immediate: boolean): void {
		if (this.stopped || this.reconnectTimer) return;
		const base = immediate ? 0 : Math.min(MAX_RECONNECT_DELAY_MS, 100 * 2 ** this.reconnectAttempt);
		this.reconnectAttempt = Math.min(this.reconnectAttempt + 1, 8);
		const jitter = base === 0 ? 0 : Math.floor(Math.random() * Math.max(1, base / 4));
		this.reconnectTimer = setTimeout(() => {
			this.reconnectTimer = undefined;
			this.connect();
		}, base + jitter);
		this.reconnectTimer.unref();
	}

	private receive(value: unknown): void {
		if (!isRecord(value) || value.v !== BRIDGE_VERSION || typeof value.type !== "string") {
			this.socket?.destroy();
			return;
		}
		// The daemon excluded this launch before registration. Do not retry
		// on every successful socket connection or send a history snapshot.
		if (!this.registered && value.type === "shutdown" && value.reason_code === "excluded_launch"
			&& strictKeys(value, ["v", "type", "reason_code"])) {
			this.socket?.destroy();
			this.stop(false);
			return;
		}
		if (value.type === "registered") {
			const granted = "frame_bytes" in value;
			const answers = "whereabouts" in value;
			const turnStates = "turn_states" in value;
			if (
				!strictKeys(value, [
					"v",
					"type",
					"session_id",
					"process_generation",
					"snapshot_epoch",
					...(granted ? ["frame_bytes"] : []),
					...(answers ? ["whereabouts"] : []),
					...(turnStates ? ["turn_states"] : []),
				]) ||
				!validOpaqueID(value.session_id) ||
				typeof value.process_generation !== "number" ||
				typeof value.snapshot_epoch !== "number" ||
				(granted && (typeof value.frame_bytes !== "number" || !Number.isSafeInteger(value.frame_bytes))) ||
				(answers && value.whereabouts !== true) ||
				(turnStates && value.turn_states !== true)
			) {
				this.socket?.destroy();
				return;
			}
			this.frameBytes = granted
				? Math.min(MAX_BRIDGE_FRAME_BYTES, Math.max(MAX_FRAME_BYTES, value.frame_bytes as number))
				: MAX_FRAME_BYTES;
			this.askForGrant = true;
			this.askForTurnStates = true;
			this.turnStatesGranted = turnStates;
			this.whereaboutsAnswered = answers;
			this.registered = true;
			this.sendSnapshot();
			this.publishCapabilities();
			this.publishTurn(true);
			return;
		}
		if (value.type === "shutdown") {
			if (!strictKeys(value, ["v", "type", "reason_code"]) || typeof value.reason_code !== "string") {
				this.socket?.destroy();
				return;
			}
			this.socket?.destroy();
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
			resolve?.(noted ? (value.note as string) : undefined);
			return;
		}
		const command = decodeCommand(value);
		if (!command) {
			this.socket?.destroy();
			return;
		}
		this.handleCommand(command);
	}

	/// Spec 025: what to tell the run about to start about where its person is, if anything.
	/// Asked at the moment Pi starts a run because only Pi knows that moment — a prompt typed in
	/// its own TUI never passes through the daemon. Fail-open: no daemon, no confirmation, or no
	/// answer in time means the run starts exactly as it would without Ciao.
	whereabouts(): Promise<string | undefined> {
		if (!this.registered || !this.whereaboutsAnswered || !this.socket) {
			return Promise.resolve(undefined);
		}
		const queryID = `whereabouts-${++this.whereaboutsSerial}`;
		return new Promise((resolve) => {
			const timer = setTimeout(() => {
				this.whereaboutsQueries.delete(queryID);
				resolve(undefined);
			}, WHEREABOUTS_TIMEOUT_MS);
			timer.unref();
			this.whereaboutsQueries.set(queryID, (note) => {
				clearTimeout(timer);
				resolve(note);
			});
			this.enqueue({ v: BRIDGE_VERSION, type: "whereabouts_query", query_id: queryID });
		});
	}

	/// Spec 025: Pi rebuilt the context it sends the model — a compaction summary, another
	/// branch — so the daemon says where the person is again at the next run.
	resetContext(): void {
		if (!this.registered || !this.whereaboutsAnswered) return;
		this.enqueue({ v: BRIDGE_VERSION, type: "context_reset" });
	}

	private settleWhereabouts(): void {
		this.whereaboutsAnswered = false;
		for (const resolve of this.whereaboutsQueries.values()) resolve(undefined);
		this.whereaboutsQueries.clear();
	}

	private sendSnapshot(): void {
		if (!this.registered || !this.context) return;
		this.revisions.clear();
		this.enqueue({ v: BRIDGE_VERSION, type: "snapshot_start" });
		const history = mapSessionHistory(this.context.sessionManager.getBranch(), textBytesFor(this.frameBytes));
		for (const entry of history.entries) {
			this.enqueue(fitEntryFrame("snapshot_entry", this.version(entry), this.frameBytes));
		}
		// Whether the host now holds the branch from its first message. Only a daemon that granted
		// a larger frame reads the field; an older one's decoder refuses any key it does not know.
		this.enqueue({
			v: BRIDGE_VERSION,
			type: "snapshot_end",
			...(this.frameBytes > MAX_FRAME_BYTES ? { history_complete: history.complete } : {}),
		});
	}

	private publishEntry(entry: BridgeEntry, coalesce: boolean): void {
		if (!this.registered) return;
		if (!coalesce) {
			this.flushCoalesced(entry.source_id);
			this.enqueue(fitEntryFrame("upsert_entry", this.version(entry), this.frameBytes));
			return;
		}
		this.coalescedEntries.set(entry.source_id, entry);
		if (this.coalesceTimers.has(entry.source_id)) return;
		const timer = setTimeout(() => {
			this.coalesceTimers.delete(entry.source_id);
			this.flushCoalesced(entry.source_id);
		}, LIVE_EMISSION_INTERVAL_MS);
		timer.unref();
		this.coalesceTimers.set(entry.source_id, timer);
	}

	private flushCoalesced(sourceId: string): void {
		const timer = this.coalesceTimers.get(sourceId);
		if (timer) clearTimeout(timer);
		this.coalesceTimers.delete(sourceId);
		const entry = this.coalescedEntries.get(sourceId);
		if (!entry || !this.registered) return;
		this.coalescedEntries.delete(sourceId);
		this.enqueue(fitEntryFrame("upsert_entry", this.version(entry), this.frameBytes));
	}

	private version(entry: BridgeEntry): BridgeEntry {
		const revision = (this.revisions.get(entry.source_id) ?? 0) + 1;
		this.revisions.set(entry.source_id, revision);
		return { ...entry, source_revision: revision };
	}

	private commands(): BridgeCommands {
		if (!isPiMajorCompatible(VERSION)) {
			return { prompt: false, steer: false, follow_up: false, interrupt: false };
		}
		const surface = detectPiCommandSurface(this.pi, this.context);
		return {
			prompt: surface.send,
			steer: surface.deliverAs,
			follow_up: surface.deliverAs,
			interrupt: surface.abort && this.context?.isIdle() === false,
		};
	}

	private publishCapabilities(): void {
		if (!this.registered) return;
		const commands = this.commands();
		const encoded = JSON.stringify(commands);
		if (encoded === this.lastCapabilities) return;
		this.lastCapabilities = encoded;
		this.enqueue({ v: BRIDGE_VERSION, type: "capabilities", commands });
	}

	/// UI waiting outranks the run underneath it. Only settlement chooses the run's outcome:
	/// agent_end can precede automatic retries, compaction and queued continuation.
	private publishTurn(replaying = false): void {
		if (!this.registered) return;
		const turn = this.uiPromptBalance > 0
			? { state: "awaiting_interaction", ...(this.uiPromptRunID ? { run_id: this.uiPromptRunID } : {}) }
			: this.openRunID
				? { state: "running", run_id: this.openRunID, activity: "thinking" }
				: this.restingTurn;
		const key = JSON.stringify(turn);
		if (key === this.lastTurn) return;
		this.lastTurn = key;
		let reported = turn;
		if (turn.state === "completed") {
			// Rehydrating an idle session, or returning from a later dialog, is not another
			// completion edge. A run ID on completed is what earns a notification on the host.
			if (replaying || this.completionAnnounced) reported = { state: "completed" };
			this.completionAnnounced = true;
		}
		if (!this.turnStatesGranted && turn.state !== "running" && turn.state !== "completed") {
			// An old daemon knows only running/completed; its run-less completed means idle,
			// never "this run succeeded". Withdraw work without fabricating a completion alert.
			if (turn.state === "idle" && replaying) return;
			reported = { state: "completed" };
		}
		this.enqueue({
			v: BRIDGE_VERSION,
			type: "turn",
			...reported,
		});
	}

	private handleCommand(command: BridgeCommand): void {
		const cached = this.receipts.get(command.command_id);
		if (cached) {
			this.sendReceipt(command.command_id, cached);
			return;
		}
		const ctx = this.context;
		const surface = detectPiCommandSurface(this.pi, ctx);
		// Re-checked at execution, not trusted from the advertisement: capabilities are
		// published on change and the harness can lose a surface between the two.
		const usable =
			isPiMajorCompatible(VERSION) &&
			(command.kind === "interrupt" ? surface.abort : surface.send);
		if (!ctx || !usable) {
			this.rememberAndSend(command.command_id, { state: "rejected", reasonCode: "adapter_unavailable" });
			return;
		}
		if (command.kind === "interrupt") {
			if (ctx.isIdle()) {
				this.rememberAndSend(command.command_id, { state: "rejected", reasonCode: "agent_not_active" });
				return;
			}
			try {
				ctx.abort();
				this.rememberAndSend(command.command_id, { state: "accepted" });
				this.rememberAndSend(command.command_id, {
					state: "applied",
					evidence: "pi_abort_invoked",
				});
			} catch {
				this.rememberAndSend(command.command_id, { state: "rejected", reasonCode: "abort_rejected" });
			}
			return;
		}
		if (command.text === undefined) {
			this.rememberAndSend(command.command_id, { state: "rejected", reasonCode: "invalid_command" });
			return;
		}
		const idle = ctx.isIdle();
		if (command.kind === "prompt" && !idle) {
			this.rememberAndSend(command.command_id, { state: "rejected", reasonCode: "agent_busy" });
			return;
		}
		if (command.kind !== "prompt" && idle) {
			this.rememberAndSend(command.command_id, {
				state: "rejected",
				reasonCode: "agent_not_active",
			});
			return;
		}
		const expectedBehavior = command.kind === "steer" ? "steer" : command.kind === "follow_up" ? "followUp" : undefined;
		const pending: PendingApplication = {
			commandId: command.command_id,
			text: command.text,
			expectedBehavior,
			accepted: false,
			observed: false,
		};
		this.pendingApplications.push(pending);
		try {
			if (expectedBehavior) this.pi.sendUserMessage(command.text, { deliverAs: expectedBehavior });
			else this.pi.sendUserMessage(command.text);
			this.rememberAndSend(command.command_id, { state: "accepted" });
			pending.accepted = true;
			if (pending.observed) this.applyPending(pending);
		} catch {
			if (pending.observed) {
				pending.accepted = true;
				this.applyPending(pending);
			} else {
				this.pendingApplications = this.pendingApplications.filter((item) => item !== pending);
				this.rememberAndSend(command.command_id, {
					state: "rejected",
					reasonCode: "pi_rejected",
				});
			}
		}
	}

	private applyPending(pending: PendingApplication): void {
		this.pendingApplications = this.pendingApplications.filter((item) => item !== pending);
		this.rememberAndSend(pending.commandId, {
			state: "applied",
			evidence: "pi_input_event",
		});
	}

	private rememberAndSend(commandId: string, receipt: CachedReceipt): void {
		if (!this.receipts.has(commandId) && this.receipts.size >= MAX_RECEIPTS) {
			const oldest = this.receipts.keys().next().value;
			if (typeof oldest === "string") this.receipts.delete(oldest);
		}
		this.receipts.set(commandId, receipt);
		this.sendReceipt(commandId, receipt);
	}

	private sendReceipt(commandId: string, receipt: CachedReceipt): void {
		this.enqueue({
			v: BRIDGE_VERSION,
			type: "command_receipt",
			command_id: commandId,
			state: receipt.state,
			...(receipt.evidence ? { evidence: receipt.evidence } : {}),
			...(receipt.reasonCode ? { reason_code: receipt.reasonCode } : {}),
		});
	}

	private enqueue(value: unknown): void {
		const socket = this.socket;
		if (!socket || socket.destroyed) return;
		let bytes: Buffer;
		try {
			bytes = encodeBridgeFrame(value, this.frameBytes);
		} catch {
			socket.destroy();
			return;
		}
		if (this.queuedBytes + bytes.length > MAX_PENDING_BYTES) {
			socket.destroy();
			return;
		}
		this.writeQueue.push({ bytes });
		this.queuedBytes += bytes.length;
		this.drainWrites();
	}

	private drainWrites(): void {
		const socket = this.socket;
		if (this.writing || !socket || socket.destroyed) return;
		const next = this.writeQueue.shift();
		if (!next) return;
		this.writing = true;
		socket.write(next.bytes, (error?: Error | null) => {
			this.writing = false;
			this.queuedBytes = Math.max(0, this.queuedBytes - next.bytes.length);
			if (error) socket.destroy();
			else {
				next.onFlushed?.();
				this.drainWrites();
			}
		});
	}

	private clearWrites(): void {
		this.writeQueue = [];
		this.queuedBytes = 0;
		this.writing = false;
	}
}

export function registerCiaoAgentExtension(pi: ExtensionAPI, socketPath?: string): CiaoAgentBridge {
	const bridge = new CiaoAgentBridge(pi, socketPath);

	pi.on("session_start", (_event, ctx) => bridge.start(ctx));
	pi.on("session_shutdown", (event) => bridge.stop(event.reason === "quit"));
	pi.on("session_tree", (_event, ctx) => {
		bridge.reconcile(ctx);
		bridge.resetContext();
	});
	pi.on("session_compact", (_event, ctx) => {
		bridge.reconcile(ctx);
		bridge.resetContext();
	});
	pi.on("session_compact_failed", (event, ctx) => bridge.observeCompactionFailure(ctx, event.aborted));
	pi.on("ui_prompt_start", (_event, ctx) => bridge.observeUIPrompt(ctx, true));
	pi.on("ui_prompt_end", (_event, ctx) => bridge.observeUIPrompt(ctx, false));
	pi.on("before_agent_start", async (_event, ctx) => {
		// Preparation can fail without agent_settled. agent_start is the observed run boundary.
		if (!bridge.updateContext(ctx)) return undefined;
		const note = await bridge.whereabouts();
		if (note === undefined) return undefined;
		return { message: { customType: WHEREABOUTS_MESSAGE_TYPE, content: note, display: false } };
	});
	pi.on("agent_start", (_event, ctx) => bridge.beginRun(ctx));
	pi.on("agent_end", (_event, ctx) => bridge.updateContext(ctx));
	pi.on("agent_settled", (event, ctx) => bridge.settleRun(ctx, event.aborted));
	pi.on("message_update", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.publishMessage(event.message, "streaming");
	});
	pi.on("message_end", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.publishMessage(event.message);
	});
	pi.on("tool_execution_start", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.publishToolStart(event.toolCallId, event.toolName, event.args);
	});
	pi.on("tool_execution_update", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.publishToolUpdate(event.toolCallId, event.toolName, event.args, event.partialResult);
	});
	pi.on("tool_execution_end", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.publishToolEnd(event.toolCallId, event.toolName, event.result, event.isError);
	});
	pi.on("input", (event, ctx) => {
		if (!bridge.updateContext(ctx)) return;
		bridge.observeInput(event);
	});

	pi.registerCommand("ciao-agent", {
		description: "Show or reconnect the local Ciao Agent Session bridge",
		handler: async (args, ctx) => {
			const action = args.trim();
			if (action === "reconnect") {
				bridge.updateContext(ctx);
				bridge.reconnect();
				ctx.ui.notify("Ciao Agent Session bridge is reconnecting.", "info");
				return;
			}
			if (action.length !== 0 && action !== "status") {
				ctx.ui.notify("Usage: /ciao-agent [status|reconnect]", "warning");
				return;
			}
			const status = bridge.status();
			ctx.ui.notify(
				status === "connected"
					? "Ciao Agent Session bridge is connected."
					: status === "connecting"
						? "Ciao Agent Session bridge is waiting for the local daemon."
						: "Ciao Agent Session bridge is inactive outside normal TUI mode.",
				"info",
			);
		},
	});

	return bridge;
}

export default function ciaoAgentSessionExtension(pi: ExtensionAPI): void {
	registerCiaoAgentExtension(pi);
}
