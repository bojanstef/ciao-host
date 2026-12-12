//! One-shot read of a Codex thread's persisted history (Spec 012 §6).
//!
//! A Codex conversation exists before Ciao is watching it, and `sessionStart` does not fire
//! until a session's *first prompt* — a `codex resume` that is read but not typed into fires no
//! hook at all. Hooks alone therefore show a resumed conversation as empty until the next
//! prompt. `thread/read` fills that in: it answers for a thread whose status is `notLoaded`, so
//! reading takes no ownership and does not disturb the TUI that holds it.
//!
//! Read once, when the session first registers. If it fails, the session keeps its live tail and
//! nothing is claimed — a short timeline is a degradation, a wrong one is a defect.

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use serde_json::{Value, json};

use crate::{
    agent_protocol::{
        MAX_RETAINED_TEXT_BYTES, MAX_TOOL_INPUT_PREVIEW_BYTES, MAX_TOOL_RESULT_PREVIEW_BYTES,
        TimelineBody, ToolTimelineBody,
    },
    agent_session::{AgentSessionSupervisor, NormalizedTimelineEntry},
    codex_adapter::codex_run_id,
    codex_app_server,
    hook_common::{bounded_preview, bounded_text, keyed_digest, no_truncation},
};

const CODEX_HISTORY_DOMAIN: &[u8] = b"ciao-codex-history-v1\0";
/// Ceiling on how much of a long conversation is carried into the timeline: the host's own
/// per-session bound, which the pager already serves from. It used to be one snapshot window
/// (64), so a long conversation opened on its last few exchanges with nothing to page back to
/// and nothing saying so. The newest items are kept, because those are what the person is
/// reading when they pick up their phone.
const MAX_HISTORY_ENTRIES: usize = 4096;

/// A thread's history, newest part within the bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ThreadHistory {
    pub(crate) entries: Vec<NormalizedTimelineEntry>,
    /// The response was a thread and every item fit: the conversation from its first turn
    /// (less the turn the live tail owns). Anything less is advertised as a boundary.
    pub(crate) complete: bool,
    /// The source the live tail delivers the left-out turn's prompt under, when a turn was left
    /// out. The read is only whole if the live tail holds that turn from its prompt.
    pub(crate) live_turn_prompt: Option<String>,
}

/// Sessions already read, so a conversation is not re-read on every hook event.
///
/// ponytail: one process-wide set, cleared wholesale when it grows past the ceiling. The cost
/// of a rare re-read is one extra subprocess; per-session eviction would be more code for a
/// cheaper mistake. Swap for an LRU only if re-reads show up in practice.
fn already_read() -> &'static Mutex<HashSet<String>> {
    static ALREADY_READ: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    ALREADY_READ.get_or_init(|| Mutex::new(HashSet::new()))
}

/// A `live_run_id` no turn ever has, for a history read with nothing in flight: after a daemon
/// restart the live tail owns no turn yet, so the whole thread is history.
pub(crate) const NO_LIVE_RUN: &str = "codex.turn.none";

pub(crate) struct HistorySource {
    pub(crate) process_id: u32,
    pub(crate) codex_home: Option<PathBuf>,
}

/// A legacy standalone TUI proves its vendor home through the rollout it actually holds,
/// without inspecting process environment values or relying on the daemon's configuration.
pub(crate) async fn home_for_live_rollout(process_id: u32, thread_id: &str) -> Option<PathBuf> {
    crate::process::open_files(process_id)
        .await
        .iter()
        .find_map(|path| rollout_home(path, thread_id))
}

fn rollout_home(path: &std::path::Path, thread_id: &str) -> Option<PathBuf> {
    if !path.is_absolute() || rollout_thread_id(path).as_deref() != Some(thread_id) {
        return None;
    }
    path.ancestors()
        .skip(1)
        .find(|parent| parent.file_name().is_some_and(|name| name == "sessions"))
        .and_then(std::path::Path::parent)
        .map(std::path::Path::to_owned)
}

/// How many running Codexes a restart inspects. Each costs two bounded process reads.
const MAX_CODEX_SIGHTINGS: usize = 64;

/// The Codexes running on this machine that hold a thread, from the rollout each keeps open —
/// `…/sessions/YYYY/MM/DD/rollout-<timestamp>-<thread id>.jsonl` (observed on 0.156.1) — in
/// whatever terminal. Codex keeps no per-process record of its own; a Codex never messaged has
/// no rollout, no thread, and nothing to restore. A sighting is a claim: the caller proves it
/// against the metadata before trusting it.
pub(crate) async fn live_rollout_sightings() -> Vec<crate::agent_route::AgentSighting> {
    let mut sightings = Vec::new();
    for pid in crate::process::named("codex")
        .await
        .into_iter()
        .take(MAX_CODEX_SIGHTINGS)
    {
        let open = crate::process::open_files(pid).await;
        let Some(thread_id) = open.iter().find_map(|path| rollout_thread_id(path)) else {
            continue;
        };
        let Some(cwd) = crate::process::cwd(pid)
            .await
            .and_then(|cwd| cwd.to_str().map(str::to_owned))
        else {
            continue;
        };
        sightings.push(crate::agent_route::AgentSighting {
            vendor_session_id: thread_id,
            process_id: pid,
            cwd,
        });
    }
    sightings
}

/// The thread ID a rollout file's name ends in: `rollout-<timestamp>-<uuid>.jsonl` under a
/// `sessions` directory. The timestamp has hyphens of its own, so the ID is the trailing 36
/// bytes, held to a UUID's shape rather than split on `-`.
fn rollout_thread_id(path: &std::path::Path) -> Option<String> {
    if !path.components().any(|part| part.as_os_str() == "sessions") {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_prefix("rollout-")?.strip_suffix(".jsonl")?;
    let id = stem.get(stem.len().checked_sub(36)?..)?;
    let uuid_shaped = id.len() == 36
        && id.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        });
    uuid_shaped.then(|| id.to_owned())
}

fn claim(session_id: &str, process_generation: u64) -> bool {
    let key = format!("{session_id}:{process_generation}");
    let Ok(mut seen) = already_read().lock() else {
        return false;
    };
    if seen.len() > 512 {
        seen.clear();
    }
    seen.insert(key)
}

/// Reads a Codex thread's history in the background and prepends it to the live session.
///
/// Spawned rather than awaited: the hook that triggered this is holding a connection open with a
/// budget measured against the vendor's own hook timeout, and history is worth a second of
/// nobody's waiting.
///
/// `live_run_id` names the turn the live tail already owns, and it is why this is triggered by
/// the session's first turn event that names a run rather than by its registration: without a
/// turn to exclude there is no way to tell the conversation-so-far from the message the person
/// just typed. That is any such event, not only a turn starting — a daemon that restarts
/// mid-turn first hears the `Stop` or the permission request, and waiting for the next prompt
/// left that session without its history until someone typed. (A thread resumed in a TUI and
/// only read registers with nothing at all: `sessionStart` fires on the first prompt.)
pub(crate) fn spawn_history_read(
    sessions: AgentSessionSupervisor,
    adoptions: std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    session_id: String,
    thread_id: String,
    live_run_id: String,
    source: HistorySource,
    process_generation: u64,
) -> bool {
    let Some(codex_home) = source.codex_home else {
        tracing::debug!(session = %session_id, "Codex history home is unproved; keeping the live tail");
        return false;
    };
    if !claim(&session_id, process_generation) {
        return false;
    }
    tokio::spawn(async move {
        let Some((binary, history)) =
            read_observed_history(source.process_id, &codex_home, &thread_id, &live_run_id).await
        else {
            return;
        };
        adoptions.record_binary_evidence(binary);
        let count = history.entries.len();
        let complete = complete_with_live_tail(&history, |source| {
            sessions.holds_source(&session_id, source)
        });
        // An empty but complete read still says something: the conversation began with the
        // turn the live tail is showing, which is what `full` coverage means.
        match sessions.backfill_bridge_history(
            &session_id,
            Some(process_generation),
            history.entries,
            complete,
            None,
        ) {
            Ok(()) => {
                tracing::info!(session = %session_id, count, complete, "Codex history reconciled")
            }
            Err(error) => tracing::debug!(error = %error, "prepending Codex history failed"),
        }
    });
    true
}

/// Shared read-only orchestration. A process-derived path is history input, never native
/// admission authority. The caller owns its registration/history commit fence and read claim.
pub(crate) async fn read_observed_history(
    process_id: u32,
    codex_home: &std::path::Path,
    thread_id: &str,
    live_run_id: &str,
) -> Option<(PathBuf, ThreadHistory)> {
    let binary = codex_binary_of(process_id).await?;
    match read_thread_in_home(&binary, thread_id, live_run_id, Some(codex_home)).await {
        Ok(history) => Some((binary, history)),
        Err(error) => {
            tracing::debug!(error = %error, "reading Codex thread history failed");
            None
        }
    }
}

/// Only an authenticated producer may trigger a schema check. The previously recorded
/// binary can belong to an older server, even when it is still present on disk.
pub(crate) fn spawn_binary_evidence_record(
    adoptions: std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    process_id: u32,
    version: String,
) {
    tokio::spawn(async move {
        if let Some(binary) = codex_binary_of(process_id).await
            && (crate::codex_integration::codex_version_supported(&version)
                || crate::codex_carry::admit_sighting(&version, &binary).await)
        {
            adoptions.record_binary_evidence(binary);
        }
    });
}

/// Resolve the producer for version checks and history reads. The launcher, a shared
/// server and a previous registration can all name different installations. The kernel
/// supplies the path even when argv[0] is relative or an alias.
pub(crate) async fn codex_binary_of(process_id: u32) -> Option<PathBuf> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let binary = crate::process::installed_executable(process_id)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let binary = PathBuf::from(crate::process::arguments(process_id).await?.first()?);
    (binary.is_absolute() && crate::codex_adapter::executable_is_codex(binary.to_str()?))
        .then_some(binary)
}

async fn read_thread_in_home(
    binary: &std::path::Path,
    thread_id: &str,
    live_run_id: &str,
    codex_home: Option<&std::path::Path>,
) -> anyhow::Result<ThreadHistory> {
    let result = codex_app_server::request_with_codex_home(
        binary,
        "thread/read",
        json!({"threadId": thread_id, "includeTurns": true}),
        codex_home,
    )
    .await?;
    Ok(map_thread_history(&result, live_run_id))
}

/// Whether a history read, together with the live tail, is the whole conversation. A session
/// that registered mid-turn — its first event a `Stop`, a permission request or a tool hook —
/// has the left-out turn only from that point, and its prompt not at all: the read is then not
/// the whole conversation, however complete it was on its own.
pub(crate) fn complete_with_live_tail(
    history: &ThreadHistory,
    holds_source: impl Fn(&str) -> bool,
) -> bool {
    history.complete && history.live_turn_prompt.as_deref().is_none_or(holds_source)
}

/// The entries of [`map_thread_history`], for the tests that assert on entries alone.
#[cfg(test)]
pub(crate) fn map_thread(result: &Value, live_run_id: &str) -> Vec<NormalizedTimelineEntry> {
    map_thread_history(result, live_run_id).entries
}

/// Maps a `thread/read` response onto canonical entries. Everything the vocabulary does not
/// cover becomes a visible `unsupported` card rather than a silent gap: a step the reader
/// cannot see is worse than one that says it is not understood.
pub(crate) fn map_thread_history(result: &Value, live_run_id: &str) -> ThreadHistory {
    let mut entries = Vec::new();
    let turns = result
        .get("thread")
        .and_then(|thread| thread.get("turns"))
        .and_then(Value::as_array);
    // A response that is not a thread says nothing about where the conversation starts.
    let mut complete = turns.is_some();
    let mut live_turn_prompt = None;
    let turns = turns.map(Vec::as_slice).unwrap_or_default();
    for turn in turns {
        let turn_id = turn.get("id").and_then(Value::as_str).unwrap_or_default();
        // The turn the live tail owns belongs to the live tail, not to history. Codex persists a
        // prompt the moment it is submitted, so the read picks it up and the message the person
        // just typed lands on screen twice, once from each channel.
        //
        // Excluded by identity, not by status: a turn that is running *right now* reports
        // `completed` or `interrupted` to a separate app-server and never `inProgress`, because
        // live turn state is per-process in exactly the way loaded-ness is. A status filter here
        // reads as a fix and never fires.
        if codex_run_id(turn_id) == live_run_id {
            live_turn_prompt = Some(crate::codex_hook::prompt_source_id(turn_id));
            continue;
        }
        let timestamp = turn
            .get("startedAt")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        for item in turn
            .get("items")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            if let Some(entry) = map_item(item, turn_id, entries.len(), timestamp) {
                entries.push(entry);
            }
        }
    }
    // The newest end of a long conversation is the part being read.
    if entries.len() > MAX_HISTORY_ENTRIES {
        entries.drain(..entries.len() - MAX_HISTORY_ENTRIES);
        complete = false;
    }
    ThreadHistory {
        entries,
        complete,
        live_turn_prompt,
    }
}

/// Grounded thread-item types this adapter deliberately renders as a categorical
/// `unsupported` card rather than projecting. Every name the pins file lists must be either
/// matched by an arm in `map_item` or named here; the conformance rehearsal
/// `future_shaped_input_codex_grounded_vocabulary_is_accounted` fails a re-grounding that adds
/// a type nobody decided about.
pub(crate) const CATEGORICAL_THREAD_ITEMS: &[&str] = &[
    "contextCompaction",
    "enteredReviewMode",
    "exitedReviewMode",
    "hookPrompt",
    "imageGeneration",
    "imageView",
    "plan",
    "reasoning",
    "sleep",
    "subAgentActivity",
];

fn map_item(
    item: &Value,
    turn_id: &str,
    index: usize,
    timestamp: u64,
) -> Option<NormalizedTimelineEntry> {
    let item_type = item.get("type").and_then(Value::as_str)?;
    // Item IDs restart at `item-1` in every turn, so the turn scopes them. Without that, two
    // turns' first items collide onto one entry and the second overwrites the first.
    let source_id = format!(
        "codex.history.{}",
        keyed_digest(
            CODEX_HISTORY_DOMAIN,
            item_type,
            &format!(
                "{turn_id}\0{}\0{index}",
                item.get("id").and_then(Value::as_str).unwrap_or_default()
            ),
        )
    );
    if !crate::codex_adapter::known_thread_item(item_type) {
        crate::drift::note("codex", "history_item", "unknown_item", item_type, None);
    }
    let projection = (item_type == "functionCallOutput")
        .then(|| function_output(item, true))
        .flatten();
    let (kind, body, truncation) = match item_type {
        "functionCallOutput" if projection.is_some() => {
            let (tool, truncation) = projection.unwrap();
            ("tool", TimelineBody::Tool { tool }, truncation)
        }
        "userMessage" => {
            let (text, truncation) = bounded_text(&content_text(item), MAX_RETAINED_TEXT_BYTES);
            ("user_message", TimelineBody::Text { text }, truncation)
        }
        "agentMessage" => {
            let text = item.get("text").and_then(Value::as_str).unwrap_or_default();
            let (text, truncation) = bounded_text(text, MAX_RETAINED_TEXT_BYTES);
            ("assistant_message", TimelineBody::Text { text }, truncation)
        }
        "commandExecution"
        | "fileChange"
        | "mcpToolCall"
        | "dynamicToolCall"
        | "collabAgentToolCall"
        | "webSearch" => {
            let (input_preview, clipped) =
                bounded_preview(Some(item), MAX_TOOL_INPUT_PREVIEW_BYTES);
            (
                "tool",
                TimelineBody::Tool {
                    tool: ToolTimelineBody {
                        name: item_type.into(),
                        status: "completed".into(),
                        input_preview,
                        result_preview: None,
                    },
                },
                crate::hook_common::preview_truncation(clipped, &[Some(item)]),
            )
        }
        // Reasoning, plans, review-mode markers, compaction, and anything Codex adds after this
        // pin. Named categorically so the reader can see that something happened here. A type
        // the pin never listed is additionally tallied as drift (Spec 017 §4.2) — the card says
        // something happened, the ledger says the vendor moved. A type the pin does list that
        // is neither projected above nor deliberately categorical is a decision nobody made;
        // the build-time rehearsal refuses that, and the runtime tally is the second fence.
        _ => {
            if item_type != "functionCallOutput"
                && !CATEGORICAL_THREAD_ITEMS.contains(&item_type)
                && crate::codex_adapter::known_thread_item(item_type)
            {
                crate::drift::note("codex", "history_item", "unmapped_item", item_type, None);
            }
            (
                "unsupported",
                TimelineBody::Unsupported {
                    reason_code: "codex_history_item".into(),
                },
                no_truncation(),
            )
        }
    };
    let entry = NormalizedTimelineEntry {
        source_id,
        source_revision: 1,
        timestamp,
        state: "complete".into(),
        kind: kind.into(),
        body,
        truncation,
    };
    entry.validate().ok().map(|()| entry)
}

/// Text-only format projection, not admission of the post-pin item. Callers own novelty,
/// identity and lifecycle. Never retain opaque subtrees or use vendor labels as tokens.
pub(crate) fn function_output(
    item: &Value,
    complete: bool,
) -> Option<(ToolTimelineBody, crate::agent_protocol::Truncation)> {
    use crate::hook_common::{GENEROUS_PREVIEW_STRING_BYTES, MAX_PREVIEW_STRING_BYTES};
    let note = |kind: &str, name: &str| {
        crate::drift::note("codex", "function_call_output", kind, name, None);
    };
    let mut clipped = false;
    // What a cut preview names as its original size: the encoded document it stands for — the
    // output string, or every text block the preview selects from.
    let (preview, bounded, original_bytes) = match item.get("output") {
        Some(value @ Value::String(_)) => {
            let (preview, bounded) = bounded_preview(Some(value), MAX_TOOL_RESULT_PREVIEW_BYTES);
            (
                preview,
                bounded,
                crate::agent_protocol::encoded_frame_len(value),
            )
        }
        Some(Value::Array(blocks)) => {
            let mut texts: Vec<&str> = Vec::new();
            let mut selected = Vec::new();
            let mut found = false;
            let mut omitted = false;
            let mut fallback_bytes = 2;
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("input_text") => {
                        let Some(text) = block.get("text").and_then(Value::as_str) else {
                            note("malformed_field", "text");
                            continue;
                        };
                        found = true;
                        texts.push(text);
                        if omitted {
                            continue;
                        }
                        // Bound allocation before constructing the selected JSON. If even the
                        // fallback cannot fit, omit the preview, but classify ALL later blocks.
                        let (fallback, _) = bounded_text(text, MAX_PREVIEW_STRING_BYTES);
                        fallback_bytes += serde_json::to_string(&fallback).unwrap().len()
                            + usize::from(!selected.is_empty());
                        if fallback_bytes > MAX_TOOL_RESULT_PREVIEW_BYTES {
                            omitted = true;
                            selected.clear();
                            continue;
                        }
                        let (text, truncation) = bounded_text(text, GENEROUS_PREVIEW_STRING_BYTES);
                        clipped |= truncation.truncated;
                        selected.push(Value::String(text));
                    }
                    Some("input_image" | "input_audio" | "encrypted_content") => {}
                    Some(other) => note("unknown_content", other),
                    None => note(
                        "malformed_field",
                        if block.is_object() {
                            "type"
                        } else {
                            "output_block"
                        },
                    ),
                }
            }
            if !found {
                return None;
            }
            let original_bytes = crate::agent_protocol::encoded_frame_len(&texts);
            let (preview, bounded) = if omitted {
                (None, true)
            } else {
                bounded_preview(Some(&Value::Array(selected)), MAX_TOOL_RESULT_PREVIEW_BYTES)
            };
            (preview, bounded, original_bytes)
        }
        _ => {
            note("malformed_field", "output");
            return None;
        }
    };
    let mut truncation = no_truncation();
    if complete && (clipped || bounded) {
        truncation.truncated = true;
        truncation.reason_code = Some("preview_bounded".into());
        truncation.original_bytes = Some(original_bytes as u64);
    }
    Some((
        ToolTimelineBody {
            name: "functionCallOutput".into(),
            status: if complete { "completed" } else { "running" }.into(),
            input_preview: None,
            result_preview: if complete { preview } else { None },
        },
        truncation,
    ))
}

/// A `userMessage` carries `content: [{type: "text", text: "…"}]`.
pub(crate) fn content_text(item: &Value) -> String {
    item.get("content")
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

#[cfg(test)]
pub(crate) mod tests {
    /// The thread ID is the rollout name's trailing UUID, taken whole: the timestamp in front
    /// has hyphens of its own, so splitting on `-` would cut it apart. Anything not a rollout
    /// under a `sessions` directory, or not UUID-shaped at the end, names no thread.
    #[test]
    fn an_open_rollout_names_its_thread() {
        let id = "0199a8f2-7c3e-7d41-9b2a-5e6f7a8b9c0d";
        let path = |name: &str| {
            std::path::PathBuf::from(format!("/Users/u/.codex/sessions/2026/09/24/{name}"))
        };
        assert_eq!(
            super::rollout_thread_id(&path(&format!("rollout-2026-09-24T13-17-47-{id}.jsonl"))),
            Some(id.to_owned())
        );
        assert_eq!(
            super::rollout_thread_id(std::path::Path::new(&format!(
                "/Users/u/.codex/archived/rollout-2026-09-24T13-17-47-{id}.jsonl"
            ))),
            None,
            "not under sessions"
        );
        assert_eq!(
            super::rollout_thread_id(&path(&format!("history-{id}.jsonl"))),
            None
        );
        assert_eq!(
            super::rollout_thread_id(&path(
                "rollout-2026-09-24T13-17-47-not-a-uuid-at-all-here-xx.jsonl"
            )),
            None
        );
        assert_eq!(
            super::rollout_thread_id(&path(&format!("rollout-{id}.json"))),
            None
        );
    }

    #[test]
    fn vendor_home_comes_only_from_the_exact_live_thread_rollout() {
        let thread = "0199a8f2-7c3e-7d41-9b2a-5e6f7a8b9c0d";
        let path = std::path::PathBuf::from(format!(
            "/owned/custom home/sessions/2026/10/30/rollout-2026-10-30T01-02-03-{thread}.jsonl"
        ));
        assert_eq!(
            super::rollout_home(&path, thread),
            Some("/owned/custom home".into())
        );
        assert_eq!(
            super::rollout_home(&path, "11111111-1111-4111-8111-111111111111"),
            None
        );
        assert_eq!(
            super::rollout_home(path.strip_prefix("/").unwrap(), thread),
            None
        );
        assert_eq!(
            super::rollout_home(
                std::path::Path::new("/owned/custom home/config.toml"),
                thread
            ),
            None
        );
    }

    #[tokio::test]
    async fn missing_live_home_proof_never_schedules_an_ambient_store_read() {
        let root = tempfile::tempdir().unwrap();
        let sessions = crate::agent_session::AgentSessionSupervisor::load(
            &root.path().join("metadata.json"),
            crate::workspace::WorkspaceConfig::for_home(root.path()),
        )
        .unwrap();
        let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());
        let session = "unproved-home-must-not-read-another-store";
        assert!(!super::spawn_history_read(
            sessions,
            adoptions.clone(),
            session.into(),
            "11111111-1111-4111-8111-111111111111".into(),
            super::NO_LIVE_RUN.into(),
            super::HistorySource {
                process_id: std::process::id(),
                codex_home: None
            },
            1,
        ));
        tokio::task::yield_now().await;
        assert!(adoptions.recorded_binary().is_none());
        assert!(
            super::claim(session, 1),
            "missing proof must not consume the history attempt"
        );
    }

    #[test]
    fn function_output_projection_privacy_shapes_and_bounds() {
        for output in [
            json!(null),
            json!(42),
            json!({}),
            json!([]),
            json!([{"type":"input_text"}]),
            json!([{"type":"input_text","text":3}]),
            json!([{"type":"input_image","text":"CANARY"}]),
            json!([{"type":"input_audio"}]),
            json!([{"type":"encrypted_content"}]),
            json!([null, {}, {"type":42}, {"type":"ScopeFutureOutputBlock","text":"CANARY"}]),
        ] {
            let item = json!({"type":"functionCallOutput","id":"shape","output":output});
            assert!(function_output(&item, true).is_none());
            assert_eq!(map_item(&item, "turn", 0, 1).unwrap().kind, "unsupported");
        }
        assert!(function_output(&json!({}), true).is_none());
        for output in [json!(""), json!([{"type":"input_text","text":""}])] {
            assert!(function_output(&json!({"output":output}), true).is_some());
        }
        let mixed = json!({"output":[{"type":"input_text","text":"alpha"},
            {"type":"input_image","text":"CANARY","image_url":"CANARY"},
            {"type":"input_audio","audio_url":"CANARY"},
            {"type":"encrypted_content","encrypted_content":"CANARY"},
            {"type":"ScopeFutureOutputBlock","text":"CANARY","payload":"CANARY"},
            null, {}, {"type":42}, {"type":"input_text","text":"omega"}],
            "name":"CANARY", "extra":{"text":"CANARY"}});
        let (tool, truncation) = function_output(&mixed, true).unwrap();
        assert!(!truncation.truncated);
        assert_eq!(
            serde_json::from_str::<Value>(&tool.result_preview.unwrap()).unwrap(),
            json!(["alpha", "omega"])
        );
        let blocks: Vec<Value> = (0..96)
            .map(|i| {
                json!({"type":"input_text",
            "text":format!("{}{i:03}", "a".repeat(240))})
            })
            .collect();
        let (tool, truncation) = function_output(&json!({"output":blocks}), true).unwrap();
        let preview = tool.result_preview.unwrap();
        assert!(preview.len() > MAX_TOOL_INPUT_PREVIEW_BYTES);
        assert!(preview.len() <= MAX_TOOL_RESULT_PREVIEW_BYTES);
        assert!(!truncation.truncated);
        assert!(
            serde_json::from_str::<Value>(&preview).unwrap()[95]
                .as_str()
                .unwrap()
                .ends_with("095")
        );
        // Over the result budget as a whole, so the string cap engages: once on a character
        // boundary (the cap lands inside the é) and once through escape-heavy text.
        for text in [
            format!(
                "{}é{}",
                "a".repeat(2047),
                "b".repeat(MAX_TOOL_RESULT_PREVIEW_BYTES)
            ),
            "\"\\\n".repeat(12_000),
        ] {
            let (tool, truncation) = function_output(&json!({"output":text}), true).unwrap();
            assert!(truncation.truncated);
            // A cut names how large the output was, as every other tool preview does: the
            // encoded document the preview stands for.
            assert_eq!(
                truncation.original_bytes,
                Some(serde_json::to_string(&text).unwrap().len() as u64)
            );
            let preview = tool.result_preview.unwrap();
            assert!(preview.len() <= MAX_TOOL_RESULT_PREVIEW_BYTES);
            serde_json::from_str::<Value>(&preview).unwrap();
        }
        let mut blocks = vec![json!({"type":"input_text","text":"a".repeat(240)}); 1000];
        blocks.push(json!({"type":"ScopeFutureAfterBudget","text":"CANARY"}));
        let (tool, truncation) = function_output(&json!({"output":blocks}), true).unwrap();
        assert!(tool.result_preview.is_none());
        assert_eq!(truncation.reason_code.as_deref(), Some("preview_bounded"));
        // For blocks, the document is the text the preview selects from — the thousand text
        // blocks — not the vendor's envelope around them.
        let texts = vec!["a".repeat(240); 1000];
        assert_eq!(
            truncation.original_bytes,
            Some(serde_json::to_string(&texts).unwrap().len() as u64)
        );
        let ledger = crate::drift::snapshot();
        assert!(
            ledger.vendors["codex"]
                .signatures
                .iter()
                .any(|s| s.name == "ScopeFutureAfterBudget")
        );
        assert!(!serde_json::to_string(&ledger).unwrap().contains("CANARY"));
    }

    #[test]
    fn function_output_history_text() {
        let item =
            json!({"type":"functionCallOutput","id":"scope-result","output":"line one\nline two"});
        let entry = map_item(&item, "turn", 0, 1).unwrap();
        entry.validate().unwrap();
        assert_eq!(entry.kind, "tool");
        let TimelineBody::Tool { tool } = entry.body else {
            panic!("tool")
        };
        assert_eq!(tool.name, "functionCallOutput");
        assert!(tool.input_preview.is_none());
        assert_eq!(
            serde_json::from_str::<Value>(&tool.result_preview.unwrap()).unwrap(),
            item["output"]
        );
    }

    use super::*;

    /// Every grounded thread-item type is projected or deliberately categorical. Called by the
    /// conformance rehearsal; the fence that makes re-grounding the extract safe.
    pub(crate) fn rehearse_grounded_thread_items() {
        let extract = crate::codex_carry::embedded_extract().expect("embedded pins parse");
        assert!(
            extract.thread_item_types.len() >= 18,
            "the grounding names the item surface"
        );
        for name in &extract.thread_item_types {
            // Enough fields for every projecting arm to have something to project.
            let response = json!({"thread":{"turns":[{"id":"scope","items":[
                {"id":"item-1","type":name,"text":"t","output":"o","command":"c",
                 "content":[{"type":"input_text","text":"t"}]}
            ]}]}});
            let entries = map_thread(&response, "");
            assert_eq!(
                entries.len(),
                1,
                "grounded item {name} must yield exactly one entry"
            );
            let kind = entries[0].kind.as_str();
            assert!(
                kind != "unsupported" || CATEGORICAL_THREAD_ITEMS.contains(&name.as_str()),
                "grounded thread item {name} is neither projected nor deliberately categorical"
            );
            assert!(crate::codex_adapter::known_thread_item(name));
        }
        for categorical in CATEGORICAL_THREAD_ITEMS {
            assert!(
                crate::codex_adapter::known_thread_item(categorical),
                "a categorical item must still be grounded vocabulary, not a stale entry: {categorical}"
            );
        }
    }

    /// A verbatim `thread/read` response from Codex 0.146.0, captured 2026-08-01.
    fn grounded_response() -> Value {
        json!({
            "thread": {
                "id": "019fbfb4-c091-7541-832e-8a1b9b16d414",
                "status": {"type": "notLoaded"},
                "cliVersion": "0.146.0",
                "turns": [{
                    "id": "019fbfb4-c1db-7242-9196-c260f02c9c9b",
                    "items": [
                        {
                            "type": "userMessage",
                            "id": "item-1",
                            "clientId": null,
                            "content": [{"type": "text", "text": "reply with exactly: ok", "text_elements": []}]
                        },
                        {"type": "agentMessage", "id": "item-2", "text": "ok", "phase": "final_answer", "memoryCitation": null}
                    ],
                    "itemsView": "full",
                    "status": "completed",
                    "startedAt": 1785627722,
                    "completedAt": 1785627727
                }]
            }
        })
    }

    #[test]
    fn a_read_thread_becomes_the_conversation_in_order() {
        let entries = map_thread(&grounded_response(), "codex.turn.none");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, "user_message");
        assert_eq!(
            entries[0].body,
            TimelineBody::Text {
                text: "reply with exactly: ok".into()
            }
        );
        assert_eq!(entries[1].kind, "assistant_message");
        assert_eq!(entries[1].body, TimelineBody::Text { text: "ok".into() });
        assert_eq!(entries[0].timestamp, 1785627722);
        for entry in &entries {
            entry.validate().unwrap();
            assert!(entry.source_id.starts_with("codex.history."));
            // A read must not carry the vendor's own identifiers to the phone.
            assert!(!entry.source_id.contains("019fbfb4"));
        }
    }

    /// Codex persists a prompt the moment it is submitted, so the read picks up the turn the
    /// live tail is already delivering and the message lands on screen twice.
    ///
    /// The first attempt filtered on `status == "inProgress"` and shipped, because it passed a
    /// test written from a captured payload. It never fired: a turn running *right now* reports
    /// `completed` or `interrupted` to a separate app-server, since live turn state is
    /// per-process exactly like loaded-ness. Identity is the only thing that survives that.
    #[test]
    fn the_turn_the_live_tail_owns_is_excluded_by_identity_not_status() {
        let live = codex_run_id("019fbfb4-c1db-7242-9196-c260f02c9c9b");
        assert!(map_thread(&grounded_response(), &live).is_empty());

        // Whatever a live turn claims its status is, identity still excludes it — and every
        // other turn is history regardless of how it ended.
        for status in ["completed", "interrupted", "failed", "inProgress"] {
            let mut response = grounded_response();
            response["thread"]["turns"][0]["status"] = json!(status);
            assert!(map_thread(&response, &live).is_empty(), "{status} is live");
            assert_eq!(
                map_thread(&response, "codex.turn.someotherturn").len(),
                2,
                "{status} is history when it is not the live turn"
            );
        }
    }

    #[test]
    fn item_ids_that_repeat_across_turns_do_not_collide() {
        // Codex numbers items from `item-1` in every turn. Two turns' first items must not
        // land on one entry, or the second silently overwrites the first.
        let mut response = grounded_response();
        let turn = response["thread"]["turns"][0].clone();
        let mut second = turn.clone();
        second["id"] = json!("019fbfb4-second-turn");
        response["thread"]["turns"] = json!([turn, second]);
        let entries = map_thread(&response, "codex.turn.none");
        assert_eq!(entries.len(), 4);
        let unique: std::collections::HashSet<_> =
            entries.iter().map(|entry| &entry.source_id).collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn an_item_kind_added_after_this_pin_is_visible_rather_than_dropped() {
        let mut response = grounded_response();
        response["thread"]["turns"][0]["items"] = json!([
            {"type": "reasoning", "id": "item-1"},
            {"type": "somethingCodexAddsLater", "id": "item-2"},
            {"type": "commandExecution", "id": "item-3", "command": "echo hello"}
        ]);
        let entries = map_thread(&response, "codex.turn.none");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].kind, "unsupported");
        assert_eq!(entries[1].kind, "unsupported");
        assert_eq!(entries[2].kind, "tool");
        let TimelineBody::Tool { tool } = &entries[2].body else {
            panic!("expected a tool body");
        };
        assert!(tool.input_preview.as_ref().unwrap().contains("echo hello"));
    }

    /// A thread longer than one snapshot window used to be cut to that window (64 items) before
    /// it ever reached the host, whose pager then had nothing older to serve and nothing said
    /// the rest existed. Everything within the host's own bound is carried now.
    #[test]
    fn a_conversation_past_one_window_is_carried_whole_within_the_host_bound() {
        let mut response = grounded_response();
        let items: Vec<Value> = (0..200)
            .map(|index| json!({"type": "agentMessage", "id": format!("item-{index}"), "text": format!("message {index}")}))
            .collect();
        response["thread"]["turns"][0]["items"] = json!(items);
        let history = map_thread_history(&response, "codex.turn.none");
        assert_eq!(history.entries.len(), 200);
        assert!(history.complete);
        assert!(map_thread_history(&grounded_response(), "codex.turn.none").complete);
        // A response that is not a thread says nothing about where the conversation starts.
        assert!(!map_thread_history(&json!({"thread": {}}), "codex.turn.none").complete);
    }

    /// Review #7. The read leaves out the turn the live tail owns, so it is only the whole
    /// conversation if the live tail really does hold that turn from its prompt. A session that
    /// registered mid-turn — its first event a `Stop`, a permission request or a tool hook — has
    /// neither, and claimed `full` over the hole.
    #[test]
    fn a_read_that_leaves_out_a_turn_the_live_tail_never_saw_is_not_whole() {
        let turn = "019fbfb4-c1db-7242-9196-c260f02c9c9b";
        let mut response = grounded_response();
        let mut earlier = response["thread"]["turns"][0].clone();
        earlier["id"] = json!("019fbfb4-earlier-turn");
        response["thread"]["turns"] = json!([earlier, response["thread"]["turns"][0].clone()]);
        let history = map_thread_history(&response, &codex_run_id(turn));
        assert_eq!(
            history.entries.len(),
            2,
            "precondition: the live turn was left out"
        );
        assert!(
            history.complete,
            "precondition: every item that was read fits"
        );
        let prompt = crate::codex_hook::prompt_source_id(turn);
        assert!(
            !complete_with_live_tail(&history, |_| false),
            "the live tail never saw the excluded turn's prompt"
        );
        assert!(complete_with_live_tail(&history, |source| source == prompt));
        // No turn left out: nothing for the live tail to owe.
        let history = map_thread_history(&response, "codex.turn.none");
        assert!(complete_with_live_tail(&history, |_| false));
    }

    #[test]
    fn a_long_conversation_keeps_its_newest_end() {
        let mut response = grounded_response();
        let items: Vec<Value> = (0..MAX_HISTORY_ENTRIES * 2)
            .map(|index| json!({"type": "agentMessage", "id": format!("item-{index}"), "text": format!("message {index}")}))
            .collect();
        response["thread"]["turns"][0]["items"] = json!(items);
        let history = map_thread_history(&response, "codex.turn.none");
        assert!(
            !history.complete,
            "a cut conversation never claims its start"
        );
        let entries = history.entries;
        assert_eq!(entries.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(
            entries.last().unwrap().body,
            TimelineBody::Text {
                text: format!("message {}", MAX_HISTORY_ENTRIES * 2 - 1)
            }
        );
    }

    #[test]
    fn a_response_that_is_not_a_thread_yields_nothing_rather_than_guessing() {
        for hostile in [
            json!({}),
            json!({"thread": {}}),
            json!({"thread": {"turns": "no"}}),
        ] {
            assert!(map_thread(&hostile, "codex.turn.none").is_empty());
        }
    }

    #[test]
    fn a_session_is_only_claimed_once_per_process_generation() {
        assert!(claim("fixture-codex-session", 1));
        assert!(!claim("fixture-codex-session", 1));
        // A restarted TUI is a new generation and a new conversation to fill in.
        assert!(claim("fixture-codex-session", 2));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_hook_producer_image_is_independent_of_the_launcher_and_argv_zero() {
        use std::os::unix::process::CommandExt;

        let home = tempfile::tempdir().unwrap();
        let binary = home.path().join("codex");
        std::fs::copy("/bin/sleep", &binary).unwrap();
        let mut child = std::process::Command::new(&binary)
            .arg0("/different/installation/codex")
            .arg("30")
            .spawn()
            .unwrap();
        let resolved = codex_binary_of(child.id()).await;
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(resolved, Some(binary.canonicalize().unwrap()));
        assert_eq!(codex_binary_of(child.id()).await, None);
        assert_eq!(codex_binary_of(std::process::id()).await, None);
    }

    /// A shell starts `codex` with a relative argv[0]; the grounded lookup refused exactly that
    /// shape (2026-09-08, 12 of 12 reads), which cost the session its history and the machine
    /// its discovery evidence. The kernel's image is what enrichment runs, and only its durable
    /// pathname — never the process-bound procfs reference — may be spawned later or recorded.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_tui_started_by_bare_name_resolves_to_its_image_and_never_to_a_procfs_reference() {
        let home = tempfile::tempdir().unwrap();
        let binary = home.path().join("codex");
        let mut fixture = crate::process::spawn_executable_fixture(&binary);
        let child = &mut fixture.0;
        let installed = binary.canonicalize().unwrap();
        crate::process::settled_executable(child.id());
        assert!(
            child.try_wait().unwrap().is_none(),
            "fixture must stay alive"
        );
        let resolved = codex_binary_of(child.id())
            .await
            .expect("a relative argv[0] still names its running image");
        assert_eq!(resolved, installed);
        assert!(
            !resolved.starts_with("/proc"),
            "evidence must outlive the process"
        );
        // An unrelated process keeps its own name; only an image named codex is Codex.
        let mut unrelated =
            crate::process::spawn_executable_fixture(&home.path().join("unrelated"));
        let other = &mut unrelated.0;
        crate::process::settled_executable(other.id());
        assert!(
            other.try_wait().unwrap().is_none(),
            "fixture must stay alive"
        );
        assert_eq!(codex_binary_of(other.id()).await, None);
        other.kill().unwrap();
        other.wait().unwrap();
        // An updater that replaced the install leaves the process on its old image: no
        // pathname holds that image any more, so nothing is spawnable later or recordable.
        let replacement = home.path().join("replacement");
        std::fs::copy("/bin/true", &replacement).unwrap();
        std::fs::rename(&replacement, &binary).unwrap();
        assert_eq!(codex_binary_of(child.id()).await, None);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(codex_binary_of(child.id()).await, None);
    }

    /// Zero model turns, read-only: `CIAO_CODEX_HISTORY_PROBE_PID` names a live, already
    /// authorized staging TUI and `CIAO_CODEX_HISTORY_PROBE_THREAD` its thread. Resolves and
    /// reads exactly the way enrichment does; prints counts and categories only.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "opt-in, read-only: CIAO_CODEX_HISTORY_PROBE_PID and _THREAD name a live TUI"]
    async fn grounded_history_read_resolves_a_live_tui_by_its_running_image() {
        let pid: u32 = std::env::var("CIAO_CODEX_HISTORY_PROBE_PID")
            .expect("an existing TUI pid")
            .parse()
            .expect("a numeric pid");
        let thread = std::env::var("CIAO_CODEX_HISTORY_PROBE_THREAD").expect("its thread id");
        let began = std::time::Instant::now();
        let binary = codex_binary_of(pid)
            .await
            .expect("the running image resolves");
        println!(
            "history_probe resolved_us={} absolute={} basename_codex={} procfs={}",
            began.elapsed().as_micros(),
            binary.is_absolute(),
            binary.file_name().is_some_and(|name| name == "codex"),
            binary.starts_with("/proc")
        );
        let entries = read_thread_in_home(&binary, &thread, "", None)
            .await
            .expect("thread/read answers")
            .entries;
        let mut kinds = std::collections::BTreeMap::new();
        for entry in &entries {
            *kinds.entry(entry.kind.as_str()).or_insert(0usize) += 1;
        }
        println!(
            "history_probe entries={} kinds={kinds:?} elapsed_ms={}",
            entries.len(),
            began.elapsed().as_millis()
        );
        assert!(
            !entries.is_empty(),
            "a conversation with completed turns reads as entries"
        );
    }
}
