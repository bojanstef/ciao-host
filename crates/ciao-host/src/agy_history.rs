//! Read-only Antigravity CLI (`agy`) transcript reader and live presence discovery.
//!
//! Reads `<home>/.gemini/antigravity-cli/brain/<conversationId>/.system_generated/logs/transcript.jsonl`
//! strictly in memory (never persisted, ADR 003 §7) to backfill full conversation history on
//! registration/readoption and reconcile completed turns on `Stop` (bringing assistant prose and
//! tool outputs into the canonical timeline).
//!
//! Live running `agy` processes hold `<home>/.gemini/antigravity-cli/presence/<uuid>.lock` open,
//! which lets a restarted daemon rediscover every idle `agy` TUI automatically.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::UNIX_EPOCH,
};

use serde_json::Value;

use crate::{
    agent_protocol::{
        MAX_RETAINED_TEXT_BYTES, MAX_TOOL_INPUT_PREVIEW_BYTES, MAX_TOOL_RESULT_PREVIEW_BYTES,
        TimelineBody, ToolTimelineBody, Truncation, encoded_frame_len, valid_opaque_id,
        valid_token,
    },
    agent_route::AgentSighting,
    agent_session::{AgentSessionSupervisor, NormalizedTimelineEntry, TurnMark, TurnScope},
    agy_hook::{assistant_source_id, prompt_source_id, tool_source_id},
    hook_common::{bounded_preview, bounded_text, no_truncation, preview_truncation},
    storage::CiaoPaths,
};

pub(crate) const BACKFILL_READ_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const TURN_READ_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_HISTORY_ENTRIES: usize = 4096;
const MAX_HISTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_AGY_SIGHTINGS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgyTranscriptHistory {
    pub(crate) entries: Vec<NormalizedTimelineEntry>,
    pub(crate) complete: bool,
    last_prompt_source: Option<String>,
}

impl AgyTranscriptHistory {
    pub(crate) fn into_latest_turn(self) -> (Vec<NormalizedTimelineEntry>, bool) {
        let start = self.last_prompt_source.as_ref().and_then(|source| {
            self.entries
                .iter()
                .position(|entry| &entry.source_id == source)
        });
        match start {
            Some(start) => (self.entries.into_iter().skip(start).collect(), true),
            None => (self.entries, false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenFileKind {
    PresenceLock,
    ConversationDb,
}

/// Discovers running `agy` CLI processes holding an active conversation presence lock
/// (`…/.gemini/antigravity-cli/presence/<uuid>.lock`) or conversation database
/// (`…/.gemini/antigravity-cli/conversations/<uuid>.db`), preferring `presence/*.lock` because
/// subagents also open `conversations/*.db` on the same parent `agy` process.
pub(crate) async fn live_presence_sightings() -> Vec<AgentSighting> {
    let app_data_dir = CiaoPaths::discover()
        .ok()
        .map(|paths| crate::agy_integration::agy_app_data_dir(&paths));
    let mut sightings = Vec::new();
    for pid in crate::process::named("agy")
        .await
        .into_iter()
        .take(MAX_AGY_SIGHTINGS)
    {
        let open = crate::process::open_files(pid).await;
        let Some(conversation_id) =
            preferred_conversation_id_from_open_files(&open, app_data_dir.as_deref())
        else {
            continue;
        };
        let Some(cwd) = crate::process::cwd(pid)
            .await
            .and_then(|cwd| cwd.to_str().map(str::to_owned))
        else {
            continue;
        };
        sightings.push(AgentSighting {
            vendor_session_id: conversation_id,
            process_id: pid,
            cwd,
        });
    }
    sightings
}

fn path_matches_app_data_dir(
    app_root: &Path,
    app_data_dir: Option<&Path>,
    canonical_dir: Option<&Path>,
) -> bool {
    let Some(expected) = app_data_dir else {
        return true;
    };
    app_root == expected || canonical_dir.is_some_and(|canonical| app_root == canonical)
}

fn open_file_conversation(
    path: &Path,
    app_data_dir: Option<&Path>,
    canonical_dir: Option<&Path>,
) -> Option<(OpenFileKind, String)> {
    let parent = path.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    let app_root = parent.parent()?;
    // Every Antigravity CLI state file lives under `<home>/.gemini/antigravity-cli/{presence,conversations}/`.
    if app_root.file_name()?.to_str()? != "antigravity-cli"
        || app_root.parent()?.file_name()?.to_str()? != ".gemini"
    {
        return None;
    }
    if !path_matches_app_data_dir(app_root, app_data_dir, canonical_dir) {
        return None;
    }
    let file_name = path.file_name()?.to_str()?;
    let (kind, candidate) = match parent_name {
        "presence" => (OpenFileKind::PresenceLock, file_name.strip_suffix(".lock")?),
        "conversations" => (OpenFileKind::ConversationDb, file_name.strip_suffix(".db")?),
        _ => return None,
    };
    is_uuid_shaped(candidate).then(|| (kind, candidate.to_owned()))
}

#[cfg(test)]
fn conversation_id_from_open_file(path: &Path) -> Option<String> {
    open_file_conversation(path, None, None).map(|(_, id)| id)
}

/// Picks the active root conversation held open by an `agy` process: any `presence/<uuid>.lock`
/// wins over `conversations/<uuid>.db` (subagents open `.db` files on the parent PID but never
/// hold a `presence/*.lock`).
pub(crate) fn preferred_conversation_id_from_open_files(
    paths: &[PathBuf],
    app_data_dir: Option<&Path>,
) -> Option<String> {
    let canonical_dir = app_data_dir.and_then(|dir| fs::canonicalize(dir).ok());
    let mut fallback_db: Option<String> = None;
    for path in paths {
        let Some((kind, id)) = open_file_conversation(path, app_data_dir, canonical_dir.as_deref())
        else {
            continue;
        };
        match kind {
            OpenFileKind::PresenceLock => return Some(id),
            OpenFileKind::ConversationDb => {
                fallback_db.get_or_insert(id);
            }
        }
    }
    fallback_db
}

/// Resolves whether an `agy` process holds a DIFFERENT root conversation open when
/// `current_conversation_id` has no `presence/<id>.lock` on disk.
///
/// - If `current_conversation_id` itself is open as `presence/<id>.lock`, returns `None` (root).
/// - Else if another `presence/<root>.lock` is open, returns `Some(root)` (definite subagent).
/// - Else (no `presence/*.lock` open at all), if `current_conversation_id` is absent from open
///   `conversations/*.db` files and there is a single distinct competing `conversations/<root>.db`,
///   returns `Some(root)`. Otherwise returns `None` so a brand-new root session is never misdropped.
pub(crate) fn competing_root_conversation_from_open_files(
    paths: &[PathBuf],
    app_data_dir: Option<&Path>,
    current_conversation_id: &str,
) -> Option<String> {
    let canonical_dir = app_data_dir.and_then(|dir| fs::canonicalize(dir).ok());
    let mut presence_locks: Vec<String> = Vec::new();
    let mut db_ids: Vec<String> = Vec::new();
    for path in paths {
        let Some((kind, id)) = open_file_conversation(path, app_data_dir, canonical_dir.as_deref())
        else {
            continue;
        };
        match kind {
            OpenFileKind::PresenceLock => {
                if id == current_conversation_id {
                    return None;
                }
                if !presence_locks.contains(&id) {
                    presence_locks.push(id);
                }
            }
            OpenFileKind::ConversationDb => {
                if !db_ids.contains(&id) {
                    db_ids.push(id);
                }
            }
        }
    }
    if let Some(root) = presence_locks.into_iter().next() {
        return Some(root);
    }
    if db_ids.len() == 1 && db_ids[0] != current_conversation_id {
        return db_ids.into_iter().next();
    }
    None
}

pub(crate) fn presence_lock_path(app_data_dir: &Path, conversation_id: &str) -> Option<PathBuf> {
    if !safe_conversation_id(conversation_id) {
        return None;
    }
    Some(
        app_data_dir
            .join("presence")
            .join(format!("{conversation_id}.lock")),
    )
}

fn safe_conversation_id(conversation_id: &str) -> bool {
    valid_opaque_id(conversation_id).is_ok()
        && !conversation_id.contains('/')
        && !conversation_id.contains('\\')
        && !conversation_id.contains("..")
}

fn is_uuid_shaped(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, ch)| match index {
            8 | 13 | 18 | 23 => ch == '-',
            _ => ch.is_ascii_hexdigit(),
        })
}

fn claim(session_id: &str, process_generation: u64) -> bool {
    static CLAIMED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let Ok(mut claimed) = CLAIMED.get_or_init(|| Mutex::new(HashSet::new())).lock() else {
        return false;
    };
    if claimed.len() > 512 {
        claimed.clear();
    }
    claimed.insert(format!("{session_id}:{process_generation}"))
}

pub(crate) fn spawn_backfill(
    sessions: AgentSessionSupervisor,
    session_id: String,
    conversation_id: String,
    process_generation: u64,
) {
    if !claim(&session_id, process_generation) {
        return;
    }
    tokio::spawn(async move {
        let read = tokio::task::spawn_blocking(move || {
            read_session_history(&conversation_id, BACKFILL_READ_BYTES)
        })
        .await;
        let Ok(Some(history)) = read else {
            tracing::debug!(session = %session_id, "no Antigravity transcript to backfill from");
            return;
        };
        let count = history.entries.len();
        let complete = history.complete;
        match sessions.backfill_bridge_history(
            &session_id,
            Some(process_generation),
            history.entries,
            complete,
            None,
        ) {
            Ok(()) => tracing::info!(
                session = %session_id,
                count,
                complete,
                "Antigravity history reconciled"
            ),
            Err(error) => {
                tracing::debug!(error = %error, "backfilling Antigravity history failed")
            }
        }
    });
}

pub(crate) fn spawn_turn_reconcile(
    sessions: AgentSessionSupervisor,
    session_id: String,
    conversation_id: String,
    process_generation: u64,
    mark: Option<TurnMark>,
) {
    tokio::spawn(async move {
        let read = tokio::task::spawn_blocking(move || {
            read_session_history(&conversation_id, TURN_READ_BYTES)
        })
        .await;
        let Ok(Some(history)) = read else {
            return;
        };
        let (entries, from_turn_start) = history.into_latest_turn();
        if entries.is_empty() {
            return;
        }
        if let Err(error) = sessions.reconcile_bridge_turn(
            &session_id,
            Some(process_generation),
            entries,
            None,
            TurnScope {
                from_turn_start,
                mark,
            },
        ) {
            tracing::debug!(error = %error, "reconciling an Antigravity turn failed");
        }
    });
}

fn transcript_path_in(app_data_dir: &Path, conversation_id: &str) -> Option<PathBuf> {
    if !safe_conversation_id(conversation_id) {
        return None;
    }
    Some(
        app_data_dir
            .join("brain")
            .join(conversation_id)
            .join(".system_generated/logs/transcript.jsonl"),
    )
}

pub(crate) fn read_session_history_in(
    app_data_dir: &Path,
    conversation_id: &str,
    read_bytes: u64,
) -> Option<AgyTranscriptHistory> {
    let path = transcript_path_in(app_data_dir, conversation_id)?;
    read_history(&path, read_bytes)
}

pub(crate) fn read_session_history(
    conversation_id: &str,
    read_bytes: u64,
) -> Option<AgyTranscriptHistory> {
    let paths = CiaoPaths::discover().ok()?;
    let app_data_dir = crate::agy_integration::agy_app_data_dir(&paths);
    read_session_history_in(&app_data_dir, conversation_id, read_bytes)
}

/// Streams the newest `read_bytes` of an Antigravity transcript line-by-line into a bounded
/// stateful mapper (mirroring `claude_history::read_history`), so memory stays bounded by the
/// canonical output and one line rather than buffering up to 64 MiB of JSON DOMs.
pub(crate) fn read_history(path: &Path, read_bytes: u64) -> Option<AgyTranscriptHistory> {
    let link_meta = fs::symlink_metadata(path).ok()?;
    if !link_meta.is_file()
        || link_meta.file_type().is_symlink()
        || link_meta.uid() != nix::unistd::Uid::effective().as_raw()
    {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let length = metadata.len();
    let start = length.saturating_sub(read_bytes);
    let fallback_timestamp = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .filter(|&s| s > 0)
        .unwrap_or(1);

    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(start)).ok()?;
    let mut reader = reader.take(length - start);
    let mut mapper = AgyHistoryMapper::new(fallback_timestamp, start > 0);
    let mut line = Vec::new();
    if start > 0 {
        let _ = read_bounded_line(&mut reader, &mut line, MAX_RECORD_BYTES);
    }
    loop {
        match read_bounded_line(&mut reader, &mut line, MAX_RECORD_BYTES)? {
            Line::End => break,
            Line::Oversized => mapper.hole(),
            Line::Record { terminated } => {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                match serde_json::from_slice::<Value>(&line) {
                    Ok(record) => mapper.push_record(&record),
                    Err(_) if !terminated => {}
                    Err(_) => crate::drift::note("agy", "transcript", "invalid", "record", None),
                }
            }
        }
    }
    Some(mapper.finish())
}

struct ToolSlotState {
    input_original_bytes: usize,
    input_clipped: bool,
    result_seen: bool,
}

struct Slot {
    entry: NormalizedTimelineEntry,
    bytes: usize,
    tool_state: Option<ToolSlotState>,
}

/// Stateful streaming mapper for Antigravity JSONL transcripts.
///
/// Each `PLANNER_RESPONSE` at `step_index` emits tool entries at `step_index + 1 + offset`; the
/// matching `GENERIC` execution step arrives later at that exact `step_index` and updates the slot
/// in place without retaining earlier parsed JSON documents.
struct AgyHistoryMapper {
    fallback_timestamp: u64,
    slots: VecDeque<Slot>,
    base: usize,
    by_source: HashMap<String, usize>,
    evicted: HashSet<String>,
    bytes: usize,
    last_prompt_source: Option<String>,
    truncated: bool,
}

impl AgyHistoryMapper {
    fn new(fallback_timestamp: u64, truncated: bool) -> Self {
        Self {
            fallback_timestamp,
            slots: VecDeque::new(),
            base: 0,
            by_source: HashMap::new(),
            evicted: HashSet::new(),
            bytes: 0,
            last_prompt_source: None,
            truncated,
        }
    }

    fn push_record(&mut self, record: &Value) {
        let Some(record_type) = record.get("type").and_then(Value::as_str) else {
            return;
        };
        let Some(step_index) = record.get("step_index").and_then(Value::as_u64) else {
            return;
        };
        let timestamp = record
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_seconds)
            .unwrap_or(self.fallback_timestamp);

        match record_type {
            "USER_INPUT" => {
                if record.get("source").and_then(Value::as_str) != Some("USER_EXPLICIT") {
                    return;
                }
                let Some(content) = record
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                else {
                    return;
                };
                let source_id = prompt_source_id(step_index);
                let (text, truncation) = bounded_text(content, MAX_RETAINED_TEXT_BYTES);
                self.last_prompt_source = Some(source_id.clone());
                self.push_slot(
                    NormalizedTimelineEntry {
                        source_id,
                        source_revision: 1,
                        timestamp,
                        state: "complete".into(),
                        kind: "user_message".into(),
                        body: TimelineBody::Text { text },
                        truncation,
                    },
                    None,
                );
            }
            "PLANNER_RESPONSE" => {
                // Assistant prose (thinking is intentionally omitted per Spec 005 §4.2).
                if let Some(content) = record
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                {
                    let (text, truncation) = bounded_text(content, MAX_RETAINED_TEXT_BYTES);
                    let state = match record.get("status").and_then(Value::as_str) {
                        Some("RUNNING") => "streaming",
                        Some("ERROR") => "failed",
                        _ => "complete",
                    };
                    self.push_slot(
                        NormalizedTimelineEntry {
                            source_id: assistant_source_id(step_index),
                            source_revision: 1,
                            timestamp,
                            state: state.into(),
                            kind: "assistant_message".into(),
                            body: TimelineBody::Text { text },
                            truncation,
                        },
                        None,
                    );
                }
                // Tool calls emitted by this planner step; subsequent `GENERIC` steps fill in
                // their status and result previews in place.
                if let Some(tool_calls) = record.get("tool_calls").and_then(Value::as_array) {
                    for (offset, tool_call) in tool_calls.iter().enumerate() {
                        let Some(tool_obj) = tool_call.as_object() else {
                            continue;
                        };
                        let Some(tool_name) = tool_obj.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let safe_name = if valid_token(tool_name).is_ok() {
                            tool_name.into()
                        } else {
                            "unknown_tool".into()
                        };
                        let Some(tool_step) = step_index.checked_add(1 + offset as u64) else {
                            continue;
                        };
                        let args = tool_obj.get("args");
                        let (input_preview, input_clipped) =
                            bounded_preview(args, MAX_TOOL_INPUT_PREVIEW_BYTES);
                        let input_original_bytes = args.map(encoded_frame_len).unwrap_or(0);
                        let truncation = preview_truncation(input_clipped, &[args]);
                        self.push_slot(
                            NormalizedTimelineEntry {
                                source_id: tool_source_id(tool_step),
                                source_revision: 1,
                                timestamp,
                                state: "streaming".into(),
                                kind: "tool".into(),
                                body: TimelineBody::Tool {
                                    tool: ToolTimelineBody {
                                        name: safe_name,
                                        status: "running".into(),
                                        input_preview,
                                        result_preview: None,
                                    },
                                },
                                truncation,
                            },
                            Some(ToolSlotState {
                                input_original_bytes,
                                input_clipped,
                                result_seen: false,
                            }),
                        );
                    }
                }
            }
            "GENERIC" => self.apply_generic_step(step_index, record),
            // Grounded metadata steps with no timeline projection.
            "SYSTEM_MESSAGE" | "CHECKPOINT" => {}
            other => {
                crate::drift::note("agy", "transcript", "unknown_type", other, None);
            }
        }
    }

    fn apply_generic_step(&mut self, step_index: u64, record: &Value) {
        let source_id = tool_source_id(step_index);
        if self.evicted.contains(&source_id) {
            return;
        }
        let Some(&index) = self.by_source.get(&source_id) else {
            return;
        };
        let step_status = record.get("status").and_then(Value::as_str);
        let err = record
            .get("error")
            .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
        let failed = step_status == Some("ERROR") || err.is_some();
        let running = step_status == Some("RUNNING");
        let (state, status, source_revision, result_val) = if failed {
            (
                "failed",
                "failed",
                2_u64,
                err.or_else(|| record.get("content")),
            )
        } else if running {
            ("streaming", "running", 1_u64, None)
        } else {
            ("complete", "completed", 2_u64, record.get("content"))
        };
        let (result_preview, result_clipped) =
            bounded_preview(result_val, MAX_TOOL_RESULT_PREVIEW_BYTES);
        let result_original_bytes = result_val.map(encoded_frame_len).unwrap_or(0);

        let slot = &mut self.slots[index - self.base];
        slot.entry.state = state.into();
        slot.entry.source_revision = source_revision;
        if let TimelineBody::Tool { tool } = &mut slot.entry.body {
            tool.status = status.into();
            tool.result_preview = result_preview;
        }
        if let Some(tool_state) = &mut slot.tool_state {
            tool_state.result_seen = true;
            let clipped = tool_state.input_clipped || result_clipped;
            slot.entry.truncation = if clipped {
                Truncation {
                    truncated: true,
                    reason_code: Some("preview_bounded".into()),
                    original_bytes: Some(
                        tool_state
                            .input_original_bytes
                            .saturating_add(result_original_bytes) as u64,
                    ),
                }
            } else {
                no_truncation()
            };
        }
        let new_bytes = slot.entry.body.decoded_bytes();
        self.bytes = self
            .bytes
            .saturating_sub(slot.bytes)
            .saturating_add(new_bytes);
        slot.bytes = new_bytes;
        self.enforce_bounds();
    }

    fn push_slot(&mut self, entry: NormalizedTimelineEntry, tool_state: Option<ToolSlotState>) {
        if self.evicted.contains(&entry.source_id) || entry.validate().is_err() {
            return;
        }
        let size = entry.body.decoded_bytes();
        if let Some(&existing) = self.by_source.get(&entry.source_id) {
            let slot = &mut self.slots[existing - self.base];
            self.bytes = self.bytes.saturating_sub(slot.bytes).saturating_add(size);
            slot.entry = entry;
            slot.bytes = size;
            slot.tool_state = tool_state;
        } else {
            let index = self.base + self.slots.len();
            self.by_source.insert(entry.source_id.clone(), index);
            self.bytes = self.bytes.saturating_add(size);
            self.slots.push_back(Slot {
                entry,
                bytes: size,
                tool_state,
            });
        }
        self.enforce_bounds();
    }

    fn enforce_bounds(&mut self) {
        while self.slots.len() > MAX_HISTORY_ENTRIES || self.bytes > MAX_HISTORY_BYTES {
            self.evict_oldest();
        }
    }

    fn evict_oldest(&mut self) {
        let Some(dropped) = self.slots.pop_front() else {
            return;
        };
        self.base += 1;
        self.bytes = self.bytes.saturating_sub(dropped.bytes);
        self.by_source.remove(&dropped.entry.source_id);
        self.evicted.insert(dropped.entry.source_id);
        self.truncated = true;
    }

    fn hole(&mut self) {
        while !self.slots.is_empty() {
            self.evict_oldest();
        }
        self.last_prompt_source = None;
        self.truncated = true;
    }

    fn finish(mut self) -> AgyTranscriptHistory {
        let mut entries = Vec::with_capacity(self.slots.len());
        for mut slot in self.slots {
            if let Some(tool_state) = &slot.tool_state
                && !tool_state.result_seen
            {
                slot.entry.state = "complete".into();
                slot.entry.source_revision = 2;
                if let TimelineBody::Tool { tool } = &mut slot.entry.body {
                    tool.status = "completed".into();
                }
            }
            if slot.entry.validate().is_ok() {
                entries.push(slot.entry);
            } else {
                entries.clear();
                self.truncated = true;
            }
        }
        AgyTranscriptHistory {
            entries,
            complete: !self.truncated,
            last_prompt_source: self.last_prompt_source,
        }
    }
}

enum Line {
    End,
    Oversized,
    Record { terminated: bool },
}

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>, limit: usize) -> Option<Line> {
    buf.clear();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().ok()?;
        if available.is_empty() {
            return Some(if oversized {
                Line::Oversized
            } else if buf.is_empty() {
                Line::End
            } else {
                Line::Record { terminated: false }
            });
        }
        if let Some(newline) = available.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + newline <= limit {
                buf.extend_from_slice(&available[..newline]);
            } else {
                oversized = true;
                buf.clear();
            }
            reader.consume(newline + 1);
            return Some(if oversized {
                Line::Oversized
            } else {
                Line::Record { terminated: true }
            });
        }
        let len = available.len();
        if !oversized && buf.len() + len <= limit {
            buf.extend_from_slice(available);
        } else {
            oversized = true;
            buf.clear();
        }
        reader.consume(len);
    }
}

/// Parses UTC RFC3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ` or fractional seconds) to Unix seconds.
fn parse_rfc3339_seconds(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = raw.get(0..4)?.parse().ok()?;
    let month: u32 = raw.get(5..7)?.parse().ok()?;
    let day: u32 = raw.get(8..10)?.parse().ok()?;
    let hour: u64 = raw.get(11..13)?.parse().ok()?;
    let minute: u64 = raw.get(14..16)?.parse().ok()?;
    let second: u64 = raw.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    (secs > 0).then_some(secs)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn maps_user_prompt_planner_reply_and_aligned_tool_steps_while_omitting_thinking() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("transcript.jsonl");
        let lines = [
            json!({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:39Z",
                "content": "Check status"
            }),
            json!({
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:40Z",
                "thinking": "PRIVATE-THOUGHT-MUST-NOT-APPEAR",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "git status"}}
                ]
            }),
            json!({
                "step_index": 2,
                "source": "MODEL",
                "type": "GENERIC",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:41Z",
                "content": "clean"
            }),
            json!({
                "step_index": 3,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:42Z",
                "thinking": "ANOTHER-PRIVATE-THOUGHT",
                "content": "Working tree is clean."
            }),
            json!({
                "step_index": 4,
                "source": "SYSTEM",
                "type": "SYSTEM_MESSAGE",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:42Z",
                "content": "system note"
            }),
        ];
        let body = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&file, body).unwrap();

        let history = read_history(&file, BACKFILL_READ_BYTES).unwrap();
        assert!(history.complete);
        assert_eq!(history.entries.len(), 3);
        assert_eq!(history.entries[0].source_id, prompt_source_id(0));
        assert_eq!(history.entries[0].kind, "user_message");
        assert_eq!(history.entries[1].source_id, tool_source_id(2));
        assert_eq!(history.entries[1].kind, "tool");
        assert_eq!(history.entries[2].source_id, assistant_source_id(3));
        assert_eq!(history.entries[2].kind, "assistant_message");
        let serialized = format!("{:?}", history.entries);
        assert!(!serialized.contains("PRIVATE-THOUGHT"));
    }

    #[test]
    fn extracts_conversation_id_from_presence_lock_and_db_paths() {
        let root_id = "11111111-1111-4111-8111-111111111111";
        let sub_id = "22222222-2222-4222-8222-222222222222";
        let app_root = Path::new("/Users/u/.gemini/antigravity-cli");
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/.gemini/antigravity-cli/presence/{root_id}.lock"
            )))
            .as_deref(),
            Some(root_id)
        );
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/.gemini/antigravity-cli/conversations/{root_id}.db"
            )))
            .as_deref(),
            Some(root_id)
        );
        assert_eq!(
            conversation_id_from_open_file(Path::new(
                "/Users/u/.gemini/antigravity-cli/presence/not-a-uuid.lock"
            )),
            None
        );
        // Paths outside `.gemini/antigravity-cli` are rejected even if shaped like UUID locks/DBs.
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/other-app/presence/{root_id}.lock"
            ))),
            None
        );
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/other-app/conversations/{root_id}.db"
            ))),
            None
        );

        // `presence/*.lock` always wins over `conversations/*.db`, even when subagent `.db` files
        // appear earlier in lsof output.
        let open = vec![
            app_root.join(format!("conversations/{sub_id}.db")),
            app_root.join(format!("presence/{root_id}.lock")),
        ];
        assert_eq!(
            preferred_conversation_id_from_open_files(&open, Some(app_root)).as_deref(),
            Some(root_id)
        );
        // Competing root detection identifies subagent against root lock, and never misclassifies
        // the root itself or an unrelated user's directory.
        assert_eq!(
            competing_root_conversation_from_open_files(&open, Some(app_root), sub_id).as_deref(),
            Some(root_id)
        );
        assert_eq!(
            competing_root_conversation_from_open_files(&open, Some(app_root), root_id),
            None
        );
        assert_eq!(
            competing_root_conversation_from_open_files(
                &open,
                Some(Path::new("/Users/other/.gemini/antigravity-cli")),
                sub_id
            ),
            None
        );
        // Without a presence lock, a single competing `.db` still identifies the root, while
        // empty open files leave a newly-starting root untouched.
        let db_only = vec![app_root.join(format!("conversations/{root_id}.db"))];
        assert_eq!(
            competing_root_conversation_from_open_files(&db_only, Some(app_root), sub_id)
                .as_deref(),
            Some(root_id)
        );
        assert_eq!(
            competing_root_conversation_from_open_files(&[], Some(app_root), root_id),
            None
        );
    }

    #[test]
    fn streaming_mapper_updates_tool_results_in_place_and_handles_missing_generic_and_holes() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("transcript.jsonl");
        let lines = [
            json!({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:39Z",
                "content": "First prompt"
            }),
            json!({
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-11-30T02:46:40Z",
                "tool_calls": [
                    {"name": "run_command", "args": {"CommandLine": "cargo check"}},
                    {"name": "read_file", "args": {"Path": "/tmp/a"}},
                    {"name": "edit_file", "args": {"Path": "/tmp/b"}}
                ]
            }),
            // step 2 fails with explicit error
            json!({
                "step_index": 2,
                "source": "MODEL",
                "type": "GENERIC",
                "status": "ERROR",
                "error": "exit status 101"
            }),
            // step 3 is still running
            json!({
                "step_index": 3,
                "source": "MODEL",
                "type": "GENERIC",
                "status": "RUNNING"
            }),
            // step 4 has no GENERIC record -> finalized as completed at finish()
        ];
        let body = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&file, body).unwrap();

        let history = read_history(&file, BACKFILL_READ_BYTES).unwrap();
        assert!(history.complete);
        assert_eq!(history.entries.len(), 4);
        assert_eq!(history.entries[1].state, "failed");
        assert_eq!(history.entries[1].source_revision, 2);
        let TimelineBody::Tool { ref tool } = history.entries[1].body else {
            panic!("expected tool body");
        };
        assert_eq!(tool.status, "failed");
        assert_eq!(tool.result_preview.as_deref(), Some("\"exit status 101\""));

        assert_eq!(history.entries[2].state, "streaming");
        assert_eq!(history.entries[2].source_revision, 1);
        let TimelineBody::Tool { ref tool } = history.entries[2].body else {
            panic!("expected tool body");
        };
        assert_eq!(tool.status, "running");

        assert_eq!(history.entries[3].state, "complete");
        assert_eq!(history.entries[3].source_revision, 2);
        let TimelineBody::Tool { ref tool } = history.entries[3].body else {
            panic!("expected tool body");
        };
        assert_eq!(tool.status, "completed");

        // Verify `hole()` drops pre-hole rows and marks history incomplete while keeping later rows.
        let mut mapper = AgyHistoryMapper::new(1, false);
        mapper.push_record(&lines[0]);
        mapper.hole();
        mapper.push_record(&json!({
            "step_index": 10,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-11-30T02:47:00Z",
            "content": "After hole"
        }));
        let after_hole = mapper.finish();
        assert!(!after_hole.complete);
        assert_eq!(after_hole.entries.len(), 1);
        assert_eq!(after_hole.entries[0].source_id, prompt_source_id(10));
    }

    #[test]
    fn parses_rfc3339_timestamps_accurately() {
        assert_eq!(parse_rfc3339_seconds("1970-01-01T00:00:01Z"), Some(1));
        assert_eq!(
            parse_rfc3339_seconds("2026-11-30T02:46:39Z"),
            Some(1_796_006_799)
        );
        assert_eq!(parse_rfc3339_seconds("invalid"), None);
    }
}
