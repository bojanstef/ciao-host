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
        TimelineBody, ToolTimelineBody, valid_opaque_id, valid_token,
    },
    agent_route::AgentSighting,
    agent_session::{AgentSessionSupervisor, NormalizedTimelineEntry, TurnMark, TurnScope},
    agy_hook::{assistant_source_id, prompt_source_id, tool_source_id},
    hook_common::{bounded_preview, bounded_text, preview_truncation},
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

/// Discovers running `agy` CLI processes holding an active conversation presence lock
/// (`…/presence/<uuid>.lock`) or conversation database (`…/conversations/<uuid>.db`).
pub(crate) async fn live_presence_sightings() -> Vec<AgentSighting> {
    let mut sightings = Vec::new();
    for pid in crate::process::named("agy")
        .await
        .into_iter()
        .take(MAX_AGY_SIGHTINGS)
    {
        let open = crate::process::open_files(pid).await;
        let Some(conversation_id) = open
            .iter()
            .find_map(|path| conversation_id_from_open_file(path))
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

fn conversation_id_from_open_file(path: &Path) -> Option<String> {
    let parent_name = path.parent()?.file_name()?.to_str()?;
    let file_name = path.file_name()?.to_str()?;
    let candidate = match parent_name {
        "presence" => file_name.strip_suffix(".lock")?,
        "conversations" => file_name.strip_suffix(".db")?,
        _ => return None,
    };
    is_uuid_shaped(candidate).then(|| candidate.to_owned())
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
    if valid_opaque_id(conversation_id).is_err()
        || conversation_id.contains('/')
        || conversation_id.contains('\\')
        || conversation_id.contains("..")
    {
        return None;
    }
    Some(
        app_data_dir
            .join("brain")
            .join(conversation_id)
            .join(".system_generated/logs/transcript.jsonl"),
    )
}

pub(crate) fn read_session_history(
    conversation_id: &str,
    read_bytes: u64,
) -> Option<AgyTranscriptHistory> {
    let paths = CiaoPaths::discover().ok()?;
    let app_data_dir = crate::agy_integration::agy_app_data_dir(&paths);
    let path = transcript_path_in(&app_data_dir, conversation_id)?;
    read_history(&path, read_bytes)
}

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
    let mut records = Vec::new();
    let mut truncated = start > 0;
    let mut line = Vec::new();
    if start > 0 {
        let _ = read_bounded_line(&mut reader, &mut line, MAX_RECORD_BYTES);
    }
    loop {
        match read_bounded_line(&mut reader, &mut line, MAX_RECORD_BYTES)? {
            Line::End => break,
            Line::Oversized => {
                truncated = true;
                records.clear();
            }
            Line::Record { terminated } => {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                match serde_json::from_slice::<Value>(&line) {
                    Ok(record) => records.push(record),
                    Err(_) if !terminated => {}
                    Err(_) => crate::drift::note("agy", "transcript", "invalid", "record", None),
                }
            }
        }
    }
    Some(map_records(&records, truncated, fallback_timestamp))
}

fn map_records(
    records: &[Value],
    mut truncated: bool,
    fallback_timestamp: u64,
) -> AgyTranscriptHistory {
    // Index `GENERIC` tool-result steps by `step_index` so each `PLANNER_RESPONSE.tool_calls[k]`
    // pairs deterministically with its execution step at `planner_step + 1 + k`.
    let mut generic_by_step: HashMap<u64, &Value> = HashMap::new();
    for record in records {
        if record.get("type").and_then(Value::as_str) == Some("GENERIC")
            && let Some(step_index) = record.get("step_index").and_then(Value::as_u64)
        {
            generic_by_step.insert(step_index, record);
        }
    }

    let mut entries: VecDeque<NormalizedTimelineEntry> = VecDeque::new();
    let mut total_bytes = 0_usize;
    let mut last_prompt_source: Option<String> = None;

    let mut push_entry = |entry: NormalizedTimelineEntry| {
        if entry.validate().is_err() {
            return;
        }
        let size = entry.body.decoded_bytes();
        while entries.len() >= MAX_HISTORY_ENTRIES
            || total_bytes.saturating_add(size) > MAX_HISTORY_BYTES
        {
            let Some(dropped) = entries.pop_front() else {
                break;
            };
            total_bytes = total_bytes.saturating_sub(dropped.body.decoded_bytes());
            truncated = true;
        }
        total_bytes = total_bytes.saturating_add(size);
        entries.push_back(entry);
    };

    for record in records {
        let Some(record_type) = record.get("type").and_then(Value::as_str) else {
            continue;
        };
        let Some(step_index) = record.get("step_index").and_then(Value::as_u64) else {
            continue;
        };
        let timestamp = record
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_seconds)
            .unwrap_or(fallback_timestamp);

        match record_type {
            "USER_INPUT" => {
                if record.get("source").and_then(Value::as_str) != Some("USER_EXPLICIT") {
                    continue;
                }
                let Some(content) = record
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                else {
                    continue;
                };
                let source_id = prompt_source_id(step_index);
                let (text, truncation) = bounded_text(content, MAX_RETAINED_TEXT_BYTES);
                last_prompt_source = Some(source_id.clone());
                push_entry(NormalizedTimelineEntry {
                    source_id,
                    source_revision: 1,
                    timestamp,
                    state: "complete".into(),
                    kind: "user_message".into(),
                    body: TimelineBody::Text { text },
                    truncation,
                });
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
                    push_entry(NormalizedTimelineEntry {
                        source_id: assistant_source_id(step_index),
                        source_revision: 1,
                        timestamp,
                        state: state.into(),
                        kind: "assistant_message".into(),
                        body: TimelineBody::Text { text },
                        truncation,
                    });
                }
                // Tool calls emitted by this planner step.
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
                        let result_step = generic_by_step.get(&tool_step).copied();
                        let (state, status, source_revision, result_val) = match result_step {
                            Some(step) => {
                                let step_status = step.get("status").and_then(Value::as_str);
                                let err = step
                                    .get("error")
                                    .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
                                let failed = step_status == Some("ERROR") || err.is_some();
                                let running = step_status == Some("RUNNING");
                                if failed {
                                    (
                                        "failed",
                                        "failed",
                                        2_u64,
                                        err.or_else(|| step.get("content")),
                                    )
                                } else if running {
                                    ("streaming", "running", 1_u64, None)
                                } else {
                                    ("complete", "completed", 2_u64, step.get("content"))
                                }
                            }
                            None => ("complete", "completed", 2_u64, None),
                        };
                        let (result_preview, result_clipped) =
                            bounded_preview(result_val, MAX_TOOL_RESULT_PREVIEW_BYTES);
                        let truncation = preview_truncation(
                            input_clipped || result_clipped,
                            &[args, result_val],
                        );
                        push_entry(NormalizedTimelineEntry {
                            source_id: tool_source_id(tool_step),
                            source_revision,
                            timestamp,
                            state: state.into(),
                            kind: "tool".into(),
                            body: TimelineBody::Tool {
                                tool: ToolTimelineBody {
                                    name: safe_name,
                                    status: status.into(),
                                    input_preview,
                                    result_preview,
                                },
                            },
                            truncation,
                        });
                    }
                }
            }
            // Grounded metadata or already consumed via `generic_by_step`.
            "GENERIC" | "SYSTEM_MESSAGE" | "CHECKPOINT" => {}
            other => {
                crate::drift::note("agy", "transcript", "unknown_type", other, None);
            }
        }
    }

    AgyTranscriptHistory {
        entries: entries.into_iter().collect(),
        complete: !truncated,
        last_prompt_source,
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
        let id = "7bd1c69b-664b-42fb-b1f6-014e716d10f1";
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/.gemini/antigravity-cli/presence/{id}.lock"
            )))
            .as_deref(),
            Some(id)
        );
        assert_eq!(
            conversation_id_from_open_file(Path::new(&format!(
                "/Users/u/.gemini/antigravity-cli/conversations/{id}.db"
            )))
            .as_deref(),
            Some(id)
        );
        assert_eq!(
            conversation_id_from_open_file(Path::new(
                "/Users/u/.gemini/antigravity-cli/presence/not-a-uuid.lock"
            )),
            None
        );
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
