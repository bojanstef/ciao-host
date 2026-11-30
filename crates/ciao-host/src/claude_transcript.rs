//! Reads the newest human prompt out of Claude's own transcript store.
//!
//! Ciao's timeline knows only what hooks reported while it was watching, so a session whose
//! registration outlived its last prompt has nothing to name itself with: a daemon restart, a
//! `claude --resume`, or a stored managed record whose worker is gone. Claude keeps the
//! conversation on disk regardless, and it is the only remaining place those rows are named.
//!
//! Read-only, and nothing here is persisted. This is the same prompt text the phone already
//! receives over the encrypted stream, reached by a different route — the managed metadata
//! store stays metadata-only because Ciao reads Claude's copy instead of keeping one.

use std::{
    collections::{HashMap, VecDeque},
    env, fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use parking_lot::Mutex;
use serde_json::Value;

use crate::agent_protocol::valid_opaque_id;

/// How much of the tail to scan. Transcripts reach several megabytes, most of it tool
/// results, and only the newest prompt is wanted.
///
/// ponytail: tail-only scan. A session whose last megabyte holds no human prompt reads as
/// unnamed, exactly as it does today — scan the whole file if that ever shows up in practice.
const MAX_TRANSCRIPT_TAIL_BYTES: u64 = 1024 * 1024;
const MAX_RECENT_PROMPT_CACHE_ENTRIES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RecentPromptCacheKey {
    path: PathBuf,
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    limit: usize,
}

#[derive(Default)]
struct RecentPromptCache {
    entries: HashMap<RecentPromptCacheKey, Option<String>>,
    order: VecDeque<RecentPromptCacheKey>,
}

impl RecentPromptCache {
    fn get(&self, key: &RecentPromptCacheKey) -> Option<Option<String>> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: RecentPromptCacheKey, value: Option<String>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= MAX_RECENT_PROMPT_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }
}

static RECENT_PROMPT_CACHE: LazyLock<Mutex<RecentPromptCache>> =
    LazyLock::new(|| Mutex::new(RecentPromptCache::default()));

fn prompt_cache_key(path: &Path, limit: usize) -> Option<RecentPromptCacheKey> {
    let metadata = fs::metadata(path).ok()?;
    let modified = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(RecentPromptCacheKey {
        path: path.to_owned(),
        len: metadata.len(),
        mtime_secs: modified.as_secs() as i64,
        mtime_nanos: modified.subsec_nanos(),
        limit,
    })
}

/// The newest human prompt in `vendor_session_id`'s transcript, first line only, bounded to
/// `limit` bytes. `None` whenever the conversation cannot be named from disk, which is not an
/// error: transcript recording is defeatable, and every caller already renders absence.
pub(crate) fn recent_prompt(vendor_session_id: &str, limit: usize) -> Option<String> {
    recent_prompt_in(&claude_projects_dir()?, vendor_session_id, limit)
}

/// Takes the projects directory so tests need no process-wide environment mutation; the crate
/// forbids the `unsafe` block that would require.
fn recent_prompt_in(projects: &Path, vendor_session_id: &str, limit: usize) -> Option<String> {
    let path = transcript_path(projects, vendor_session_id)?;
    let key = prompt_cache_key(&path, limit);
    if let Some(key) = key.as_ref()
        && let Some(cached) = RECENT_PROMPT_CACHE.lock().get(key)
    {
        return cached;
    }
    let text = read_tail(&path)?;
    // Reverse: the newest prompt wins, and a transcript is append-ordered. The first line is
    // skipped unread — a tail cuts mid-line, and half a JSON object parses as nothing anyway.
    let prompt = text
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|entry| human_prompt(&entry))
        .and_then(|prompt| first_line_bounded(&prompt, limit));
    if let Some(key) = key {
        RECENT_PROMPT_CACHE.lock().insert(key, prompt.clone());
    }
    prompt
}

/// Reads both `permissionMode` and `message.model` from one bounded tail scan so resume/takeover
/// never reads and parses 1 MiB of JSONL twice.
pub(crate) fn recent_permission_mode_and_model(
    vendor_session_id: &str,
) -> (Option<String>, Option<String>) {
    let Some(projects) = claude_projects_dir() else {
        return (None, None);
    };
    recent_permission_mode_and_model_in(&projects, vendor_session_id)
}

fn recent_permission_mode_and_model_in(
    projects: &Path,
    vendor_session_id: &str,
) -> (Option<String>, Option<String>) {
    let Some(path) = transcript_path(projects, vendor_session_id) else {
        return (None, None);
    };
    let Some(text) = read_tail(&path) else {
        return (None, None);
    };
    let mut mode = None;
    let mut model = None;
    for line in text.lines().rev() {
        if mode.is_some() && model.is_some() {
            break;
        }
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if mode.is_none()
            && let Some(candidate) = entry.get("permissionMode").and_then(Value::as_str)
        {
            if crate::agent_protocol::valid_permission_mode(candidate) {
                mode = Some(candidate.to_owned());
            } else {
                crate::drift::note("claude", "transcript", "unknown_enum", candidate, None);
            }
        }
        if model.is_none()
            && let Some(candidate) = entry
                .get("message")
                .and_then(|msg| msg.get("model"))
                .and_then(Value::as_str)
        {
            if crate::agent_protocol::valid_model_id(candidate).is_ok() {
                model = Some(candidate.to_owned());
            } else {
                crate::drift::note("claude", "transcript", "invalid", "model_id", None);
            }
        }
    }
    (mode, model)
}

/// The permission mode `vendor_session_id`'s conversation was last running under.
#[cfg(test)]
fn recent_permission_mode_in(projects: &Path, vendor_session_id: &str) -> Option<String> {
    recent_permission_mode_and_model_in(projects, vendor_session_id).0
}

/// The newest Code Mode marker governs a resume. Markers can be separated by megabytes of
/// tool output, so scan the whole transcript while holding only marker-sized lines.
pub(crate) fn code_mode(vendor_session_id: &str) -> bool {
    claude_projects_dir().is_some_and(|projects| code_mode_in(&projects, vendor_session_id))
}

/// The marker record is under a hundred bytes; anything longer is consumed without being held.
const MAX_MARKER_LINE_BYTES: u64 = 4096;

fn code_mode_in(projects: &Path, vendor_session_id: &str) -> bool {
    let Some(path) = transcript_path(projects, vendor_session_id) else {
        return false;
    };
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut code_mode = false;
    loop {
        line.clear();
        match (&mut reader)
            .take(MAX_MARKER_LINE_BYTES)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') && line.len() as u64 == MAX_MARKER_LINE_BYTES {
            if reader.skip_until(b'\n').is_err() {
                break;
            }
            continue;
        }
        if let Some(on) = repl_mode_record(&line) {
            code_mode = on;
        }
    }
    code_mode
}

/// The value of a `repl-mode` line, or `None` for any other line.
fn repl_mode_record(line: &[u8]) -> Option<bool> {
    if !line
        .windows(b"repl-mode".len())
        .any(|window| window == b"repl-mode")
    {
        return None;
    }
    repl_mode_value(&serde_json::from_slice(line).ok()?)
}

/// The value a `repl-mode` record states, or `None` for any other record. The one reading of
/// the marker: the whole-file check above and the history reader both use it.
pub(crate) fn repl_mode_value(record: &Value) -> Option<bool> {
    if record.get("type").and_then(Value::as_str) != Some("repl-mode") {
        return None;
    }
    let value = record.get("replMode").and_then(Value::as_bool);
    if value.is_none() {
        // Spec 017: the marker's shape changed under us. Read as "not recorded", which keeps
        // today's behaviour, and tally it so the change is visible.
        crate::drift::note("claude", "transcript", "invalid", "replMode", None);
    }
    value
}

/// Where `vendor_session_id`'s transcript lives, when Claude has one on disk.
pub(crate) fn session_transcript_path(vendor_session_id: &str) -> Option<PathBuf> {
    transcript_path(&claude_projects_dir()?, vendor_session_id)
}

/// Located by search rather than derived. Claude's project directory name is its own encoding
/// of the workspace path, a rule Ciao does not own and must not reimplement. Session IDs are
/// unique, so asking each project directory whether it holds this one needs no such rule.
pub(crate) fn transcript_path(projects: &Path, vendor_session_id: &str) -> Option<PathBuf> {
    // Rejects a separator, so the join below cannot leave the directory it is given.
    valid_opaque_id(vendor_session_id).ok()?;
    let file_name = format!("{vendor_session_id}.jsonl");
    fs::read_dir(projects)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join(&file_name))
        .find(|candidate| candidate.is_file())
}

/// The same two sources `claude_integration` resolves the plugin directory from, so an
/// operator who relocated Claude's config keeps working without configuring Ciao twice.
pub(crate) fn claude_config_dir() -> Option<PathBuf> {
    match env::var_os("CLAUDE_CONFIG_DIR") {
        Some(value) if !value.is_empty() => {
            let path = PathBuf::from(value);
            path.is_absolute().then_some(path)
        }
        _ => Some(PathBuf::from(env::var_os("HOME")?).join(".claude")),
    }
}

pub(crate) fn claude_projects_dir() -> Option<PathBuf> {
    Some(claude_config_dir()?.join("projects"))
}

/// How many per-process session files a restart reads, and how large one may be. Observed ones
/// are well under 1 KiB; a machine with hundreds of live Claudes is not one this bound serves.
const MAX_SESSION_FILES: usize = 256;
const MAX_SESSION_FILE_BYTES: u64 = 16 * 1024;

/// The Claudes running on this machine, from Claude Code's own record of them:
/// `<config>/sessions/<pid>.json`, one per interactive process (observed on 2.1.280), naming the
/// pid, the session ID and the working directory — whatever terminal the process runs in.
/// Vendor-internal and release-unstable, so read leniently: a file that is not that shape is
/// tallied for the drift ledger by name and skipped. A file left behind by an exited process is
/// harmless; the caller proves every sighting against the live process before trusting it.
pub(crate) fn live_session_sightings() -> Vec<crate::agent_route::AgentSighting> {
    let Some(directory) = claude_config_dir().map(|config| config.join("sessions")) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .take(MAX_SESSION_FILES)
        .filter_map(|entry| {
            let path = entry.path();
            let named_pid = path.file_stem()?.to_str()?.parse::<u32>().ok()?;
            if fs::metadata(&path).ok()?.len() > MAX_SESSION_FILE_BYTES {
                return None;
            }
            let sighting = parse_session_record(&fs::read(&path).ok()?, named_pid);
            if sighting.is_none() {
                crate::drift::note("claude", "session_record", "invalid", "record", None);
            }
            sighting
        })
        .collect()
}

/// One `sessions/<pid>.json`. The file's own pid must agree with its name: a record that says
/// one thing and is filed as another describes neither.
fn parse_session_record(bytes: &[u8], named_pid: u32) -> Option<crate::agent_route::AgentSighting> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let record = value.as_object()?;
    let pid = u32::try_from(record.get("pid")?.as_u64()?).ok()?;
    let session_id = record.get("sessionId")?.as_str()?;
    let cwd = record.get("cwd")?.as_str()?;
    (pid != 0
        && pid == named_pid
        && valid_opaque_id(session_id).is_ok()
        && Path::new(cwd).is_absolute())
    .then(|| crate::agent_route::AgentSighting {
        vendor_session_id: session_id.to_owned(),
        process_id: pid,
        cwd: cwd.to_owned(),
    })
}

fn read_tail(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    let offset = length.saturating_sub(MAX_TRANSCRIPT_TAIL_BYTES);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_TRANSCRIPT_TAIL_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    // Lossy: a tail cuts mid-scalar, and the damage is confined to the line already skipped.
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A transcript's `user` entries are mostly not prompts: tool results, injected reminders, and
/// slash-command wrappers all arrive under the same type. `promptSource` is what separates
/// them — present for anything a person or Ciao submitted (`typed`, `queued`,
/// `suggestion_accepted`, `sdk`), absent for machinery, and `system` for notifications
/// delivered as if the user had spoken.
fn human_prompt(entry: &Value) -> Option<String> {
    if entry.get("type").and_then(Value::as_str) != Some("user") {
        return None;
    }
    match entry.get("promptSource").and_then(Value::as_str) {
        None | Some("system") => return None,
        Some(_) => {}
    }
    let content = entry.get("message")?.get("content")?;
    // A prompt is a string, or the text blocks of a content array.
    match content {
        Value::String(text) => Some(text.clone()),
        Value::Array(blocks) => {
            let text: Vec<_> = blocks
                .iter()
                .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|block| block.get("text").and_then(Value::as_str))
                .collect();
            (!text.is_empty()).then(|| text.join("\n"))
        }
        _ => None,
    }
}

/// Matches what the hook path already does to a prompt it reports live, so a row does not
/// change shape depending on which route named it.
fn first_line_bounded(text: &str, limit: usize) -> Option<String> {
    let line = text.lines().find(|line| !line.trim().is_empty())?.trim();
    let bounded = crate::agent_session::truncate_on_char_boundary(line, limit);
    (!bounded.is_empty()).then_some(bounded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// Claude's per-process record, in the shape 2.1.280 writes (extra fields ignored). The pid
    /// inside must agree with the file's name, and the session ID and cwd must be usable; a
    /// record failing any of that is no sighting.
    #[test]
    fn a_claude_session_record_names_its_process_session_and_directory() {
        let record = |pid: u32, session: &str, cwd: &str| {
            serde_json::to_vec(&serde_json::json!({
                "pid": pid, "sessionId": session, "cwd": cwd, "startedAt": 1,
                "procStart": "Thu Sep 24 09:46:48 2026", "version": "2.1.280",
                "kind": "interactive", "status": "idle"
            }))
            .unwrap()
        };
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let sighting = parse_session_record(&record(546, id, "/Users/u/project"), 546).unwrap();
        assert_eq!(sighting.process_id, 546);
        assert_eq!(sighting.vendor_session_id, id);
        assert_eq!(sighting.cwd, "/Users/u/project");
        assert!(
            parse_session_record(&record(546, id, "/Users/u/project"), 547).is_none(),
            "filed under another pid"
        );
        assert!(parse_session_record(&record(546, id, "project"), 546).is_none());
        assert!(parse_session_record(&record(546, "has space", "/p"), 546).is_none());
        assert!(parse_session_record(&record(0, id, "/p"), 0).is_none());
        assert!(parse_session_record(b"not json", 546).is_none());
    }

    /// Every shape a real transcript puts under `type: "user"`, newest last.
    fn transcript() -> String {
        [
            r#"{"type":"user","promptSource":"typed","message":{"role":"user","content":"the first thing I asked"}}"#,
            r#"{"type":"user","promptSource":"typed","message":{"role":"user","content":[{"type":"text","text":"asked in blocks"}]}}"#,
            r#"{"type":"assistant","message":{"role":"assistant","content":"working on it"}}"#,
            r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"ok"}]}}"#,
            r#"{"type":"user","isMeta":true,"message":{"role":"user","content":"<local-command-caveat>ignore me"}}"#,
            r#"{"type":"user","message":{"role":"user","content":"<command-name>/clear</command-name>"}}"#,
            r#"{"type":"user","promptSource":"system","origin":{"kind":"task-notification"},"message":{"role":"user","content":"<task-notification>done"}}"#,
        ]
        .join("\n")
    }

    /// Nested one directory deep, as Claude's own store is: the reader must search the project
    /// directories rather than expect the transcript at the root.
    fn write_transcript(projects: &Path, session: &str, body: &str) -> PathBuf {
        let project = projects.join("-Users-someone-work");
        fs::create_dir_all(&project).unwrap();
        let mut file = fs::File::create(project.join(format!("{session}.jsonl"))).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        projects.to_path_buf()
    }

    /// The marker as Claude Code 2.1.332 writes it into a terminal conversation: a bare
    /// `repl-mode` record near the start, repeated through the file, and newest wins.
    #[test]
    fn a_conversation_in_code_mode_is_known_from_its_newest_repl_mode_record() {
        let root = tempfile::tempdir().unwrap();
        let record = |on: bool| format!(r#"{{"type":"repl-mode","replMode":{on}}}"#);
        let projects = write_transcript(
            root.path(),
            "code-mode",
            &[
                r#"{"type":"permission-mode","permissionMode":"bypassPermissions"}"#.to_owned(),
                record(true),
                // Far more than the tail other readers scan, so a marker only at the start of a
                // long conversation is still found.
                format!(
                    r#"{{"type":"user","message":{{"role":"user","content":"{}"}}}}"#,
                    "x".repeat(2 * MAX_TRANSCRIPT_TAIL_BYTES as usize)
                ),
            ]
            .join("\n"),
        );
        assert!(code_mode_in(&projects, "code-mode"));

        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(
            root.path(),
            "left-code-mode",
            &[record(true), record(false)].join("\n"),
        );
        assert!(!code_mode_in(&projects, "left-code-mode"), "newest wins");

        // A conversation without a marker resumes with ordinary SDK settings.
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(root.path(), "plain", &transcript());
        assert!(!code_mode_in(&projects, "plain"));
        assert!(!code_mode_in(&projects, "missing"));
        // The record's own value is read, never a mention of it inside someone's message.
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(
            root.path(),
            "quoted",
            r#"{"type":"user","message":{"role":"user","content":"{\"type\":\"repl-mode\",\"replMode\":true}"}}"#,
        );
        assert!(!code_mode_in(&projects, "quoted"));
    }

    #[test]
    fn names_a_session_from_the_newest_human_prompt() {
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(root.path(), "session-one", &transcript());
        // Not the tool result, not the caveat, not the slash command, not the notification.
        assert_eq!(
            recent_prompt_in(&projects, "session-one", 200).as_deref(),
            Some("asked in blocks")
        );
    }

    /// Both shapes Claude writes the mode in, plus a change part-way through and a value from
    /// no vocabulary Ciao knows.
    #[test]
    fn reads_the_mode_the_conversation_was_last_running_under() {
        let root = tempfile::tempdir().unwrap();
        let body = [
            r#"{"type":"permission-mode","permissionMode":"default","sessionId":"s"}"#,
            r#"{"type":"user","permissionMode":"default","message":{"role":"user","content":"hi"}}"#,
            r#"{"type":"permission-mode","permissionMode":"bypassPermissions","sessionId":"s"}"#,
            r#"{"type":"assistant","message":{"role":"assistant","content":"ok"}}"#,
        ]
        .join("\n");
        let projects = write_transcript(root.path(), "session-mode", &body);
        assert_eq!(
            recent_permission_mode_in(&projects, "session-mode").as_deref(),
            Some("bypassPermissions"),
            "newest wins, and a dedicated record counts as much as an inline one"
        );

        // A mode outside the pinned SDK's union is unreadable rather than forwarded: a promoted
        // worker must never be handed a permission it was not deliberately taught.
        let invented = format!(
            "{body}\n{}",
            r#"{"type":"permission-mode","permissionMode":"yolo","sessionId":"s"}"#
        );
        let projects = write_transcript(root.path(), "session-invented", &invented);
        assert_eq!(
            recent_permission_mode_in(&projects, "session-invented").as_deref(),
            Some("bypassPermissions"),
            "an unknown mode is skipped, not passed through and not fatal"
        );

        // A conversation that never recorded one is absent, not defaulted here: the caller
        // decides what an unknown mode means.
        let projects = write_transcript(root.path(), "session-silent", &transcript());
        assert_eq!(recent_permission_mode_in(&projects, "session-silent"), None);
    }

    #[test]
    fn absent_when_no_transcript_holds_the_session() {
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(root.path(), "session-one", &transcript());
        assert_eq!(recent_prompt_in(&projects, "session-two", 200), None);
    }

    #[test]
    fn absent_when_every_entry_is_machinery() {
        let root = tempfile::tempdir().unwrap();
        let machinery = transcript()
            .lines()
            .filter(|line| !line.contains(r#""promptSource":"typed""#))
            .collect::<Vec<_>>()
            .join("\n");
        let projects = write_transcript(root.path(), "session-three", &machinery);
        assert_eq!(recent_prompt_in(&projects, "session-three", 200), None);
    }

    #[test]
    fn refuses_a_session_id_that_is_not_an_opaque_id() {
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(root.path(), "session-one", &transcript());
        assert_eq!(recent_prompt_in(&projects, "../session-one", 200), None);
    }

    #[test]
    fn reports_only_the_first_line_bounded() {
        let root = tempfile::tempdir().unwrap();
        let long = "x".repeat(400);
        let projects = write_transcript(
            root.path(),
            "session-four",
            &format!(
                r#"{{"type":"user","promptSource":"typed","message":{{"role":"user","content":"\n\n{long}\nsecond line"}}}}"#
            ),
        );
        assert_eq!(
            recent_prompt_in(&projects, "session-four", 200).unwrap(),
            "x".repeat(200)
        );
    }

    /// A transcript larger than the tail bound still names itself from its newest prompt.
    #[test]
    fn scans_the_tail_of_an_oversized_transcript() {
        let root = tempfile::tempdir().unwrap();
        let filler = format!(
            r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"tool_result","content":"{}"}}]}}}}"#,
            "f".repeat(4096)
        );
        let mut body = vec![
            r#"{"type":"user","promptSource":"typed","message":{"role":"user","content":"buried past the tail bound"}}"#
                .to_string(),
        ];
        for _ in 0..300 {
            body.push(filler.clone());
        }
        body.push(
            r#"{"type":"user","promptSource":"queued","message":{"role":"user","content":"within the tail"}}"#
                .to_string(),
        );
        let projects = write_transcript(root.path(), "session-five", &body.join("\n"));
        assert_eq!(
            recent_prompt_in(&projects, "session-five", 200).as_deref(),
            Some("within the tail")
        );
    }

    #[test]
    fn recent_prompt_cache_reuses_unchanged_files_invalidates_on_write_and_is_bounded() {
        let root = tempfile::tempdir().unwrap();
        let projects = write_transcript(root.path(), "cached-session", &transcript());
        assert_eq!(
            recent_prompt_in(&projects, "cached-session", 200).as_deref(),
            Some("asked in blocks")
        );
        // Second call hits the cache for the unchanged (path, len, mtime, limit).
        let file = projects.join("-Users-someone-work/cached-session.jsonl");
        let key = prompt_cache_key(&file, 200).unwrap();
        assert_eq!(
            RECENT_PROMPT_CACHE.lock().get(&key),
            Some(Some("asked in blocks".to_owned()))
        );
        // Appending a newer prompt changes len/mtime and invalidates the cache.
        let mut updated = fs::read_to_string(&file).unwrap();
        updated.push_str(
            "\n{\"type\":\"user\",\"promptSource\":\"typed\",\"message\":{\"role\":\"user\",\"content\":\"brand new prompt\"}}",
        );
        fs::write(&file, updated).unwrap();
        assert_eq!(
            recent_prompt_in(&projects, "cached-session", 200).as_deref(),
            Some("brand new prompt")
        );

        let mut cache = RecentPromptCache::default();
        for index in 0..(MAX_RECENT_PROMPT_CACHE_ENTRIES + 32) {
            cache.insert(
                RecentPromptCacheKey {
                    path: PathBuf::from(format!("/tmp/session-{index}.jsonl")),
                    len: 10,
                    mtime_secs: index as i64,
                    mtime_nanos: 0,
                    limit: 200,
                },
                Some(format!("p-{index}")),
            );
        }
        assert_eq!(cache.entries.len(), MAX_RECENT_PROMPT_CACHE_ENTRIES);
        assert_eq!(cache.order.len(), MAX_RECENT_PROMPT_CACHE_ENTRIES);
    }
}
