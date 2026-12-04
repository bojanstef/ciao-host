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
    io::{Read, Seek, SeekFrom},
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

/// Where `vendor_session_id`'s transcript lives, when Claude has one on disk.
pub(crate) fn session_transcript_path(vendor_session_id: &str) -> Option<PathBuf> {
    transcript_path(&claude_projects_dir()?, vendor_session_id)
}

/// Claude's own name for `vendor_session_id`: the one `/rename` gave it (`custom-title`), else
/// the one Claude wrote (`ai-title`), cleaned by `agent_protocol::bounded_title`. Claude
/// re-appends both records every few dozen lines (observed on 2.1.335), so the same tail the
/// prompt is read from holds them. `None` when there is no transcript or no name yet.
pub(crate) fn session_title(vendor_session_id: &str) -> Option<String> {
    session_title_in(&claude_projects_dir()?, vendor_session_id)
}

fn session_title_in(projects: &Path, vendor_session_id: &str) -> Option<String> {
    let path = located_transcript(projects, vendor_session_id)?;
    // The limit slot in the key is spent on telling titles from prompts in one shared cache.
    let key = prompt_cache_key(&path, TITLE_CACHE_SLOT);
    if let Some(key) = key.as_ref()
        && let Some(cached) = RECENT_PROMPT_CACHE.lock().get(key)
    {
        return cached;
    }
    let text = read_tail(&path)?;
    let mut generated = None;
    let mut chosen = None;
    // Newest first. A cheap substring test keeps the JSON parser off the tool results.
    for line in text
        .lines()
        .rev()
        .filter(|line| line.contains(TITLE_RECORD_MARK))
    {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match title_record(&entry) {
            Some(TitleRecord::Custom(title)) => {
                chosen = Some(title);
                break;
            }
            Some(TitleRecord::Generated(title)) => {
                generated.get_or_insert(title);
            }
            None => {}
        }
    }
    let title = chosen.or(generated);
    if let Some(key) = key {
        RECENT_PROMPT_CACHE.lock().insert(key, title.clone());
    }
    title
}

/// Both title records end their type name with this; nothing else Claude writes is parsed here.
const TITLE_RECORD_MARK: &str = "-title\"";
/// Prompt limits are byte counts no larger than a few hundred; a title lookup can never collide.
const TITLE_CACHE_SLOT: usize = usize::MAX;

enum TitleRecord {
    Custom(String),
    Generated(String),
}

/// A title record whose name field is missing or not a string is the vendor reshaping it: tallied
/// for Spec 017 under its own surface, and read as no name.
fn title_record(entry: &Value) -> Option<TitleRecord> {
    let (field, custom) = match entry.get("type").and_then(Value::as_str)? {
        "custom-title" => ("customTitle", true),
        "ai-title" => ("aiTitle", false),
        _ => return None,
    };
    let Some(raw) = entry.get(field).and_then(Value::as_str) else {
        let name = if custom { "custom-title" } else { "ai-title" };
        crate::drift::note("claude", "transcript_title", "invalid", name, None);
        return None;
    };
    let title = crate::agent_protocol::bounded_title(raw)?;
    Some(if custom {
        TitleRecord::Custom(title)
    } else {
        TitleRecord::Generated(title)
    })
}

const MAX_TRANSCRIPT_PATH_CACHE_ENTRIES: usize = 128;

/// Session ID → transcript, remembered because a title is read on every listing and the search
/// below stats one candidate per project directory, of which there can be dozens. A remembered path
/// is used only while it is still a file, so a moved transcript is searched for again.
static TRANSCRIPT_PATHS: LazyLock<Mutex<HashMap<(PathBuf, String), PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn located_transcript(projects: &Path, vendor_session_id: &str) -> Option<PathBuf> {
    let key = (projects.to_path_buf(), vendor_session_id.to_owned());
    if let Some(path) = TRANSCRIPT_PATHS.lock().get(&key).cloned()
        && path.is_file()
    {
        return Some(path);
    }
    let path = transcript_path(projects, vendor_session_id)?;
    let mut paths = TRANSCRIPT_PATHS.lock();
    if paths.len() >= MAX_TRANSCRIPT_PATH_CACHE_ENTRIES {
        paths.clear();
    }
    paths.insert(key, path.clone());
    Some(path)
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

    /// Claude's two title records as 2.1.335 writes them, among the lines around them.
    fn titled(records: &[&str]) -> String {
        let mut body = transcript();
        for record in records {
            body.push('\n');
            body.push_str(record);
        }
        body
    }

    #[test]
    fn names_a_session_from_the_newest_title_claude_wrote() {
        let root = tempfile::tempdir().unwrap();
        let body = titled(&[
            r#"{"type":"ai-title","aiTitle":"First guess","sessionId":"titled-one"}"#,
            r#"{"type":"assistant","message":{"role":"assistant","content":"more work"}}"#,
            r#"{"type":"ai-title","aiTitle":"Ciao app tab descriptions","sessionId":"titled-one"}"#,
        ]);
        let projects = write_transcript(root.path(), "titled-one", &body);
        assert_eq!(
            session_title_in(&projects, "titled-one").as_deref(),
            Some("Ciao app tab descriptions")
        );
    }

    /// `/rename` is the person naming it; Claude's own guess never outranks that, even newer.
    #[test]
    fn a_name_the_person_gave_outranks_the_one_claude_wrote() {
        let root = tempfile::tempdir().unwrap();
        let body = titled(&[
            r#"{"type":"custom-title","customTitle":"Look around","sessionId":"titled-two"}"#,
            r#"{"type":"ai-title","aiTitle":"Repository exploration","sessionId":"titled-two"}"#,
        ]);
        let projects = write_transcript(root.path(), "titled-two", &body);
        assert_eq!(
            session_title_in(&projects, "titled-two").as_deref(),
            Some("Look around")
        );
    }

    #[test]
    fn a_title_is_cleaned_to_one_bounded_line_and_a_blank_one_is_no_name() {
        let root = tempfile::tempdir().unwrap();
        let long = "t".repeat(400);
        let body = titled(&[&format!(
            r#"{{"type":"ai-title","aiTitle":"\n {long}\tend\nsecond line","sessionId":"titled-three"}}"#
        )]);
        let projects = write_transcript(root.path(), "titled-three", &body);
        let title = session_title_in(&projects, "titled-three").unwrap();
        assert_eq!(title, "t".repeat(crate::agent_protocol::MAX_TITLE_BYTES));

        let blank = titled(&[r#"{"type":"ai-title","aiTitle":"  \n ","sessionId":"titled-four"}"#]);
        let projects = write_transcript(root.path(), "titled-four", &blank);
        assert_eq!(session_title_in(&projects, "titled-four"), None);
        // No title record at all: unnamed, not the prompt.
        let projects = write_transcript(root.path(), "titled-five", &transcript());
        assert_eq!(session_title_in(&projects, "titled-five"), None);
    }

    /// A rename lands on the next read: the cache is keyed on the file's length and mtime.
    #[test]
    fn a_new_title_replaces_the_cached_one() {
        let root = tempfile::tempdir().unwrap();
        let body = titled(&[r#"{"type":"ai-title","aiTitle":"Before","sessionId":"titled-six"}"#]);
        let projects = write_transcript(root.path(), "titled-six", &body);
        assert_eq!(
            session_title_in(&projects, "titled-six").as_deref(),
            Some("Before")
        );
        let file = projects.join("-Users-someone-work/titled-six.jsonl");
        let mut updated = fs::read_to_string(&file).unwrap();
        updated.push_str(
            r#"
{"type":"custom-title","customTitle":"After","sessionId":"titled-six"}"#,
        );
        fs::write(&file, updated).unwrap();
        assert_eq!(
            session_title_in(&projects, "titled-six").as_deref(),
            Some("After")
        );
        // The prompt shares the cache and is not mistaken for the title, nor the reverse.
        assert_eq!(
            recent_prompt_in(&projects, "titled-six", 200).as_deref(),
            Some("asked in blocks")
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
