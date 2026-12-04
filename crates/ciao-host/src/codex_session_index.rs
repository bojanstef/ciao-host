//! Codex's own names for its threads.
//!
//! Codex keeps one line per naming in `<CODEX_HOME>/session_index.jsonl`
//! (`{"id", "thread_name", "updated_at"}`, observed on 0.173.0), appended whenever a thread is
//! named or renamed, so the newest line for an ID is its name. The rollout itself does not carry
//! it. Vendor-internal and release-unstable: read leniently, and a line of another shape is
//! tallied for Spec 017 by name and skipped. Read-only; nothing here is persisted.
//!
//! This module also owns where Codex keeps its home (`codex_home`). It sits in the runtime layer
//! beside `claude_transcript`, and the Codex integration re-exports it.

use std::{
    collections::HashMap,
    env, fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
};

use parking_lot::Mutex;
use serde_json::Value;

use crate::storage::CiaoPaths;

const INDEX_FILE_NAME: &str = "session_index.jsonl";
/// A naming is about 120 bytes, so a megabyte holds thousands of them. Past it only the newest
/// namings are read, which are the live threads'.
const MAX_INDEX_TAIL_BYTES: u64 = 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
struct IndexKey {
    path: PathBuf,
    len: u64,
    modified: std::time::SystemTime,
}

/// One parse of the index: the file state it was read at, and the names in it.
type ParsedIndex = (IndexKey, Arc<HashMap<String, String>>);

/// The whole index parsed once per change to the file, since every Codex row asks on every
/// listing and the answer for all of them comes from the same read.
static PARSED: LazyLock<Mutex<Option<ParsedIndex>>> = LazyLock::new(|| Mutex::new(None));

/// Codex's name for `thread_id`, cleaned by `agent_protocol::bounded_title`. `None` when Codex
/// has not named it, or keeps no index.
pub(crate) fn thread_name(thread_id: &str) -> Option<String> {
    let paths = CiaoPaths::discover().ok()?;
    thread_name_in(&codex_home(&paths).join(INDEX_FILE_NAME), thread_id)
}

/// Codex's home directory: `CODEX_HOME` when it is set to an absolute path, else `~/.codex`.
pub(crate) fn codex_home(paths: &CiaoPaths) -> PathBuf {
    match env::var_os("CODEX_HOME") {
        Some(value) if !value.is_empty() && Path::new(&value).is_absolute() => PathBuf::from(value),
        _ => paths.home.join(".codex"),
    }
}

fn thread_name_in(index: &Path, thread_id: &str) -> Option<String> {
    let metadata = fs::metadata(index).ok()?;
    let key = IndexKey {
        path: index.to_path_buf(),
        len: metadata.len(),
        modified: metadata.modified().ok()?,
    };
    let names = {
        let parsed = PARSED.lock();
        parsed
            .as_ref()
            .filter(|(cached, _)| *cached == key)
            .map(|(_, names)| Arc::clone(names))
    };
    let names = match names {
        Some(names) => names,
        None => {
            let names = Arc::new(parse_index(&read_tail(index)?));
            *PARSED.lock() = Some((key, Arc::clone(&names)));
            names
        }
    };
    names.get(thread_id).cloned()
}

fn read_tail(path: &Path) -> Option<(String, bool)> {
    let mut file = fs::File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    let offset = length.saturating_sub(MAX_INDEX_TAIL_BYTES);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_INDEX_TAIL_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some((String::from_utf8_lossy(&bytes).into_owned(), offset > 0))
}

/// Later lines win. A tail that starts mid-file drops its first, possibly cut, line unread.
fn parse_index((text, cut): &(String, bool)) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let mut invalid = 0;
    for line in text.lines().skip(usize::from(*cut)) {
        if line.trim().is_empty() {
            continue;
        }
        let entry = serde_json::from_str::<Value>(line).ok();
        let fields = entry.as_ref().and_then(|entry| {
            Some((
                entry.get("id")?.as_str()?,
                entry.get("thread_name")?.as_str()?,
            ))
        });
        let Some((id, raw)) = fields else {
            invalid += 1;
            continue;
        };
        match crate::agent_protocol::bounded_title(raw) {
            Some(name) => names.insert(id.to_owned(), name),
            // A cleared name unnames the thread rather than leaving the older one standing.
            None => names.remove(id),
        };
    }
    crate::drift::note_by("codex", "session_index", "invalid", "record", None, invalid);
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_index(dir: &Path, lines: &[&str]) -> PathBuf {
        let path = dir.join(INDEX_FILE_NAME);
        fs::write(&path, lines.join("\n")).unwrap();
        path
    }

    #[test]
    fn the_newest_naming_of_a_thread_is_its_name() {
        let root = tempfile::tempdir().unwrap();
        let index = write_index(
            root.path(),
            &[
                r#"{"id":"thread-a","thread_name":"Look around","updated_at":"2026-12-04T13:01:18Z"}"#,
                r#"{"id":"thread-b","thread_name":"List DAW options","updated_at":"2026-12-04T15:49:38Z"}"#,
                r#"{"id":"thread-a","thread_name":"Fix the reconnect wedge","updated_at":"2026-12-04T17:01:16Z"}"#,
            ],
        );
        assert_eq!(
            thread_name_in(&index, "thread-a").as_deref(),
            Some("Fix the reconnect wedge")
        );
        assert_eq!(
            thread_name_in(&index, "thread-b").as_deref(),
            Some("List DAW options")
        );
        assert_eq!(thread_name_in(&index, "thread-c"), None);
    }

    #[test]
    fn another_shape_is_skipped_and_a_cleared_name_unnames_the_thread() {
        let root = tempfile::tempdir().unwrap();
        let index = write_index(
            root.path(),
            &[
                r#"{"id":"thread-a","thread_name":"Before"}"#,
                r#"{"id":"thread-b","name":"renamed field"}"#,
                "not json",
                r#"{"id":"thread-a","thread_name":"   "}"#,
                r#"{"id":"thread-c","thread_name":"one\nline"}"#,
            ],
        );
        assert_eq!(thread_name_in(&index, "thread-a"), None);
        assert_eq!(thread_name_in(&index, "thread-b"), None);
        assert_eq!(thread_name_in(&index, "thread-c").as_deref(), Some("one"));
        assert!(
            crate::drift::snapshot().vendors["codex"]
                .signatures
                .iter()
                .any(|note| note.surface == "session_index" && note.kind == "invalid")
        );
    }

    #[test]
    fn a_new_line_is_read_once_the_file_changes() {
        let root = tempfile::tempdir().unwrap();
        let index = write_index(
            root.path(),
            &[r#"{"id":"thread-a","thread_name":"Before"}"#],
        );
        assert_eq!(
            thread_name_in(&index, "thread-a").as_deref(),
            Some("Before")
        );
        let mut text = fs::read_to_string(&index).unwrap();
        text.push_str("\n{\"id\":\"thread-a\",\"thread_name\":\"After a rename\"}");
        fs::write(&index, text).unwrap();
        assert_eq!(
            thread_name_in(&index, "thread-a").as_deref(),
            Some("After a rename")
        );
    }

    #[test]
    fn absent_without_an_index() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            thread_name_in(&root.path().join(INDEX_FILE_NAME), "thread-a"),
            None
        );
    }
}
