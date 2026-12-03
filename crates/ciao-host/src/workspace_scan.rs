//! Git-repository discovery and keyed opaque workspace IDs (Spec 026).
//!
//! Deliberately not a filesystem browser. A repository checkout is the unit people delegate an
//! agent into, and paths never leave the host: `WorkspaceDirectory` hashes each checkout path
//! under a host-private 32-byte key (`workspace-key.json`, migrated seamlessly from legacy
//! `agent-managed.json` when upgrading) so existing `peers.json` grants continue to resolve the
//! exact same 32-hex `workspace_id`s.

use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    agent_protocol::{
        AGENT_PROTOCOL_VERSION, AgentWorkspaceList, MAX_WORKSPACE_LABEL_BYTES,
        MAX_WORKSPACE_LIST_BYTES, MAX_WORKSPACE_LIST_ENTRIES, WorkspaceDescriptor,
    },
    storage::{atomic_write_private, validate_private_file},
};

pub(crate) const WORKSPACE_KEY_FILE_NAME: &str = "workspace-key.json";
pub(crate) const LEGACY_AGENT_MANAGED_FILE_NAME: &str = "agent-managed.json";

/// Directories never descended into. Everything hidden is already skipped, which covers
/// `.Trash`, `.cache`, and the rest; these are the unhidden trees worth naming.
///
/// Opening `~/Pictures` or `~/Music` on macOS provokes TCC prompts on a headless host, so media
/// folders are skipped explicitly.
const SKIPPED_DIRECTORIES: &[&str] = &["Library", "node_modules", "Pictures", "Music", "Movies"];

/// How deep below home a checkout is still found: `~/a/b/c` yes, `~/a/b/c/d` no.
const MAX_DEPTH: usize = 3;

/// Hard ceiling on directories opened per scan.
const MAX_VISITS: usize = 2_000;

/// Matches the protocol's own workspace-list cap.
const MAX_RESULTS: usize = 64;

/// Ceiling on a blocking scan so a hung network mount cannot stall peer RPCs indefinitely.
const WORKSPACE_SCAN_DEADLINE: Duration = Duration::from_secs(3);

const WORKSPACE_KEY_VERSION: u8 = 1;
const WORKSPACE_ID_DOMAIN: &[u8] = b"ciao-managed-workspace-v1\0";
const MAX_KEY_FILE_BYTES: u64 = 4 * 1024;
const MAX_LEGACY_MANAGED_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceKeyFile {
    v: u8,
    key: String,
}

/// Permissive reader for legacy `agent-managed.json` so upgrading hosts inherit their exact
/// workspace key while ignoring retired `records` and `lifecycle` arrays.
#[derive(Debug, Deserialize)]
struct LegacyManagedKeyFile {
    v: u8,
    key: String,
}

#[derive(Clone, Debug)]
pub(crate) struct WorkspaceDirectory {
    key: Arc<[u8; 32]>,
    home: PathBuf,
}

impl WorkspaceDirectory {
    pub(crate) fn load(state_dir: &Path, home: PathBuf) -> Result<Self> {
        let key_path = state_dir.join(WORKSPACE_KEY_FILE_NAME);
        let key = if key_path.exists() {
            read_key_file(&key_path)?
        } else {
            let legacy_path = state_dir.join(LEGACY_AGENT_MANAGED_FILE_NAME);
            let key = if legacy_path.exists() {
                read_legacy_managed_key(&legacy_path)?
            } else {
                rand::random::<[u8; 32]>()
            };
            persist_key_file(&key_path, &key)?;
            key
        };
        Ok(Self {
            key: Arc::new(key),
            home,
        })
    }

    pub(crate) fn workspace_id(&self, path: &Path) -> String {
        compute_workspace_id(&self.key, path)
    }

    async fn scan_home(&self) -> WorkspaceScan {
        let home = self.home.clone();
        match tokio::time::timeout(
            WORKSPACE_SCAN_DEADLINE,
            tokio::task::spawn_blocking(move || discover_git_workspaces(&home)),
        )
        .await
        {
            Ok(Ok(scan)) => scan,
            Ok(Err(error)) => {
                tracing::warn!(%error, "workspace scan task failed; reporting incomplete scan");
                WorkspaceScan {
                    paths: Vec::new(),
                    denied: true,
                }
            }
            Err(_) => {
                tracing::warn!(
                    deadline_secs = WORKSPACE_SCAN_DEADLINE.as_secs(),
                    "workspace scan exceeded deadline; reporting incomplete scan"
                );
                WorkspaceScan {
                    paths: Vec::new(),
                    denied: true,
                }
            }
        }
    }

    pub(crate) async fn workspaces(&self) -> AgentWorkspaceList {
        let discovered = self.scan_home().await;
        let paths: Vec<PathBuf> = discovered
            .paths
            .into_iter()
            .filter(|path| path.is_dir())
            .collect();
        let labels = workspace_labels(&paths, &self.home);
        let mut workspaces = Vec::new();
        let mut omitted_workspaces = 0u32;
        let mut approx_bytes = 64usize;
        for (path, display_label) in paths.into_iter().zip(labels) {
            let descriptor = WorkspaceDescriptor {
                workspace_id: self.workspace_id(&path),
                display_label,
            };
            let entry_bytes = descriptor.workspace_id.len() + descriptor.display_label.len() + 48;
            if workspaces.len() >= MAX_WORKSPACE_LIST_ENTRIES
                || approx_bytes + entry_bytes > MAX_WORKSPACE_LIST_BYTES
            {
                omitted_workspaces += 1;
                continue;
            }
            approx_bytes += entry_bytes;
            workspaces.push(descriptor);
        }
        AgentWorkspaceList {
            v: AGENT_PROTOCOL_VERSION,
            message_type: "agent_workspace_list".into(),
            workspaces,
            omitted_workspaces,
            scan_incomplete: discovered.denied,
        }
    }

    pub(crate) async fn resolve_workspace(&self, workspace_id: &str) -> Option<(PathBuf, String)> {
        let discovered = self.scan_home().await;
        let paths: Vec<PathBuf> = discovered
            .paths
            .into_iter()
            .filter(|path| path.is_dir())
            .collect();
        let labels = workspace_labels(&paths, &self.home);
        paths
            .into_iter()
            .zip(labels)
            .find(|(path, _)| self.workspace_id(path) == workspace_id)
    }
}

pub(crate) fn compute_workspace_id(key: &[u8; 32], path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(WORKSPACE_ID_DOMAIN);
    hasher.update(key);
    let value = path.to_string_lossy();
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
    hex(&hasher.finalize())[..32].to_owned()
}

fn read_key_file(path: &Path) -> Result<[u8; 32]> {
    validate_private_file(path)?;
    let bytes = read_bounded(path, MAX_KEY_FILE_BYTES, "workspace key file")?;
    let parsed: WorkspaceKeyFile =
        serde_json::from_slice(&bytes).context("workspace key file is malformed")?;
    if parsed.v != WORKSPACE_KEY_VERSION {
        bail!("unsupported workspace key version {}", parsed.v);
    }
    decode_key_hex(&parsed.key)
}

fn read_legacy_managed_key(path: &Path) -> Result<[u8; 32]> {
    validate_private_file(path)?;
    let bytes = read_bounded(
        path,
        MAX_LEGACY_MANAGED_FILE_BYTES,
        "legacy managed workspace file",
    )?;
    let parsed: LegacyManagedKeyFile =
        serde_json::from_slice(&bytes).context("legacy managed workspace file is malformed")?;
    if parsed.v != WORKSPACE_KEY_VERSION {
        bail!("unsupported legacy managed workspace version {}", parsed.v);
    }
    decode_key_hex(&parsed.key)
}

fn persist_key_file(path: &Path, key: &[u8; 32]) -> Result<()> {
    let file = WorkspaceKeyFile {
        v: WORKSPACE_KEY_VERSION,
        key: hex(key),
    };
    let mut encoded = serde_json::to_vec_pretty(&file)?;
    encoded.push(b'\n');
    atomic_write_private(path, &encoded)
}

fn read_bounded(path: &Path, cap: u64, label: &str) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).with_context(|| format!("inspect {label}"))?;
    if metadata.len() > cap {
        bail!("{label} exceeds its size bound");
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(cap + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        bail!("{label} exceeds its size bound");
    }
    Ok(bytes)
}

fn decode_key_hex(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("workspace key is invalid");
    }
    let mut key = [0u8; 32];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| anyhow!("workspace key is invalid"))?;
    }
    Ok(key)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Each checkout's label: its directory name, with the parent prefixed only when two names
/// collide. Restored from the managed directory this module replaced (`4080f54`), including its
/// privacy rule: the parent is never home itself or anything named like the account.
fn workspace_labels(paths: &[PathBuf], home: &Path) -> Vec<String> {
    let bases: Vec<String> = paths.iter().map(|path| workspace_label(path)).collect();
    paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let base = &bases[index];
            let collides = bases
                .iter()
                .enumerate()
                .any(|(other, name)| other != index && name == base);
            match parent_label(path, home).filter(|_| collides) {
                // Over the bound the parent is dropped rather than the tail trimmed: trimming
                // eats the project name, which is the only part anyone was reading.
                Some(parent) if parent.len() + 1 + base.len() <= MAX_WORKSPACE_LABEL_BYTES => {
                    format!("{parent}/{base}")
                }
                _ => base.clone(),
            }
        })
        .collect()
}

/// The immediate parent directory's own name, when naming it says something about the project
/// and nothing about the account.
fn parent_label(path: &Path, home: &Path) -> Option<String> {
    let parent = path.parent()?;
    if parent == home {
        return None;
    }
    let name = parent.file_name()?.to_string_lossy().into_owned();
    // A path outside home whose parent happens to be named like home's last component — the
    // account name — is refused on the name as well as on the path.
    if home
        .file_name()
        .is_some_and(|home_name| home_name == name.as_str())
    {
        return None;
    }
    Some(name).filter(|name| !name.is_empty())
}

fn workspace_label(path: &Path) -> String {
    let label = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "workspace".into());
    let mut bounded = label;
    while bounded.len() > MAX_WORKSPACE_LABEL_BYTES {
        bounded.pop();
    }
    if bounded.is_empty() {
        "workspace".into()
    } else {
        bounded
    }
}

/// What one walk of home found, and whether it was allowed to see all of it.
#[derive(Debug, Default)]
pub(crate) struct WorkspaceScan {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) denied: bool,
}

/// Every git checkout under `home`, most recently touched first.
pub(crate) fn discover_git_workspaces(home: &Path) -> WorkspaceScan {
    let mut found: Vec<(SystemTime, PathBuf)> = Vec::new();
    let mut stack = vec![(home.to_path_buf(), 0usize)];
    let mut visits = 0usize;
    let mut denied = false;
    while let Some((directory, depth)) = stack.pop() {
        if visits >= MAX_VISITS {
            break;
        }
        visits += 1;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                denied |= error.kind() == std::io::ErrorKind::PermissionDenied;
                continue;
            }
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') || SKIPPED_DIRECTORIES.contains(&name) {
                continue;
            }
            let path = entry.path();
            let marker = path.join(".git");
            if marker.exists() {
                found.push((touched_at(&marker), path));
                continue;
            }
            if depth + 1 < MAX_DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }
    found.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    found.truncate(MAX_RESULTS);
    WorkspaceScan {
        paths: found.into_iter().map(|(_, path)| path).collect(),
        denied,
    }
}

fn touched_at(marker: &Path) -> SystemTime {
    fs::metadata(marker)
        .and_then(|metadata| metadata.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn repo(root: &Path, relative: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.join(".git")).unwrap();
    }

    #[test]
    fn finds_checkouts_and_skips_what_it_should() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        repo(home, "project");
        repo(home, "code/org/deep");
        repo(home, "code/org/too/far");
        repo(home, "project/vendored");
        repo(home, ".config/dotfiles");
        repo(home, "Library/Caches/thing");
        repo(home, "node_modules/package");
        repo(home, "Pictures/Photos Library.photoslibrary/repo");
        repo(home, "Music/project");
        repo(home, "Movies/project");
        fs::create_dir_all(home.join("Documents/notes")).unwrap();

        let found = discover_git_workspaces(home);

        assert!(!found.denied, "nothing here refuses to be read");
        let mut names: Vec<_> = found
            .paths
            .iter()
            .map(|path| {
                path.strip_prefix(home)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["code/org/deep".to_owned(), "project".to_owned()]
        );
    }

    fn worktree(root: &Path, relative: &str, modified: SystemTime) {
        let path = root.join(relative);
        fs::create_dir_all(&path).unwrap();
        let marker = fs::File::create(path.join(".git")).unwrap();
        marker.set_modified(modified).unwrap();
    }

    #[test]
    fn ranks_most_recently_touched_first() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        worktree(
            home,
            "older",
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
        );
        worktree(
            home,
            "newer",
            SystemTime::UNIX_EPOCH + Duration::from_secs(2_000),
        );

        let found = discover_git_workspaces(home);

        assert_eq!(found.paths, vec![home.join("newer"), home.join("older")]);
    }

    #[test]
    fn a_missing_home_is_an_empty_list_not_a_failure() {
        let found = discover_git_workspaces(Path::new("/nonexistent/ciao-scan"));
        assert!(found.paths.is_empty());
        assert!(!found.denied);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_that_refuses_to_be_read_is_reported_not_hidden() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        repo(home, "visible");
        let refused = home.join("refused");
        fs::create_dir_all(&refused).unwrap();
        fs::set_permissions(&refused, fs::Permissions::from_mode(0o000)).unwrap();

        let directory = WorkspaceDirectory::load(home, home.to_owned()).unwrap();
        let found = discover_git_workspaces(home);
        let listed = directory.workspaces().await;

        fs::set_permissions(&refused, fs::Permissions::from_mode(0o755)).unwrap();
        listed.validate().unwrap();
        assert!(listed.scan_incomplete);
        assert_eq!(listed.workspaces.len(), 1);
        assert_eq!(listed.workspaces[0].display_label, "visible");
        assert!(found.denied, "a refused directory must be reported");
        assert_eq!(
            found.paths,
            vec![home.join("visible")],
            "what could be read is still returned"
        );
    }

    #[tokio::test]
    async fn a_checkout_in_home_never_takes_the_account_name_as_its_parent() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("fixture-account");
        repo(&home, "ciao");
        repo(&home, "Developer/ciao");
        let directory = WorkspaceDirectory::load(temp.path(), home).unwrap();

        let mut labels: Vec<_> = directory
            .workspaces()
            .await
            .workspaces
            .into_iter()
            .map(|row| row.display_label)
            .collect();
        labels.sort();
        assert_eq!(labels, ["Developer/ciao", "ciao"]);
    }

    #[tokio::test]
    async fn migrates_legacy_agent_managed_key_so_existing_peer_grants_resolve_identical_ids() {
        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let home = temp.path().join("home");
        fs::create_dir_all(&state_dir).unwrap();
        repo(&home, "ciao");
        repo(&home, "work/app");
        repo(&home, "oss/app");

        let legacy_key = [0x42u8; 32];
        let legacy_json = serde_json::json!({
            "v": 1,
            "key": hex(&legacy_key),
            "records": [{"session_id": "retired-managed-row"}],
            "lifecycle": [{"command_id": "retired-cmd"}]
        });
        atomic_write_private(
            &state_dir.join(LEGACY_AGENT_MANAGED_FILE_NAME),
            serde_json::to_string_pretty(&legacy_json)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();

        // Pinned to the value 4080f54's managed directory derived (same domain, key and path
        // encoding): a peer's saved grant names this exact string, so it may never drift.
        assert_eq!(
            compute_workspace_id(&legacy_key, Path::new("/fixture/home/ciao")),
            "16cf455033d137f8fc66e99056dd1597"
        );
        let expected_ciao_id = compute_workspace_id(&legacy_key, &home.join("ciao"));
        let directory = WorkspaceDirectory::load(&state_dir, home.clone()).unwrap();
        assert!(state_dir.join(WORKSPACE_KEY_FILE_NAME).exists());
        assert_eq!(directory.workspace_id(&home.join("ciao")), expected_ciao_id);

        let listed = directory.workspaces().await;
        listed.validate().unwrap();
        assert!(!listed.scan_incomplete);
        assert_eq!(listed.workspaces.len(), 3);
        let labels: Vec<&str> = listed
            .workspaces
            .iter()
            .map(|row| row.display_label.as_str())
            .collect();
        assert!(labels.contains(&"ciao"));
        assert!(labels.contains(&"work/app"));
        assert!(labels.contains(&"oss/app"));

        assert!(directory.resolve_workspace(&"a".repeat(32)).await.is_none());
        let resolved = directory
            .resolve_workspace(&expected_ciao_id)
            .await
            .unwrap();
        assert_eq!(resolved, (home.join("ciao"), "ciao".to_owned()));

        // Reloading after legacy file removal still resolves the exact same ID from workspace-key.json.
        fs::remove_file(state_dir.join(LEGACY_AGENT_MANAGED_FILE_NAME)).unwrap();
        let reloaded = WorkspaceDirectory::load(&state_dir, home.clone()).unwrap();
        assert_eq!(reloaded.workspace_id(&home.join("ciao")), expected_ciao_id);
    }
}
