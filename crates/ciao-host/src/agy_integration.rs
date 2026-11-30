//! Merge-safe installation of Ciao's owned Antigravity CLI (`agy`) hooks.
//!
//! Antigravity loads global lifecycle hooks from `~/.gemini/config/hooks.json`, where each
//! top-level key is a named hook group (for example `orca-status`). Ciao owns only its single
//! named key (`ciao-agent-session`), preserves every other hook untouched, and never modifies
//! `settings.json`, skills, rules, plugins, credentials, or session data.

use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::{
    agent_protocol::{VendorVersionState, classify_vendor_version},
    agy_adapter::PINNED_AGY_VERSION,
    install::stable_binary_path,
    storage::{CiaoPaths, atomic_write_private},
};

const HOOKS_FILE_NAME: &str = "hooks.json";
const CIAO_HOOK_KEY: &str = "ciao-agent-session";
const HOOK_ARGUMENT: &str = "__agy-hook";
const HOOK_TIMEOUT_SECONDS: u64 = 5;
const MAX_HOOKS_FILE_BYTES: u64 = 512 * 1024;
const MAX_VERSION_OUTPUT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgyIntegrationStatus {
    NotInstalled,
    Installed,
    UpdateAvailable,
    AgyUnavailable,
    /// Spec 017 §3: a later 1.x minor — admitted, observed in full, drift tallied.
    AheadOfTested,
    UnsupportedAgyVersion,
}

impl AgyIntegrationStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotInstalled => "not installed",
            Self::Installed => "installed",
            Self::UpdateAvailable => "installed; update available",
            Self::AgyUnavailable => "installed; Antigravity CLI is unavailable",
            Self::AheadOfTested => {
                "installed; Antigravity CLI is newer than this Ciao was tested with (watching works, run `ciao drift` for anything unrecognized)"
            }
            Self::UnsupportedAgyVersion => {
                "installed; current Antigravity CLI version is unsupported"
            }
        }
    }
}

pub fn install_agy_hooks(paths: &CiaoPaths) -> Result<AgyIntegrationStatus> {
    require_pinned_agy_version(paths)?;
    let path = agy_hooks_path(paths);
    let expected_entry = expected_ciao_hook_entry(paths)?;
    let document = merge_ciao_hooks(read_existing(&path)?, expected_entry)?;
    write_document(&path, &document)?;
    let written = read_existing(&path)?
        .ok_or_else(|| anyhow!("the written Antigravity hooks file vanished"))?;
    if written != document {
        bail!("the written Antigravity hooks file did not match the validated content");
    }
    agy_integration_status(paths)
}

/// Refreshes an already-installed `ciao-agent-session` entry whose definition predates this Ciao
/// binary, while leaving hosts that never opted in untouched.
pub fn refresh_installed_agy_hooks(paths: &CiaoPaths) -> Result<bool> {
    let path = agy_hooks_path(paths);
    let Some(existing) = read_existing(&path)? else {
        return Ok(false);
    };
    let expected_entry = expected_ciao_hook_entry(paths)?;
    let Some(current) = existing.get(CIAO_HOOK_KEY) else {
        return Ok(false);
    };
    if current == &expected_entry {
        return Ok(false);
    }
    let updated = merge_ciao_hooks(Some(existing), expected_entry)?;
    write_document(&path, &updated)?;
    Ok(true)
}

pub fn uninstall_agy_hooks(paths: &CiaoPaths) -> Result<bool> {
    let path = agy_hooks_path(paths);
    let Some(existing) = read_existing(&path)? else {
        return Ok(false);
    };
    let pruned = remove_ciao_hooks(existing.clone());
    if pruned == existing {
        return Ok(false);
    }
    write_document(&path, &pruned)?;
    Ok(true)
}

pub fn agy_integration_status(paths: &CiaoPaths) -> Result<AgyIntegrationStatus> {
    agy_integration_status_with_version(paths, None)
}

pub(crate) fn agy_integration_status_with_version(
    paths: &CiaoPaths,
    preprobed_version: Option<Option<String>>,
) -> Result<AgyIntegrationStatus> {
    let path = agy_hooks_path(paths);
    let Some(existing) = read_existing(&path)? else {
        return Ok(AgyIntegrationStatus::NotInstalled);
    };
    let Some(current) = existing.get(CIAO_HOOK_KEY) else {
        return Ok(AgyIntegrationStatus::NotInstalled);
    };
    let expected = expected_ciao_hook_entry(paths)?;
    if current != &expected {
        return Ok(AgyIntegrationStatus::UpdateAvailable);
    }
    let version = match preprobed_version {
        Some(version) => version,
        None => installed_agy_version(paths)?,
    };
    Ok(match version {
        None => AgyIntegrationStatus::AgyUnavailable,
        Some(version) => match agy_version_state(&version) {
            VendorVersionState::Grounded | VendorVersionState::Carried => {
                AgyIntegrationStatus::Installed
            }
            VendorVersionState::Ahead => AgyIntegrationStatus::AheadOfTested,
            VendorVersionState::Unsupported => AgyIntegrationStatus::UnsupportedAgyVersion,
        },
    })
}

pub(crate) fn agy_hooks_path(paths: &CiaoPaths) -> PathBuf {
    paths.home.join(".gemini/config").join(HOOKS_FILE_NAME)
}

pub(crate) fn agy_app_data_dir(paths: &CiaoPaths) -> PathBuf {
    paths.home.join(".gemini/antigravity-cli")
}

/// The same rule `agy_hook.rs` and `agy_adapter.rs` run at registration (vendor-version-policy
/// trap #1).
pub(crate) fn agy_version_state(version: &str) -> VendorVersionState {
    classify_vendor_version(version, PINNED_AGY_VERSION)
}

pub(crate) fn agy_version_supported(version: &str) -> bool {
    agy_version_state(version).admitted()
}

pub(crate) fn require_pinned_agy_version(paths: &CiaoPaths) -> Result<()> {
    match installed_agy_version(paths)? {
        Some(version) if agy_version_supported(&version) => Ok(()),
        Some(version) => bail!(
            "Antigravity CLI {version} is installed, but this Ciao build supports {PINNED_AGY_VERSION} and later 1.x releases"
        ),
        None => bail!("Antigravity CLI (`agy`) is not available on PATH"),
    }
}

pub(crate) fn installed_agy_version(paths: &CiaoPaths) -> Result<Option<String>> {
    let Some(binary) = agy_binary(paths) else {
        return Ok(None);
    };
    let output = match crate::process::run_version_probe(&binary) {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the Antigravity CLI version"),
    };
    Ok(Some(parse_agy_version_output(&output)?))
}

pub(crate) fn parse_agy_version_output(output: &std::process::Output) -> Result<String> {
    if !output.status.success()
        || output.stdout.is_empty()
        || output.stdout.len() > MAX_VERSION_OUTPUT_BYTES
    {
        bail!("Antigravity CLI returned an invalid version response");
    }
    let text = std::str::from_utf8(&output.stdout)?;
    parse_agy_version_str(text)
}

/// Parses `agy --version` (`1.5.20`, optionally prefixed with `agy ` or `cli-`).
pub(crate) fn parse_agy_version_str(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let candidate = trimmed
        .strip_prefix("agy ")
        .or_else(|| trimmed.strip_prefix("cli-"))
        .unwrap_or(trimmed);
    let version = candidate
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default();
    if version.is_empty()
        || crate::agent_protocol::parse_version(version).is_none()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        bail!("Antigravity CLI version response is invalid");
    }
    Ok(version.into())
}

pub(crate) fn agy_binary(paths: &CiaoPaths) -> Option<PathBuf> {
    resolve_agy_binary(paths, env::var_os("PATH").as_deref())
}

fn resolve_agy_binary(paths: &CiaoPaths, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if let Some(binary) = path.and_then(|path| {
        env::split_paths(path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("agy"))
            .find(|candidate| {
                fs::metadata(candidate).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
            })
    }) {
        return Some(binary);
    }
    // `agy install` places the binary under `~/.local/bin/agy`, which launchd's minimal PATH omits.
    let candidate = paths.home.join(".local/bin/agy");
    fs::metadata(&candidate)
        .is_ok_and(|m| m.is_file() && m.uid() == current_uid() && m.mode() & 0o111 != 0)
        .then_some(candidate)
}

fn ciao_hook_command(paths: &CiaoPaths) -> Result<String> {
    let binary = stable_binary_path(paths);
    let binary = binary
        .to_str()
        .ok_or_else(|| anyhow!("Ciao's stable binary path is not UTF-8"))?;
    if binary.contains('\'') || binary.contains('\n') {
        bail!("Ciao's stable binary path cannot be quoted for an Antigravity hook");
    }
    Ok(format!("'{binary}' {HOOK_ARGUMENT}"))
}

fn expected_ciao_hook_entry(paths: &CiaoPaths) -> Result<Value> {
    let command = ciao_hook_command(paths)?;
    let handler = json!({
        "type": "command",
        "command": command,
        "timeout": HOOK_TIMEOUT_SECONDS
    });
    let tool_group = json!({
        "matcher": "*",
        "hooks": [handler.clone()]
    });
    // `PostInvocation` is intentionally omitted: it only produced a no-op heartbeat and would
    // fork a hook subprocess + IPC roundtrip on every LLM step. `agy 1.5.20` does not emit
    // `SessionEnd` either; `agy_hook.rs` still accepts both if forwarded.
    Ok(json!({
        "SessionStart": [handler.clone()],
        "PreInvocation": [handler.clone()],
        "PreToolUse": [tool_group.clone()],
        "PostToolUse": [tool_group],
        "Stop": [handler]
    }))
}

fn merge_ciao_hooks(existing: Option<Value>, entry: Value) -> Result<Value> {
    let mut document = match existing {
        Some(Value::Object(document)) => document,
        Some(_) => bail!("the Antigravity hooks file is not a JSON object"),
        None => Map::new(),
    };
    document.insert(CIAO_HOOK_KEY.into(), entry);
    Ok(Value::Object(document))
}

fn remove_ciao_hooks(existing: Value) -> Value {
    let Value::Object(mut document) = existing else {
        return existing;
    };
    document.remove(CIAO_HOOK_KEY);
    Value::Object(document)
}

fn read_existing(path: &Path) -> Result<Option<Value>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the Antigravity hooks file"),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.uid() != current_uid() {
        bail!("the Antigravity hooks file must be a same-user regular file");
    }
    if metadata.len() > MAX_HOOKS_FILE_BYTES {
        bail!("the Antigravity hooks file exceeded its byte bound");
    }
    let bytes = fs::read(path).context("read the Antigravity hooks file")?;
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        serde_json::from_slice(&bytes).context("parse the Antigravity hooks file")?,
    ))
}

fn write_document(path: &Path, document: &Value) -> Result<()> {
    let config_dir = path
        .parent()
        .ok_or_else(|| anyhow!("the Antigravity hooks file has no parent directory"))?;
    let gemini_dir = config_dir
        .parent()
        .ok_or_else(|| anyhow!("the Antigravity config directory has no parent"))?;
    ensure_owned_directory(gemini_dir, "Gemini configuration")?;
    ensure_owned_directory(config_dir, "Antigravity hooks")?;
    let mut encoded = serde_json::to_vec_pretty(document)?;
    encoded.push(b'\n');
    if encoded.len() as u64 > MAX_HOOKS_FILE_BYTES {
        bail!("the generated Antigravity hooks file exceeded its byte bound");
    }
    atomic_write_private(path, &encoded).context("write the Antigravity hooks file")
}

fn ensure_owned_directory(path: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        fs::create_dir(path).with_context(|| format!("create the {label} directory"))?;
    }
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect the {label} directory"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != current_uid() {
        bail!("the {label} directory must be a same-user regular directory");
    }
    Ok(())
}

fn current_uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::tempdir;

    use super::*;
    use crate::agent_protocol::one_minor_past;

    fn write_fake_agy(home: &Path, version: &str) {
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        let agy = bin.join("agy");
        fs::write(&agy, format!("#!/bin/sh\necho '{version}'\n")).unwrap();
        fs::set_permissions(&agy, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn install_refresh_status_and_uninstall_preserve_third_party_hooks() {
        let temp = tempdir().unwrap();
        let paths = CiaoPaths::for_home(temp.path());
        write_fake_agy(temp.path(), PINNED_AGY_VERSION);

        let hooks_path = agy_hooks_path(&paths);
        fs::create_dir_all(hooks_path.parent().unwrap()).unwrap();
        let orca = json!({
            "orca-status": {
                "Stop": [{"type": "command", "command": "/bin/true", "timeout": 10}]
            }
        });
        fs::write(&hooks_path, serde_json::to_vec_pretty(&orca).unwrap()).unwrap();

        assert_eq!(
            agy_integration_status(&paths).unwrap(),
            AgyIntegrationStatus::NotInstalled
        );
        // Refresh never opts in an uninstalled host.
        assert!(!refresh_installed_agy_hooks(&paths).unwrap());

        assert_eq!(
            install_agy_hooks(&paths).unwrap(),
            AgyIntegrationStatus::Installed
        );
        // Idempotent re-install and refresh.
        assert_eq!(
            install_agy_hooks(&paths).unwrap(),
            AgyIntegrationStatus::Installed
        );
        assert!(!refresh_installed_agy_hooks(&paths).unwrap());

        let written = read_existing(&hooks_path).unwrap().unwrap();
        assert_eq!(written["orca-status"], orca["orca-status"]);
        assert!(written[CIAO_HOOK_KEY].get("PostInvocation").is_none());
        assert!(written[CIAO_HOOK_KEY]["PreToolUse"][0]["matcher"] == "*");
        assert!(
            written[CIAO_HOOK_KEY]["Stop"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with("__agy-hook")
        );

        // Legacy installs that still wire the no-op `PostInvocation` hook report
        // UpdateAvailable and drop it on refresh.
        let mut legacy = written.clone();
        legacy[CIAO_HOOK_KEY]["PostInvocation"] = written[CIAO_HOOK_KEY]["PreInvocation"].clone();
        write_document(&hooks_path, &legacy).unwrap();
        assert_eq!(
            agy_integration_status(&paths).unwrap(),
            AgyIntegrationStatus::UpdateAvailable
        );
        assert!(refresh_installed_agy_hooks(&paths).unwrap());
        assert_eq!(
            agy_integration_status(&paths).unwrap(),
            AgyIntegrationStatus::Installed
        );
        let refreshed = read_existing(&hooks_path).unwrap().unwrap();
        assert!(refreshed[CIAO_HOOK_KEY].get("PostInvocation").is_none());

        // Stale entry triggers UpdateAvailable and refresh updates it in place.
        let mut stale = written.clone();
        stale[CIAO_HOOK_KEY]["Stop"][0]["timeout"] = json!(1);
        write_document(&hooks_path, &stale).unwrap();
        assert_eq!(
            agy_integration_status(&paths).unwrap(),
            AgyIntegrationStatus::UpdateAvailable
        );
        assert!(refresh_installed_agy_hooks(&paths).unwrap());
        assert_eq!(
            agy_integration_status(&paths).unwrap(),
            AgyIntegrationStatus::Installed
        );

        // Uninstall removes only ciao-agent-session and preserves orca-status.
        assert!(uninstall_agy_hooks(&paths).unwrap());
        assert!(!uninstall_agy_hooks(&paths).unwrap());
        let after = read_existing(&hooks_path).unwrap().unwrap();
        assert_eq!(after, orca);
    }

    #[test]
    fn install_gate_covers_later_patches_and_minors_and_refuses_major_or_older() {
        assert!(agy_version_supported(PINNED_AGY_VERSION));
        assert!(agy_version_supported("1.5.99"));
        assert!(agy_version_supported(&one_minor_past(PINNED_AGY_VERSION)));
        assert_eq!(
            agy_version_state(&one_minor_past(PINNED_AGY_VERSION)),
            VendorVersionState::Ahead
        );
        assert!(!agy_version_supported("1.4.9"));
        assert!(!agy_version_supported("2.0.0"));
        assert_eq!(parse_agy_version_str("1.5.20\n").unwrap(), "1.5.20");
        assert_eq!(parse_agy_version_str("cli-1.5.20").unwrap(), "1.5.20");
        assert!(parse_agy_version_str("not-a-version").is_err());
    }

    #[test]
    fn symlink_hooks_file_is_refused() {
        let temp = tempdir().unwrap();
        let paths = CiaoPaths::for_home(temp.path());
        write_fake_agy(temp.path(), PINNED_AGY_VERSION);
        let hooks_path = agy_hooks_path(&paths);
        fs::create_dir_all(hooks_path.parent().unwrap()).unwrap();
        let foreign = temp.path().join("foreign.json");
        fs::write(&foreign, "{}").unwrap();
        symlink(&foreign, &hooks_path).unwrap();
        assert!(install_agy_hooks(&paths).is_err());
        assert!(uninstall_agy_hooks(&paths).is_err());
    }
}
