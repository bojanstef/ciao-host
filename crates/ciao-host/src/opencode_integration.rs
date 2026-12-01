//! Merge-safe installation of Ciao's owned OpenCode terminal plugin.
//!
//! OpenCode 2.x loads terminal (TUI) plugins from the `plugins` list in its CLI configuration,
//! `<config>/opencode/cli.json` (the same directory OpenCode itself resolves: `XDG_CONFIG_HOME`,
//! else `~/.config`). Ciao owns exactly two things there: its plugin directory
//! (`ciao-agent-session/tui.js`, recognized by its ownership marker) and the one string entry in
//! `plugins` that names that directory. Every other key, plugin entry, and their order are
//! preserved; Ciao never touches `opencode.jsonc`, server plugins, credentials, `service.json`, or
//! session data.
//!
//! OpenCode parses `cli.json` as JSONC and rewrites it itself. Ciao edits only a file that is
//! plain JSON, and refuses (with the line to add by hand) rather than strip someone's comments.
//! A symlinked `cli.json` is refused too: an atomic replace would turn a dotfiles link into a
//! copy.

use std::{
    env, fmt, fs,
    fs::File,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
};

use crate::{
    agent_protocol::{VendorVersionState, classify_vendor_version},
    opencode_adapter::PINNED_OPENCODE_VERSION,
    storage::{CiaoPaths, atomic_write_private, validate_private_file},
};

const CLI_CONFIG_FILE_NAME: &str = "cli.json";
const CLI_CONFIG_SCHEMA: &str = "https://opencode.ai/v2/cli.json";
const PLUGIN_DIRECTORY_NAME: &str = "ciao-agent-session";
const PLUGIN_FILE_NAME: &str = "tui.js";
// Ownership survives a re-grounding, so updates still recognize the old owned file.
const OWNERSHIP_MARKER: &str = "Ciao attached Agent Session bridge for OpenCode ";
const PLUGIN_SOURCE: &str =
    include_str!("../../../integrations/opencode/ciao-agent-session/tui.js");
const MAX_PLUGIN_BYTES: u64 = 256 * 1024;
const MAX_CLI_CONFIG_BYTES: u64 = 512 * 1024;
const MAX_VERSION_OUTPUT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpencodeIntegrationStatus {
    NotInstalled,
    Installed,
    UpdateAvailable,
    OpencodeUnavailable,
    /// Spec 017 §3: a later 2.x minor — admitted, observed in full, drift tallied.
    AheadOfTested,
    UnsupportedOpencodeVersion,
}

impl OpencodeIntegrationStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotInstalled => "not installed",
            Self::Installed => "installed",
            Self::UpdateAvailable => "installed; update available",
            Self::OpencodeUnavailable => "installed; OpenCode is unavailable",
            Self::AheadOfTested => {
                "installed; OpenCode is newer than this Ciao was tested with (watching works, run `ciao drift` for anything unrecognized)"
            }
            Self::UnsupportedOpencodeVersion => {
                "installed; current OpenCode version is unsupported"
            }
        }
    }
}

pub fn install_opencode_plugin(paths: &CiaoPaths) -> Result<OpencodeIntegrationStatus> {
    require_pinned_opencode_version(paths)?;
    let layout = OpencodeLayout::resolve(paths)?;
    install_at(&layout)?;
    opencode_integration_status(paths)
}

/// Refreshes an installed plugin whose source predates this Ciao binary. A host that never opted
/// in (no owned plugin file, or no `plugins` entry naming it) is left untouched.
pub fn refresh_installed_opencode_plugin(paths: &CiaoPaths) -> Result<bool> {
    refresh_at(&OpencodeLayout::resolve(paths)?)
}

pub fn uninstall_opencode_plugin(paths: &CiaoPaths) -> Result<bool> {
    uninstall_at(&OpencodeLayout::resolve(paths)?)
}

pub fn opencode_integration_status(paths: &CiaoPaths) -> Result<OpencodeIntegrationStatus> {
    opencode_integration_status_with_version(paths, None)
}

pub(crate) fn opencode_integration_status_with_version(
    paths: &CiaoPaths,
    preprobed_version: Option<Option<String>>,
) -> Result<OpencodeIntegrationStatus> {
    match installation_at(&OpencodeLayout::resolve(paths)?)? {
        Installation::Absent => return Ok(OpencodeIntegrationStatus::NotInstalled),
        Installation::Stale => return Ok(OpencodeIntegrationStatus::UpdateAvailable),
        Installation::Current => {}
    }
    let version = match preprobed_version {
        Some(version) => version,
        None => installed_opencode_version(paths)?,
    };
    Ok(match version {
        None => OpencodeIntegrationStatus::OpencodeUnavailable,
        Some(version) => match opencode_version_state(&version) {
            VendorVersionState::Grounded | VendorVersionState::Carried => {
                OpencodeIntegrationStatus::Installed
            }
            VendorVersionState::Ahead => OpencodeIntegrationStatus::AheadOfTested,
            VendorVersionState::Unsupported => {
                OpencodeIntegrationStatus::UnsupportedOpencodeVersion
            }
        },
    })
}

/// The same rule `opencode_adapter.rs` runs at registration (vendor-version-policy trap #1).
pub(crate) fn opencode_version_state(version: &str) -> VendorVersionState {
    classify_vendor_version(version, PINNED_OPENCODE_VERSION)
}

pub(crate) fn opencode_version_supported(version: &str) -> bool {
    opencode_version_state(version).admitted()
}

pub(crate) fn require_pinned_opencode_version(paths: &CiaoPaths) -> Result<()> {
    match installed_opencode_version(paths)? {
        Some(version) if opencode_version_supported(&version) => Ok(()),
        Some(version) => bail!(
            "OpenCode {version} is installed, but this Ciao build supports {PINNED_OPENCODE_VERSION} and later 2.x releases"
        ),
        None => bail!("OpenCode (`opencode`) is not available on PATH"),
    }
}

pub(crate) fn installed_opencode_version(paths: &CiaoPaths) -> Result<Option<String>> {
    let Some(binary) = opencode_binary(paths) else {
        return Ok(None);
    };
    let output = match crate::process::run_version_probe(&binary) {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the OpenCode version"),
    };
    Ok(Some(parse_opencode_version_output(&output)?))
}

fn parse_opencode_version_output(output: &std::process::Output) -> Result<String> {
    if !output.status.success()
        || output.stdout.is_empty()
        || output.stdout.len() > MAX_VERSION_OUTPUT_BYTES
    {
        bail!("OpenCode returned an invalid version response");
    }
    parse_opencode_version_str(std::str::from_utf8(&output.stdout)?)
}

/// Parses `opencode --version`: `opencode v2.4.2` on 2.x, a bare `1.19.6` on 1.x builds.
pub(crate) fn parse_opencode_version_str(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let candidate = trimmed.strip_prefix("opencode ").unwrap_or(trimmed).trim();
    let candidate = candidate.strip_prefix('v').unwrap_or(candidate);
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
        bail!("OpenCode version response is invalid");
    }
    Ok(version.into())
}

/// The `opencode` this account runs, as the daemon can find it. launchd's `PATH` is
/// `/usr/bin:/bin:/usr/sbin:/sbin`, so after `PATH` come the install roots OpenCode documents:
/// Homebrew's prefix, `/usr/local/bin`, and the per-user installer's `~/.opencode/bin`.
pub(crate) fn opencode_binary(paths: &CiaoPaths) -> Option<PathBuf> {
    resolve_opencode_binary(paths, env::var_os("PATH").as_deref())
}

fn resolve_opencode_binary(paths: &CiaoPaths, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let executable = |candidate: &Path| {
        fs::metadata(candidate).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
    };
    if let Some(binary) = path.and_then(|path| {
        env::split_paths(path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("opencode"))
            .find(|candidate| executable(candidate))
    }) {
        return Some(binary);
    }
    if let Some(binary) = ["/opt/homebrew/bin/opencode", "/usr/local/bin/opencode"]
        .into_iter()
        .map(PathBuf::from)
        .find(|candidate| executable(candidate))
    {
        return Some(binary);
    }
    // Per-user roots count only when this account owns the file.
    [".opencode/bin/opencode", ".local/bin/opencode"]
        .into_iter()
        .map(|relative| paths.home.join(relative))
        .find(|candidate| {
            executable(candidate) && fs::metadata(candidate).is_ok_and(|m| m.uid() == current_uid())
        })
}

/// Where OpenCode reads its CLI configuration, and where Ciao's plugin lives beside it.
#[derive(Debug, Clone)]
struct OpencodeLayout {
    config_dir: PathBuf,
    cli_config: PathBuf,
    plugin_dir: PathBuf,
    plugin_file: PathBuf,
    /// The `plugins` entry: the plugin directory's absolute path, as UTF-8.
    entry: String,
}

impl OpencodeLayout {
    fn resolve(paths: &CiaoPaths) -> Result<Self> {
        Self::at(opencode_config_dir(paths)?)
    }

    fn at(config_dir: PathBuf) -> Result<Self> {
        let plugin_dir = config_dir.join(PLUGIN_DIRECTORY_NAME);
        let entry = plugin_dir
            .to_str()
            .ok_or_else(|| anyhow!("the OpenCode configuration path is not UTF-8"))?
            .to_owned();
        Ok(Self {
            cli_config: config_dir.join(CLI_CONFIG_FILE_NAME),
            plugin_file: plugin_dir.join(PLUGIN_FILE_NAME),
            plugin_dir,
            config_dir,
            entry,
        })
    }
}

fn opencode_config_dir(paths: &CiaoPaths) -> Result<PathBuf> {
    match env::var_os("XDG_CONFIG_HOME") {
        Some(value) if !value.is_empty() && Path::new(&value).is_absolute() => {
            Ok(PathBuf::from(value).join("opencode"))
        }
        _ => Ok(paths.home.join(".config/opencode")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Installation {
    Absent,
    /// Ciao's plugin or its entry exists, but not both as this build would write them.
    Stale,
    Current,
}

fn installation_at(layout: &OpencodeLayout) -> Result<Installation> {
    let plugin = read_owned_plugin(&layout.plugin_file)?;
    let listed = config_lists_plugin(layout)?;
    Ok(match (plugin, listed) {
        (None, false) => Installation::Absent,
        (Some(bytes), true) if bytes == PLUGIN_SOURCE.as_bytes() => {
            validate_private_file(&layout.plugin_file)
                .context("validate Ciao OpenCode plugin security")?;
            Installation::Current
        }
        _ => Installation::Stale,
    })
}

fn install_at(layout: &OpencodeLayout) -> Result<()> {
    validate_embedded_source()?;
    ensure_owned_directory(&layout.config_dir, "OpenCode configuration", false)?;
    ensure_owned_directory(&layout.plugin_dir, "Ciao OpenCode plugin", true)?;
    // An existing unowned file at Ciao's path is refused before anything is written.
    let previous = read_owned_plugin(&layout.plugin_file)?;
    if previous.as_deref() != Some(PLUGIN_SOURCE.as_bytes()) {
        atomic_write_private(&layout.plugin_file, PLUGIN_SOURCE.as_bytes())
            .context("install the Ciao OpenCode plugin")?;
    }
    fs::set_permissions(&layout.plugin_file, fs::Permissions::from_mode(0o600))
        .context("secure the Ciao OpenCode plugin")?;
    if read_owned_plugin(&layout.plugin_file)?.as_deref() != Some(PLUGIN_SOURCE.as_bytes()) {
        bail!("the written Ciao OpenCode plugin did not match the embedded source");
    }
    let document = match read_cli_config(&layout.cli_config)? {
        CliConfig::Missing => OrderedJson::Object(vec![(
            "$schema".into(),
            OrderedJson::String(CLI_CONFIG_SCHEMA.into()),
        )]),
        CliConfig::Json(document) => document,
        CliConfig::NotPlainJson => bail!(
            "{} has comments or trailing commas, which Ciao will not rewrite; add \"{}\" to its \"plugins\" list by hand, then run `ciao agent status opencode`",
            layout.cli_config.display(),
            layout.entry
        ),
    };
    let updated = with_plugin_entry(document, &layout.entry)?;
    write_cli_config(&layout.cli_config, &updated)?;
    if !config_lists_plugin(layout)? {
        bail!("the written OpenCode CLI configuration does not list Ciao's plugin");
    }
    Ok(())
}

fn refresh_at(layout: &OpencodeLayout) -> Result<bool> {
    let Some(existing) = read_owned_plugin(&layout.plugin_file)? else {
        return Ok(false);
    };
    if existing == PLUGIN_SOURCE.as_bytes() || !config_lists_plugin(layout)? {
        return Ok(false);
    }
    validate_embedded_source()?;
    atomic_write_private(&layout.plugin_file, PLUGIN_SOURCE.as_bytes())
        .context("refresh the Ciao OpenCode plugin")?;
    Ok(true)
}

fn uninstall_at(layout: &OpencodeLayout) -> Result<bool> {
    let mut removed = false;
    match read_cli_config(&layout.cli_config)? {
        CliConfig::Json(document) => {
            let (pruned, changed) = without_plugin_entry(document, &layout.entry);
            if changed {
                write_cli_config(&layout.cli_config, &pruned)?;
                removed = true;
            }
        }
        CliConfig::Missing => {}
        CliConfig::NotPlainJson => {
            if config_lists_plugin(layout)? {
                bail!(
                    "{} has comments or trailing commas, which Ciao will not rewrite; remove \"{}\" from its \"plugins\" list by hand, then run `ciao agent uninstall opencode` again",
                    layout.cli_config.display(),
                    layout.entry
                );
            }
        }
    }
    if read_owned_plugin(&layout.plugin_file)?.is_some() {
        fs::remove_file(&layout.plugin_file).context("remove the Ciao OpenCode plugin")?;
        removed = true;
    }
    // The directory is Ciao's; remove it only once nothing else is left in it.
    if layout.plugin_dir.is_dir()
        && fs::read_dir(&layout.plugin_dir)
            .context("inspect the Ciao OpenCode plugin directory")?
            .next()
            .is_none()
    {
        fs::remove_dir(&layout.plugin_dir).context("remove the Ciao OpenCode plugin directory")?;
    }
    if removed {
        File::open(&layout.config_dir)?.sync_all()?;
    }
    Ok(removed)
}

fn validate_embedded_source() -> Result<()> {
    if !PLUGIN_SOURCE.contains(OWNERSHIP_MARKER) || PLUGIN_SOURCE.len() as u64 > MAX_PLUGIN_BYTES {
        bail!("the embedded Ciao OpenCode plugin failed validation");
    }
    Ok(())
}

fn read_owned_plugin(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the Ciao OpenCode plugin"),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.uid() != current_uid() {
        bail!("refusing to replace an unsafe OpenCode plugin entry at Ciao's path");
    }
    if metadata.len() == 0 || metadata.len() > MAX_PLUGIN_BYTES {
        bail!("refusing to replace an unrecognized OpenCode plugin at Ciao's path");
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    File::open(path)
        .context("open the Ciao OpenCode plugin")?
        .take(MAX_PLUGIN_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read the Ciao OpenCode plugin")?;
    if bytes.len() as u64 > MAX_PLUGIN_BYTES
        || !String::from_utf8_lossy(&bytes).contains(OWNERSHIP_MARKER)
    {
        bail!("refusing to replace an OpenCode plugin Ciao does not own");
    }
    Ok(Some(bytes))
}

enum CliConfig {
    Missing,
    Json(OrderedJson),
    /// JSONC: valid to OpenCode, but not something Ciao rewrites.
    NotPlainJson,
}

fn read_cli_config_text(path: &Path) -> Result<Option<String>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the OpenCode CLI configuration"),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.uid() != current_uid() {
        bail!(
            "{} must be a same-user regular file (not a symlink) for Ciao to edit it",
            path.display()
        );
    }
    if metadata.len() > MAX_CLI_CONFIG_BYTES {
        bail!("the OpenCode CLI configuration exceeded its byte bound");
    }
    let text = fs::read_to_string(path).context("read the OpenCode CLI configuration as UTF-8")?;
    Ok(Some(text))
}

fn read_cli_config(path: &Path) -> Result<CliConfig> {
    let Some(text) = read_cli_config_text(path)? else {
        return Ok(CliConfig::Missing);
    };
    if text.trim().is_empty() {
        return Ok(CliConfig::Missing);
    }
    Ok(match serde_json::from_str::<OrderedJson>(&text) {
        Ok(document @ OrderedJson::Object(_)) => CliConfig::Json(document),
        Ok(_) => bail!("the OpenCode CLI configuration is not a JSON object"),
        Err(_) => CliConfig::NotPlainJson,
    })
}

/// Whether OpenCode would load Ciao's plugin from this configuration. A JSONC file Ciao will not
/// rewrite still counts when it names the plugin directory as a string — the line Ciao's refusal
/// tells a person to add by hand.
fn config_lists_plugin(layout: &OpencodeLayout) -> Result<bool> {
    match read_cli_config(&layout.cli_config)? {
        CliConfig::Missing => Ok(false),
        CliConfig::Json(document) => Ok(plugin_entries(&document)
            .is_some_and(|entries| entries.iter().any(|entry| entry.is_string(&layout.entry)))),
        CliConfig::NotPlainJson => {
            let quoted = serde_json::to_string(&layout.entry)?;
            Ok(
                read_cli_config_text(&layout.cli_config)?
                    .is_some_and(|text| text.contains(&quoted)),
            )
        }
    }
}

fn plugin_entries(document: &OrderedJson) -> Option<&Vec<OrderedJson>> {
    match document.get("plugins")? {
        OrderedJson::Array(entries) => Some(entries),
        _ => None,
    }
}

fn with_plugin_entry(document: OrderedJson, entry: &str) -> Result<OrderedJson> {
    let OrderedJson::Object(mut members) = document else {
        bail!("the OpenCode CLI configuration is not a JSON object");
    };
    match members.iter_mut().find(|(key, _)| key == "plugins") {
        Some((_, OrderedJson::Array(entries))) => {
            if !entries.iter().any(|existing| existing.is_string(entry)) {
                entries.push(OrderedJson::String(entry.into()));
            }
        }
        Some(_) => bail!("the OpenCode CLI configuration's \"plugins\" is not a list"),
        None => members.push((
            "plugins".into(),
            OrderedJson::Array(vec![OrderedJson::String(entry.into())]),
        )),
    }
    Ok(OrderedJson::Object(members))
}

/// Removes Ciao's entry and nothing else. A `plugins` list Ciao emptied is removed with it only
/// when Ciao was its sole entry, so the file returns to what it was before install.
fn without_plugin_entry(document: OrderedJson, entry: &str) -> (OrderedJson, bool) {
    let OrderedJson::Object(mut members) = document else {
        return (document, false);
    };
    let mut changed = false;
    let mut emptied = false;
    for (key, value) in &mut members {
        if key == "plugins"
            && let OrderedJson::Array(entries) = value
        {
            let before = entries.len();
            entries.retain(|existing| !existing.is_string(entry));
            changed = entries.len() != before;
            emptied = changed && entries.is_empty();
        }
    }
    if emptied {
        members.retain(|(key, _)| key != "plugins");
    }
    (OrderedJson::Object(members), changed)
}

fn write_cli_config(path: &Path, document: &OrderedJson) -> Result<()> {
    let mut encoded = serde_json::to_vec_pretty(document)?;
    encoded.push(b'\n');
    if encoded.len() as u64 > MAX_CLI_CONFIG_BYTES {
        bail!("the generated OpenCode CLI configuration exceeded its byte bound");
    }
    // OpenCode writes this file 0600 itself.
    atomic_write_private(path, &encoded).context("write the OpenCode CLI configuration")
}

fn ensure_owned_directory(path: &Path, label: &str, private: bool) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path).with_context(|| format!("create the {label} directory"))?;
        if private {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("secure the {label} directory"))?;
        }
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

/// A JSON value that keeps its object members in document order. This crate's `serde_json` sorts
/// map keys, and a person's configuration should come back in the order they wrote it.
#[derive(Debug, Clone, PartialEq)]
enum OrderedJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedJson>),
    Object(Vec<(String, OrderedJson)>),
}

impl OrderedJson {
    fn get(&self, key: &str) -> Option<&OrderedJson> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn is_string(&self, expected: &str) -> bool {
        matches!(self, Self::String(value) if value == expected)
    }
}

impl Serialize for OrderedJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(value) => value.serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Self::Object(members) => {
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (key, value) in members {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedVisitor;

        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = OrderedJson;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_unit<E>(self) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Null)
            }

            fn visit_bool<E>(self, value: bool) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Number(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<OrderedJson, E> {
                serde_json::Number::from_f64(value)
                    .map(OrderedJson::Number)
                    .ok_or_else(|| E::custom("a JSON number must be finite"))
            }

            fn visit_str<E>(self, value: &str) -> Result<OrderedJson, E> {
                Ok(OrderedJson::String(value.into()))
            }

            fn visit_string<E>(self, value: String) -> Result<OrderedJson, E> {
                Ok(OrderedJson::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<OrderedJson, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = access.next_element()? {
                    values.push(value);
                }
                Ok(OrderedJson::Array(values))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<OrderedJson, A::Error> {
                let mut members = Vec::new();
                while let Some((key, value)) = access.next_entry::<String, OrderedJson>()? {
                    members.push((key, value));
                }
                Ok(OrderedJson::Object(members))
            }
        }

        deserializer.deserialize_any(OrderedVisitor)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::*;
    use crate::agent_protocol::one_minor_past;

    fn layout(root: &Path) -> OpencodeLayout {
        OpencodeLayout::at(root.join(".config/opencode")).unwrap()
    }

    /// The owner's real file shape: schema first, nested objects in a person's order, and two
    /// third-party terminal plugins.
    const USER_CONFIG: &str = r#"{
  "$schema": "https://opencode.ai/v2/cli.json",
  "diffs": {
    "wrap": "word"
  },
  "session": {
    "sidebar": "hide",
    "scrollbar": false,
    "thinking": "show"
  },
  "animations": true,
  "plugins": [
    "/home/synthetic/.config/opencode/herdr-opencode",
    [
      "orca-status",
      {
        "level": 2
      }
    ]
  ]
}
"#;

    #[test]
    fn install_refresh_status_and_uninstall_preserve_everything_else_byte_for_byte() {
        let temp = tempdir().unwrap();
        let layout = layout(temp.path());
        fs::create_dir_all(&layout.config_dir).unwrap();
        fs::write(&layout.cli_config, USER_CONFIG).unwrap();

        assert_eq!(installation_at(&layout).unwrap(), Installation::Absent);
        // Refresh never opts in a host that never installed.
        assert!(!refresh_at(&layout).unwrap());

        install_at(&layout).unwrap();
        assert_eq!(installation_at(&layout).unwrap(), Installation::Current);
        let installed = fs::read_to_string(&layout.cli_config).unwrap();
        let expected = USER_CONFIG.replace(
            "    ]\n  ]\n}",
            &format!("    ],\n    \"{}\"\n  ]\n}}", layout.entry),
        );
        assert_eq!(installed, expected, "only Ciao's entry is added, in place");
        assert_eq!(
            fs::metadata(&layout.plugin_file).unwrap().mode() & 0o777,
            0o600
        );

        // Idempotent.
        install_at(&layout).unwrap();
        assert_eq!(fs::read_to_string(&layout.cli_config).unwrap(), installed);
        assert!(!refresh_at(&layout).unwrap());

        // An older owned plugin is stale and refreshes in place.
        fs::write(
            &layout.plugin_file,
            format!("// {OWNERSHIP_MARKER}2.4.0\nexport default {{}};\n"),
        )
        .unwrap();
        assert_eq!(installation_at(&layout).unwrap(), Installation::Stale);
        assert!(refresh_at(&layout).unwrap());
        assert_eq!(installation_at(&layout).unwrap(), Installation::Current);

        // A removed entry (someone edited the list) is stale, and refresh does not re-add it.
        fs::write(&layout.cli_config, USER_CONFIG).unwrap();
        assert_eq!(installation_at(&layout).unwrap(), Installation::Stale);
        assert!(!refresh_at(&layout).unwrap());
        install_at(&layout).unwrap();

        assert!(uninstall_at(&layout).unwrap());
        assert_eq!(
            fs::read_to_string(&layout.cli_config).unwrap(),
            USER_CONFIG,
            "uninstall returns the file to exactly what it was"
        );
        assert!(!layout.plugin_dir.exists());
        assert!(!uninstall_at(&layout).unwrap());
        assert_eq!(installation_at(&layout).unwrap(), Installation::Absent);
    }

    #[test]
    fn a_missing_config_is_created_and_a_sole_entry_leaves_no_trace() {
        let temp = tempdir().unwrap();
        let layout = layout(temp.path());
        install_at(&layout).unwrap();
        let written: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&layout.cli_config).unwrap()).unwrap();
        assert_eq!(written["$schema"], CLI_CONFIG_SCHEMA);
        assert_eq!(written["plugins"], serde_json::json!([layout.entry]));
        assert!(uninstall_at(&layout).unwrap());
        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&layout.cli_config).unwrap()).unwrap();
        assert_eq!(after, serde_json::json!({ "$schema": CLI_CONFIG_SCHEMA }));
    }

    #[test]
    fn jsonc_symlinks_and_foreign_files_are_refused_not_rewritten() {
        let temp = tempdir().unwrap();
        let layout = layout(temp.path());
        fs::create_dir_all(&layout.config_dir).unwrap();

        let jsonc = "{\n  // mine\n  \"plugins\": [],\n}\n";
        fs::write(&layout.cli_config, jsonc).unwrap();
        let error = install_at(&layout).unwrap_err().to_string();
        assert!(error.contains("by hand"), "{error}");
        assert!(error.contains(&layout.entry), "{error}");
        assert_eq!(fs::read_to_string(&layout.cli_config).unwrap(), jsonc);
        // Added by hand as told, the JSONC file counts as installed.
        let by_hand = format!(
            "{{\n  // mine\n  \"plugins\": [\"{}\"],\n}}\n",
            layout.entry
        );
        fs::write(&layout.cli_config, &by_hand).unwrap();
        assert_eq!(installation_at(&layout).unwrap(), Installation::Current);
        assert!(uninstall_at(&layout).is_err());
        assert_eq!(fs::read_to_string(&layout.cli_config).unwrap(), by_hand);

        fs::remove_file(&layout.cli_config).unwrap();
        let dotfiles = temp.path().join("dotfiles-cli.json");
        fs::write(&dotfiles, "{}").unwrap();
        symlink(&dotfiles, &layout.cli_config).unwrap();
        assert!(install_at(&layout).is_err());
        assert_eq!(fs::read_to_string(&dotfiles).unwrap(), "{}");
        fs::remove_file(&layout.cli_config).unwrap();

        fs::write(&layout.plugin_file, "export default {};\n").unwrap();
        assert!(
            install_at(&layout).is_err(),
            "an unowned file is never replaced"
        );
        assert_eq!(
            fs::read_to_string(&layout.plugin_file).unwrap(),
            "export default {};\n"
        );

        fs::write(&layout.cli_config, "{\"plugins\": \"one\"}").unwrap();
        fs::remove_file(&layout.plugin_file).unwrap();
        assert!(
            install_at(&layout).is_err(),
            "a non-list plugins key is refused"
        );
    }

    #[test]
    fn install_gate_covers_later_patches_and_minors_and_refuses_another_major_or_older() {
        assert!(opencode_version_supported(PINNED_OPENCODE_VERSION));
        assert!(opencode_version_supported("2.4.9"));
        assert_eq!(
            opencode_version_state(&one_minor_past(PINNED_OPENCODE_VERSION)),
            VendorVersionState::Ahead
        );
        assert!(!opencode_version_supported("2.4.1"));
        assert!(!opencode_version_supported("1.19.6"));
        assert!(!opencode_version_supported("3.0.0"));
        assert_eq!(
            parse_opencode_version_str("opencode v2.4.2\n").unwrap(),
            "2.4.2"
        );
        assert_eq!(parse_opencode_version_str("1.19.6\n").unwrap(), "1.19.6");
        assert_eq!(parse_opencode_version_str("v2.4.3").unwrap(), "2.4.3");
        assert!(parse_opencode_version_str("opencode dev").is_err());
        assert!(parse_opencode_version_str("").is_err());
    }

    #[test]
    fn the_binary_resolves_under_launchd_from_an_owned_per_user_root() {
        let temp = tempdir().unwrap();
        let paths = CiaoPaths::for_home(temp.path());
        let bin = temp.path().join(".opencode/bin");
        fs::create_dir_all(&bin).unwrap();
        let binary = bin.join("opencode");
        fs::write(&binary, "#!/bin/sh\necho 'opencode v2.4.2'\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let launchd_path = std::ffi::OsString::from("/usr/bin:/bin:/usr/sbin:/sbin");
        let resolved = resolve_opencode_binary(&paths, Some(&launchd_path)).unwrap();
        // A system Homebrew install is found first when one exists; otherwise the owned root.
        assert!(
            resolved == binary
                || resolved.starts_with("/opt/homebrew/bin")
                || resolved.starts_with("/usr/local/bin"),
            "{}",
            resolved.display()
        );
        let on_path = std::ffi::OsString::from(bin.as_os_str());
        assert_eq!(
            resolve_opencode_binary(&paths, Some(&on_path)).unwrap(),
            binary
        );
    }
}
