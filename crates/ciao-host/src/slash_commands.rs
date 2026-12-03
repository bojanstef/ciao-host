//! What a phone may offer as slash commands for a terminal pane running Claude Code.
//!
//! The list is the vendor's own. Claude Code's commands are not a directory anyone can read:
//! about forty are compiled into the CLI, the rest come from skills, plugins, and per-project
//! files whose resolution rules belong to the CLI. Scraping `~/.claude/commands` returns
//! nothing at all on a machine that uses skills and plugins, which is the ordinary case. So
//! this asks the user's `claude` binary directly over its `--input-format stream-json` control
//! channel (`initialize`), which reports `commands: [{name, description, argumentHint, aliases,
//! builtin}]` for the surface a Claude in that directory has — with zero Node runtime and zero
//! proprietary SDK install.
//!
//! The initialize control request answers before any turn is started, writes no session file,
//! disables hooks and MCP startup (`--settings '{"disableAllHooks":true}' --strict-mcp-config
//! --tools ""`), and carries `builtin: bool` on every command so built-ins and skills separate
//! in one subprocess instead of two.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};

pub use crate::host_protocol::SlashCommand;
pub(crate) use crate::host_protocol::{
    MAX_COMMAND_ALIASES, MAX_COMMAND_DESCRIPTION_BYTES, MAX_COMMAND_HINT_BYTES,
    MAX_COMMAND_NAME_BYTES, MAX_SLASH_COMMANDS,
};
use crate::{
    agent_usage::{ProbeBinary, command_output, resolve_binary},
    claude_integration::{claude_version_supported, parse_claude_version_output},
    host_protocol::UsageProvider,
    process::{MAX_VERSION_PROBE_BYTES, VERSION_PROBE_TIMEOUT},
    storage::CiaoPaths,
};

/// The provider's word for a pane running Claude Code. Matched exactly: a dialect this build
/// has never met gets no picker rather than Claude's list.
pub(crate) const CLAUDE_AGENT: &str = "claude";

/// Ceiling for a wedged CLI, kept below `IrohTransportActor.terminalSlashCommands`'s timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const PROBE_STDOUT_CAP: usize = 256 * 1024;
/// Enough for a stack trace's first frames, which is all a log line can carry anyway.
const PROBE_STDERR_CAP: usize = 8 * 1024;

/// A cached list is stale the moment a skill file is written, and nothing here watches for
/// that. A minute is short enough that adding a command and reaching for it feels like it
/// worked, and long enough that opening the composer repeatedly costs one spawn.
const CACHE_TTL: Duration = Duration::from_secs(60);

const CLAUDE_SLASH_PROBE_ARGS: &[&str] = &[
    "-p",
    "--setting-sources",
    "user,project,local",
    "--settings",
    r#"{"disableAllHooks":true}"#,
    "--strict-mcp-config",
    "--tools",
    "",
    "--input-format",
    "stream-json",
    "--output-format",
    "stream-json",
    "--verbose",
];

const INITIALIZE_REQUEST_ID: &str = "init-1";

/// Commands the CLI implements in its interactive layer and advertises **nowhere machine-readable**.
///
/// **It defers to the vendor.** Any entry the live probe already advertises — as a name or as an
/// alias — is dropped at merge, so this shrinks by itself as the vendor's surface grows, and can
/// never shadow real data. A stale entry costs a rejected `/command` in the TUI, not a prompt:
/// the CLI refuses an unknown slash command rather than sending it to the model.
pub(crate) const CLAUDE_TERMINAL_COMMANDS: &[(&str, &str)] = &[
    ("exit", "Leave Claude Code and return to the shell"),
    ("help", "List the commands this Claude accepts"),
    ("resume", "Reopen an earlier conversation"),
    ("rewind", "Undo back to an earlier point"),
    ("export", "Write this conversation out to a file"),
    ("memory", "Edit the CLAUDE.md files in play"),
    ("add-dir", "Give Claude another directory to work in"),
    ("vim", "Toggle vim keys in the input"),
    ("login", "Sign in to your Anthropic account"),
    ("logout", "Sign out of your Anthropic account"),
    ("keybindings", "Change the key bindings"),
    ("output-style", "Change how Claude writes back"),
    ("terminal-setup", "Set up this terminal for Claude Code"),
    ("privacy-settings", "Review the privacy settings"),
    ("release-notes", "Show what changed in this version"),
];

#[derive(Debug, Deserialize)]
struct ProbeOutput {
    commands: Vec<ProbeCommand>,
}

#[derive(Debug, Deserialize)]
struct ProbeCommand {
    name: Option<String>,
    #[serde(rename = "argumentHint")]
    argument_hint: Option<String>,
    description: Option<String>,
    #[serde(default)]
    aliases: Option<Vec<String>>,
    #[serde(default)]
    builtin: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VendorCommand {
    pub(crate) command: SlashCommand,
    pub(crate) builtin: bool,
}

struct CacheEntry {
    cwd: PathBuf,
    fetched: Instant,
    commands: Vec<SlashCommand>,
}

static CACHE: Mutex<Option<CacheEntry>> = Mutex::new(None);

fn cached(cwd: &Path) -> Option<Vec<SlashCommand>> {
    let guard = CACHE.lock().ok()?;
    let entry = guard.as_ref()?;
    (entry.cwd == cwd && entry.fetched.elapsed() < CACHE_TTL).then(|| entry.commands.clone())
}

fn store(cwd: &Path, commands: &[SlashCommand]) {
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some(CacheEntry {
            cwd: cwd.to_owned(),
            fetched: Instant::now(),
            commands: commands.to_vec(),
        });
    }
}

#[cfg(test)]
pub(crate) fn clear_cache() {
    if let Ok(mut guard) = CACHE.lock() {
        *guard = None;
    }
}

/// The commands a Claude Code in `cwd` would offer, or an empty list.
///
/// Empty is the answer for every failure: no supported `claude` binary, a wedged CLI, or an
/// unparseable control reply. A picker that does not appear is a missing affordance the user
/// can work around by typing the command; a picker built from a guess is wrong text sent to an
/// agent.
pub(crate) async fn commands_for(paths: &CiaoPaths, cwd: &Path) -> Vec<SlashCommand> {
    if let Some(hit) = cached(cwd) {
        return hit;
    }
    let paths_owned = paths.clone();
    let binary =
        tokio::task::spawn_blocking(move || resolve_binary(&paths_owned, UsageProvider::Claude))
            .await
            .ok()
            .flatten();
    let commands = match binary {
        Some(binary) => probe_with_binary(&binary, &paths.home, cwd).await,
        None => Vec::new(),
    };
    // Cached even when empty so a host without Claude or with an unsupported version does not
    // re-probe on every compose-open.
    store(cwd, &commands);
    commands
}

async fn probe_with_binary(binary: &ProbeBinary, home: &Path, cwd: &Path) -> Vec<SlashCommand> {
    let Ok(Ok(version_output)) = timeout(
        VERSION_PROBE_TIMEOUT,
        command_output(binary, &["--version"], MAX_VERSION_PROBE_BYTES),
    )
    .await
    else {
        return Vec::new();
    };
    let Ok(version) = parse_claude_version_output(&version_output) else {
        return Vec::new();
    };
    if !claude_version_supported(&version) {
        return Vec::new();
    }
    let vendor = probe_initialize(binary, home, cwd).await;
    if vendor.is_empty() {
        return Vec::new();
    }
    arrange(vendor)
}

/// Puts the commands a person is looking for where they can see them.
///
/// Three bands, in order:
/// 1. `CLAUDE_TERMINAL_COMMANDS` (`terminal: true`, omitting any name or alias advertised by the vendor)
/// 2. Vendor commands with `builtin == true` (`terminal: false`)
/// 3. Vendor commands with `builtin == false` (`terminal: false`)
///
/// Each band preserves the vendor's relative ordering inside it, then truncates to `MAX_SLASH_COMMANDS`.
fn arrange(commands: Vec<VendorCommand>) -> Vec<SlashCommand> {
    let advertised: std::collections::HashSet<&str> = commands
        .iter()
        .flat_map(|entry| {
            std::iter::once(entry.command.name.as_str())
                .chain(entry.command.aliases.iter().map(|alias| alias.as_str()))
        })
        .collect();

    let mut arranged: Vec<SlashCommand> = CLAUDE_TERMINAL_COMMANDS
        .iter()
        .filter(|(name, _)| !advertised.contains(name))
        .map(|(name, description)| SlashCommand {
            name: (*name).into(),
            hint: String::new(),
            description: clip((*description).into(), MAX_COMMAND_DESCRIPTION_BYTES),
            aliases: Vec::new(),
            terminal: true,
        })
        .collect();
    let (built_in, contributed): (Vec<_>, Vec<_>) =
        commands.into_iter().partition(|entry| entry.builtin);
    arranged.extend(built_in.into_iter().map(|entry| entry.command));
    arranged.extend(contributed.into_iter().map(|entry| entry.command));
    arranged.truncate(MAX_SLASH_COMMANDS);
    arranged
}

enum ExchangeOutcome {
    Truncated,
    Unparseable,
}

async fn probe_initialize(binary: &ProbeBinary, home: &Path, cwd: &Path) -> Vec<VendorCommand> {
    let mut command = binary.command();
    command
        .args(CLAUDE_SLASH_PROBE_ARGS)
        .current_dir(cwd)
        .env("HOME", home)
        .env("DISABLE_AUTOUPDATER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(%error, "slash commands: the probe would not start");
            crate::drift::note("claude", "slash_commands", "probe", "spawn_failed", None);
            return Vec::new();
        }
    };
    let (Some(mut stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Vec::new();
    };

    let collected: Arc<Mutex<Vec<u8>>> = Arc::default();
    let sink = collected.clone();
    let draining = tokio::spawn(async move {
        let mut reader = stderr;
        let mut chunk = [0_u8; 4096];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let Ok(mut guard) = sink.lock() else { break };
                    let room = PROBE_STDERR_CAP.saturating_sub(guard.len());
                    if room == 0 {
                        break;
                    }
                    guard.extend_from_slice(&chunk[..count.min(room)]);
                }
            }
        }
    });

    let mut request = match serde_json::to_vec(&json!({
        "type": "control_request",
        "request_id": INITIALIZE_REQUEST_ID,
        "request": { "subtype": "initialize" },
    })) {
        Ok(bytes) => bytes,
        Err(_) => return Vec::new(),
    };
    request.push(b'\n');

    let exchange = timeout(PROBE_TIMEOUT, async {
        stdin
            .write_all(&request)
            .await
            .map_err(|_| ExchangeOutcome::Unparseable)?;
        stdin
            .flush()
            .await
            .map_err(|_| ExchangeOutcome::Unparseable)?;
        let mut reader = BufReader::new(stdout.take(PROBE_STDOUT_CAP as u64 + 1));
        let mut total = 0_usize;
        let mut line = Vec::new();
        loop {
            line.clear();
            let count = reader
                .read_until(b'\n', &mut line)
                .await
                .map_err(|_| ExchangeOutcome::Unparseable)?;
            if count == 0 {
                return Err::<Vec<u8>, ExchangeOutcome>(ExchangeOutcome::Unparseable);
            }
            total = total.saturating_add(count);
            if total > PROBE_STDOUT_CAP {
                return Err(ExchangeOutcome::Truncated);
            }
            if let Some(matched) = extract_init_response_line(&line) {
                return match matched {
                    Some(payload) => Ok(payload),
                    None => Err(ExchangeOutcome::Unparseable),
                };
            }
        }
    })
    .await;

    // Keep `stdin` alive until the exchange resolves, then terminate the child promptly so no
    // stream-json process lingers waiting for further requests.
    drop(stdin);
    let _ = child.start_kill();
    drop(child);

    match exchange {
        Ok(Ok(payload)) => {
            draining.abort();
            normalize_vendor_commands(&payload)
        }
        Ok(Err(ExchangeOutcome::Truncated)) => {
            draining.abort();
            crate::drift::note("claude", "slash_commands", "probe", "truncated", None);
            Vec::new()
        }
        Ok(Err(ExchangeOutcome::Unparseable)) => {
            draining.abort();
            crate::drift::note("claude", "slash_commands", "probe", "unparseable", None);
            Vec::new()
        }
        Err(_) => {
            let detail = drained(draining, &collected).await;
            tracing::warn!(
                seconds = PROBE_TIMEOUT.as_secs(),
                detail = %detail,
                "slash commands: the probe never answered"
            );
            crate::drift::note("claude", "slash_commands", "probe", "timed_out", None);
            Vec::new()
        }
    }
}

/// Checks one `stream-json` line:
/// - `None` if this line is not the `init-1` `control_response` (keep reading).
/// - `Some(Some(bytes))` if `init-1` succeeded, with the serialized `response.response` object.
/// - `Some(None)` if `init-1` returned a non-success subtype or malformed response body.
fn extract_init_response_line(line: &[u8]) -> Option<Option<Vec<u8>>> {
    let message: Value = serde_json::from_slice(line).ok()?;
    if message.get("type").and_then(Value::as_str) != Some("control_response") {
        return None;
    }
    let response = message.get("response")?;
    if response.get("request_id").and_then(Value::as_str) != Some(INITIALIZE_REQUEST_ID) {
        return None;
    }
    if response.get("subtype").and_then(Value::as_str) != Some("success") {
        return Some(None);
    }
    Some(serde_json::to_vec(response.get("response")?).ok())
}

/// Parses a complete `stream-json` stdout capture into the arranged slash-command list.
#[cfg(test)]
fn parse_control_stream(stdout: &[u8]) -> Vec<SlashCommand> {
    for raw_line in stdout.split(|byte| *byte == b'\n') {
        if raw_line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if let Some(matched) = extract_init_response_line(raw_line) {
            let Some(payload) = matched else {
                crate::drift::note("claude", "slash_commands", "probe", "unparseable", None);
                return Vec::new();
            };
            let vendor = normalize_vendor_commands(&payload);
            return if vendor.is_empty() {
                Vec::new()
            } else {
                arrange(vendor)
            };
        }
    }
    crate::drift::note("claude", "slash_commands", "probe", "unparseable", None);
    Vec::new()
}

async fn drained(handle: tokio::task::JoinHandle<()>, collected: &Mutex<Vec<u8>>) -> String {
    let _ = timeout(Duration::from_secs(2), handle).await;
    collected
        .lock()
        .map(|guard| vendor_detail(&guard))
        .unwrap_or_else(|_| "unreadable".into())
}

fn vendor_detail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let flattened: String = text
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let trimmed = flattened.trim();
    if trimmed.is_empty() {
        return "no output".into();
    }
    trimmed.chars().take(400).collect()
}

/// Vendor input, tallied at its swallow point (Spec 017). A row that cannot be carried is
/// dropped by name rather than repaired: a truncated command *name* would be offered as a
/// command that does not exist, and tapping it would send text the agent cannot run.
pub(crate) fn normalize_vendor_commands(stdout: &[u8]) -> Vec<VendorCommand> {
    let Ok(parsed) = serde_json::from_slice::<ProbeOutput>(stdout) else {
        crate::drift::note("claude", "slash_commands", "probe", "unparseable", None);
        return Vec::new();
    };

    let mut dropped = 0_u64;
    let mut commands: Vec<VendorCommand> = Vec::new();
    for entry in parsed.commands {
        let Some(name) = entry.name.filter(|name| valid_command_name(name)) else {
            dropped += 1;
            continue;
        };
        let aliases: Vec<String> = entry
            .aliases
            .unwrap_or_default()
            .into_iter()
            .filter(|alias| valid_command_name(alias) && alias.len() <= MAX_COMMAND_NAME_BYTES)
            .take(MAX_COMMAND_ALIASES)
            .collect();
        commands.push(VendorCommand {
            command: SlashCommand {
                hint: clip(
                    entry.argument_hint.unwrap_or_default(),
                    MAX_COMMAND_HINT_BYTES,
                ),
                description: clip(
                    entry.description.unwrap_or_default(),
                    MAX_COMMAND_DESCRIPTION_BYTES,
                ),
                aliases,
                terminal: false,
                name,
            },
            builtin: entry.builtin.unwrap_or(false),
        });
    }

    if dropped > 0 {
        crate::drift::note_by(
            "claude",
            "slash_commands",
            "command",
            "unusable",
            None,
            dropped,
        );
    }
    if commands.len() > MAX_SLASH_COMMANDS {
        crate::drift::note_by(
            "claude",
            "slash_commands",
            "command",
            "over_bound",
            None,
            (commands.len() - MAX_SLASH_COMMANDS) as u64,
        );
        // Partition built-ins first so a huge skill set cannot evict built-in commands before
        // `arrange` places them in band 2.
        let (mut built_in, contributed): (Vec<_>, Vec<_>) =
            commands.into_iter().partition(|entry| entry.builtin);
        built_in.extend(contributed);
        built_in.truncate(MAX_SLASH_COMMANDS);
        commands = built_in;
    }
    commands
}

#[cfg(test)]
pub(crate) fn normalize(stdout: &[u8]) -> Vec<SlashCommand> {
    normalize_vendor_commands(stdout)
        .into_iter()
        .map(|entry| entry.command)
        .collect()
}

fn valid_command_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_COMMAND_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
}

fn clip(mut value: String, cap: usize) -> String {
    if value.len() <= cap {
        return value;
    }
    let mut end = cap;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn payload(commands: &str) -> Vec<u8> {
        format!("{{\"commands\":{commands}}}").into_bytes()
    }

    fn vendor_row(name: &str, builtin: bool) -> VendorCommand {
        VendorCommand {
            command: SlashCommand {
                name: name.into(),
                hint: String::new(),
                description: String::new(),
                aliases: Vec::new(),
                terminal: false,
            },
            builtin,
        }
    }

    #[test]
    fn built_ins_and_terminal_commands_outrank_the_skills_that_used_to_bury_them() {
        let vendor = vec![
            vendor_row("clarify", false),
            vendor_row("example-tasks", false),
            vendor_row("woz:woz-review", false),
            vendor_row("clear", true),
            vendor_row("compact", true),
        ];

        let arranged = arrange(vendor);
        let names: Vec<&str> = arranged.iter().map(|entry| entry.name.as_str()).collect();

        let exit = names.iter().position(|name| *name == "exit").unwrap();
        let clear = names.iter().position(|name| *name == "clear").unwrap();
        let clarify = names.iter().position(|name| *name == "clarify").unwrap();
        assert!(exit < clear, "terminal commands lead: {names:?}");
        assert!(clear < clarify, "built-ins outrank skills: {names:?}");
        assert!(
            arranged[exit].terminal && !arranged[clear].terminal,
            "only the hand-kept rows are marked as terminal-only"
        );
        assert!(clear < names.iter().position(|name| *name == "compact").unwrap());

        let mut advertised = vendor_row("usage", true);
        advertised.command.aliases = vec!["exit".into()];
        let deferred = arrange(vec![advertised]);
        assert!(
            !deferred.iter().any(|entry| entry.name == "exit"),
            "an alias the vendor ships must suppress the hand-kept row: {deferred:?}"
        );

        let degraded = arrange(vec![
            vendor_row("clarify", false),
            vendor_row("clear", false),
        ]);
        assert_eq!(degraded.first().map(|entry| entry.terminal), Some(true));
    }

    #[test]
    fn direct_control_response_parses_stream_json_and_orders_all_three_bands() {
        let stream = [
            json!({"type": "system", "subtype": "init", "session_id": "ignored"}).to_string(),
            json!({
                "type": "control_response",
                "response": {
                    "request_id": "other-req",
                    "subtype": "success",
                    "response": { "commands": [{"name": "wrong", "builtin": true}] }
                }
            })
            .to_string(),
            json!({
                "type": "control_response",
                "response": {
                    "request_id": "init-1",
                    "subtype": "success",
                    "response": {
                        "commands": [
                            {
                                "name": "deslop",
                                "description": "Audit UI for AI slop",
                                "argumentHint": "<path>",
                                "builtin": false
                            },
                            {
                                "name": "clear",
                                "description": "Clear conversation context",
                                "argumentHint": "",
                                "builtin": true
                            },
                            {
                                "name": "usage",
                                "description": "Show quota usage",
                                "argumentHint": "",
                                "aliases": ["cost", "help"],
                                "builtin": true
                            },
                            {
                                "name": "woz:review",
                                "description": "Run multi-persona review",
                                "argumentHint": "",
                                "builtin": false
                            }
                        ]
                    }
                }
            })
            .to_string(),
        ]
        .join("\n");

        let commands = parse_control_stream(stream.as_bytes());
        assert!(!commands.is_empty());

        // `help` is advertised as an alias of `usage`, so the curated `help` row yields to it.
        assert!(
            !commands
                .iter()
                .any(|entry| entry.terminal && entry.name == "help")
        );

        let exit_idx = commands.iter().position(|c| c.name == "exit").unwrap();
        let clear_idx = commands.iter().position(|c| c.name == "clear").unwrap();
        let usage_idx = commands.iter().position(|c| c.name == "usage").unwrap();
        let deslop_idx = commands.iter().position(|c| c.name == "deslop").unwrap();
        let woz_idx = commands
            .iter()
            .position(|c| c.name == "woz:review")
            .unwrap();

        assert!(commands[exit_idx].terminal);
        assert!(!commands[clear_idx].terminal);
        assert!(!commands[deslop_idx].terminal);
        assert!(exit_idx < clear_idx, "band 1 before band 2");
        assert!(
            clear_idx < usage_idx,
            "vendor order preserved within band 2"
        );
        assert!(usage_idx < deslop_idx, "band 2 before band 3");
        assert!(deslop_idx < woz_idx, "vendor order preserved within band 3");
        assert_eq!(commands[usage_idx].aliases, vec!["cost", "help"]);
        assert_eq!(commands[deslop_idx].hint, "<path>");

        // An error control_response or unrelated stream yields an empty list rather than terminal-only guesses.
        let failed = json!({
            "type": "control_response",
            "response": {
                "request_id": "init-1",
                "subtype": "error",
                "error": "unsupported"
            }
        })
        .to_string();
        assert!(parse_control_stream(failed.as_bytes()).is_empty());
        assert!(parse_control_stream(b"{\"type\":\"system\",\"subtype\":\"init\"}\n").is_empty());
    }

    #[tokio::test]
    async fn subprocess_probe_checks_version_flags_and_initialize_request_in_one_spawn() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let canonical_workspace = workspace.canonicalize().unwrap();
        let launches = temp.path().join("launches.log");
        let binary_path = temp.path().join("claude");
        let script = format!(
            r#"#!/usr/bin/env python3
import json, os, pathlib, sys
log = pathlib.Path({launches:?})
with log.open("a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\n")
if sys.argv[1:] == ["--version"]:
    print("{} (Claude Code)")
    sys.exit(0)
expected = [
    "-p",
    "--setting-sources", "user,project,local",
    "--settings", '{{"disableAllHooks":true}}',
    "--strict-mcp-config",
    "--tools", "",
    "--input-format", "stream-json",
    "--output-format", "stream-json",
    "--verbose",
]
assert sys.argv[1:] == expected, f"unexpected argv: {{sys.argv[1:]}}"
assert os.environ.get("DISABLE_AUTOUPDATER") == "1"
assert pathlib.Path.cwd().resolve() == pathlib.Path({cwd:?})
req = json.loads(sys.stdin.readline())
assert req == {{"type": "control_request", "request_id": "init-1", "request": {{"subtype": "initialize"}}}}
print(json.dumps({{
    "type": "control_response",
    "response": {{
        "request_id": "init-1",
        "subtype": "success",
        "response": {{
            "commands": [
                {{"name": "skill-one", "description": "User skill", "argumentHint": "", "builtin": False}},
                {{"name": "compact", "description": "Compact context", "argumentHint": "<focus>", "builtin": True}}
            ]
        }}
    }}
}}), flush=True)
sys.stdin.read()
"#,
            crate::claude_adapter::PINNED_CLAUDE_VERSION,
            launches = launches,
            cwd = canonical_workspace,
        );
        std::fs::write(&binary_path, script).unwrap();
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let binary = ProbeBinary {
            path: binary_path.clone(),
            search_path: None,
        };
        let commands = probe_with_binary(&binary, temp.path(), &workspace).await;
        let exit_idx = commands.iter().position(|c| c.name == "exit").unwrap();
        let compact_idx = commands.iter().position(|c| c.name == "compact").unwrap();
        let skill_idx = commands.iter().position(|c| c.name == "skill-one").unwrap();
        assert!(exit_idx < compact_idx && compact_idx < skill_idx);

        let lines: Vec<_> = std::fs::read_to_string(&launches)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            lines.len(),
            2,
            "expected exactly one --version check and one initialize subprocess: {lines:?}"
        );

        // Unsupported Claude versions are refused before spawning the stream-json subprocess.
        std::fs::write(&binary_path, "#!/bin/sh\necho '1.0.0 (Claude Code)'\n").unwrap();
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            probe_with_binary(&binary, temp.path(), &workspace)
                .await
                .is_empty()
        );
    }

    #[test]
    fn a_real_answer_maps_to_bounded_rows() {
        let commands = normalize(&payload(
            r#"[
              {"name":"compact","description":"Summarize history","argumentHint":"<optional instructions>","builtin":true},
              {"name":"woz:woz-review","description":"Deep multi-persona code review","argumentHint":"","builtin":false},
              {"name":"usage","description":"","argumentHint":"","aliases":["cost","stats"],"builtin":true}
            ]"#,
        ));
        assert_eq!(
            commands,
            vec![
                SlashCommand {
                    name: "compact".into(),
                    hint: "<optional instructions>".into(),
                    description: "Summarize history".into(),
                    aliases: Vec::new(),
                    terminal: false,
                },
                SlashCommand {
                    name: "woz:woz-review".into(),
                    hint: String::new(),
                    description: "Deep multi-persona code review".into(),
                    aliases: Vec::new(),
                    terminal: false,
                },
                SlashCommand {
                    name: "usage".into(),
                    hint: String::new(),
                    description: String::new(),
                    aliases: vec!["cost".into(), "stats".into()],
                    terminal: false,
                },
            ],
        );
    }

    #[test]
    fn a_name_that_cannot_be_carried_is_dropped_rather_than_repaired() {
        let long_name = "x".repeat(MAX_COMMAND_NAME_BYTES + 1);
        let commands = normalize(&payload(&format!(
            r#"[
              {{"name":"{long_name}","description":"over the name bound"}},
              {{"name":"has space","description":"whitespace is not a command name"}},
              {{"name":"","description":"empty"}},
              {{"description":"no name at all"}},
              {{"name":"kept","description":"{}","argumentHint":"{}"}}
            ]"#,
            "d".repeat(MAX_COMMAND_DESCRIPTION_BYTES + 40),
            "h".repeat(MAX_COMMAND_HINT_BYTES + 40),
        )));
        assert_eq!(commands.len(), 1, "only the carryable row survives");
        assert_eq!(commands[0].name, "kept");
        assert_eq!(commands[0].description.len(), MAX_COMMAND_DESCRIPTION_BYTES);
        assert_eq!(commands[0].hint.len(), MAX_COMMAND_HINT_BYTES);
    }

    #[test]
    fn clipping_lands_on_a_character_boundary() {
        let clipped = clip("★".repeat(40), MAX_COMMAND_DESCRIPTION_BYTES);
        assert!(clipped.len() <= MAX_COMMAND_DESCRIPTION_BYTES);
        assert_eq!(clipped.chars().count(), MAX_COMMAND_DESCRIPTION_BYTES / 3);
        assert!(std::str::from_utf8(clipped.as_bytes()).is_ok());
    }

    #[test]
    fn an_unreadable_answer_is_an_empty_list() {
        assert!(normalize(b"not json").is_empty());
        assert!(normalize(b"{}").is_empty(), "no `commands` key");
        assert!(normalize(&payload("\"a string\"")).is_empty());
        assert!(normalize(&payload("[]")).is_empty());
    }

    #[test]
    fn an_over_long_catalogue_is_truncated_without_dropping_builtins() {
        let mut rows: Vec<String> = (0..MAX_SLASH_COMMANDS + 12)
            .map(|index| format!("{{\"name\":\"cmd{index}\",\"builtin\":false}}"))
            .collect();
        rows.push("{\"name\":\"compact\",\"builtin\":true}".into());
        let commands = normalize(&payload(&format!("[{}]", rows.join(","))));
        assert_eq!(commands.len(), MAX_SLASH_COMMANDS);
        assert_eq!(commands[0].name, "compact", "built-ins survive truncation");
        assert_eq!(commands[1].name, "cmd0", "the head of skills is kept");
    }

    #[tokio::test]
    #[ignore = "spawns the real installed CLI; run by hand"]
    async fn grounded_frame_is_what_the_phone_will_actually_be_sent() {
        if std::env::var_os("CIAO_TEST_SLASH_PROBE").is_none() {
            eprintln!("skipped: set CIAO_TEST_SLASH_PROBE=1");
            return;
        }
        let paths = crate::storage::CiaoPaths::discover().expect("storage paths resolve");
        let cwd = std::env::current_dir().expect("a working directory");
        clear_cache();
        let commands = commands_for(&paths, &cwd).await;
        let offered = commands.len();
        let response = crate::host_protocol::TerminalCommandsResponse::new(
            "AAECAwQFBgcICQoLDA0ODw".into(),
            commands,
        );
        let (encoded, bounded) =
            crate::host_protocol::encode_terminal_commands_response_bounded(response)
                .expect("the real frame must encode");
        bounded.validate().expect("the real frame must validate");
        let body = &encoded[4..];
        std::fs::write("/tmp/frame.json", body).expect("dump the frame");
        eprintln!(
            "offered={offered} sent={} bytes={} (cap {})",
            bounded.result.commands.len(),
            body.len(),
            crate::host_protocol::MAX_RPC_BODY
        );
    }

    #[tokio::test]
    #[ignore = "spawns the real installed CLI; run by hand"]
    async fn grounded_probe_reads_the_live_command_surface_when_explicitly_enabled() {
        if std::env::var_os("CIAO_TEST_SLASH_PROBE").is_none() {
            eprintln!("skipped: set CIAO_TEST_SLASH_PROBE=1 to run against the installed CLI");
            return;
        }
        let paths = crate::storage::CiaoPaths::discover().expect("storage paths resolve");
        let cwd = std::env::current_dir().expect("a working directory");

        clear_cache();
        let began = Instant::now();
        let commands = commands_for(&paths, &cwd).await;
        let cold = began.elapsed();

        let began = Instant::now();
        let again = commands_for(&paths, &cwd).await;
        let warm = began.elapsed();

        eprintln!(
            "commands={} cold={cold:?} warm={warm:?}\nfirst five: {:#?}",
            commands.len(),
            commands.iter().take(5).collect::<Vec<_>>()
        );
        assert!(
            !commands.is_empty(),
            "the installed CLI reported no commands"
        );
        assert_eq!(again, commands, "the cache answers with the same list");
        assert!(
            warm < Duration::from_millis(50),
            "the second read must be the cache, not another spawn: {warm:?}"
        );
        assert!(
            commands.iter().any(|entry| entry.name == "compact"),
            "a built-in the CLI always carries is missing, so this is not the real surface"
        );
    }

    #[test]
    fn the_name_grammar_admits_namespaces_and_refuses_control_bytes() {
        for good in [
            "compact",
            "woz:woz-review",
            "cloudflare:build-mcp",
            "ios_feature.loop",
            "usage-credits",
        ] {
            assert!(valid_command_name(good), "should be admitted: {good}");
        }
        for bad in [
            "",
            "with space",
            "new\nline",
            "semi;colon",
            "quote\"mark",
            "dollar$sign",
            "slash/inside",
            "back\\slash",
        ] {
            assert!(!valid_command_name(bad), "should be refused: {bad}");
        }
    }
}
