//! Native Unix-socket client for Superlogical's Rex terminal multiplexer (Spec 036).
//!
//! Speaks Rex's published control (`rex.control.v1`) and terminal data (`rex.data.terminal.v1`)
//! WebSocket protocols directly over the effective user's personal Unix socket. Never invokes
//! the `rex` CLI, never autostarts or stops a server, ignores Rex environment overrides, and
//! restricts every call to the compile-time allowlist in [`control::RexMethod`].

pub(crate) mod catalog;
pub(crate) mod control;
pub(crate) mod manage;
pub(crate) mod route;
pub(crate) mod stream;

use std::{
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::Duration,
};

use nix::unistd::Uid;
use serde_json::{Value, json};
use tokio::{net::UnixStream, time::timeout};

use crate::{
    drift,
    host_protocol::{
        MAX_PATH_BYTES, MAX_PREVIEW_COLS, MAX_PREVIEW_ROWS, MAX_PREVIEW_SCREEN_BYTES,
        MIN_PREVIEW_COLS, MIN_PREVIEW_ROWS, rex_protocol,
    },
    workspace::{PaneFacts, sanitize_tab_label},
};

use control::{ClientRole, RexControl, RexMethod};

/// Pinned floor revision negotiated via `api_revision` and `api_min_revision` (Spec 036 §9).
pub(crate) const PINNED_REX_API_REVISION: u32 = 31;
pub(crate) const VENDOR: &str = "rex";
pub(crate) const TERMINAL_CREATOR: &str = "com.superlogical.terminal";
pub(crate) const TERMINAL_SHELL_FLAVOR: &str = "com.superlogical.terminal.shell";
pub(crate) const DATA_REF_TERMINAL: &str = "terminal";
pub(crate) const SUBPROTOCOL_CONTROL: &str = "rex.control.v1";
pub(crate) const SUBPROTOCOL_DATA: &str = "rex.data.terminal.v1";

const SOCKET_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const SHORT_CALL_TIMEOUT: Duration = Duration::from_secs(2);
const PREVIEW_FORMAT_BUDGET: usize = 32 * 1024;
const PREVIEW_MAX_BLOB_READS: usize = 8;
const PREVIEW_MAX_LINES: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RexError {
    NotRunning,
    UnsupportedRevision,
    Unavailable,
    Protocol,
    Timeout,
    TooLarge,
    TargetGone,
    DataLost,
    Rpc { code: String },
    Closed(u16),
}

#[derive(Debug, Clone)]
pub(crate) struct RexConfig {
    sockets: Vec<PathBuf>,
}

impl RexConfig {
    /// Platform default personal Rex socket for the daemon's effective user, ignoring all Rex
    /// and XDG environment overrides (Spec 036 §2, D4).
    pub(crate) fn for_home(home: &Path) -> Self {
        #[cfg(target_os = "macos")]
        let sockets = vec![home.join("Library/Application Support/Rex/server.sock")];

        #[cfg(not(target_os = "macos"))]
        let sockets = vec![
            PathBuf::from(format!("/run/user/{}/rex/server.sock", Uid::effective())),
            home.join(".local/state/rex/run/server.sock"),
        ];

        Self { sockets }
    }

    #[cfg(test)]
    pub(crate) fn at(socket: PathBuf) -> Self {
        Self {
            sockets: vec![socket],
        }
    }

    pub(crate) fn sockets(&self) -> &[PathBuf] {
        &self.sockets
    }
}

pub(crate) fn note_drift(surface: &str, kind: &str, name: &str, version: Option<&str>) {
    drift::note(VENDOR, surface, kind, name, version);
}

pub(crate) fn note_drift_by(
    surface: &str,
    kind: &str,
    name: &str,
    version: Option<&str>,
    occurrences: u64,
) {
    drift::note_by(VENDOR, surface, kind, name, version, occurrences);
}

/// Connects to the first valid personal Rex Unix socket owned by the effective user.
/// Rejects symlinks, non-sockets, foreign-owned sockets, and foreign peer credentials.
pub(crate) async fn connect_socket(config: &RexConfig) -> Result<UnixStream, RexError> {
    let euid = Uid::effective().as_raw();
    let mut saw_not_running = false;
    for path in config.sockets() {
        let meta = match tokio::fs::symlink_metadata(path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                saw_not_running = true;
                continue;
            }
            Err(_) => return Err(RexError::Unavailable),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() || meta.uid() != euid {
            return Err(RexError::Unavailable);
        }
        let stream = match timeout(SOCKET_CONNECT_TIMEOUT, UnixStream::connect(path)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                saw_not_running = true;
                continue;
            }
            Ok(Err(_)) => return Err(RexError::Unavailable),
            Err(_) => return Err(RexError::Timeout),
        };
        let peer_uid = stream.peer_cred().map_err(|_| RexError::Unavailable)?.uid();
        if peer_uid != euid {
            return Err(RexError::Unavailable);
        }
        return Ok(stream);
    }
    if saw_not_running {
        Err(RexError::NotRunning)
    } else {
        Err(RexError::Unavailable)
    }
}

/// A verified local terminal block within a Rex session.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedBlock {
    pub(crate) session_id: String,
    pub(crate) label: Option<String>,
}

/// Verifies `server.status.host_id == expected_host` and confirms `block_id` is a local terminal
/// block. Checks `requested_session` first; if the window moved to another session, scans the
/// bounded catalog once by block ID without falling back to any other block (Spec 036 §5).
/// When `attach_for_data` is true, guarantees the connection is attached to the returned session
/// via `session.attach` (required for `data.connect` and `session.own_block`).
pub(crate) async fn resolve_block(
    control: &mut RexControl,
    expected_host: &str,
    requested_session: &str,
    block_id: &str,
    attach_for_data: bool,
) -> Result<ResolvedBlock, RexError> {
    if !rex_protocol::valid_host_id(expected_host)
        || !rex_protocol::valid_session_id(requested_session)
        || !rex_protocol::valid_block_id(block_id)
    {
        return Err(RexError::TargetGone);
    }
    let status = control
        .call(RexMethod::ServerStatus, None, SHORT_CALL_TIMEOUT)
        .await?;
    let host_id = status
        .get("host_id")
        .and_then(Value::as_str)
        .filter(|h| rex_protocol::valid_host_id(h))
        .ok_or(RexError::TargetGone)?;
    if host_id != expected_host {
        return Err(RexError::TargetGone);
    }

    match control
        .call(
            RexMethod::SessionAttach,
            Some(json!({"session_id": requested_session})),
            SHORT_CALL_TIMEOUT,
        )
        .await
    {
        Ok(attached) => {
            if let Some(view) = attached.get("view")
                && let Some(found) = find_local_terminal_in_view(view, block_id, expected_host)
            {
                return Ok(ResolvedBlock {
                    session_id: requested_session.to_owned(),
                    label: found,
                });
            }
        }
        Err(RexError::Rpc { ref code }) if code == "session_not_found" => {}
        Err(other) => return Err(other),
    }

    // Window move fallback: look up once by exact block ID across the bounded session catalog.
    let listed = control
        .call(
            RexMethod::SessionAttachAll,
            Some(json!({"event_scope": "session"})),
            SHORT_CALL_TIMEOUT,
        )
        .await?;
    let sessions = listed
        .get("sessions")
        .and_then(Value::as_array)
        .ok_or(RexError::Protocol)?;

    for entry in sessions.iter().take(rex_protocol::MAX_SESSIONS) {
        let Some(sid) = entry
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|id| rex_protocol::valid_session_id(id) && *id != requested_session)
        else {
            continue;
        };
        let view = match control
            .call(
                RexMethod::SessionView,
                Some(json!({"session_id": sid})),
                SHORT_CALL_TIMEOUT,
            )
            .await
        {
            Ok(view) => view,
            Err(RexError::Rpc { ref code }) if code == "session_not_found" => continue,
            Err(other) => return Err(other),
        };
        if let Some(label) = find_local_terminal_in_view(&view, block_id, expected_host) {
            if attach_for_data {
                let reattached = control
                    .call(
                        RexMethod::SessionAttach,
                        Some(json!({"session_id": sid})),
                        SHORT_CALL_TIMEOUT,
                    )
                    .await
                    .map_err(|err| match err {
                        RexError::Rpc { ref code } if code == "session_not_found" => {
                            RexError::TargetGone
                        }
                        other => other,
                    })?;
                let fresh_view = reattached.get("view").ok_or(RexError::Protocol)?;
                let fresh_label = find_local_terminal_in_view(fresh_view, block_id, expected_host)
                    .ok_or(RexError::TargetGone)?;
                return Ok(ResolvedBlock {
                    session_id: sid.to_owned(),
                    label: fresh_label,
                });
            }
            return Ok(ResolvedBlock {
                session_id: sid.to_owned(),
                label,
            });
        }
    }

    Err(RexError::TargetGone)
}

/// Returns `Some(sanitized_label_option)` iff `block_id` exists in `view`, is created by
/// `com.superlogical.terminal`, and has `host_id == expected_host`.
pub(crate) fn find_local_terminal_in_view(
    view: &Value,
    block_id: &str,
    expected_host: &str,
) -> Option<Option<String>> {
    let windows = view.get("windows").and_then(Value::as_array)?;
    for window in windows {
        let Some(layers) = window.get("layers").and_then(Value::as_array) else {
            continue;
        };
        for layer in layers {
            let Some(blocks) = layer.get("blocks").and_then(Value::as_array) else {
                continue;
            };
            for block in blocks {
                if block.get("block_id").and_then(Value::as_str) != Some(block_id) {
                    continue;
                }
                let creator = block.get("creator_name").and_then(Value::as_str);
                let host = block.get("host_id").and_then(Value::as_str);
                if creator == Some(TERMINAL_CREATOR) && host == Some(expected_host) {
                    let label = block
                        .get("label")
                        .and_then(Value::as_str)
                        .and_then(sanitize_tab_label);
                    return Some(label);
                }
                return None;
            }
        }
    }
    None
}

/// Reads working directory (`process`, else `pwd`) and detected agent for one verified Rex block.
pub(crate) async fn pane_facts(
    config: &RexConfig,
    session: &str,
    block: &str,
    host: &str,
) -> PaneFacts {
    let Ok(mut control) = RexControl::connect(config, ClientRole::Cli).await else {
        return PaneFacts::default();
    };
    let facts = match resolve_block(&mut control, host, session, block, false).await {
        Ok(resolved) => block_pane_facts(&mut control, &resolved.session_id, block).await,
        Err(_) => PaneFacts::default(),
    };
    control.close().await;
    facts
}

pub(crate) async fn block_pane_facts(
    control: &mut RexControl,
    session_id: &str,
    block_id: &str,
) -> PaneFacts {
    let mut facts = PaneFacts::default();
    let proc_val = control
        .call(
            RexMethod::TerminalProcess,
            Some(json!({
                "session_id": session_id,
                "block_id": block_id,
                "args": {}
            })),
            SHORT_CALL_TIMEOUT,
        )
        .await
        .ok();
    if let Some(ref val) = proc_val {
        facts = extract_process_facts(val);
    }
    if facts.agent.is_none()
        && let Ok(status_val) = control
            .call(
                RexMethod::TerminalProgramStatus,
                Some(json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "args": {}
                })),
                SHORT_CALL_TIMEOUT,
            )
            .await
    {
        facts.agent = detect_block(proc_val.as_ref(), Some(&status_val), None).agent;
    }
    if facts.cwd.is_none()
        && let Ok(pwd_val) = control
            .call(
                RexMethod::TerminalPwd,
                Some(json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "args": {}
                })),
                SHORT_CALL_TIMEOUT,
            )
            .await
        && let Some(raw) = pwd_val.get("pwd").and_then(Value::as_str)
    {
        facts.cwd = parse_pwd_path(raw);
    }
    facts
}

/// Live program status and detected agent for one Rex terminal block (Spec 036 §4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BlockDetection {
    pub(crate) status: Option<String>,
    pub(crate) agent: Option<String>,
}

/// Combines `com.superlogical.terminal.process` and `com.superlogical.terminal.program_status`
/// into verified `(status, agent)` detection for one Rex block (Spec 036 §4, Appendix B).
///
/// Rex retains `done`/`error` `program_status` records after their reporting process exits back to
/// a shell. Every owned record is therefore admitted only when `last_exit` is null and `(pid, name)`
/// matches a live process in `foreground`, `ancestors`, or `child`.
pub(crate) fn detect_block(
    process_val: Option<&Value>,
    program_status_val: Option<&Value>,
    version: Option<&str>,
) -> BlockDetection {
    if process_val.is_some_and(process_has_exited) {
        return BlockDetection::default();
    }

    let live_procs = process_val.map(extract_live_processes).unwrap_or_default();
    let process_agent = process_val.and_then(detect_agent_from_process);

    let mut chosen_score: Option<(u8, bool, usize)> = None;
    let mut chosen_status: Option<&str> = None;
    let mut chosen_app: Option<String> = None;
    let mut fallback_live_app: Option<String> = None;

    if let Some(status_val) = program_status_val {
        audit_unknown_fields(status_val, &["records"], "program_status", version);
        if let Some(records) = status_val.get("records").and_then(Value::as_array) {
            for (idx, record) in records.iter().enumerate() {
                audit_unknown_fields(
                    record,
                    &[
                        "id",
                        "state",
                        "kind",
                        "progress",
                        "app",
                        "effective_app",
                        "title",
                        "msg",
                        "updated_at",
                        "owner",
                    ],
                    "program_status_record",
                    version,
                );
                if let Some(kind) = record.get("kind").and_then(Value::as_str)
                    && !matches!(kind, "permission" | "question" | "auth")
                {
                    note_drift("program_status", "unknown_enum", kind, version);
                }
                let state = match record.get("state").and_then(Value::as_str) {
                    Some(s @ ("idle" | "working" | "blocked" | "error" | "done")) => Some(s),
                    Some(other) => {
                        note_drift("program_status", "unknown_enum", other, version);
                        None
                    }
                    None => None,
                };

                let is_live = match record.get("owner") {
                    Some(owner) if owner.is_object() => {
                        audit_unknown_fields(
                            owner,
                            &["pid", "name"],
                            "program_status_owner",
                            version,
                        );
                        let pid = owner.get("pid").and_then(Value::as_u64);
                        let name = owner.get("name").and_then(Value::as_str);
                        match (pid, name) {
                            (Some(pid), Some(name)) if pid > 0 && !name.is_empty() => {
                                live_procs.iter().any(|(live_pid, live_name)| {
                                    *live_pid == pid && *live_name == name
                                })
                            }
                            _ => false,
                        }
                    }
                    Some(Value::Null) | None => {
                        matches!(state, Some("working" | "blocked")) || process_agent.is_some()
                    }
                    Some(_) => false,
                };
                if !is_live {
                    continue;
                }

                let app = record
                    .get("effective_app")
                    .and_then(Value::as_str)
                    .or_else(|| record.get("app").and_then(Value::as_str))
                    .and_then(normalize_reported_app);
                if fallback_live_app.is_none()
                    && let Some(ref found) = app
                {
                    fallback_live_app = Some(found.clone());
                }

                let priority = state.map(status_priority).unwrap_or(0);
                if priority == 0 && app.is_none() {
                    continue;
                }
                let score = (priority, app.is_some(), idx);
                if chosen_score.is_none_or(|best| score > best) {
                    chosen_score = Some(score);
                    chosen_status = state;
                    chosen_app = app;
                }
            }
        }
    }

    BlockDetection {
        status: chosen_status.map(str::to_owned),
        agent: chosen_app.or(fallback_live_app).or(process_agent),
    }
}

fn audit_unknown_fields(value: &Value, known: &[&str], surface: &str, version: Option<&str>) {
    if let Some(object) = value.as_object() {
        for key in object.keys().filter(|key| !known.contains(&key.as_str())) {
            note_drift(surface, "unknown_field", key, version);
        }
    }
}

fn process_has_exited(val: &Value) -> bool {
    val.get("last_exit").is_some_and(|v| !v.is_null())
}

fn extract_live_processes(val: &Value) -> Vec<(u64, &str)> {
    fn push_proc<'a>(out: &mut Vec<(u64, &'a str)>, proc_obj: &'a Value) {
        if let Some(pid) = proc_obj
            .get("pid")
            .and_then(Value::as_u64)
            .filter(|p| *p > 0)
            && let Some(name) = proc_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            out.push((pid, name));
        }
    }
    if process_has_exited(val) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(fg) = val.get("foreground") {
        push_proc(&mut out, fg);
    }
    if let Some(ancestors) = val.get("ancestors").and_then(Value::as_array) {
        for ancestor in ancestors {
            push_proc(&mut out, ancestor);
        }
    }
    if let Some(child) = val.get("child") {
        push_proc(&mut out, child);
    }
    out
}

fn status_priority(state: &str) -> u8 {
    match state {
        "blocked" => 5,
        "error" => 4,
        "working" => 3,
        "done" => 2,
        "idle" => 1,
        _ => 0,
    }
}

fn normalize_reported_app(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    let canonical = match normalized.as_str() {
        "claude-code" => "claude",
        "antigravity" | "antigravity-cli" => "agy",
        "open-code" => "opencode",
        other => other,
    };
    crate::host_protocol::valid_tab_agent(canonical).then(|| canonical.to_owned())
}

fn known_agent_from_token(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim().trim_start_matches('-');
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    match base.as_str() {
        "claude" | "claude-code" => Some("claude"),
        "codex" => Some("codex"),
        "agy" | "antigravity" | "antigravity-cli" => Some("agy"),
        "pi" => Some("pi"),
        "opencode" | "open-code" => Some("opencode"),
        _ => None,
    }
}

fn detect_agent_from_process_object(proc_obj: &Value) -> Option<String> {
    for key in ["script", "invoked_path", "argv0", "name"] {
        if let Some(agent) = proc_obj
            .get(key)
            .and_then(Value::as_str)
            .and_then(known_agent_from_token)
        {
            return Some(agent.to_owned());
        }
    }
    None
}

fn detect_agent_from_process(val: &Value) -> Option<String> {
    if process_has_exited(val) {
        return None;
    }
    if let Some(agent) = val
        .get("foreground")
        .and_then(detect_agent_from_process_object)
    {
        return Some(agent);
    }
    if let Some(ancestors) = val.get("ancestors").and_then(Value::as_array) {
        for ancestor in ancestors {
            if let Some(agent) = detect_agent_from_process_object(ancestor) {
                return Some(agent);
            }
        }
    }
    val.get("child").and_then(detect_agent_from_process_object)
}

fn extract_process_facts(val: &Value) -> PaneFacts {
    let cwd = val
        .get("foreground")
        .and_then(|p| p.get("cwd"))
        .and_then(Value::as_str)
        .and_then(valid_absolute_path)
        .or_else(|| {
            val.get("child")
                .and_then(|p| p.get("cwd"))
                .and_then(Value::as_str)
                .and_then(valid_absolute_path)
        });
    let agent = detect_agent_from_process(val);
    PaneFacts { cwd, agent }
}

pub(crate) fn valid_absolute_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PATH_BYTES
        || !Path::new(trimmed).is_absolute()
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Parses Rex's `com.superlogical.terminal.pwd` value: either a `file://host/path` OSC 7 URL or a
/// plain absolute filesystem path.
pub(crate) fn parse_pwd_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        // `file:///path` or `file://hostname/path`
        let slash = rest.find('/')?;
        let encoded_path = &rest[slash..];
        let decoded = percent_decode_path(encoded_path)?;
        return valid_absolute_path(&decoded);
    }
    valid_absolute_path(trimmed)
}

fn percent_decode_path(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let val = (hi << 4) | lo;
            if val == 0 {
                return None;
            }
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn program_matches(
    control: &mut RexControl,
    session: &str,
    block: &str,
    id: &str,
    timeout: Duration,
) -> bool {
    let params = json!({"session_id": session, "block_id": block, "args": {}});
    let Ok(proc) = control
        .call(RexMethod::TerminalProcess, Some(params), timeout)
        .await
    else {
        return false;
    };
    catalog::program_id(block, &proc).await.as_deref() == Some(id)
}

/// Passive, non-focusing, non-owning Home preview using `com.superlogical.terminal.format`
/// (`text`, `trim`) (Spec 036 §8).
pub(crate) async fn preview(
    config: &RexConfig,
    session: &str,
    block: &str,
    host: &str,
    program_id: Option<&str>,
) -> Option<(u16, u16, Vec<u8>)> {
    let mut control = RexControl::connect(config, ClientRole::Cli).await.ok()?;
    let result = preview_on_control(&mut control, session, block, host, program_id).await;
    control.close().await;
    result
}

async fn preview_on_control(
    control: &mut RexControl,
    session: &str,
    block: &str,
    host: &str,
    program_id: Option<&str>,
) -> Option<(u16, u16, Vec<u8>)> {
    let resolved = resolve_block(control, host, session, block, false)
        .await
        .ok()?;
    if let Some(id) = program_id
        && (resolved.session_id != session
            || !program_matches(control, session, block, id, SHORT_CALL_TIMEOUT).await)
    {
        return None;
    }
    let reply = control
        .call(
            RexMethod::TerminalFormat,
            Some(json!({
                "session_id": resolved.session_id,
                "block_id": block,
                "args": {
                    "format": "text",
                    "trim": true,
                    "max_bytes": PREVIEW_FORMAT_BUDGET,
                }
            })),
            SHORT_CALL_TIMEOUT,
        )
        .await
        .ok()?;

    let mut content = reply.get("content").and_then(Value::as_str)?.to_owned();
    let blob_id = reply.get("id").and_then(Value::as_u64);
    let total = reply.get("total").and_then(Value::as_u64);

    let tail_text = if let (Some(id), Some(total_bytes)) = (blob_id, total) {
        let total_usize = usize::try_from(total_bytes).ok()?;
        let start = total_usize.saturating_sub(PREVIEW_FORMAT_BUDGET);
        if start <= content.len() {
            let mut offset = content.len();
            for _ in 0..PREVIEW_MAX_BLOB_READS {
                let chunk = control
                    .call(
                        RexMethod::TerminalBlobRead,
                        Some(json!({
                            "session_id": resolved.session_id,
                            "block_id": block,
                            "args": {
                                "id": id,
                                "offset": offset,
                                "max_bytes": PREVIEW_FORMAT_BUDGET,
                            }
                        })),
                        SHORT_CALL_TIMEOUT,
                    )
                    .await
                    .ok()?;
                let data = chunk.get("data").and_then(Value::as_str)?;
                content.push_str(data);
                offset = offset.saturating_add(data.len());
                if chunk.get("eof").and_then(Value::as_bool) == Some(true) || data.is_empty() {
                    break;
                }
            }
            content
        } else {
            let mut tail = String::new();
            let mut offset = start;
            for _ in 0..PREVIEW_MAX_BLOB_READS {
                let chunk = control
                    .call(
                        RexMethod::TerminalBlobRead,
                        Some(json!({
                            "session_id": resolved.session_id,
                            "block_id": block,
                            "args": {
                                "id": id,
                                "offset": offset,
                                "max_bytes": PREVIEW_FORMAT_BUDGET,
                            }
                        })),
                        SHORT_CALL_TIMEOUT,
                    )
                    .await
                    .ok()?;
                let data = chunk.get("data").and_then(Value::as_str)?;
                tail.push_str(data);
                offset = offset.saturating_add(data.len());
                if chunk.get("eof").and_then(Value::as_bool) == Some(true) || data.is_empty() {
                    break;
                }
            }
            // Drop any partial first line or replacement character from a mid-UTF-8 seek.
            if let Some(nl) = tail.find('\n') {
                tail[nl + 1..].to_owned()
            } else {
                tail
            }
        }
    } else {
        content
    };

    // A new program can take the same block while format or a blob read is in flight.
    if let Some(id) = program_id
        && !program_matches(control, session, block, id, SHORT_CALL_TIMEOUT).await
    {
        return None;
    }

    let mut lines: Vec<&str> = tail_text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.len() > PREVIEW_MAX_LINES {
        lines = lines.split_off(lines.len() - PREVIEW_MAX_LINES);
    }
    let joined = lines.join("\n");
    let normalized = crate::terminal_preview::normalize_visible_lines(&joined);
    let bytes = crate::terminal_preview::truncate_preview_bytes(
        normalized.as_bytes(),
        MAX_PREVIEW_SCREEN_BYTES,
    );
    let max_cols = lines
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(80)
        .clamp(80, 120) as u16;
    let rows = lines.len().clamp(24, 40) as u16;
    Some((
        max_cols.clamp(MIN_PREVIEW_COLS, MAX_PREVIEW_COLS),
        rows.clamp(MIN_PREVIEW_ROWS, MAX_PREVIEW_ROWS),
        bytes,
    ))
}

/// Live display label for a Rex block (used for agent notification context).
pub(crate) async fn block_label(
    config: &RexConfig,
    session: &str,
    block: &str,
    host: &str,
) -> Option<String> {
    let mut control = RexControl::connect(config, ClientRole::Cli).await.ok()?;
    let label = resolve_block(&mut control, host, session, block, false)
        .await
        .ok()
        .and_then(|resolved| resolved.label)
        .filter(|label| label != block);
    control.close().await;
    label
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn detect_block_verifies_owner_prioritizes_states_and_suppresses_ghosts() {
        // 1. Live agent with program_status normalizes app aliases (claude-code, antigravity, etc.).
        let live_agy_proc = json!({
            "child": {"pid": 100, "user_id": 501, "name": "login"},
            "ancestors": [{"pid": 101, "user_id": 501, "name": "zsh"}],
            "foreground": {"pid": 200, "user_id": 501, "name": "agy"},
            "last_exit": null
        });
        let live_agy_status = json!({
            "records": [
                {
                    "state": "working",
                    "app": "antigravity",
                    "effective_app": "antigravity",
                    "updated_at": "2026-12-08T16:00:00Z",
                    "owner": {"pid": 200, "name": "agy"}
                }
            ]
        });
        assert_eq!(
            detect_block(Some(&live_agy_proc), Some(&live_agy_status), Some("1.0.1")),
            BlockDetection {
                status: Some("working".into()),
                agent: Some("agy".into()),
            }
        );

        // 2. While agent runs a foreground child command (git/bash), owner in `ancestors` stays live.
        let running_tool_proc = json!({
            "child": {"pid": 100, "user_id": 501, "name": "login"},
            "ancestors": [
                {"pid": 200, "user_id": 501, "name": "agy"},
                {"pid": 101, "user_id": 501, "name": "zsh"}
            ],
            "foreground": {"pid": 300, "user_id": 501, "name": "git"},
            "last_exit": null
        });
        let multi_record_status = json!({
            "records": [
                {
                    "state": "working",
                    "app": "antigravity",
                    "effective_app": "antigravity",
                    "updated_at": "2026-12-08T16:00:00Z",
                    "owner": {"pid": 200, "name": "agy"}
                },
                {
                    "id": "tool/git",
                    "state": "blocked",
                    "kind": "permission",
                    "effective_app": "antigravity",
                    "updated_at": "2026-12-08T16:00:01Z",
                    "owner": {"pid": 200, "name": "agy"}
                }
            ]
        });
        assert_eq!(
            detect_block(
                Some(&running_tool_proc),
                Some(&multi_record_status),
                Some("1.0.1")
            ),
            BlockDetection {
                status: Some("blocked".into()),
                agent: Some("agy".into()),
            }
        );

        // 3. Exited agent leaves a retained `done` record in Rex -> owner no longer live -> suppressed!
        let shell_after_exit = json!({
            "child": {"pid": 100, "user_id": 501, "name": "login"},
            "ancestors": [],
            "foreground": {"pid": 101, "user_id": 501, "name": "zsh"},
            "last_exit": null
        });
        let stale_done = json!({
            "records": [
                {
                    "state": "done",
                    "app": "claude-code",
                    "effective_app": "claude-code",
                    "updated_at": "2026-12-08T16:00:05Z",
                    "owner": {"pid": 810, "name": "2.1.337"}
                }
            ]
        });
        assert_eq!(
            detect_block(Some(&shell_after_exit), Some(&stale_done), Some("1.0.1")),
            BlockDetection::default()
        );

        // 4. PID reuse with different process name is also rejected.
        let pid_reused = json!({
            "child": {"pid": 100, "user_id": 501, "name": "zsh"},
            "ancestors": [],
            "foreground": {"pid": 810, "user_id": 501, "name": "vim"},
            "last_exit": null
        });
        assert_eq!(
            detect_block(Some(&pid_reused), Some(&stale_done), Some("1.0.1")),
            BlockDetection::default()
        );

        // 5. Fallback to process inspection when program_status is empty (e.g. version-named Claude
        //    installed via symlink, or Codex/Pi before OSC 7501). Status stays None (never invented).
        let claude_no_osc = json!({
            "child": {"pid": 100, "user_id": 1000, "name": "zsh"},
            "ancestors": [],
            "foreground": {
                "pid": 810,
                "user_id": 1000,
                "name": "2.1.337",
                "invoked_path": "/home/user/.local/bin/claude"
            },
            "last_exit": null
        });
        assert_eq!(
            detect_block(
                Some(&claude_no_osc),
                Some(&json!({"records": []})),
                Some("1.0.1")
            ),
            BlockDetection {
                status: None,
                agent: Some("claude".into()),
            }
        );

        let pi_script = json!({
            "child": {"pid": 100, "user_id": 1000, "name": "zsh"},
            "foreground": {
                "pid": 900,
                "user_id": 1000,
                "name": "node",
                "script": "/opt/homebrew/bin/pi"
            },
            "last_exit": null
        });
        assert_eq!(
            detect_block(Some(&pi_script), None, Some("1.0.1")),
            BlockDetection {
                status: None,
                agent: Some("pi".into()),
            }
        );

        // 6. Exited terminal (`last_exit` non-null) never reports an agent or status.
        let exited_term = json!({
            "foreground": {"pid": 200, "user_id": 501, "name": "agy"},
            "last_exit": {"exit_code": 0}
        });
        assert_eq!(
            detect_block(Some(&exited_term), Some(&live_agy_status), Some("1.0.1")),
            BlockDetection::default()
        );
    }

    #[test]
    fn parse_pwd_handles_file_urls_and_plain_paths() {
        assert_eq!(
            parse_pwd_path("file://example.local/home/user/my%20repo"),
            Some("/home/user/my repo".into())
        );
        assert_eq!(
            parse_pwd_path("file:///Users/alice/dev"),
            Some("/Users/alice/dev".into())
        );
        assert_eq!(
            parse_pwd_path("/var/tmp/work"),
            Some("/var/tmp/work".into())
        );
        assert_eq!(parse_pwd_path("relative/path"), None);
        assert_eq!(parse_pwd_path("file:///tmp/%00bad"), None);
        assert_eq!(parse_pwd_path("/tmp/has\nnewline"), None);
    }

    #[tokio::test]
    async fn connect_socket_rejects_missing_regular_file_and_symlink() {
        let dir = tempfile::tempdir().unwrap();

        // Missing socket -> NotRunning
        let missing = RexConfig::at(dir.path().join("missing.sock"));
        assert_eq!(
            connect_socket(&missing).await.unwrap_err(),
            RexError::NotRunning
        );

        // Regular file -> Unavailable
        let regular = dir.path().join("regular.sock");
        std::fs::write(&regular, b"not a socket").unwrap();
        assert_eq!(
            connect_socket(&RexConfig::at(regular)).await.unwrap_err(),
            RexError::Unavailable
        );

        // Symlink pointing at a real socket -> Unavailable
        let real_sock = dir.path().join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&real_sock, &link).unwrap();
        assert_eq!(
            connect_socket(&RexConfig::at(link)).await.unwrap_err(),
            RexError::Unavailable
        );

        // Real same-user socket -> connects
        let stream = connect_socket(&RexConfig::at(real_sock.clone()))
            .await
            .expect("same-user unix socket connects");
        drop(stream);

        // Stale unaccepted socket (closed listener) -> NotRunning
        drop(_listener);
        assert_eq!(
            connect_socket(&RexConfig::at(real_sock)).await.unwrap_err(),
            RexError::NotRunning
        );
    }

    #[tokio::test]
    #[ignore = "requires CIAO_TEST_REX_LIVE=1 and a rex binary; starts an isolated disposable rex server"]
    async fn live_disposable_rex_end_to_end() {
        use crate::{
            agent_route::RouteCheck,
            host_protocol::{
                Dimensions,
                rex_management::{
                    Action, CreateParams, Destination, Operation, SessionActionParams,
                    TabActionParams,
                },
                rex_protocol::RexSnapshot,
            },
            pty::PtyError,
            rex::{catalog, manage, route::Proof, stream::RexSession},
        };
        use std::process::{Child, Command, Stdio};

        assert_eq!(
            std::env::var("CIAO_TEST_REX_LIVE").as_deref(),
            Ok("1"),
            "set CIAO_TEST_REX_LIVE=1 to run the disposable live Rex test"
        );
        let rex_bin = std::env::var_os("CIAO_TEST_REX_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/rex"));
        assert!(
            rex_bin.is_file(),
            "rex binary missing at {}",
            rex_bin.display()
        );

        struct DisposableRex {
            bin: PathBuf,
            sock: PathBuf,
            child: Option<Child>,
        }
        impl DisposableRex {
            fn start(bin: &Path, sock: &Path, state_dir: &Path) -> Self {
                let endpoint = format!("unix://{}", sock.display());
                let child = Command::new(bin)
                    .args([
                        "--autostart=false",
                        "server",
                        "run",
                        "--listen",
                        &endpoint,
                        "--state-dir",
                        &state_dir.display().to_string(),
                    ])
                    .env("REX_AUTOSTART", "0")
                    .env_remove("REX_SERVER")
                    .env_remove("REX_RUNTIME_DIR")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn disposable rex server");
                Self {
                    bin: bin.to_owned(),
                    sock: sock.to_owned(),
                    child: Some(child),
                }
            }
            fn stop(&mut self) {
                let endpoint = format!("unix://{}", self.sock.display());
                let _ = Command::new(&self.bin)
                    .args(["--autostart=false", "-S", &endpoint, "server", "stop"])
                    .env("REX_AUTOSTART", "0")
                    .env_remove("REX_SERVER")
                    .env_remove("REX_RUNTIME_DIR")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if let Some(mut child) = self.child.take() {
                    let deadline = std::time::Instant::now() + Duration::from_secs(3);
                    while std::time::Instant::now() < deadline {
                        if child.try_wait().ok().flatten().is_some() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        impl Drop for DisposableRex {
            fn drop(&mut self) {
                self.stop();
            }
        }

        async fn wait_available(config: &RexConfig) -> (String, String) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            loop {
                if let RexSnapshot::Available { version, host, .. } =
                    catalog::snapshot(config, None, catalog::CatalogDetail::Basic).await
                {
                    return (version, host);
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "disposable rex server did not become available"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        async fn read_until(session: &mut RexSession, needle: &str) -> String {
            let mut acc = String::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            while tokio::time::Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let Some(chunk) = timeout(rem, session.next_output()).await.ok().flatten() else {
                    break;
                };
                acc.push_str(&String::from_utf8_lossy(chunk.bytes()));
                if acc.contains(needle) {
                    return acc;
                }
            }
            panic!(
                "timed out waiting for `{needle}` in output (got {} bytes)",
                acc.len()
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s.sock");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let config = RexConfig::at(sock.clone());

        assert_eq!(
            catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await,
            RexSnapshot::NotRunning
        );

        let mut server = DisposableRex::start(&rex_bin, &sock, &state_dir);
        let (version, host) = wait_available(&config).await;
        assert!(!version.is_empty());

        // 1. Create session + idempotent retry.
        let create_sess = Operation::Create(CreateParams {
            destination: Destination::NewSession {
                name: "Alpha".into(),
            },
            idempotency_key: "ciao-live-sess-1".into(),
            cols: Some(80),
            rows: Some(24),
        });
        let r1 = manage::execute(&config, create_sess.clone()).await.unwrap();
        let r2 = manage::execute(&config, create_sess).await.unwrap();
        assert_eq!(
            r1, r2,
            "repeated session.create idempotency_key must be idempotent"
        );
        let session_id = r1["session"].as_str().unwrap().to_owned();
        let block1 = r1["block"].as_str().unwrap().to_owned();
        assert_eq!(r1["host"].as_str(), Some(host.as_str()));

        // 2. Create second tab + idempotent retry.
        let create_tab = Operation::Create(CreateParams {
            destination: Destination::ExistingSession {
                session: session_id.clone(),
                from: Some(block1.clone()),
            },
            idempotency_key: "ciao-live-tab-1".into(),
            cols: Some(90),
            rows: Some(28),
        });
        let t1 = manage::execute(&config, create_tab.clone()).await.unwrap();
        let t2 = manage::execute(&config, create_tab).await.unwrap();
        assert_eq!(
            t1, t2,
            "repeated session.new_window idempotency_key must be idempotent"
        );
        let block2 = t1["block"].as_str().unwrap().to_owned();
        assert_ne!(block1, block2);

        let RexSnapshot::Available { sessions, .. } =
            catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await
        else {
            panic!("expected available catalog");
        };
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].windows.len(), 2);
        let win1 = sessions[0].windows[0].id.clone();
        let win2 = sessions[0].windows[1].id.clone();

        // 3. Desktop client takes ownership at 120x40; Ciao attaches at 80x24, types ordered input,
        //    resizes to 70x20, then detaches and ownership returns to desktop client.
        let mut desktop = RexControl::connect(&config, ClientRole::Viewer)
            .await
            .unwrap();
        let desktop_id = desktop.client_id().unwrap().to_owned();
        desktop
            .call(
                RexMethod::SessionAttach,
                Some(json!({"session_id": session_id})),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        desktop
            .call(
                RexMethod::SessionOwnBlock,
                Some(json!({"session_id": session_id, "block_ids": [block1], "mode": "take"})),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        desktop
            .call(
                RexMethod::TerminalResize,
                Some(json!({"session_id": session_id, "block_id": block1, "args": {"columns": 120, "rows": 40}})),
                Duration::from_secs(3),
            )
            .await
            .unwrap();

        let size_open = Dimensions {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut viewer = RexSession::attach(
            config.clone(),
            session_id.clone(),
            block1.clone(),
            host.clone(),
            None,
            size_open,
        )
        .await
        .expect("attach to block1");

        // Verify size applied and ordered input works.
        viewer
            .input()
            .send(b"echo SIZE=$(stty size) PID=$$\n".to_vec())
            .await
            .unwrap();
        let out = read_until(&mut viewer, "SIZE=24 80").await;
        assert!(out.contains("SIZE=24 80"));

        // Send 30 separate sequential chunks and verify strict ordering.
        viewer
            .input()
            .send(b"printf '%s\\n' \"".to_vec())
            .await
            .unwrap();
        let mut expected_seq = String::new();
        for i in 0..30 {
            let tok = format!("{i:02},");
            expected_seq.push_str(&tok);
            viewer.input().send(tok.into_bytes()).await.unwrap();
        }
        viewer.input().send(b"END\"\n".to_vec()).await.unwrap();
        expected_seq.push_str("END");
        let _ = read_until(&mut viewer, &expected_seq).await;

        // Resize to 70x20.
        viewer
            .request_resize(Dimensions {
                cols: 70,
                rows: 20,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        // Wait for resize propagation via a command printed after the resize.
        tokio::time::sleep(Duration::from_millis(150)).await;
        viewer
            .input()
            .send(b"echo RESIZED=$(stty size)\n".to_vec())
            .await
            .unwrap();
        let _ = read_until(&mut viewer, "RESIZED=20 70").await;

        // 4. Preview & pane_facts.
        let prev = preview(&config, &session_id, &block1, &host, None)
            .await
            .expect("preview available");
        assert!(!prev.2.is_empty());
        let facts = pane_facts(&config, &session_id, &block1, &host).await;
        assert!(facts.cwd.is_some());

        // 4b. Live OSC 7501 program_status detection in v7 catalog, absent in v6, and ghost
        //     suppression once the reporting subprocess exits back to the shell.
        viewer
            .input()
            .send(
                b"sh -c 'printf \"\\033]7501;state=working:app=claude-code\\007\"; sleep 2'\n"
                    .to_vec(),
            )
            .await
            .unwrap();
        let detect_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut saw_live_working = false;
        while tokio::time::Instant::now() < detect_deadline {
            if let RexSnapshot::Available {
                sessions: v7_sessions,
                ..
            } = catalog::snapshot(&config, None, catalog::CatalogDetail::Detection).await
                && let Some(blk) = v7_sessions
                    .iter()
                    .flat_map(|s| s.windows.iter())
                    .flat_map(|w| w.blocks.iter())
                    .find(|b| b.id == block1)
                && blk.status.as_deref() == Some("working")
                && blk.agent.as_deref() == Some("claude")
            {
                saw_live_working = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            saw_live_working,
            "v7 catalog must expose live OSC 7501 status and normalized agent"
        );
        // v6 (`include_detection = false`) must omit status and agent.
        if let RexSnapshot::Available {
            sessions: v6_sessions,
            ..
        } = catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await
        {
            let blk = v6_sessions
                .iter()
                .flat_map(|s| s.windows.iter())
                .flat_map(|w| w.blocks.iter())
                .find(|b| b.id == block1)
                .unwrap();
            assert_eq!(blk.status, None);
            assert_eq!(blk.agent, None);
        }

        // Wait for the working child to exit, then emit `done` from a child that exits immediately
        // and confirm Rex's retained `done` record does NOT produce a ghost agent. Use printf with
        // a split format so `read_until` matches command output rather than echoed input.
        viewer
            .input()
            .send(
                b"sh -c 'printf \"\\033]7501;state=done:app=claude-code\\007\"'; printf 'GHOST_%s_DONE\\n' CHECK\n"
                    .to_vec(),
            )
            .await
            .unwrap();
        let _ = read_until(&mut viewer, "GHOST_CHECK_DONE").await;
        let RexSnapshot::Available {
            sessions: after_exit_sessions,
            ..
        } = catalog::snapshot(&config, None, catalog::CatalogDetail::Detection).await
        else {
            panic!("expected available v7 catalog after exit");
        };
        let blk_after = after_exit_sessions
            .iter()
            .flat_map(|s| s.windows.iter())
            .flat_map(|w| w.blocks.iter())
            .find(|b| b.id == block1)
            .unwrap();
        assert_eq!(
            blk_after.status, None,
            "retained done record after child exit must not leak as a ghost status"
        );
        assert_eq!(
            blk_after.agent, None,
            "retained done record after child exit must not leak as a ghost agent"
        );

        // 4c. Rex Server answers VT queries directly to the PTY while streaming raw PTY bytes on
        //     `/api/data`. Run a tiny raw-mode reader so Rex Server's own immediate replies are
        //     consumed cleanly (proving Rex answered locally) while asserting Ciao's Rex stream
        //     strips those queries before forwarding to remote viewers (preventing duplicate
        //     replies such as `agy` `/exit` CPR `\x1b[6n` -> `;3R`).
        viewer
            .input()
            .send(
                b"python3 -c 'import os,select,sys,termios,time,tty;fd=sys.stdin.fileno();old=termios.tcgetattr(fd);tty.setraw(fd);os.write(1,b\"VTQ_\"+b\"START\\x1b[6n\\x1b[?2026$p\\x1b]7501;?\\x07\\x1b[?uVTQ_\"+b\"END\");b=b\"\";e=time.monotonic()+0.3\nwhile time.monotonic()<e:\n r,_,_=select.select([fd],[],[],0.05)\n if r:b+=os.read(fd,4096)\ntermios.tcsetattr(fd,termios.TCSADRAIN,old);print(\"\\r\\nVTQ_GOT_\"+\"CPR=\"+str(b\"R\" in b))'\n"
                    .to_vec(),
            )
            .await
            .unwrap();
        let vtq_out = read_until(&mut viewer, "VTQ_GOT_CPR=True").await;
        let vtq_start = vtq_out
            .rfind("VTQ_START")
            .expect("expected VTQ_START marker");
        let vtq_end = vtq_out[vtq_start..]
            .find("VTQ_END")
            .expect("expected VTQ_END marker");
        let vtq_between = &vtq_out[vtq_start + "VTQ_START".len()..vtq_start + vtq_end];
        assert!(
            vtq_between.is_empty(),
            "Rex stream must strip all server-answered VT queries between markers, got: {vtq_between:?}"
        );

        // 5. Agent route proof on the shell running inside block1.
        let proc_val = desktop
            .call(
                RexMethod::TerminalProcess,
                Some(json!({"session_id": session_id, "block_id": block1, "args": {}})),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        let shell_pid = u32::try_from(proc_val["child"]["pid"].as_u64().unwrap()).unwrap();
        let proof = Proof::find(&config, shell_pid)
            .await
            .expect("agent route proof for shell inside Rex block");
        assert_eq!(proof.session, session_id);
        assert_eq!(proof.block, block1);
        assert_eq!(proof.host, host);
        assert_eq!(proof.check(&config).await, RouteCheck::Current);

        // Detach Ciao viewer; verify ownership returns to desktop client.
        viewer.cleanup().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut owner_returned = false;
        while tokio::time::Instant::now() < deadline {
            let view = desktop
                .call(
                    RexMethod::SessionView,
                    Some(json!({"session_id": session_id})),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            let owner = view["windows"][0]["layers"][0]["blocks"][0]["owner"]
                .as_str()
                .map(str::to_owned);
            if owner.as_deref() == Some(desktop_id.as_str()) {
                owner_returned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            owner_returned,
            "ownership must return to previous owner on detach"
        );
        desktop.close().await;

        // 6. Rename tab and session; member-checked close rejects stale members then closes tab 2.
        manage::execute(
            &config,
            Operation::Tab(TabActionParams {
                session: session_id.clone(),
                window: win1.clone(),
                members: vec![block1.clone()],
                action: Action::Rename {
                    name: "MainTab".into(),
                },
            }),
        )
        .await
        .unwrap();
        manage::execute(
            &config,
            Operation::Session(SessionActionParams {
                session: session_id.clone(),
                members: vec![block1.clone(), block2.clone()],
                action: Action::Rename {
                    name: "Renamed".into(),
                },
            }),
        )
        .await
        .unwrap();

        // Wrong members -> TargetChanged.
        assert_eq!(
            manage::execute(
                &config,
                Operation::Tab(TabActionParams {
                    session: session_id.clone(),
                    window: win2.clone(),
                    members: vec![block1.clone()],
                    action: Action::Close {},
                }),
            )
            .await
            .unwrap_err(),
            manage::ManageFailure::TargetChanged
        );
        // Exact members -> closes window 2, keeping session and window 1.
        manage::execute(
            &config,
            Operation::Tab(TabActionParams {
                session: session_id.clone(),
                window: win2.clone(),
                members: vec![block2.clone()],
                action: Action::Close {},
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            RexSession::attach(
                config.clone(),
                session_id.clone(),
                block2.clone(),
                host.clone(),
                None,
                size_open,
            )
            .await
            .err(),
            Some(PtyError::SessionUnavailable)
        );

        // 7. Restart Rex server on the same state-dir -> saved route survives restore!
        server.stop();
        assert_eq!(
            catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await,
            RexSnapshot::NotRunning
        );

        let mut server2 = DisposableRex::start(&rex_bin, &sock, &state_dir);
        let (_, host_after) = wait_available(&config).await;
        assert_eq!(host_after, host, "host_id persists across restart");

        let RexSnapshot::Available {
            sessions: restored, ..
        } = catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await
        else {
            panic!("expected catalog after restart");
        };
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].id, session_id);
        assert_eq!(restored[0].label, "Renamed");
        assert_eq!(restored[0].windows[0].label, "MainTab");
        assert_eq!(restored[0].windows[0].blocks[0].id, block1);

        let mut reopened = RexSession::attach(
            config.clone(),
            session_id.clone(),
            block1.clone(),
            host.clone(),
            None,
            size_open,
        )
        .await
        .expect("saved route attaches after Rex restart");
        reopened
            .input()
            .send(b"echo AFTER_RESTART_OK\n".to_vec())
            .await
            .unwrap();
        let _ = read_until(&mut reopened, "AFTER_RESTART_OK").await;
        reopened.cleanup().await.unwrap();

        // 8. Closing the LAST tab destroys the session (no empty session left behind).
        manage::execute(
            &config,
            Operation::Tab(TabActionParams {
                session: session_id.clone(),
                window: win1.clone(),
                members: vec![block1.clone()],
                action: Action::Close {},
            }),
        )
        .await
        .unwrap();
        let RexSnapshot::Available {
            sessions: after_last_close,
            ..
        } = catalog::snapshot(&config, None, catalog::CatalogDetail::Basic).await
        else {
            panic!("expected available catalog");
        };
        assert!(
            after_last_close.is_empty(),
            "closing the last tab must destroy the session"
        );

        server2.stop();
    }
}
