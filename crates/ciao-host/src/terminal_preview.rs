//! Spec 033 §3: passive, non-focusing, non-resizing terminal screen preview (`terminal.preview.v1`).
//!
//! Every call runs under a hard `PREVIEW_DEADLINE` (`1_500 ms`) with `kill_on_drop(true)` on any
//! helper subprocess, never selects or focuses any window/tab/pane, never resizes any PTY or
//! claims an active viewer/viewport, and never consumes a PTY lease or foreground terminal slot.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::LazyLock,
    time::{Duration, Instant},
};

use futures_util::future::BoxFuture;
use serde_json::Value;
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

use crate::{
    herdr_core::CorePreviewPayload,
    host_protocol::{
        MAX_PREVIEW_COLS, MAX_PREVIEW_ROWS, MAX_PREVIEW_SCREEN_BYTES, MIN_PREVIEW_COLS,
        MIN_PREVIEW_ROWS, ProviderKind, TerminalPreviewParams, TerminalPreviewResult,
        TerminalPreviewTarget, valid_session_name, valid_tab_id, valid_tmux_window_id,
    },
    pty::apply_clean_process_environment,
    workspace::WorkspaceConfig,
};

pub(crate) const PREVIEW_DEADLINE: Duration = Duration::from_millis(1_500);
const PREVIEW_STDOUT_CAP: usize = 64 * 1024;
const PREVIEW_STDERR_CAP: usize = 8 * 1024;
const HERDR_JSON_MAX_BYTES: usize = 64 * 1024;
const HERDR_JSON_MAX_DEPTH: usize = 8;
/// How long one tmux binary's capture verdict is trusted before `tmux -V` is asked again.
const TMUX_CAPTURE_VERDICT_TTL: Duration = Duration::from_secs(60);

/// The provider pane an agent route resolves to, for a capture that never selects it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PassiveRouteTarget {
    TmuxPane {
        binary: PathBuf,
        pane_id: String,
    },
    Orca {
        workspace: String,
        pane: String,
        proof: crate::orca::route::Proof,
    },
    HerdrCore {
        session: String,
        tab: String,
    },
    Rex {
        session: String,
        block: String,
        host: String,
    },
}

/// Resolves an agent route to its pane without selecting or focusing anything. The session
/// supervisor implements this, so terminal capture never calls into it directly.
pub(crate) trait AgentRoutePreviewer: Sync {
    fn passive_target<'a>(&'a self, route_id: &'a str)
    -> BoxFuture<'a, Option<PassiveRouteTarget>>;
}

pub(crate) struct PreviewContext<'a> {
    pub(crate) workspace: &'a WorkspaceConfig,
    pub(crate) orca_pairing: &'a Path,
    pub(crate) agent_sessions: Option<&'a dyn AgentRoutePreviewer>,
}

struct CapturedScreen {
    cols: u16,
    rows: u16,
    bytes: Vec<u8>,
}

pub(crate) async fn capture(
    context: PreviewContext<'_>,
    params: &TerminalPreviewParams,
) -> TerminalPreviewResult {
    if params.validate().is_err() {
        return TerminalPreviewResult::unavailable(params.id.clone());
    }
    match timeout(PREVIEW_DEADLINE, capture_inner(&context, &params.target)).await {
        Ok(Some(captured)) => TerminalPreviewResult::live(
            params.id.clone(),
            captured.cols,
            captured.rows,
            &captured.bytes,
        ),
        Ok(None) | Err(_) => TerminalPreviewResult::unavailable(params.id.clone()),
    }
}

async fn capture_inner(
    context: &PreviewContext<'_>,
    target: &TerminalPreviewTarget,
) -> Option<CapturedScreen> {
    match target {
        TerminalPreviewTarget::TmuxAttach { session, tab } => {
            if !valid_session_name(session) {
                return None;
            }
            let tmux_target = match tab.as_deref() {
                Some(tab) => {
                    if !valid_tmux_window_id(tab) {
                        return None;
                    }
                    format!("={session}:{tab}")
                }
                None => format!("={session}:"),
            };
            let binary = context.workspace.resolve(ProviderKind::Tmux)?;
            capture_tmux_target(&binary, &tmux_target).await
        }
        TerminalPreviewTarget::HerdrAttach { session, tab } => {
            capture_herdr_tui(context.workspace, session, tab.as_deref()).await
        }
        TerminalPreviewTarget::HerdrCoreAttach { session, tab } => {
            capture_herdr_core(&context.workspace.core, session, tab).await
        }
        TerminalPreviewTarget::OrcaAttach { workspace, pane } => {
            capture_orca(
                &context.workspace.orca,
                context.orca_pairing,
                workspace,
                pane,
                None,
            )
            .await
        }
        TerminalPreviewTarget::RexAttach {
            session,
            block,
            host,
            program_id,
        } => {
            capture_rex(
                &context.workspace.rex,
                session,
                block,
                host,
                program_id.as_deref(),
            )
            .await
        }
        TerminalPreviewTarget::AgentRoute { route_id } => {
            let routes = context.agent_sessions?;
            let target = routes.passive_target(route_id).await?;
            match target {
                PassiveRouteTarget::TmuxPane { binary, pane_id } => {
                    capture_tmux_target(&binary, &pane_id).await
                }
                PassiveRouteTarget::Orca {
                    workspace,
                    pane,
                    proof,
                } => {
                    capture_orca(
                        &context.workspace.orca,
                        context.orca_pairing,
                        &workspace,
                        &pane,
                        Some(&proof),
                    )
                    .await
                }
                PassiveRouteTarget::HerdrCore { session, tab } => {
                    capture_herdr_core(&context.workspace.core, &session, &tab).await
                }
                PassiveRouteTarget::Rex {
                    ref session,
                    ref block,
                    ref host,
                } => {
                    let screen =
                        capture_rex(&context.workspace.rex, session, block, host, None).await?;
                    // /new and /resume can replace the visible chat without changing the
                    // TUI or block. Discard a capture whose association changed mid-read.
                    (routes.passive_target(route_id).await? == target).then_some(screen)
                }
            }
        }
    }
}

async fn capture_tmux_target(binary: &Path, target: &str) -> Option<CapturedScreen> {
    if !tmux_capture_allowed(binary).await {
        return None;
    }
    let dims = run_preview_command(
        binary,
        &[
            "display-message",
            "-p",
            "-t",
            target,
            "#{pane_width} #{pane_height}",
        ],
    )
    .await?;
    if !dims.status_success || dims.stdout_truncated {
        return None;
    }
    let (cols, rows) = parse_tmux_dimensions(&dims.stdout)?;
    let pane = run_preview_command(binary, &["capture-pane", "-e", "-p", "-t", target]).await?;
    if !pane.status_success {
        return None;
    }
    let text = String::from_utf8_lossy(&pane.stdout);
    let normalized = normalize_visible_lines(&text);
    let bytes = truncate_preview_bytes(normalized.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
    Some(CapturedScreen { cols, rows, bytes })
}

/// Whether `capture-pane` may run against this tmux at all. A development build off tmux master
/// (`tmux next-3.4`, on a production Linux host) SIGABRTed its server on a read-only `capture-pane -p`
/// twice (2026-09-05, 2026-09-23) and every session died with it. The cause is unestablished, so a
/// preview, which polls every 350 ms while the shelf is open, refuses every non-release build and
/// runs no tmux command against it beyond `-V`. The verdict is cached per binary for a minute so
/// the poll does not pay a version probe each time.
async fn tmux_capture_allowed(binary: &Path) -> bool {
    static VERDICTS: LazyLock<parking_lot::Mutex<HashMap<PathBuf, (Instant, bool)>>> =
        LazyLock::new(Default::default);
    if let Some(&(checked, allowed)) = VERDICTS.lock().get(binary)
        && checked.elapsed() < TMUX_CAPTURE_VERDICT_TTL
    {
        return allowed;
    }
    let allowed = match run_preview_command(binary, &["-V"]).await {
        Some(output) if output.status_success && !output.stdout_truncated => {
            tmux_release_allows_capture(&output.stdout)
        }
        _ => false,
    };
    VERDICTS
        .lock()
        .insert(binary.to_owned(), (Instant::now(), allowed));
    allowed
}

/// A tagged tmux release names a version starting with a digit (`tmux 3.4`, `tmux 3.5a`);
/// `next-*` and `master` builds do not, and neither does anything unreadable.
fn tmux_release_allows_capture(stdout: &[u8]) -> bool {
    std::str::from_utf8(stdout)
        .ok()
        .and_then(|text| text.trim().strip_prefix("tmux "))
        .is_some_and(|version| version.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

fn parse_tmux_dimensions(stdout: &[u8]) -> Option<(u16, u16)> {
    let text = std::str::from_utf8(stdout).ok()?.trim();
    let mut parts = text.split_ascii_whitespace();
    let width: u16 = parts.next()?.parse().ok()?;
    let height: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || width == 0 || height == 0 {
        return None;
    }
    Some((
        width.clamp(MIN_PREVIEW_COLS, MAX_PREVIEW_COLS),
        height.clamp(MIN_PREVIEW_ROWS, MAX_PREVIEW_ROWS),
    ))
}

async fn capture_herdr_tui(
    workspace: &WorkspaceConfig,
    session: &str,
    tab: Option<&str>,
) -> Option<CapturedScreen> {
    if !valid_session_name(session) || tab.is_some_and(|id| !valid_tab_id(id)) {
        return None;
    }
    let binary = workspace.resolve(ProviderKind::Herdr)?;
    let list_out = run_preview_command(&binary, &["--session", session, "pane", "list"]).await?;
    if !list_out.status_success || list_out.stdout_truncated {
        return None;
    }
    let (mut pane_id, mut cols, mut rows) = select_herdr_pane(&list_out.stdout, tab)?;

    // Best-effort layout read: resolves the unfocused tab's own `focused_pane_id` and cell rect
    // without focusing anything, degrading cleanly to `(80, 24)` when unavailable.
    if let Some(layout_out) = run_preview_command(
        &binary,
        &["--session", session, "pane", "layout", "--pane", &pane_id],
    )
    .await
        && layout_out.status_success
        && !layout_out.stdout_truncated
        && let Some((refined_pane, lcols, lrows)) =
            parse_herdr_layout(&layout_out.stdout, &pane_id, tab.is_some())
    {
        pane_id = refined_pane;
        cols = lcols;
        rows = lrows;
    }

    let read_out = run_preview_command(
        &binary,
        &[
            "--session",
            session,
            "pane",
            "read",
            "--source",
            "visible",
            "--ansi",
            &pane_id,
        ],
    )
    .await?;
    if !read_out.status_success {
        return None;
    }
    let raw_text = extract_herdr_pane_read(&read_out.stdout)?;
    let normalized = normalize_visible_lines(&raw_text);
    let bytes = truncate_preview_bytes(normalized.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
    Some(CapturedScreen {
        cols: cols.clamp(MIN_PREVIEW_COLS, MAX_PREVIEW_COLS),
        rows: rows.clamp(MIN_PREVIEW_ROWS, MAX_PREVIEW_ROWS),
        bytes,
    })
}

fn select_herdr_pane(stdout: &[u8], target_tab: Option<&str>) -> Option<(String, u16, u16)> {
    let value = parse_bounded_json(stdout)?;
    if value.get("error").is_some() {
        return None;
    }
    let panes = value.get("result")?.get("panes")?.as_array()?;
    let mut chosen: Option<(&serde_json::Map<String, Value>, bool)> = None;
    for item in panes {
        let Some(pane) = item.as_object() else {
            continue;
        };
        let Some(pane_id) = pane
            .get("pane_id")
            .and_then(Value::as_str)
            .filter(|id| valid_tab_id(id))
        else {
            continue;
        };
        if let Some(wanted_tab) = target_tab
            && pane.get("tab_id").and_then(Value::as_str) != Some(wanted_tab)
        {
            continue;
        }
        let focused = pane
            .get("focused")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let replace = match chosen {
            None => true,
            Some((_, held_focused)) => focused && !held_focused,
        };
        let _ = pane_id;
        if replace {
            chosen = Some((pane, focused));
        }
    }
    let (pane, _) = chosen?;
    let pane_id = pane.get("pane_id")?.as_str()?.to_owned();
    let cols = json_positive_u16(pane.get("cols"))
        .or_else(|| json_positive_u16(pane.get("width")))
        .unwrap_or(80);
    let rows = json_positive_u16(pane.get("rows"))
        .or_else(|| json_positive_u16(pane.get("height")))
        .or_else(|| {
            pane.get("scroll")
                .and_then(|s| json_positive_u16(s.get("viewport_rows")))
        })
        .unwrap_or(24);
    Some((pane_id, cols, rows))
}

fn parse_herdr_layout(
    stdout: &[u8],
    requested_pane: &str,
    prefer_tab_focus: bool,
) -> Option<(String, u16, u16)> {
    let value = parse_bounded_json(stdout)?;
    if value.get("error").is_some() {
        return None;
    }
    let result = value.get("result")?;
    if result.get("type").and_then(Value::as_str) != Some("pane_layout") {
        return None;
    }
    let layout = result.get("layout")?;
    let panes = layout.get("panes")?.as_array()?;
    let wanted = if prefer_tab_focus {
        layout
            .get("focused_pane_id")
            .and_then(Value::as_str)
            .filter(|id| valid_tab_id(id))
            .unwrap_or(requested_pane)
    } else {
        requested_pane
    };
    let entry = panes
        .iter()
        .find(|p| p.get("pane_id").and_then(Value::as_str) == Some(wanted))
        .or_else(|| {
            panes
                .iter()
                .find(|p| p.get("pane_id").and_then(Value::as_str) == Some(requested_pane))
        })?;
    let chosen_id = entry
        .get("pane_id")
        .and_then(Value::as_str)
        .filter(|id| valid_tab_id(id))?
        .to_owned();
    let rect = entry.get("rect")?;
    let cols = json_positive_u16(rect.get("width"))?;
    let rows = json_positive_u16(rect.get("height"))?;
    Some((chosen_id, cols, rows))
}

fn extract_herdr_pane_read(stdout: &[u8]) -> Option<String> {
    if stdout.first() == Some(&b'{')
        && let Some(envelope) = parse_bounded_json(stdout)
        && let Some(obj) = envelope.as_object()
        && obj.contains_key("id")
        && (obj.contains_key("result") || obj.contains_key("error"))
    {
        if obj.contains_key("error") {
            return None;
        }
        let result = obj.get("result")?;
        if let Some(text) = result
            .get("read")
            .and_then(|r| r.get("text"))
            .and_then(Value::as_str)
            .or_else(|| result.get("text").and_then(Value::as_str))
        {
            return Some(text.to_owned());
        }
        return None;
    }
    Some(String::from_utf8_lossy(stdout).into_owned())
}

async fn capture_herdr_core(
    config: &crate::herdr_core::CoreConfig,
    session: &str,
    tab: &str,
) -> Option<CapturedScreen> {
    let core = crate::herdr_core::preview_terminal(config, session, tab).await?;
    let bytes = match core.payload {
        CorePreviewPayload::RawVt(raw) => truncate_preview_bytes(&raw, MAX_PREVIEW_SCREEN_BYTES),
        CorePreviewPayload::PlainLines(text) => {
            let normalized = normalize_visible_lines(&text);
            truncate_preview_bytes(normalized.as_bytes(), MAX_PREVIEW_SCREEN_BYTES)
        }
    };
    Some(CapturedScreen {
        cols: core.cols,
        rows: core.rows,
        bytes,
    })
}

async fn capture_orca(
    config: &crate::orca::OrcaConfig,
    pairing: &Path,
    workspace: &str,
    pane: &str,
    proof: Option<&crate::orca::route::Proof>,
) -> Option<CapturedScreen> {
    let (cols, rows, serialized) =
        crate::orca::session::preview(config, pairing, workspace, pane, proof).await?;
    let bytes = truncate_preview_bytes(serialized.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
    Some(CapturedScreen { cols, rows, bytes })
}

async fn capture_rex(
    config: &crate::rex::RexConfig,
    session: &str,
    block: &str,
    host: &str,
    program_id: Option<&str>,
) -> Option<CapturedScreen> {
    let (cols, rows, bytes) = crate::rex::preview(config, session, block, host, program_id).await?;
    Some(CapturedScreen { cols, rows, bytes })
}

fn json_positive_u16(value: Option<&Value>) -> Option<u16> {
    value?
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&v| v > 0)
}

fn parse_bounded_json(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > HERDR_JSON_MAX_BYTES {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    fn within_depth(value: &Value, remaining: usize) -> bool {
        remaining > 0
            && match value {
                Value::Array(items) => items.iter().all(|v| within_depth(v, remaining - 1)),
                Value::Object(items) => items.values().all(|v| within_depth(v, remaining - 1)),
                _ => true,
            }
    }
    within_depth(&value, HERDR_JSON_MAX_DEPTH).then_some(value)
}

/// Converts line-oriented screen captures (`tmux capture-pane`, `herdr pane read`, Core
/// `terminal.read`) into `\r\n`-joined VT rows without a trailing newline that would scroll row 0
/// off a fresh `GhosttyVTEngine`, and returns empty when every row is blank.
pub(crate) fn normalize_visible_lines(text: &str) -> String {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let body = body.strip_suffix('\r').unwrap_or(body);
    if body.is_empty() {
        return String::new();
    }
    let mut lines: Vec<&str> = body
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines.join("\r\n")
}

/// Bounds `raw` to at most `max_bytes` of valid UTF-8 without splitting multi-byte UTF-8 scalars,
/// `\r\n` pairs, or VT/ANSI escape sequences (`\x1b`, CSI `\x1b[...`, nF `\x1b(...`, and
/// OSC/DCS/SOS/PM/APC strings).
pub(crate) fn truncate_preview_bytes(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    if raw.is_empty() || max_bytes == 0 {
        return Vec::new();
    }
    let window = &raw[..raw.len().min(max_bytes)];
    let utf8_trimmed = if raw.len() > max_bytes {
        trim_incomplete_utf8_tail(window)
    } else {
        window
    };
    let text_cow = String::from_utf8_lossy(utf8_trimmed);
    let bounded = &text_cow[..text_cow.floor_char_boundary(max_bytes)];
    let bytes = bounded.as_bytes();

    #[derive(Clone, Copy)]
    enum EscState {
        Ground,
        Esc { start: usize },
        EscIntermediate { start: usize },
        Csi { start: usize },
        StString { start: usize, saw_esc: bool },
    }

    let mut state = EscState::Ground;
    for (idx, &b) in bytes.iter().enumerate() {
        state = match state {
            EscState::Ground => {
                if b == 0x1b {
                    EscState::Esc { start: idx }
                } else {
                    EscState::Ground
                }
            }
            EscState::Esc { start } => match b {
                b'[' => EscState::Csi { start },
                b']' | b'P' | b'X' | b'^' | b'_' => EscState::StString {
                    start,
                    saw_esc: false,
                },
                0x20..=0x2f => EscState::EscIntermediate { start },
                0x30..=0x7e => EscState::Ground,
                0x1b => EscState::Esc { start: idx },
                _ => EscState::Ground,
            },
            EscState::EscIntermediate { start } => match b {
                0x20..=0x2f => EscState::EscIntermediate { start },
                0x30..=0x7e => EscState::Ground,
                0x1b => EscState::Esc { start: idx },
                _ => EscState::Ground,
            },
            EscState::Csi { start } => match b {
                0x20..=0x3f => EscState::Csi { start },
                0x40..=0x7e | 0x18 | 0x1a => EscState::Ground,
                0x1b => EscState::Esc { start: idx },
                0x00..=0x1f => EscState::Csi { start },
                _ => EscState::Ground,
            },
            EscState::StString { start, saw_esc } => {
                if saw_esc {
                    match b {
                        b'\\' => EscState::Ground,
                        b'[' => EscState::Csi { start: idx - 1 },
                        b']' | b'P' | b'X' | b'^' | b'_' => EscState::StString {
                            start: idx - 1,
                            saw_esc: false,
                        },
                        0x1b => EscState::StString {
                            start,
                            saw_esc: true,
                        },
                        0x30..=0x7e => EscState::Ground,
                        _ => EscState::StString {
                            start,
                            saw_esc: false,
                        },
                    }
                } else {
                    match b {
                        0x07 | 0x18 | 0x1a => EscState::Ground,
                        0x1b => EscState::StString {
                            start,
                            saw_esc: true,
                        },
                        _ => EscState::StString {
                            start,
                            saw_esc: false,
                        },
                    }
                }
            }
        };
    }

    let mut safe_end = match state {
        EscState::Ground => bytes.len(),
        EscState::Esc { start }
        | EscState::EscIntermediate { start }
        | EscState::Csi { start }
        | EscState::StString { start, .. } => start,
    };
    if raw.len() > max_bytes
        && safe_end > 0
        && bytes[safe_end - 1] == b'\r'
        && raw.get(safe_end) == Some(&b'\n')
    {
        safe_end -= 1;
    }
    bytes[..safe_end].to_vec()
}

fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let mut cont = 0usize;
    while cont < 3 && cont < bytes.len() && (bytes[bytes.len() - 1 - cont] & 0xc0) == 0x80 {
        cont += 1;
    }
    if cont >= bytes.len() {
        return bytes;
    }
    let lead_idx = bytes.len() - 1 - cont;
    let lead = bytes[lead_idx];
    let needed = match lead {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return bytes,
    };
    if 1 + cont < needed {
        &bytes[..lead_idx]
    } else {
        bytes
    }
}

struct PreviewCommandOutput {
    status_success: bool,
    stdout: Vec<u8>,
    stdout_truncated: bool,
}

async fn run_preview_command(program: &Path, args: &[&str]) -> Option<PreviewCommandOutput> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    apply_clean_process_environment(&mut command).ok()?;
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take()?;
    let ((stdout, stdout_truncated), _, status) = tokio::join!(
        read_capped(stdout, PREVIEW_STDOUT_CAP),
        read_capped(stderr, PREVIEW_STDERR_CAP),
        child.wait(),
    );
    let status = status.ok()?;
    Some(PreviewCommandOutput {
        status_success: status.success(),
        stdout,
        stdout_truncated,
    })
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut truncated = false;
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        let room = cap.saturating_sub(buf.len());
        if n > room {
            buf.extend_from_slice(&chunk[..room]);
            truncated = true;
            // Drain remaining pipe output so the child does not block on SIGPIPE before exit.
            while let Ok(more) = reader.read(&mut chunk).await {
                if more == 0 {
                    break;
                }
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    (buf, truncated)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, time::Instant as StdInstant};

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
    };

    use super::*;
    use crate::{
        agent_protocol::{
            AgentCapabilities, CommandCapabilities, InteractionCapabilities, Observation, TurnState,
        },
        agent_session::{AgentSessionSupervisor, NormalizedRegistration},
        herdr_core::CoreConfig,
        host_protocol::{
            HostProtocolError, METHOD_TERMINAL_PREVIEW, RpcRequest, TerminalPreviewResponse,
            TerminalPreviewRpcResponse, TerminalPreviewState, decode_rpc_request,
            decode_terminal_preview_response, encode_rpc,
        },
    };

    fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct PrivateTmux {
        _dir: tempfile::TempDir,
        socket: PathBuf,
        config: WorkspaceConfig,
        program: PathBuf,
    }

    impl PrivateTmux {
        fn new() -> Option<Self> {
            let account = crate::pty::resolve_account().ok()?;
            let real_tmux = WorkspaceConfig::for_home(&account.home).resolve(ProviderKind::Tmux)?;
            let dir = tempfile::Builder::new()
                .prefix("ciao-prev-tmux-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .unwrap();
            let bin = dir.path().join("bin");
            fs::create_dir(&bin).unwrap();
            std::os::unix::fs::symlink(real_tmux, bin.join("tmux")).unwrap();
            let socket = dir.path().join("socket");
            write_executable(
                dir.path(),
                "tmux",
                r#"unset TMUX TMUX_TMPDIR
dir=${0%/*}
exec "$dir/bin/tmux" -f /dev/null -S "$dir/socket" "$@""#,
            );
            let config = WorkspaceConfig::with_binary_dirs(vec![dir.path().to_owned()]);
            let program = config.resolve(ProviderKind::Tmux).unwrap();
            Some(Self {
                _dir: dir,
                socket,
                config,
                program,
            })
        }

        fn run(&self, args: &[&str]) -> String {
            let output = std::process::Command::new(&self.program)
                .args(args)
                .output()
                .expect("run private tmux");
            assert!(
                output.status.success(),
                "tmux {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
    }

    impl Drop for PrivateTmux {
        fn drop(&mut self) {
            if self.socket.exists() {
                let _ = std::process::Command::new(&self.program)
                    .arg("kill-server")
                    .output();
            }
        }
    }

    #[test]
    fn shared_fixture_matches_preview_wire_contract() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/terminal-preview-v1.json"
        ))
        .unwrap();

        for key in [
            "tmux_request",
            "agent_route_request",
            "orca_request",
            "core_request",
        ] {
            let encoded = serde_json::to_vec(&fixture[key]).unwrap();
            let RpcRequest::TerminalPreview(req) = decode_rpc_request(&encoded).unwrap() else {
                panic!("expected TerminalPreview for {key}");
            };
            assert_eq!(serde_json::to_value(&req).unwrap(), fixture[key]);
        }

        for key in [
            "live_response",
            "empty_live_response",
            "unavailable_response",
        ] {
            let encoded = serde_json::to_vec(&fixture[key]).unwrap();
            let TerminalPreviewRpcResponse::Preview(resp) =
                decode_terminal_preview_response(&encoded).unwrap()
            else {
                panic!("expected Preview response for {key}");
            };
            assert_eq!(serde_json::to_value(&resp).unwrap(), fixture[key]);
            assert!(encode_rpc(&resp).unwrap().len() <= crate::host_protocol::MAX_RPC_BODY + 4);
        }

        let live_b64 = fixture["live_response"]["result"]["screen_b64"]
            .as_str()
            .unwrap();
        let decoded_live = URL_SAFE_NO_PAD.decode(live_b64).unwrap();
        assert_eq!(
            decoded_live,
            b"\x1b[32mClaude Code\x1b[0m\r\n> refactoring host"
        );

        for bad in fixture["invalid_params"].as_array().unwrap() {
            let req = json!({
                "v": 1,
                "type": "request",
                "request_id": "AAECAwQFBgcICQoLDA0ODw",
                "method": METHOD_TERMINAL_PREVIEW,
                "params": bad,
            });
            assert!(matches!(
                decode_rpc_request(&serde_json::to_vec(&req).unwrap()),
                Err(HostProtocolError::InvalidParams)
            ));
        }
    }

    #[test]
    fn utf8_and_ansi_csi_truncation_boundaries() {
        // 2-byte, 3-byte, and 4-byte UTF-8 scalars at every cut offset.
        let sample = "Aé─🚀Z"; // 1 + 2 + 3 + 4 + 1 = 11 bytes
        let expected_at = [
            (0, ""),
            (1, "A"),
            (2, "A"),
            (3, "Aé"),
            (4, "Aé"),
            (5, "Aé"),
            (6, "Aé─"),
            (7, "Aé─"),
            (8, "Aé─"),
            (9, "Aé─"),
            (10, "Aé─🚀"),
            (11, "Aé─🚀Z"),
        ];
        for (limit, expected) in expected_at {
            let got = truncate_preview_bytes(sample.as_bytes(), limit);
            assert_eq!(
                std::str::from_utf8(&got).unwrap(),
                expected,
                "UTF-8 cut at {limit}"
            );
        }

        // Truecolor CSI sequence `\x1b[38;2;255;128;64m` must never be emitted half-finished.
        let csi_seq = "\x1b[38;2;255;128;64m";
        let colored = format!("head{csi_seq}tail");
        for limit in 4..(4 + csi_seq.len()) {
            let got = truncate_preview_bytes(colored.as_bytes(), limit);
            assert_eq!(
                got, b"head",
                "partial CSI at limit={limit} must step back before ESC"
            );
        }
        assert_eq!(
            truncate_preview_bytes(colored.as_bytes(), 4 + csi_seq.len()),
            format!("head{csi_seq}").as_bytes()
        );

        // Exact 10_240 boundary splitting CSI and 4-byte UTF-8.
        let pad = "x".repeat(MAX_PREVIEW_SCREEN_BYTES - 5);
        let boundary_csi = format!("{pad}\x1b[32mok");
        let truncated_csi =
            truncate_preview_bytes(boundary_csi.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
        assert_eq!(truncated_csi, format!("{pad}\x1b[32m").as_bytes());

        let pad_short = "x".repeat(MAX_PREVIEW_SCREEN_BYTES - 3);
        let split_csi = format!("{pad_short}\x1b[32mok");
        let truncated_split =
            truncate_preview_bytes(split_csi.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
        assert_eq!(truncated_split, pad_short.as_bytes());

        let split_emoji = format!("{}🚀end", "y".repeat(MAX_PREVIEW_SCREEN_BYTES - 2));
        let truncated_emoji =
            truncate_preview_bytes(split_emoji.as_bytes(), MAX_PREVIEW_SCREEN_BYTES);
        assert_eq!(truncated_emoji.len(), MAX_PREVIEW_SCREEN_BYTES - 2);
        assert!(std::str::from_utf8(&truncated_emoji).is_ok());

        // OSC 8 hyperlink sequence split before ST (`\x1b\\`) backs up cleanly before `\x1b]`.
        let osc = "ok\x1b]8;;https://ciao.sh\x1b\\link\x1b]8;;\x1b\\";
        for limit in 3..24 {
            let got = truncate_preview_bytes(osc.as_bytes(), limit);
            assert_eq!(got, b"ok", "OSC cut at {limit}");
        }
        assert_eq!(
            truncate_preview_bytes(osc.as_bytes(), 24),
            &osc.as_bytes()[..24]
        );

        // `\r\n` split right between `\r` and `\n` drops the lone `\r`.
        assert_eq!(truncate_preview_bytes(b"line1\r\nline2", 6), b"line1");
        assert_eq!(truncate_preview_bytes(b"line1\r\nline2", 7), b"line1\r\n");
    }

    #[tokio::test]
    async fn isolated_tmux_preview_captures_unfocused_window_passively() {
        let Some(tmux) = PrivateTmux::new() else {
            return;
        };
        tmux.run(&[
            "new-session",
            "-d",
            "-s",
            "work",
            "-x",
            "94",
            "-y",
            "29",
            "sh",
            "-c",
            "printf '\\033[31mactive-win-0\\033[0m\\n'; sleep 30",
        ]);
        let win1 = tmux
            .run(&[
                "new-window",
                "-d",
                "-t",
                "=work:",
                "-P",
                "-F",
                "#{window_id}",
                "sh",
                "-c",
                "printf '\\033[32munfocused-agent-1\\033[0m\\nsecond-row\\n'; sleep 30",
            ])
            .trim()
            .to_owned();

        // Wait briefly for the unfocused window's shell to print its colored banner.
        let mut ready = false;
        for _ in 0..30 {
            let cap = tmux.run(&["capture-pane", "-p", "-t", &format!("=work:{win1}")]);
            if cap.contains("second-row") {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "unfocused window did not render banner in time");

        let active_before = tmux.run(&[
            "list-windows",
            "-t",
            "=work",
            "-F",
            "#{window_id}:#{window_active}:#{window_width}x#{window_height}",
        ]);
        assert!(active_before.contains("@0:1:94x29"), "{active_before}");
        assert!(
            active_before.contains(&format!("{win1}:0:94x29")),
            "{active_before}"
        );

        let params = TerminalPreviewParams {
            id: "pip-left".into(),
            target: TerminalPreviewTarget::TmuxAttach {
                session: "work".into(),
                tab: Some(win1.clone()),
            },
        };
        let result = capture(
            PreviewContext {
                workspace: &tmux.config,
                orca_pairing: Path::new("/nonexistent-orca-pairing"),
                agent_sessions: None,
            },
            &params,
        )
        .await;

        assert_eq!(result.id, "pip-left");
        assert_eq!(result.state, TerminalPreviewState::Live);
        assert_eq!(result.cols, Some(94));
        assert_eq!(result.rows, Some(29));
        let screen = URL_SAFE_NO_PAD
            .decode(result.screen_b64.as_deref().expect("non-empty screen"))
            .unwrap();
        let screen_text = std::str::from_utf8(&screen).unwrap();
        // tmux 3.3a emits the color reset at the start of row two. Other versions
        // put it at the end of row one. The row boundary is the same for both.
        let rows: Vec<_> = screen_text.split("\r\n").collect();
        assert_eq!(
            rows.len(),
            2,
            "lines must be joined by CRLF: {screen_text:?}"
        );
        assert!(
            rows[0].contains("\x1b[32munfocused-agent-1"),
            "ANSI color must be preserved: {screen_text:?}"
        );
        assert!(rows[1].ends_with("second-row"), "{screen_text:?}");

        let active_after = tmux.run(&[
            "list-windows",
            "-t",
            "=work",
            "-F",
            "#{window_id}:#{window_active}:#{window_width}x#{window_height}",
        ]);
        assert_eq!(
            active_before, active_after,
            "preview must never change active window or PTY dimensions"
        );

        let response = TerminalPreviewResponse::new("AAECAwQFBgcICQoLDA0ODw".into(), result);
        response.validate().unwrap();
        assert!(encode_rpc(&response).unwrap().len() <= crate::host_protocol::MAX_RPC_BODY + 4);
    }

    #[tokio::test]
    async fn isolated_tmux_agent_route_preview_captures_pane_without_selecting_window_or_pane() {
        let Some(tmux) = PrivateTmux::new() else {
            return;
        };
        tmux.run(&[
            "new-session",
            "-d",
            "-s",
            "work",
            "-x",
            "120",
            "-y",
            "30",
            "sh",
            "-c",
            "sleep 30",
        ]);
        let win1 = tmux
            .run(&[
                "new-window",
                "-d",
                "-t",
                "=work:",
                "-P",
                "-F",
                "#{window_id}",
                "sh",
                "-c",
                "sleep 30",
            ])
            .trim()
            .to_owned();
        // Split a second, unfocused (`-d`) pane inside unfocused `win1`.
        let split_info = tmux
            .run(&[
                "split-window",
                "-d",
                "-h",
                "-t",
                &format!("=work:{win1}"),
                "-P",
                "-F",
                "#{pane_id} #{pane_pid}",
                "sh",
                "-c",
                "printf '\\033[36mroute-pane-live\\033[0m\\n'; exec sleep 30",
            ])
            .trim()
            .to_owned();
        let mut parts = split_info.split_ascii_whitespace();
        let target_pane = parts.next().unwrap().to_owned();
        let pane_pid: u32 = parts.next().unwrap().parse().unwrap();

        for _ in 0..30 {
            if tmux
                .run(&["capture-pane", "-p", "-t", &target_pane])
                .contains("route-pane-live")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let state_before = tmux.run(&[
            "list-panes",
            "-s",
            "-t",
            "=work",
            "-F",
            "#{window_id}:#{window_active}:#{pane_id}:#{pane_active}:#{pane_width}x#{pane_height}",
        ]);

        let meta_dir = tempfile::tempdir().unwrap();
        let supervisor = AgentSessionSupervisor::load(
            &meta_dir.path().join("agent-metadata.json"),
            tmux.config.clone(),
        )
        .unwrap();
        let reg = NormalizedRegistration {
            route_source: crate::agent_protocol::RouteSource::DirectProcess,
            history_boundary: None,
            upstream_identity: "claude-route-1".into(),
            process_nonce: "nonce-route-1".into(),
            process_id: pane_pid,
            adapter_family: "Claude".into(),
            adapter_version: "1.0.0".into(),
            topology: "attached".into(),
            compatible: true,
            version_state: "grounded".into(),
            tested_version: "1.0.0".into(),
            workspace_display: "ciao".into(),
            workspace_path: None,
            observation: Observation {
                coverage: "partial".into(),
                reason_code: "hook".into(),
                last_authoritative_at: None,
            },
            turn: TurnState::Unknown {
                reason_code: "partial_observation".into(),
            },
            capabilities: AgentCapabilities {
                history: "live_tail".into(),
                commands: CommandCapabilities::none(),
                interactions: InteractionCapabilities::none(),
                pending_rehydration: "none".into(),
                terminal_continuity: "unavailable".into(),
            },
            control_owner: "terminal".into(),
        };
        // `register` resolves the route before it returns; `register_observer` (the hook path)
        // resolves it on a spawned task, which this test would have to race.
        let (bridge, _bridge_rx) = tokio::sync::mpsc::channel(1);
        let registered = supervisor.register(reg, bridge).await.unwrap();
        let route_id = supervisor
            .snapshot(&registered.session_id)
            .unwrap()
            .terminal_fallback
            .route_id
            .expect("tmux pane route resolved");

        let result = capture(
            PreviewContext {
                workspace: &tmux.config,
                orca_pairing: Path::new("/nonexistent-orca-pairing"),
                agent_sessions: Some(&supervisor),
            },
            &TerminalPreviewParams {
                id: "route-prev".into(),
                target: TerminalPreviewTarget::AgentRoute { route_id },
            },
        )
        .await;

        assert_eq!(result.state, TerminalPreviewState::Live);
        let decoded = URL_SAFE_NO_PAD
            .decode(result.screen_b64.as_deref().unwrap())
            .unwrap();
        assert!(
            std::str::from_utf8(&decoded)
                .unwrap()
                .contains("\x1b[36mroute-pane-live")
        );

        let state_after = tmux.run(&[
            "list-panes",
            "-s",
            "-t",
            "=work",
            "-F",
            "#{window_id}:#{window_active}:#{pane_id}:#{pane_active}:#{pane_width}x#{pane_height}",
        ]);
        assert_eq!(
            state_before, state_after,
            "agent_route preview must never select-window, select-pane, or resize"
        );
    }

    #[tokio::test]
    async fn herdr_tui_preview_reads_unfocused_tab_without_focusing() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("herdr.log");
        write_executable(
            dir.path(),
            "herdr",
            &format!(
                r#"printf '%s\n' "$*" >> "{log}"
case "$*" in
  *focus*) exit 99 ;;
  "--session boxes pane list")
    printf '%s\n' '{{"id":"cli:pane:list","result":{{"type":"pane_list","panes":[{{"pane_id":"w1:p1","tab_id":"w1:t1","workspace_id":"w1","focused":true,"agent_status":"idle","revision":1}},{{"pane_id":"w1:p2","tab_id":"w1:t2","workspace_id":"w1","focused":false,"agent_status":"working","revision":2}}]}}}}'
    ;;
  "--session boxes pane layout --pane w1:p2")
    printf '%s\n' '{{"id":"cli:pane:layout","result":{{"type":"pane_layout","layout":{{"workspace_id":"w1","tab_id":"w1:t2","zoomed":false,"area":{{"x":0,"y":0,"width":110,"height":34}},"focused_pane_id":"w1:p2","panes":[{{"pane_id":"w1:p2","focused":true,"rect":{{"x":0,"y":0,"width":110,"height":34}}}}],"splits":[]}}}}}}'
    ;;
  "--session boxes pane read --source visible --ansi w1:p2")
    printf '\033[35mHerdr TUI Pane\033[0m\nrow two\n\n'
    ;;
  *) exit 1 ;;
esac"#,
                log = log_path.display()
            ),
        );
        let config = WorkspaceConfig::with_binary_dirs(vec![dir.path().to_owned()]);
        let result = capture(
            PreviewContext {
                workspace: &config,
                orca_pairing: Path::new("/nonexistent"),
                agent_sessions: None,
            },
            &TerminalPreviewParams {
                id: "herdr-1".into(),
                target: TerminalPreviewTarget::HerdrAttach {
                    session: "boxes".into(),
                    tab: Some("w1:t2".into()),
                },
            },
        )
        .await;

        assert_eq!(result.state, TerminalPreviewState::Live);
        assert_eq!((result.cols, result.rows), (Some(110), Some(34)));
        let bytes = URL_SAFE_NO_PAD
            .decode(result.screen_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(bytes, b"\x1b[35mHerdr TUI Pane\x1b[0m\r\nrow two");
        let calls = fs::read_to_string(&log_path).unwrap();
        assert!(!calls.contains("focus"), "unexpected focus call: {calls}");
    }

    #[tokio::test]
    async fn herdr_core_preview_uses_observe_attach_and_falls_back_to_terminal_read() {
        const CORE_ID: &str = "0123456789abcdef0123456789abcdef";
        // Core's frame kinds (`herdr_core` DATA and CLOSE).
        const CORE_DATA: u8 = 0;
        const CORE_CLOSE: u8 = 2;
        let temp = tempfile::Builder::new()
            .prefix("ciao-prev-hc-")
            .tempdir_in("/tmp")
            .unwrap();
        let mut config = WorkspaceConfig::with_binary_dirs(vec![]);
        config.core = CoreConfig::at(temp.path().to_owned());
        fs::create_dir(temp.path().join("default")).unwrap();
        let sock_path = temp.path().join("default").join("default.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let write_core_frame = |buf: &mut Vec<u8>, ch: u32, kind: u8, payload: &[u8]| {
            buf.extend_from_slice(&ch.to_le_bytes());
            buf.push(kind);
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
        };

        let server = tokio::spawn(async move {
            // Case 1: framed `observe: true` attach with initial DATA paint + CLOSE.
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let hello_req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(hello_req["method"], "hello");
            let hello_resp = format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "generation": 1,
                        "version": "0.1.19",
                        "core": {"id": CORE_ID, "name": "test"},
                        "framed": true
                    }
                })
            );
            reader
                .get_mut()
                .write_all(hello_resp.as_bytes())
                .await
                .unwrap();

            // Read framed `terminal.get`
            let mut hdr = [0_u8; 9];
            reader.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
            let mut body = vec![0_u8; len];
            reader.read_exact(&mut body).await.unwrap();
            let get_req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(get_req["method"], "terminal.get");
            let term_obj = json!({
                "address": "t1",
                "state": "live",
                "cols": 104,
                "rows": 36,
                "cwd": "/tmp",
                "argv": ["zsh"],
                "labels": {},
                "created_ms": 1,
                "screen": "exact"
            });
            let mut out = Vec::new();
            write_core_frame(
                &mut out,
                0,
                CORE_DATA,
                &serde_json::to_vec(&json!({"jsonrpc":"2.0","id":2,"result":term_obj})).unwrap(),
            );
            reader.get_mut().write_all(&out).await.unwrap();

            // Read framed `terminal.attach` and verify `observe == true`, `history == 0`
            reader.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
            let mut body = vec![0_u8; len];
            reader.read_exact(&mut body).await.unwrap();
            let attach_req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(attach_req["method"], "terminal.attach");
            assert_eq!(attach_req["params"]["observe"], true);
            assert_eq!(attach_req["params"]["history"], 0);

            let mut out = Vec::new();
            write_core_frame(
                &mut out,
                0,
                CORE_DATA,
                &serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": {
                        "channel": 7,
                        "terminal": term_obj,
                        "resize_notifications": false,
                        "automatic_input": false
                    }
                }))
                .unwrap(),
            );
            write_core_frame(&mut out, 7, CORE_DATA, b"\x1b[33mCore Observe\x1b[0m");
            write_core_frame(
                &mut out,
                7,
                CORE_CLOSE,
                &serde_json::to_vec(&json!({"reason":"detached"})).unwrap(),
            );
            reader.get_mut().write_all(&out).await.unwrap();

            // Case 2: unframed Core fallback to `terminal.read {"terminal": "t1", "lines": 0}`.
            let (stream2, _) = listener.accept().await.unwrap();
            let mut reader2 = BufReader::new(stream2);
            line.clear();
            reader2.read_line(&mut line).await.unwrap();
            let hello_plain = format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "generation": 1,
                        "version": "0.1.19",
                        "core": {"id": CORE_ID, "name": "test"},
                        "framed": false
                    }
                })
            );
            reader2
                .get_mut()
                .write_all(hello_plain.as_bytes())
                .await
                .unwrap();

            line.clear();
            reader2.read_line(&mut line).await.unwrap();
            let get2: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(get2["method"], "terminal.get");
            let get2_resp = format!("{}\n", json!({"jsonrpc":"2.0","id":2,"result":term_obj}));
            reader2
                .get_mut()
                .write_all(get2_resp.as_bytes())
                .await
                .unwrap();

            line.clear();
            reader2.read_line(&mut line).await.unwrap();
            let read2: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(read2["method"], "terminal.read");
            assert_eq!(read2["params"]["lines"], 0);
            let read2_resp = format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": {"text": "fallback line 1\nfallback line 2\n", "complete": true, "how": "screen"}
                })
            );
            reader2
                .get_mut()
                .write_all(read2_resp.as_bytes())
                .await
                .unwrap();
        });

        let params = TerminalPreviewParams {
            id: "core-obs".into(),
            target: TerminalPreviewTarget::HerdrCoreAttach {
                session: "default".into(),
                tab: format!("{CORE_ID}:t1"),
            },
        };
        let r1 = capture(
            PreviewContext {
                workspace: &config,
                orca_pairing: Path::new("/nonexistent"),
                agent_sessions: None,
            },
            &params,
        )
        .await;
        assert_eq!(r1.state, TerminalPreviewState::Live);
        assert_eq!((r1.cols, r1.rows), (Some(104), Some(36)));
        assert_eq!(
            URL_SAFE_NO_PAD.decode(r1.screen_b64.unwrap()).unwrap(),
            b"\x1b[33mCore Observe\x1b[0m"
        );

        let r2 = capture(
            PreviewContext {
                workspace: &config,
                orca_pairing: Path::new("/nonexistent"),
                agent_sessions: None,
            },
            &params,
        )
        .await;
        assert_eq!(r2.state, TerminalPreviewState::Live);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(r2.screen_b64.unwrap()).unwrap(),
            b"fallback line 1\r\nfallback line 2"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn hung_helper_subprocess_is_killed_at_preview_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("hung.pid");
        write_executable(
            dir.path(),
            "tmux",
            &format!(
                r#"printf '%s' "$$" > "{}"
exec sleep 30"#,
                pid_file.display()
            ),
        );
        let config = WorkspaceConfig::with_binary_dirs(vec![dir.path().to_owned()]);
        let started = StdInstant::now();
        let result = capture(
            PreviewContext {
                workspace: &config,
                orca_pairing: Path::new("/nonexistent"),
                agent_sessions: None,
            },
            &TerminalPreviewParams {
                id: "timeout-1".into(),
                target: TerminalPreviewTarget::TmuxAttach {
                    session: "work".into(),
                    tab: None,
                },
            },
        )
        .await;
        let elapsed = started.elapsed();
        assert_eq!(result.state, TerminalPreviewState::Unavailable);
        assert!(
            elapsed < Duration::from_millis(2_500),
            "exceeded preview deadline: {elapsed:?}"
        );
        let pid: u32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        for _ in 0..20 {
            if !crate::process::exists(pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !crate::process::exists(pid),
            "kill_on_drop must terminate hung helper subprocess"
        );
    }

    #[test]
    fn only_tagged_tmux_releases_may_be_captured() {
        for allowed in ["tmux 3.8\n", "tmux 3.4", "tmux 3.5a\n"] {
            assert!(
                tmux_release_allows_capture(allowed.as_bytes()),
                "{allowed:?}"
            );
        }
        for refused in ["tmux next-3.4\n", "tmux master", "", "3.4", "tmux \n"] {
            assert!(
                !tmux_release_allows_capture(refused.as_bytes()),
                "{refused:?}"
            );
        }
        assert!(!tmux_release_allows_capture(b"tmux \xff3.4"));
    }

    /// The `next-*` fence end to end: against a `next-*` tmux the preview answers unavailable
    /// and never runs `display-message` or `capture-pane`; against a release it does.
    #[tokio::test]
    async fn a_tmux_development_build_is_never_captured() {
        for (version, expect_capture) in [("tmux next-3.4", false), ("tmux 3.4", true)] {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("calls.log");
            write_executable(
                dir.path(),
                "tmux",
                &format!(
                    r#"if [ "$1" = "-V" ]; then echo '{version}'; exit 0; fi
echo "$1" >> '{}'
if [ "$1" = "display-message" ]; then echo '80 24'; fi
exit 0"#,
                    log.display()
                ),
            );
            let binary = dir.path().join("tmux");
            let captured = capture_tmux_target(&binary, "=fixture:").await;
            let calls = fs::read_to_string(&log).unwrap_or_default();
            if expect_capture {
                assert!(captured.is_some(), "{version}");
                assert!(calls.contains("display-message"), "{version}: {calls}");
                assert!(calls.contains("capture-pane"), "{version}: {calls}");
            } else {
                assert!(captured.is_none(), "{version}");
                assert!(calls.is_empty(), "{version} ran tmux commands: {calls}");
            }
        }
    }
}
