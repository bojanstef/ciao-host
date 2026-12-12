//! Rex workspace catalog (`workspace.snapshot.v6`–`v8`, Spec 036 §4).
//!
//! Uses one short-lived `cli` control connection, filters to local terminal blocks only,
//! enforces Spec 021/036 bounds, preserves Rex's window and block order, annotates live agent
//! routes, optionally probes live block `process` + `program_status` (v7), and closes with
//! WebSocket status 1000.

use std::{collections::BTreeSet, time::Duration};

use serde_json::{Value, json};
use tokio::time::{Instant, timeout};

use crate::{
    host_protocol::{
        AgentTabIndex, MAX_PROVIDER_VERSION_BYTES, ProviderKind,
        rex_protocol::{
            self, MAX_BLOCKS_PER_WINDOW, MAX_SESSIONS, MAX_WINDOWS_PER_SESSION, RexBlock,
            RexSession, RexSnapshot, RexWindow,
        },
    },
    workspace::sanitize_tab_label,
};

use super::{
    RexConfig, RexError, TERMINAL_CREATOR,
    control::{ClientRole, RexControl, RexMethod},
    detect_block, note_drift,
};

const SNAPSHOT_BUDGET: Duration = Duration::from_secs(4);
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
const DETECTION_BUDGET: Duration = Duration::from_millis(1500);
const BLOCK_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_DETECTION_BLOCKS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogDetail {
    Basic,
    Detection,
    Programs,
}

pub(crate) async fn snapshot(
    config: &RexConfig,
    agents: Option<&AgentTabIndex>,
    detail: CatalogDetail,
) -> RexSnapshot {
    match timeout(SNAPSHOT_BUDGET, snapshot_inner(config, agents, detail)).await {
        Ok(result) => result,
        Err(_) => RexSnapshot::Unavailable,
    }
}

async fn snapshot_inner(
    config: &RexConfig,
    agents: Option<&AgentTabIndex>,
    detail: CatalogDetail,
) -> RexSnapshot {
    let mut control = match RexControl::connect(config, ClientRole::Cli).await {
        Ok(control) => control,
        Err(RexError::NotRunning) => return RexSnapshot::NotRunning,
        Err(RexError::UnsupportedRevision) => return RexSnapshot::Unsupported,
        Err(_) => return RexSnapshot::Unavailable,
    };

    let result = read_catalog(&mut control, agents, detail).await;
    control.close().await;
    match result {
        Ok(snap) => snap,
        Err(RexError::UnsupportedRevision) => RexSnapshot::Unsupported,
        Err(RexError::NotRunning) => RexSnapshot::NotRunning,
        Err(_) => RexSnapshot::Unavailable,
    }
}

pub(super) async fn read_catalog(
    control: &mut RexControl,
    agents: Option<&AgentTabIndex>,
    detail: CatalogDetail,
) -> Result<RexSnapshot, RexError> {
    let status = control
        .call(RexMethod::ServerStatus, None, RPC_TIMEOUT)
        .await?;
    let host_id = status
        .get("host_id")
        .and_then(Value::as_str)
        .filter(|h| rex_protocol::valid_host_id(h))
        .ok_or(RexError::Protocol)?
        .to_owned();

    let version_val = control
        .call(RexMethod::ServerVersion, None, RPC_TIMEOUT)
        .await?;
    let raw_version = version_val
        .get("rex_version")
        .and_then(Value::as_str)
        .ok_or(RexError::Protocol)?;
    let version = sanitize_version(raw_version).ok_or_else(|| {
        note_drift("server_version", "invalid", "", None);
        RexError::Protocol
    })?;
    control.set_server_version(version.clone());

    let attach_all = control
        .call(
            RexMethod::SessionAttachAll,
            Some(json!({"event_scope": "session"})),
            RPC_TIMEOUT,
        )
        .await?;
    let raw_sessions = match attach_all.get("sessions") {
        Some(Value::Array(list)) => list.as_slice(),
        Some(Value::Null) | None => &[],
        _ => return Err(RexError::Protocol),
    };

    let mut omitted = 0_u32;
    let mut views: Vec<(String, Value)> = Vec::new();
    let mut seen_sessions = BTreeSet::new();

    for entry in raw_sessions {
        if views.len() >= MAX_SESSIONS {
            omitted = omitted.saturating_add(1);
            continue;
        }
        let Some(sid) = entry
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|id| rex_protocol::valid_session_id(id))
        else {
            omitted = omitted.saturating_add(1);
            note_drift("catalog", "invalid", "session_id", Some(&version));
            continue;
        };
        if !seen_sessions.insert(sid.to_owned()) {
            omitted = omitted.saturating_add(1);
            continue;
        }
        match control
            .call(
                RexMethod::SessionView,
                Some(json!({"session_id": sid})),
                RPC_TIMEOUT,
            )
            .await
        {
            Ok(view) => views.push((sid.to_owned(), view)),
            Err(RexError::Rpc { ref code }) if code == "session_not_found" => {
                // Disappeared between `attach_all` and `view`; skip cleanly.
            }
            Err(other) => return Err(other),
        }
    }

    let (mut sessions, parse_omitted) = build_catalog(&host_id, &version, &views, agents);
    omitted = omitted.saturating_add(parse_omitted);

    if detail != CatalogDetail::Basic {
        populate_block_detection(control, &version, &mut sessions, detail).await;
    }

    Ok(RexSnapshot::Available {
        version,
        host: host_id,
        sessions,
        omitted,
    })
}

/// Probes `process` and `program_status` on the open `attach_all` connection for admitted local
/// terminal blocks (`workspace.snapshot.v7`, Spec 036 §4). Bounded by `MAX_DETECTION_BLOCKS` and
/// `DETECTION_BUDGET`; per-block RPC failures never fail the catalog.
async fn populate_block_detection(
    control: &mut RexControl,
    version: &str,
    sessions: &mut [RexSession],
    detail: CatalogDetail,
) {
    let deadline = Instant::now() + DETECTION_BUDGET;
    let mut probed = 0_usize;

    for session in sessions {
        for window in &mut session.windows {
            for block in &mut window.blocks {
                if probed >= MAX_DETECTION_BLOCKS {
                    return;
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return;
                };
                if rem.is_zero() {
                    return;
                }
                probed += 1;
                let call_timeout = rem.min(BLOCK_PROBE_TIMEOUT);
                let payload = json!({
                    "session_id": session.id,
                    "block_id": block.id,
                    "args": {},
                });

                let proc_val = match control
                    .call(
                        RexMethod::TerminalProcess,
                        Some(payload.clone()),
                        call_timeout,
                    )
                    .await
                {
                    Ok(val) => Some(val),
                    Err(RexError::Rpc { .. } | RexError::Timeout) => None,
                    Err(_) => return,
                };

                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    let detection = detect_block(proc_val.as_ref(), None, Some(version));
                    block.status = detection.status;
                    block.agent = detection.agent;
                    return;
                };
                let status_val = if rem.is_zero() {
                    None
                } else {
                    match control
                        .call(
                            RexMethod::TerminalProgramStatus,
                            Some(payload.clone()),
                            rem.min(BLOCK_PROBE_TIMEOUT),
                        )
                        .await
                    {
                        Ok(val) => Some(val),
                        Err(RexError::Rpc { .. } | RexError::Timeout) => None,
                        Err(_) => {
                            let detection = detect_block(proc_val.as_ref(), None, Some(version));
                            block.status = detection.status;
                            block.agent = detection.agent;
                            return;
                        }
                    }
                };

                let detection = detect_block(proc_val.as_ref(), status_val.as_ref(), Some(version));
                block.status = detection.status;
                block.agent = detection.agent;
                if detail != CatalogDetail::Programs || block.agent.is_none() {
                    continue;
                }
                let Some(proc) = proc_val.as_ref() else {
                    continue;
                };
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return;
                };
                if let Ok(title) = control
                    .call(
                        RexMethod::TerminalTitle,
                        Some(payload),
                        rem.min(BLOCK_PROBE_TIMEOUT),
                    )
                    .await
                {
                    block.title = live_title(proc, &title);
                }
                if block.agent.as_deref() == Some("codex") {
                    let Ok(id) =
                        tokio::time::timeout_at(deadline, program_id(&block.id, proc)).await
                    else {
                        return;
                    };
                    block.program_id = id;
                }
            }
        }
    }
}

/// Terminal titles are untrusted display text, including when a prompt changes the title.
fn live_title(proc: &Value, title: &Value) -> Option<String> {
    let owner = title.get("owner")?;
    let identity = (owner.get("pid")?.as_u64()?, owner.get("name")?.as_str()?);
    if !super::extract_live_processes(proc).contains(&identity) {
        return None;
    }
    let raw = title.get("title")?.as_str()?;
    let text: String = raw.chars().filter(|c| !matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )).collect();
    sanitize_tab_label(&text)
}

/// One daemon-lifetime equality guard. The process and its start time stay on this host.
/// A tab selected in the chooser must still be running the same Codex at attach time.
pub(super) async fn program_id(block: &str, proc: &Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::sync::LazyLock;
    static SALT: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
    let fg = proc.get("foreground")?;
    let pid = u32::try_from(fg.get("pid")?.as_u64()?).ok()?;
    if super::process_has_exited(proc)
        || fg.get("name")?.as_str()? != "codex"
        || fg.get("user_id")?.as_u64()? != u64::from(nix::unistd::Uid::effective().as_raw())
    {
        return None;
    }
    let generation = crate::process::terminal_identity(pid).await?;
    let mut digest = Sha256::new();
    digest.update(*SALT);
    digest.update(block.as_bytes());
    digest.update(pid.to_be_bytes());
    digest.update(generation.as_bytes());
    let token = format!("{:x}", digest.finalize());
    Some(token[..32].to_owned())
}

/// Pure catalog projection from Rex `session.view` payloads, keeping Rex's order, enforcing
/// admission (`creator_name == com.superlogical.terminal` and `host_id == server.host_id`),
/// omitting empty windows, sanitizing labels, enforcing caps, and tallying unknown enum values.
pub(crate) fn build_catalog(
    server_host_id: &str,
    version: &str,
    views: &[(String, Value)],
    agents: Option<&AgentTabIndex>,
) -> (Vec<RexSession>, u32) {
    let mut sessions = Vec::new();
    let mut omitted = 0_u32;
    let mut seen_blocks = BTreeSet::new();

    for (session_id, view) in views {
        if sessions.len() >= MAX_SESSIONS {
            omitted = omitted.saturating_add(1);
            continue;
        }
        if !rex_protocol::valid_session_id(session_id) {
            omitted = omitted.saturating_add(1);
            continue;
        }
        let session_label = view
            .get("label")
            .and_then(Value::as_str)
            .and_then(sanitize_tab_label)
            .unwrap_or_else(|| "session".to_owned());
        let active_window_id = view.get("active_window_id").and_then(Value::as_str);
        let Some(raw_windows) = view.get("windows").and_then(Value::as_array) else {
            omitted = omitted.saturating_add(1);
            continue;
        };

        let mut windows = Vec::new();
        let mut seen_windows = BTreeSet::new();
        let mut any_active = false;

        for win in raw_windows {
            if windows.len() >= MAX_WINDOWS_PER_SESSION {
                omitted = omitted.saturating_add(1);
                continue;
            }
            let Some(window_id) = win
                .get("window_id")
                .and_then(Value::as_str)
                .filter(|id| rex_protocol::valid_window_id(id))
            else {
                omitted = omitted.saturating_add(1);
                note_drift("session_view", "invalid", "window_id", Some(version));
                continue;
            };
            if !seen_windows.insert(window_id.to_owned()) {
                omitted = omitted.saturating_add(1);
                continue;
            }
            let focused_block_id = win.get("focused_block_id").and_then(Value::as_str);
            let Some(layers) = win.get("layers").and_then(Value::as_array) else {
                omitted = omitted.saturating_add(1);
                continue;
            };

            let mut blocks = Vec::new();
            let mut any_focused = false;
            for layer in layers {
                if let Some(kind) = layer.get("kind").and_then(Value::as_str)
                    && !matches!(kind, "tiled" | "floating")
                {
                    note_drift("session_view", "unknown_enum", kind, Some(version));
                }
                if let Some(state) = layer.get("state").and_then(Value::as_str)
                    && state != "minimized"
                {
                    note_drift("session_view", "unknown_enum", state, Some(version));
                }
                let Some(raw_blocks) = layer.get("blocks").and_then(Value::as_array) else {
                    omitted = omitted.saturating_add(1);
                    continue;
                };
                for blk in raw_blocks {
                    let creator = blk.get("creator_name").and_then(Value::as_str);
                    let host = blk.get("host_id").and_then(Value::as_str);
                    if creator.is_none() || (creator == Some(TERMINAL_CREATOR) && host.is_none()) {
                        omitted = omitted.saturating_add(1);
                        continue;
                    }
                    // Policy filter: local terminal blocks only (Spec 036 §2).
                    if creator != Some(TERMINAL_CREATOR) || host != Some(server_host_id) {
                        continue;
                    }
                    if blocks.len() >= MAX_BLOCKS_PER_WINDOW {
                        omitted = omitted.saturating_add(1);
                        continue;
                    }
                    let Some(block_id) = blk
                        .get("block_id")
                        .and_then(Value::as_str)
                        .filter(|id| rex_protocol::valid_block_id(id))
                    else {
                        omitted = omitted.saturating_add(1);
                        note_drift("session_view", "invalid", "block_id", Some(version));
                        continue;
                    };
                    if !seen_blocks.insert(block_id.to_owned()) {
                        omitted = omitted.saturating_add(1);
                        continue;
                    }
                    let label = blk
                        .get("label")
                        .and_then(Value::as_str)
                        .and_then(sanitize_tab_label)
                        .unwrap_or_else(|| "terminal".to_owned());
                    let focused = !any_focused && Some(block_id) == focused_block_id;
                    if focused {
                        any_focused = true;
                    }
                    let agent_session_id = agents
                        .and_then(|idx| {
                            idx.get(&(ProviderKind::Rex, session_id.clone(), block_id.to_owned()))
                        })
                        .cloned();
                    blocks.push(RexBlock {
                        id: block_id.to_owned(),
                        label,
                        focused,
                        status: None,
                        agent: None,
                        agent_session_id,
                        title: None,
                        program_id: None,
                    });
                }
            }

            // Spec 036 §4: a window without an admitted block is left out.
            if blocks.is_empty() {
                continue;
            }
            let label = win
                .get("label")
                .and_then(Value::as_str)
                .and_then(sanitize_tab_label)
                .unwrap_or_else(|| blocks[0].label.clone());
            let active = !any_active && Some(window_id) == active_window_id;
            if active {
                any_active = true;
            }
            windows.push(RexWindow {
                id: window_id.to_owned(),
                label,
                active,
                blocks,
            });
        }

        sessions.push(RexSession {
            id: session_id.clone(),
            label: session_label,
            windows,
        });
    }

    (sessions, omitted)
}

fn sanitize_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PROVIDER_VERSION_BYTES {
        return None;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        .then(|| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const HOST: &str = "00000000-0000-7000-8000-000000000000";
    const OTHER_HOST: &str = "00000000-0000-7000-8000-0000000000ff";

    fn uuid_n(n: u32) -> String {
        format!("00000000-0000-7000-8000-{n:012x}")
    }

    #[tokio::test]
    async fn live_titles_are_display_only_and_program_guards_survive_a_title_change() {
        let pid = std::process::id();
        let mut proc = json!({"foreground":{
            "pid":pid, "name":"codex", "user_id":nix::unistd::Uid::effective().as_raw()
        }});
        let mut title = json!({"owner":{"pid":pid,"name":"codex"},"title":"\u{202e}Task\r\n"});
        let id = program_id("block-a", &proc).await.unwrap();
        assert!(rex_protocol::valid_program_id(&id));
        assert_eq!(live_title(&proc, &title).as_deref(), Some("Task"));
        title["title"] = json!("Action Required");
        assert_eq!(
            live_title(&proc, &title).as_deref(),
            Some("Action Required")
        );
        assert_eq!(program_id("block-a", &proc).await, Some(id.clone()));
        assert_ne!(program_id("block-b", &proc).await, Some(id));
        title["owner"]["name"] = json!("sh");
        assert!(live_title(&proc, &title).is_none());
        proc["last_exit"] = json!({"code":0});
        assert!(program_id("block-a", &proc).await.is_none());
    }

    #[test]
    fn catalog_filters_remote_and_non_terminal_omits_empty_windows_and_preserves_order() {
        let sid = format!("session:{}", uuid_n(1));
        let w1 = format!("window:{}", uuid_n(2));
        let w2 = format!("window:{}", uuid_n(3));
        let w3 = format!("window:{}", uuid_n(4));
        let b1 = format!("block:{}", uuid_n(10));
        let b2 = format!("block:{}", uuid_n(11));
        let b3 = format!("block:{}", uuid_n(12));
        let b4 = format!("block:{}", uuid_n(13));
        let b5 = format!("block:{}", uuid_n(14));

        let long_label = format!("  {}\x07tail  ", "a".repeat(90));
        let view = json!({
            "revision": 3,
            "session_id": sid,
            "label": long_label,
            "active_window_id": w3,
            "windows": [
                {
                    "window_id": w1,
                    "label": "first",
                    "focused_block_id": b2,
                    "layers": [
                        {
                            "layer_id": format!("layer:{}", uuid_n(20)),
                            "kind": "tiled",
                            "bounds": [0, 0, 1, 1],
                            "blocks": [
                                {"block_id": b1, "label": "local-1", "creator_name": TERMINAL_CREATOR, "host_id": HOST},
                                {"block_id": b2, "label": "local-2", "creator_name": TERMINAL_CREATOR, "host_id": HOST},
                                {"block_id": b3, "label": "remote", "creator_name": TERMINAL_CREATOR, "host_id": OTHER_HOST}
                            ]
                        }
                    ]
                },
                {
                    "window_id": w2,
                    "label": "only-non-terminal",
                    "layers": [
                        {
                            "layer_id": format!("layer:{}", uuid_n(21)),
                            "kind": "tiled",
                            "bounds": [0, 0, 1, 1],
                            "blocks": [
                                {"block_id": b4, "label": "files", "creator_name": "com.superlogical.fs", "host_id": HOST}
                            ]
                        }
                    ]
                },
                {
                    "window_id": w3,
                    "label": "second-visible",
                    "focused_block_id": b5,
                    "layers": [
                        {
                            "layer_id": format!("layer:{}", uuid_n(22)),
                            "kind": "floating",
                            "state": "minimized",
                            "bounds": [0, 0, 1, 1],
                            "blocks": [
                                {"block_id": b5, "label": "claude", "creator_name": TERMINAL_CREATOR, "host_id": HOST}
                            ]
                        }
                    ]
                }
            ]
        });

        let mut agents: AgentTabIndex = HashMap::new();
        agents.insert(
            (ProviderKind::Rex, sid.clone(), b5.clone()),
            "agent_rex_1".into(),
        );

        let (sessions, omitted) =
            build_catalog(HOST, "1.0.1", &[(sid.clone(), view)], Some(&agents));
        assert_eq!(omitted, 0);
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].label.len() <= 64);
        assert!(!sessions[0].label.chars().any(char::is_control));
        assert_eq!(sessions[0].windows.len(), 2);
        assert_eq!(sessions[0].windows[0].id, w1);
        assert!(!sessions[0].windows[0].active);
        assert_eq!(sessions[0].windows[0].blocks.len(), 2);
        assert_eq!(sessions[0].windows[0].blocks[0].id, b1);
        assert!(!sessions[0].windows[0].blocks[0].focused);
        assert_eq!(sessions[0].windows[0].blocks[1].id, b2);
        assert!(sessions[0].windows[0].blocks[1].focused);

        assert_eq!(sessions[0].windows[1].id, w3);
        assert!(sessions[0].windows[1].active);
        assert_eq!(
            sessions[0].windows[1].blocks[0].agent_session_id.as_deref(),
            Some("agent_rex_1")
        );

        let snap = RexSnapshot::Available {
            version: "1.0.1".into(),
            host: HOST.into(),
            sessions,
            omitted,
        };
        snap.validate().unwrap();
    }

    #[test]
    fn catalog_enforces_session_window_and_block_caps_and_counts_omitted() {
        let mut views = Vec::new();
        for s in 0..(MAX_SESSIONS + 3) {
            let sid = format!("session:{}", uuid_n(1000 + s as u32));
            let mut windows = Vec::new();
            let win_count = if s == 0 {
                MAX_WINDOWS_PER_SESSION + 2
            } else {
                1
            };
            for w in 0..win_count {
                let wid = format!("window:{}", uuid_n(10_000 + (s * 200 + w) as u32));
                let blk_count = if s == 0 && w == 0 {
                    MAX_BLOCKS_PER_WINDOW + 4
                } else {
                    1
                };
                let blocks: Vec<Value> = (0..blk_count)
                    .map(|b| {
                        json!({
                            "block_id": format!("block:{}", uuid_n(1_000_000 + (s * 100_000 + w * 100 + b) as u32)),
                            "label": "sh",
                            "creator_name": TERMINAL_CREATOR,
                            "host_id": HOST
                        })
                    })
                    .collect();
                windows.push(json!({
                    "window_id": wid,
                    "label": "tab",
                    "layers": [{"layer_id": format!("layer:{}", uuid_n(999_000 + w as u32)), "kind": "tiled", "bounds": [0,0,1,1], "blocks": blocks}]
                }));
            }
            views.push((
                sid.clone(),
                json!({"revision": 1, "session_id": sid, "label": "s", "windows": windows}),
            ));
        }

        let (sessions, omitted) = build_catalog(HOST, "1.0.1", &views, None);
        assert_eq!(sessions.len(), MAX_SESSIONS);
        assert_eq!(sessions[0].windows.len(), MAX_WINDOWS_PER_SESSION);
        assert_eq!(sessions[0].windows[0].blocks.len(), MAX_BLOCKS_PER_WINDOW);
        assert_eq!(omitted, 3 + 2 + 4);
    }
}
