//! Bind a Ciao agent process to its actual Rex terminal block (Spec 036 §8, D5).
//!
//! Resolves strictly from kernel process ancestry (`child.pid` of `com.superlogical.terminal.process`)
//! plus kernel PID start-time identity (`process::terminal_identity`). `REX_BLOCK` is used only as
//! an ordering hint to check the likely block first and never bypasses the ancestry proof.

use std::time::Duration;

use serde_json::{Value, json};

use crate::{
    agent_route::RouteCheck,
    host_protocol::rex_protocol,
    process,
    rex::{
        RexConfig, RexError, TERMINAL_CREATOR, block_label,
        control::{ClientRole, RexControl, RexMethod},
        find_local_terminal_in_view,
    },
};

const MAX_ROUTE_BLOCKS: usize = 64;
const MAX_ANCESTRY_STEPS: usize = 64;
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const MAX_ENVIRON_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proof {
    pub(crate) session: String,
    pub(crate) block: String,
    pub(crate) host: String,
    bridge_pid: u32,
    bridge_identity: String,
    child_pid: u32,
    child_identity: String,
}

impl Proof {
    pub(crate) const fn bridge_pid(&self) -> u32 {
        self.bridge_pid
    }

    pub(crate) async fn find(config: &RexConfig, bridge_pid: u32) -> Option<Self> {
        let bridge_identity = process::terminal_identity(bridge_pid).await?;
        let ancestry = collect_ancestry(bridge_pid).await;
        if ancestry.is_empty() {
            return None;
        }
        let hint = rex_block_env_hint(bridge_pid).await;

        let mut control = RexControl::connect(config, ClientRole::Cli).await.ok()?;
        let found = find_on_control(
            &mut control,
            bridge_pid,
            &bridge_identity,
            &ancestry,
            hint.as_deref(),
        )
        .await;
        control.close().await;
        found
    }

    /// Revalidates both kernel process ancestry/start-time identity and Rex's live block state.
    /// Separates authoritative disproof (exited process, PID reuse, block gone, host changed,
    /// wrong child PID) from transient non-answers (timeout / server busy).
    pub(crate) async fn check(&self, config: &RexConfig) -> RouteCheck {
        if !process::exists(self.bridge_pid) {
            return RouteCheck::Disproved;
        }
        match process::terminal_identity(self.bridge_pid).await {
            Some(id) if id == self.bridge_identity => {}
            Some(_) => return RouteCheck::Disproved,
            None => {
                return if process::exists(self.bridge_pid) {
                    RouteCheck::Unanswered
                } else {
                    RouteCheck::Disproved
                };
            }
        }
        match process::descends_from_answer(self.bridge_pid, self.child_pid).await {
            process::ProcessAnswer::Answered(true) => {}
            process::ProcessAnswer::Answered(false) => return RouteCheck::Disproved,
            process::ProcessAnswer::Unanswered => return RouteCheck::Unanswered,
        }
        match process::terminal_identity(self.child_pid).await {
            Some(id) if id == self.child_identity => {}
            Some(_) => return RouteCheck::Disproved,
            None => {
                return if process::exists(self.child_pid) {
                    RouteCheck::Unanswered
                } else {
                    RouteCheck::Disproved
                };
            }
        }

        let mut control = match RexControl::connect(config, ClientRole::Cli).await {
            Ok(c) => c,
            Err(RexError::NotRunning) => {
                return if process::exists(self.child_pid) {
                    RouteCheck::Unanswered
                } else {
                    RouteCheck::Disproved
                };
            }
            Err(_) => return RouteCheck::Unanswered,
        };
        let verdict = check_on_control(&mut control, self).await;
        control.close().await;
        verdict
    }

    pub(crate) async fn label(&self, config: &RexConfig) -> Option<String> {
        block_label(config, &self.session, &self.block, &self.host).await
    }
}

async fn find_on_control(
    control: &mut RexControl,
    bridge_pid: u32,
    bridge_identity: &str,
    ancestry: &[u32],
    hint: Option<&str>,
) -> Option<Proof> {
    let status = control
        .call(RexMethod::ServerStatus, None, RPC_TIMEOUT)
        .await
        .ok()?;
    let host_id = status
        .get("host_id")
        .and_then(Value::as_str)
        .filter(|h| rex_protocol::valid_host_id(h))?
        .to_owned();

    let attach_all = control
        .call(
            RexMethod::SessionAttachAll,
            Some(json!({"event_scope": "session"})),
            RPC_TIMEOUT,
        )
        .await
        .ok()?;
    let sessions = attach_all.get("sessions").and_then(Value::as_array)?;

    let mut candidates: Vec<(String, String)> = Vec::new();
    for entry in sessions.iter().take(rex_protocol::MAX_SESSIONS) {
        let Some(sid) = entry
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|id| rex_protocol::valid_session_id(id))
        else {
            continue;
        };
        let Ok(view) = control
            .call(
                RexMethod::SessionView,
                Some(json!({"session_id": sid})),
                RPC_TIMEOUT,
            )
            .await
        else {
            continue;
        };
        collect_local_terminal_blocks(&view, &host_id, sid, &mut candidates);
        if candidates.len() >= MAX_ROUTE_BLOCKS {
            candidates.truncate(MAX_ROUTE_BLOCKS);
            break;
        }
    }

    // Ordering hint only: check the hinted block first without trusting it.
    if let Some(hint_block) = hint
        && let Some(pos) = candidates.iter().position(|(_, bid)| bid == hint_block)
    {
        candidates.swap(0, pos);
    }

    for (session_id, block_id) in candidates {
        let Ok(proc_val) = control
            .call(
                RexMethod::TerminalProcess,
                Some(json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "args": {},
                })),
                RPC_TIMEOUT,
            )
            .await
        else {
            continue;
        };
        let Some(child_pid) = extract_child_pid(&proc_val) else {
            continue;
        };
        if !ancestry.contains(&child_pid) {
            continue;
        }
        let Some(child_identity) = process::terminal_identity(child_pid).await else {
            continue;
        };
        // Re-confirm bridge incarnation and ancestry after checking Rex.
        if process::terminal_identity(bridge_pid).await.as_deref() != Some(bridge_identity)
            || !process::descends_from(bridge_pid, child_pid).await
        {
            return None;
        }
        return Some(Proof {
            session: session_id,
            block: block_id,
            host: host_id,
            bridge_pid,
            bridge_identity: bridge_identity.to_owned(),
            child_pid,
            child_identity,
        });
    }
    None
}

async fn check_on_control(control: &mut RexControl, proof: &Proof) -> RouteCheck {
    let status = match control
        .call(RexMethod::ServerStatus, None, RPC_TIMEOUT)
        .await
    {
        Ok(val) => val,
        Err(_) => return RouteCheck::Unanswered,
    };
    let Some(host_id) = status
        .get("host_id")
        .and_then(Value::as_str)
        .filter(|h| rex_protocol::valid_host_id(h))
    else {
        return RouteCheck::Unanswered;
    };
    if host_id != proof.host {
        return RouteCheck::Disproved;
    }

    let attached = match control
        .call(
            RexMethod::SessionAttach,
            Some(json!({"session_id": proof.session})),
            RPC_TIMEOUT,
        )
        .await
    {
        Ok(val) => val,
        Err(RexError::Rpc { ref code }) if code == "session_not_found" => {
            return RouteCheck::Disproved;
        }
        Err(_) => return RouteCheck::Unanswered,
    };
    let Some(view) = attached.get("view") else {
        return RouteCheck::Unanswered;
    };
    if find_local_terminal_in_view(view, &proof.block, &proof.host).is_none() {
        return RouteCheck::Disproved;
    }

    let proc_val = match control
        .call(
            RexMethod::TerminalProcess,
            Some(json!({
                "session_id": proof.session,
                "block_id": proof.block,
                "args": {},
            })),
            RPC_TIMEOUT,
        )
        .await
    {
        Ok(val) => val,
        Err(RexError::Rpc { ref code })
            if matches!(code.as_str(), "not_found" | "session_not_found") =>
        {
            return RouteCheck::Disproved;
        }
        Err(_) => return RouteCheck::Unanswered,
    };
    if extract_child_pid(&proc_val) == Some(proof.child_pid) {
        RouteCheck::Current
    } else {
        RouteCheck::Disproved
    }
}

fn collect_local_terminal_blocks(
    view: &Value,
    server_host_id: &str,
    session_id: &str,
    out: &mut Vec<(String, String)>,
) {
    let Some(windows) = view.get("windows").and_then(Value::as_array) else {
        return;
    };
    for win in windows {
        let Some(layers) = win.get("layers").and_then(Value::as_array) else {
            continue;
        };
        for layer in layers {
            let Some(blocks) = layer.get("blocks").and_then(Value::as_array) else {
                continue;
            };
            for blk in blocks {
                if out.len() >= MAX_ROUTE_BLOCKS {
                    return;
                }
                if blk.get("creator_name").and_then(Value::as_str) != Some(TERMINAL_CREATOR)
                    || blk.get("host_id").and_then(Value::as_str) != Some(server_host_id)
                {
                    continue;
                }
                if let Some(bid) = blk
                    .get("block_id")
                    .and_then(Value::as_str)
                    .filter(|id| rex_protocol::valid_block_id(id))
                {
                    out.push((session_id.to_owned(), bid.to_owned()));
                }
            }
        }
    }
}

fn extract_child_pid(proc_val: &Value) -> Option<u32> {
    let raw = proc_val.get("child")?.get("pid")?.as_u64()?;
    let pid = u32::try_from(raw).ok()?;
    (pid > 0 && i32::try_from(pid).is_ok()).then_some(pid)
}

async fn collect_ancestry(pid: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut cur = pid;
    for _ in 0..MAX_ANCESTRY_STEPS {
        if cur == 0 || chain.contains(&cur) {
            break;
        }
        chain.push(cur);
        if cur == 1 {
            break;
        }
        let Some(parent) = process::parent(cur).await else {
            break;
        };
        cur = parent;
    }
    chain
}

/// Optional Linux `/proc/<pid>/environ` ordering hint for `REX_BLOCK`. Never trusted as proof.
async fn rex_block_env_hint(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use tokio::io::AsyncReadExt;
        let path = format!("/proc/{pid}/environ");
        let file = tokio::fs::File::open(path).await.ok()?;
        let mut bytes = Vec::new();
        file.take((MAX_ENVIRON_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() > MAX_ENVIRON_BYTES {
            return None;
        }
        for entry in bytes.split(|&b| b == 0) {
            if let Some(val) = entry.strip_prefix(b"REX_BLOCK=")
                && let Ok(text) = std::str::from_utf8(val)
                && rex_protocol::valid_block_id(text)
            {
                return Some(text.to_owned());
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn check_separates_unanswered_from_disproved() {
        let dir = tempfile::tempdir().unwrap();
        let config = RexConfig::at(dir.path().join("absent.sock"));
        let me = std::process::id();
        let my_id = process::terminal_identity(me).await.unwrap();
        let proof = Proof {
            session: "session:00000000-0000-7000-8000-000000000001".into(),
            block: "block:00000000-0000-7000-8000-000000000002".into(),
            host: "00000000-0000-7000-8000-000000000000".into(),
            bridge_pid: me,
            bridge_identity: my_id.clone(),
            child_pid: me,
            child_identity: my_id,
        };
        // Process is alive but Rex socket is absent -> Unanswered (not Disproved).
        assert_eq!(proof.check(&config).await, RouteCheck::Unanswered);

        // Wrong start-time identity -> Disproved.
        let mut reused = proof.clone();
        reused.bridge_identity = "linux:00000000-0000-0000-0000-000000000000:0".into();
        assert_eq!(reused.check(&config).await, RouteCheck::Disproved);

        // Dead PID -> Disproved.
        let mut dead = proof;
        dead.bridge_pid = i32::MAX as u32;
        assert_eq!(dead.check(&config).await, RouteCheck::Disproved);
    }
}
