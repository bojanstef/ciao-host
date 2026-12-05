//! Host-side execution of Rex management requests (`rex.create.v1`, `rex.session.action.v1`,
//! `rex.tab.action.v1`, Spec 036 §7).
//!
//! Speaks Rex's native Unix-socket control protocol directly — never invokes the `rex` CLI,
//! never sends `undoable: true`, enforces exact member checks before every close (rejecting
//! hidden non-terminal or remote blocks with `rex_target_changed`), and destroys the session
//! when its last tab is closed.

use std::{collections::BTreeSet, time::Duration};

use serde_json::{Value, json};

use crate::host_protocol::{
    rex_management::{
        Action, CreateParams, Destination, Operation, SessionActionParams, TabActionParams,
    },
    rex_protocol,
};

use super::{
    RexConfig, RexError, TERMINAL_CREATOR, TERMINAL_SHELL_FLAVOR, block_pane_facts,
    control::{ClientRole, RexControl, RexMethod},
    find_local_terminal_in_view,
};

const READ_TIMEOUT: Duration = Duration::from_secs(3);
const MUTATE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManageFailure {
    Unavailable,
    TargetChanged,
    Unconfirmed,
    Invalid,
}

impl ManageFailure {
    pub(crate) const fn wire(self) -> (&'static str, &'static str) {
        match self {
            Self::Unavailable => ("rex_unavailable", "Rex is not available on this host."),
            Self::TargetChanged => (
                "rex_target_changed",
                "The Rex session or tab changed on this host. Refresh and try again.",
            ),
            Self::Unconfirmed => (
                "rex_unconfirmed",
                "The Rex host did not confirm this change. Refresh before trying again.",
            ),
            Self::Invalid => ("invalid_target", "The requested Rex change is invalid."),
        }
    }
}

pub(crate) async fn execute(
    config: &RexConfig,
    operation: Operation,
) -> Result<Value, ManageFailure> {
    let mut control = RexControl::connect(config, ClientRole::Cli)
        .await
        .map_err(|_| ManageFailure::Unavailable)?;
    let outcome = execute_on_control(&mut control, operation).await;
    control.close().await;
    outcome
}

async fn execute_on_control(
    control: &mut RexControl,
    operation: Operation,
) -> Result<Value, ManageFailure> {
    let status = control
        .call(RexMethod::ServerStatus, None, READ_TIMEOUT)
        .await
        .map_err(|_| ManageFailure::Unavailable)?;
    let host_id = status
        .get("host_id")
        .and_then(Value::as_str)
        .filter(|h| rex_protocol::valid_host_id(h))
        .ok_or(ManageFailure::Unavailable)?
        .to_owned();

    match operation {
        Operation::Create(params) => execute_create(control, &host_id, params).await,
        Operation::Session(params) => execute_session_action(control, &host_id, params).await,
        Operation::Tab(params) => execute_tab_action(control, &host_id, params).await,
    }
}

async fn execute_create(
    control: &mut RexControl,
    host_id: &str,
    params: CreateParams,
) -> Result<Value, ManageFailure> {
    let mut options = serde_json::Map::new();
    if let (Some(cols), Some(rows)) = (params.cols, params.rows) {
        options.insert("size".into(), json!({"columns": cols, "rows": rows}));
    }

    match params.destination {
        Destination::NewSession { name } => {
            let block_spec = build_shell_block_spec(options);
            let payload = json!({
                "label": name,
                "initial_windows": [{"layout": {"block": block_spec}}],
                "idempotency_key": params.idempotency_key,
            });
            let reply = call_mutating(control, RexMethod::SessionCreate, payload).await?;
            let session_id = reply
                .get("session_id")
                .and_then(Value::as_str)
                .filter(|id| rex_protocol::valid_session_id(id))
                .ok_or(ManageFailure::Unconfirmed)?;
            let block_id = reply
                .get("initial_windows")
                .and_then(Value::as_array)
                .and_then(|wins| wins.first())
                .and_then(|win| win.get("block_ids"))
                .and_then(Value::as_array)
                .and_then(|ids| ids.first())
                .and_then(Value::as_str)
                .filter(|id| rex_protocol::valid_block_id(id))
                .ok_or(ManageFailure::Unconfirmed)?;
            Ok(json!({
                "session": session_id,
                "block": block_id,
                "host": host_id,
            }))
        }
        Destination::ExistingSession { session, from } => {
            let attached = control
                .call(
                    RexMethod::SessionAttach,
                    Some(json!({"session_id": session})),
                    READ_TIMEOUT,
                )
                .await
                .map_err(map_read_error)?;
            if let Some(from_block) = from.as_deref()
                && let Some(view) = attached.get("view")
                && find_local_terminal_in_view(view, from_block, host_id).is_some()
            {
                let facts = block_pane_facts(control, &session, from_block).await;
                if let Some(cwd) = facts.cwd {
                    options.insert("cwd".into(), Value::String(cwd));
                }
            }
            let block_spec = build_shell_block_spec(options);
            let payload = json!({
                "session_id": session,
                "layout": {"block": block_spec},
                "focus": false,
                "idempotency_key": params.idempotency_key,
            });
            let reply = call_mutating(control, RexMethod::SessionNewWindow, payload).await?;
            let block_id = reply
                .get("block_ids")
                .and_then(Value::as_array)
                .and_then(|ids| ids.first())
                .and_then(Value::as_str)
                .filter(|id| rex_protocol::valid_block_id(id))
                .ok_or(ManageFailure::Unconfirmed)?;
            Ok(json!({
                "session": session,
                "block": block_id,
                "host": host_id,
            }))
        }
    }
}

fn build_shell_block_spec(options: serde_json::Map<String, Value>) -> Value {
    if options.is_empty() {
        json!({"flavor": TERMINAL_SHELL_FLAVOR})
    } else {
        json!({"flavor": TERMINAL_SHELL_FLAVOR, "options": Value::Object(options)})
    }
}

async fn execute_session_action(
    control: &mut RexControl,
    host_id: &str,
    params: SessionActionParams,
) -> Result<Value, ManageFailure> {
    match params.action {
        Action::Rename { name } => {
            control
                .call(
                    RexMethod::SessionAttach,
                    Some(json!({"session_id": params.session})),
                    READ_TIMEOUT,
                )
                .await
                .map_err(map_read_error)?;
            call_mutating(
                control,
                RexMethod::SessionSetLabel,
                json!({"session_id": params.session, "label": name}),
            )
            .await?;
            Ok(json!({}))
        }
        Action::Close {} => {
            let attached = match control
                .call(
                    RexMethod::SessionAttach,
                    Some(json!({"session_id": params.session})),
                    READ_TIMEOUT,
                )
                .await
            {
                Ok(val) => val,
                // Idempotent close: already gone (Spec 036 §7).
                Err(RexError::Rpc { ref code }) if code == "session_not_found" => {
                    return Ok(json!({}));
                }
                Err(_) => return Err(ManageFailure::Unavailable),
            };
            let view = attached.get("view").ok_or(ManageFailure::Unavailable)?;
            match inspect_close_members(view, host_id, None, &params.members) {
                CloseCheck::TargetGone => return Ok(json!({})),
                CloseCheck::Changed => return Err(ManageFailure::TargetChanged),
                CloseCheck::Ready { .. } => {}
            }
            match call_mutating(
                control,
                RexMethod::SessionDestroy,
                json!({"session_id": params.session}),
            )
            .await
            {
                Ok(_) => Ok(json!({})),
                Err(ManageFailure::TargetChanged) => {
                    // `session_not_found` during destroy means it is already gone.
                    Ok(json!({}))
                }
                Err(other) => Err(other),
            }
        }
    }
}

async fn execute_tab_action(
    control: &mut RexControl,
    host_id: &str,
    params: TabActionParams,
) -> Result<Value, ManageFailure> {
    match params.action {
        Action::Rename { name } => {
            control
                .call(
                    RexMethod::SessionAttach,
                    Some(json!({"session_id": params.session})),
                    READ_TIMEOUT,
                )
                .await
                .map_err(map_read_error)?;
            call_mutating(
                control,
                RexMethod::SessionSetWindowLabel,
                json!({
                    "session_id": params.session,
                    "window_id": params.window,
                    "label": name,
                }),
            )
            .await?;
            Ok(json!({}))
        }
        Action::Close {} => {
            let attached = match control
                .call(
                    RexMethod::SessionAttach,
                    Some(json!({"session_id": params.session})),
                    READ_TIMEOUT,
                )
                .await
            {
                Ok(val) => val,
                Err(RexError::Rpc { ref code }) if code == "session_not_found" => {
                    return Ok(json!({}));
                }
                Err(_) => return Err(ManageFailure::Unavailable),
            };
            let view = attached.get("view").ok_or(ManageFailure::Unavailable)?;
            let destroy_session =
                match inspect_close_members(view, host_id, Some(&params.window), &params.members) {
                    CloseCheck::TargetGone => return Ok(json!({})),
                    CloseCheck::Changed => return Err(ManageFailure::TargetChanged),
                    CloseCheck::Ready { destroy_session } => destroy_session,
                };
            let (method, payload) = if destroy_session {
                // Closing the last tab closes the session (Spec 036 §7).
                (
                    RexMethod::SessionDestroy,
                    json!({"session_id": params.session}),
                )
            } else {
                // Never pass `undoable: true`: the phone has no undo.
                (
                    RexMethod::SessionCloseWindow,
                    json!({"session_id": params.session, "window_id": params.window}),
                )
            };
            match call_mutating(control, method, payload).await {
                Ok(_) => Ok(json!({})),
                Err(ManageFailure::TargetChanged) => {
                    // Verify via fresh `session.view` that the window/session is actually gone.
                    if target_is_gone(control, &params.session, &params.window).await {
                        Ok(json!({}))
                    } else {
                        Err(ManageFailure::TargetChanged)
                    }
                }
                Err(other) => Err(other),
            }
        }
    }
}

async fn target_is_gone(control: &mut RexControl, session: &str, window: &str) -> bool {
    match control
        .call(
            RexMethod::SessionView,
            Some(json!({"session_id": session})),
            READ_TIMEOUT,
        )
        .await
    {
        Err(RexError::Rpc { ref code }) if code == "session_not_found" => true,
        Ok(view) => !view
            .get("windows")
            .and_then(Value::as_array)
            .is_some_and(|wins| {
                wins.iter()
                    .any(|w| w.get("window_id").and_then(Value::as_str) == Some(window))
            }),
        Err(_) => false,
    }
}

async fn call_mutating(
    control: &mut RexControl,
    method: RexMethod,
    payload: Value,
) -> Result<Value, ManageFailure> {
    let id = control
        .send_request(method, Some(payload))
        .await
        .map_err(|err| match err {
            RexError::TooLarge => ManageFailure::Invalid,
            _ => ManageFailure::Unavailable,
        })?;
    control
        .wait_response(&id, MUTATE_TIMEOUT)
        .await
        .map_err(|err| match err {
            RexError::Rpc { ref code }
                if matches!(code.as_str(), "session_not_found" | "not_found") =>
            {
                ManageFailure::TargetChanged
            }
            RexError::Rpc { ref code } if code == "bad_request" => ManageFailure::Invalid,
            RexError::Rpc { ref code } if code == "conflict" => ManageFailure::TargetChanged,
            RexError::Rpc { .. } => ManageFailure::Unavailable,
            // Sent on the wire, then connection dropped or timed out before a reply arrived.
            RexError::Timeout
            | RexError::Unavailable
            | RexError::Closed(_)
            | RexError::Protocol => ManageFailure::Unconfirmed,
            _ => ManageFailure::Unavailable,
        })
}

fn map_read_error(err: RexError) -> ManageFailure {
    match err {
        RexError::Rpc { ref code }
            if matches!(code.as_str(), "session_not_found" | "not_found") =>
        {
            ManageFailure::TargetChanged
        }
        _ => ManageFailure::Unavailable,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseCheck {
    TargetGone,
    Changed,
    Ready { destroy_session: bool },
}

/// Pure member-set verifier for close safety (Spec 036 §7).
/// Refuses (`Changed`) whenever any block in the target window/session is non-terminal or remote
/// (and therefore hidden from the phone's catalog) or whenever the live block ID set differs
/// from `expected_members`.
pub(crate) fn inspect_close_members(
    view: &Value,
    server_host_id: &str,
    only_window: Option<&str>,
    expected_members: &[String],
) -> CloseCheck {
    let windows = view
        .get("windows")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let target_windows: Vec<&Value> = match only_window {
        Some(window_id) => {
            let Some(found) = windows
                .iter()
                .find(|w| w.get("window_id").and_then(Value::as_str) == Some(window_id))
            else {
                return CloseCheck::TargetGone;
            };
            vec![found]
        }
        None => windows.iter().collect(),
    };

    let mut live_members: BTreeSet<&str> = BTreeSet::new();
    for win in &target_windows {
        let layers = win
            .get("layers")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for layer in layers {
            let blocks = layer
                .get("blocks")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for blk in blocks {
                let creator = blk.get("creator_name").and_then(Value::as_str);
                let host = blk.get("host_id").and_then(Value::as_str);
                if creator != Some(TERMINAL_CREATOR) || host != Some(server_host_id) {
                    return CloseCheck::Changed;
                }
                let Some(bid) = blk
                    .get("block_id")
                    .and_then(Value::as_str)
                    .filter(|id| rex_protocol::valid_block_id(id))
                else {
                    return CloseCheck::Changed;
                };
                live_members.insert(bid);
            }
        }
    }

    let expected: BTreeSet<&str> = expected_members.iter().map(String::as_str).collect();
    if live_members != expected {
        return CloseCheck::Changed;
    }

    let destroy_session = only_window.is_none() || windows.len() == 1;
    CloseCheck::Ready { destroy_session }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "00000000-0000-7000-8000-000000000000";
    const REMOTE: &str = "00000000-0000-7000-8000-0000000000ff";
    const W1: &str = "window:00000000-0000-7000-8000-000000000001";
    const W2: &str = "window:00000000-0000-7000-8000-000000000002";
    const B1: &str = "block:00000000-0000-7000-8000-000000000011";
    const B2: &str = "block:00000000-0000-7000-8000-000000000012";
    const B3: &str = "block:00000000-0000-7000-8000-000000000013";

    #[test]
    fn close_members_check_handles_last_tab_mismatch_and_hidden_blocks() {
        let single_win = json!({
            "windows": [{
                "window_id": W1,
                "layers": [{"blocks": [
                    {"block_id": B1, "creator_name": TERMINAL_CREATOR, "host_id": HOST}
                ]}]
            }]
        });
        assert_eq!(
            inspect_close_members(&single_win, HOST, Some(W1), &[B1.into()]),
            CloseCheck::Ready {
                destroy_session: true
            }
        );
        assert_eq!(
            inspect_close_members(&single_win, HOST, Some(W2), &[B1.into()]),
            CloseCheck::TargetGone
        );

        let two_wins = json!({
            "windows": [
                {
                    "window_id": W1,
                    "layers": [{"blocks": [
                        {"block_id": B1, "creator_name": TERMINAL_CREATOR, "host_id": HOST},
                        {"block_id": B2, "creator_name": TERMINAL_CREATOR, "host_id": HOST}
                    ]}]
                },
                {
                    "window_id": W2,
                    "layers": [{"blocks": [
                        {"block_id": B3, "creator_name": TERMINAL_CREATOR, "host_id": HOST}
                    ]}]
                }
            ]
        });
        // Closing one of two windows keeps the session.
        assert_eq!(
            inspect_close_members(&two_wins, HOST, Some(W1), &[B1.into(), B2.into()]),
            CloseCheck::Ready {
                destroy_session: false
            }
        );
        // Stale member set (missing B2) -> Changed.
        assert_eq!(
            inspect_close_members(&two_wins, HOST, Some(W1), &[B1.into()]),
            CloseCheck::Changed
        );
        // Session close requires all blocks across all windows.
        assert_eq!(
            inspect_close_members(&two_wins, HOST, None, &[B1.into(), B2.into(), B3.into()]),
            CloseCheck::Ready {
                destroy_session: true
            }
        );
        assert_eq!(
            inspect_close_members(&two_wins, HOST, None, &[B1.into(), B2.into()]),
            CloseCheck::Changed
        );

        // Hidden non-terminal block in the target window refuses close.
        let hidden_fs = json!({
            "windows": [{
                "window_id": W1,
                "layers": [{"blocks": [
                    {"block_id": B1, "creator_name": TERMINAL_CREATOR, "host_id": HOST},
                    {"block_id": B2, "creator_name": "com.superlogical.fs", "host_id": HOST}
                ]}]
            }]
        });
        assert_eq!(
            inspect_close_members(&hidden_fs, HOST, Some(W1), &[B1.into()]),
            CloseCheck::Changed
        );

        // Hidden remote block refuses close.
        let hidden_remote = json!({
            "windows": [{
                "window_id": W1,
                "layers": [{"blocks": [
                    {"block_id": B1, "creator_name": TERMINAL_CREATOR, "host_id": HOST},
                    {"block_id": B2, "creator_name": TERMINAL_CREATOR, "host_id": REMOTE}
                ]}]
            }]
        });
        assert_eq!(
            inspect_close_members(&hidden_remote, HOST, Some(W1), &[B1.into()]),
            CloseCheck::Changed
        );
    }
}
