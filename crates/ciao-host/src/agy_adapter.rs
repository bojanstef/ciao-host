//! Antigravity CLI (`agy`) attached-hook adapter wire, grounded at `PINNED_AGY_VERSION`.
//!
//! A Ciao-owned hook command (`ciao __agy-hook`) converts Antigravity lifecycle hook payloads into
//! this bounded local protocol. Raw transcript paths and vendor objects never enter the daemon or
//! the canonical phone wire. Each hook connection carries one event and is authenticated as a
//! descendant of an interactive `agy` TUI process by `agent_bridge`.
//!
//! Read-only by construction: no command frame decodes, and registration advertises no command or
//! interaction capability.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    agent_adapter::{
        AdapterConnectionKind, AttachedAgentAdapter, AttachedHookDialect, AttachedHookOutbound,
        AttachedHookRegister, HarnessFuture, NormalizedAdapterEvent, RestartRecovery, VendorRecord,
        WhereaboutsDelivery, WireTimelineEntry, decode_entry_frame, decode_unit_frame, frame_type,
        readopted_hook_registration, validate_frame_header,
    },
    agent_protocol::{AgentCommand, AgentProtocolError, TurnState},
    agent_route::AgentSighting,
    agent_session::{AgentSessionSupervisor, NormalizedRegistration, RegisteredAgentSession},
};

/// The floor for the user's own Antigravity CLI (`agy`): the oldest build whose hook payloads and
/// transcript format this adapter is grounded against (`agy 1.5.20`). Because Antigravity is ≥1.0,
/// Spec 017 admits later 1.x patches as `grounded`, later 1.x minors as `ahead` (with drift
/// accounting), and refuses below-floor or 2.x majors.
pub(crate) const PINNED_AGY_VERSION: &str = "1.5.20";
pub(crate) const AGY_HOOK_PROTOCOL_VERSION: u8 = 1;

/// Separates this vendor's digests from every other adapter's. Frozen: changing it renumbers
/// every live Antigravity entry.
pub(crate) const AGY_DIGEST_DOMAIN: &[u8] = b"ciao-agy-hook-v1\0";

const DIALECT: AttachedHookDialect = AttachedHookDialect {
    adapter: "agy",
    family: "Agy",
    pinned_version: PINNED_AGY_VERSION,
    // Hooks push JSON at you; like Claude attached, Antigravity ≥1.0 runs `ahead` on later minors
    // with tolerant parsing and drift accounting rather than a schema-extract prover.
    carry: None,
    protocol_version: AGY_HOOK_PROTOCOL_VERSION,
    partial_reason: "agy_hooks_partial",
    turn_reason_supported: "agy_turn_unreported",
    turn_reason_unsupported: "adapter_version_unsupported",
};

pub(crate) struct AgyAttachedAdapter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgyProcessRole {
    Tui,
    Other,
    Unknown,
}

pub(crate) fn executable_is_agy(argument_zero: &str) -> bool {
    std::path::Path::new(argument_zero)
        .file_name()
        .is_some_and(|name| name == "agy")
}

/// Grounded against `agy 1.5.20 --help`. Consumes kernel argv so a prompt or flag value never
/// selects a subcommand, and fails closed (`Unknown`) on unfamiliar options while recording their
/// name (never their value) in the drift ledger.
pub(crate) fn process_role(arguments: &[String]) -> AgyProcessRole {
    use AgyProcessRole::*;
    if !arguments
        .first()
        .is_some_and(|binary| executable_is_agy(binary))
    {
        return Unknown;
    }
    let mut arguments = arguments.iter().skip(1);
    let mut prompt_seen = false;
    while let Some(argument) = arguments.next() {
        let (option, inline_value) = argument
            .split_once('=')
            .map_or((argument.as_str(), false), |(name, _)| (name, true));
        if argument == "--" {
            return Tui;
        }
        if matches!(
            option,
            "-p" | "--print"
                | "--prompt"
                | "--input-format"
                | "--output-format"
                | "--json-schema"
                | "--print-timeout"
                | "--disable-slash-commands"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
        ) {
            return Other;
        }
        if argument.starts_with("-p") && !argument.starts_with("--") {
            return Other;
        }
        // Interactive options that take one value.
        if matches!(
            option,
            "--add-dir"
                | "--agent"
                | "--conversation"
                | "-r"
                | "--resume"
                | "--effort"
                | "--log-file"
                | "--mode"
                | "--model"
                | "--project"
                | "-i"
                | "--prompt-interactive"
                | "--settings"
        ) {
            if !inline_value && arguments.next().is_none() {
                return Unknown;
            }
            continue;
        }
        if argument.starts_with('-')
            && !argument.starts_with("--")
            && argument.len() > 2
            && matches!(argument.as_bytes()[1], b'r' | b'i')
        {
            continue;
        }
        // Interactive boolean flags.
        if matches!(
            option,
            "-c" | "--continue"
                | "--dangerously-skip-permissions"
                | "--new-project"
                | "--remote-agent"
                | "--remote-control"
                | "--sandbox"
        ) && !inline_value
        {
            continue;
        }
        if argument.starts_with('-') {
            let short_name;
            let name = if option.starts_with("--") {
                option
            } else {
                short_name = option.chars().take(2).collect::<String>();
                &short_name
            };
            crate::drift::note("agy", "process_arguments", "unknown_option", name, None);
            return Unknown;
        }
        if prompt_seen {
            return Unknown;
        }
        match argument.as_str() {
            "acp" | "agent" | "agents" | "changelog" | "conversations" | "help" | "install"
            | "mcp" | "mic-serve" | "models" | "plugin" | "plugins" | "remote-control"
            | "update" => return Other,
            _ => prompt_seen = true,
        }
    }
    Tui
}

pub(crate) async fn process_is_interactive(pid: u32) -> bool {
    crate::process::arguments(pid)
        .await
        .as_ref()
        .is_some_and(|args| process_role(args) == AgyProcessRole::Tui)
}

/// Frames the Antigravity hook process serializes. This enum is the encode side of the dialect's
/// vocabulary; `decode_event` below is the decode side, and the conformance ledger holds both to
/// the same set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AgyHookEventFrame {
    Heartbeat {
        v: u8,
        /// The vendor's name for an unrecognized hook event (Spec 017 drift). Absent when none.
        #[serde(skip_serializing_if = "Option::is_none")]
        unrecognized_event: Option<String>,
        /// Set when the agent's context was rebuilt (Spec 025). Absent when false.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        context_reset: bool,
    },
    UpsertEntry {
        v: u8,
        entry: Box<WireTimelineEntry>,
    },
    Turn {
        v: u8,
        turn: TurnState,
        /// Unrecognized `Stop` `terminationReason` token forwarded from the hook subprocess so
        /// the daemon records it in the durable drift ledger (Spec 017 §4.2). Absent when none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unrecognized_reason: Option<String>,
    },
    ChildActivity {
        v: u8,
        report: crate::child_activity::ChildReport,
    },
    SessionEnd {
        v: u8,
    },
}

fn decode_agy_turn_frame(value: Value) -> Result<(TurnState, Option<String>), AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        turn: TurnState,
        #[serde(default)]
        unrecognized_reason: Option<String>,
    }
    let frame: Frame =
        serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(
        frame.v,
        AGY_HOOK_PROTOCOL_VERSION,
        &frame.message_type,
        "turn",
    )?;
    frame.turn.validate()?;
    Ok((frame.turn, frame.unrecognized_reason))
}

fn decode_heartbeat_frame(value: &Value) -> Result<(Option<String>, bool), AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        #[serde(default)]
        unrecognized_event: Option<String>,
        #[serde(default)]
        context_reset: bool,
    }
    let frame: Frame =
        serde_json::from_value(value.clone()).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(
        frame.v,
        AGY_HOOK_PROTOCOL_VERSION,
        &frame.message_type,
        "heartbeat",
    )?;
    Ok((frame.unrecognized_event, frame.context_reset))
}

impl AttachedAgentAdapter for AgyAttachedAdapter {
    #[cfg(test)]
    fn configuration_source(&self) -> crate::agent_adapter::ConfigurationSource {
        crate::agent_adapter::ConfigurationSource::ExistingProcess
    }

    fn id(&self) -> &'static str {
        "agy"
    }

    fn connection_kind(&self) -> AdapterConnectionKind {
        AdapterConnectionKind::TransientEvent
    }

    fn requires_tui_process(&self) -> bool {
        true
    }

    fn is_interactive_process(&self, pid: u32) -> HarnessFuture<'_, bool> {
        Box::pin(process_is_interactive(pid))
    }

    fn discover_live_sightings(&self) -> HarnessFuture<'_, Vec<AgentSighting>> {
        Box::pin(crate::agy_history::live_presence_sightings())
    }

    fn on_observer_registered(
        &self,
        sessions: &AgentSessionSupervisor,
        session_id: &str,
        upstream_id: &str,
        process_generation: u64,
        compatible: bool,
    ) {
        if !compatible {
            return;
        }
        crate::agy_history::spawn_backfill(
            sessions.clone(),
            session_id.to_owned(),
            upstream_id.to_owned(),
            process_generation,
        );
    }

    fn on_turn_event(
        &self,
        sessions: &AgentSessionSupervisor,
        session_id: &str,
        upstream_id: &str,
        process_generation: u64,
        turn: &TurnState,
    ) {
        // Antigravity hooks do not stream assistant prose; reconciling the transcript on turn
        // closure brings the completed reply and tool outputs into the timeline.
        if matches!(
            turn,
            TurnState::Completed { .. } | TurnState::Interrupted { .. } | TurnState::Failed { .. }
        ) {
            crate::agy_history::spawn_turn_reconcile(
                sessions.clone(),
                session_id.to_owned(),
                upstream_id.to_owned(),
                process_generation,
                sessions.turn_mark(session_id),
            );
        }
    }

    fn on_readopted(
        &self,
        sessions: &AgentSessionSupervisor,
        session_id: &str,
        upstream_id: &str,
        process_generation: u64,
    ) {
        crate::agy_history::spawn_backfill(
            sessions.clone(),
            session_id.to_owned(),
            upstream_id.to_owned(),
            process_generation,
        );
    }

    /// Running `agy` processes hold `presence/<conversation-uuid>.lock` open, so a restarted
    /// daemon rediscovers every idle Antigravity CLI session automatically.
    fn restart_recovery(&self) -> RestartRecovery {
        RestartRecovery::Rediscovered(VendorRecord::AgyPresenceLock)
    }

    fn hook_process_nonce(&self, process_id: u32) -> Option<String> {
        Some(crate::agy_hook::process_nonce(process_id))
    }

    fn readopted_registration(
        &self,
        sighting: &AgentSighting,
        hook_nonce: String,
        adapter_version: String,
    ) -> Option<Result<NormalizedRegistration, AgentProtocolError>> {
        Some(readopted_hook_registration(
            &DIALECT,
            sighting,
            hook_nonce,
            adapter_version,
        ))
    }

    fn decode_registration(
        &self,
        body: &[u8],
        peer_process_id: Option<u32>,
    ) -> Result<NormalizedRegistration, AgentProtocolError> {
        let (message_type, value) = frame_type(body)?;
        if message_type != "register" {
            return Err(AgentProtocolError::UnexpectedMessage);
        }
        let register: AttachedHookRegister =
            serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
        register.normalize(peer_process_id, &DIALECT)
    }

    fn decode_event(&self, body: &[u8]) -> Result<NormalizedAdapterEvent, AgentProtocolError> {
        let (message_type, value) = frame_type(body)?;
        Ok(match message_type.as_str() {
            "register" => {
                let _: AttachedHookRegister =
                    serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
                NormalizedAdapterEvent::Registration
            }
            "heartbeat" => {
                let (unrecognized, context_reset) = decode_heartbeat_frame(&value)?;
                if let Some(name) = unrecognized {
                    crate::drift::note("agy", "hook_event", "unknown_event", &name, None);
                }
                if context_reset {
                    NormalizedAdapterEvent::ContextReset
                } else {
                    NormalizedAdapterEvent::Heartbeat
                }
            }
            "upsert_entry" => NormalizedAdapterEvent::UpsertEntry(
                decode_entry_frame(value, AGY_HOOK_PROTOCOL_VERSION, "upsert_entry")?
                    .normalize()?,
            ),
            "turn" => {
                let (turn, unrecognized_reason) = decode_agy_turn_frame(value)?;
                if let Some(reason) = unrecognized_reason {
                    crate::drift::note("agy", "stop", "unknown_reason", &reason, None);
                }
                NormalizedAdapterEvent::Turn(turn)
            }
            "child_activity" => NormalizedAdapterEvent::ChildActivity(
                crate::child_activity::decode(value, AGY_HOOK_PROTOCOL_VERSION)?,
            ),
            "session_end" => {
                decode_unit_frame(&value, AGY_HOOK_PROTOCOL_VERSION, "session_end")?;
                NormalizedAdapterEvent::SessionEnded
            }
            _ => NormalizedAdapterEvent::Unknown,
        })
    }

    fn registered_frame(
        &self,
        session: &RegisteredAgentSession,
    ) -> Result<Value, AgentProtocolError> {
        AttachedHookOutbound::registered_frame(session, AGY_HOOK_PROTOCOL_VERSION)
    }

    fn command_frame(
        &self,
        _command: AgentCommand,
        _whereabouts: Option<String>,
    ) -> Result<Value, AgentProtocolError> {
        Err(AgentProtocolError::UnexpectedMessage)
    }

    fn whereabouts_delivery(&self) -> WhereaboutsDelivery {
        WhereaboutsDelivery::HookAcknowledgement
    }

    fn event_applied_frame(
        &self,
        additional_context: Option<String>,
    ) -> Result<Option<Value>, AgentProtocolError> {
        AttachedHookOutbound::event_applied_frame(AGY_HOOK_PROTOCOL_VERSION, additional_context)
    }

    fn shutdown_frame(&self, reason_code: &str) -> Result<Value, AgentProtocolError> {
        AttachedHookOutbound::shutdown_frame(reason_code, AGY_HOOK_PROTOCOL_VERSION)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent_protocol::{
        AgentCommandKind, CommandCapabilities, InteractionCapabilities, one_minor_past,
    };

    fn registration(version: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "v": 1,
            "type": "register",
            "adapter": "agy",
            "adapter_version": version,
            "mode": "tui_hook",
            "session_id": "7bd1c69b-664b-42fb-b1f6-014e716d10f1",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Fixture workspace",
            "workspace_path": "/private/synthetic/Fixture workspace"
        }))
        .unwrap()
    }

    #[test]
    fn agy_process_role_separates_interactive_tui_from_batch_and_subcommands() {
        use AgyProcessRole::*;
        for (arguments, expected) in [
            (vec!["agy"], Tui),
            (vec!["/Users/u/.local/bin/agy"], Tui),
            (
                vec!["agy", "--conversation=7bd1c69b-664b-42fb-b1f6-014e716d10f1"],
                Tui,
            ),
            (
                vec![
                    "agy",
                    "-r",
                    "7bd1c69b-664b-42fb-b1f6-014e716d10f1",
                    "--model",
                    "gemini-4-neon",
                ],
                Tui,
            ),
            (vec!["agy", "-c", "--sandbox", "--mode=auto"], Tui),
            (vec!["agy", "-i", "Start working on acp"], Tui),
            (vec!["agy", "--", "acp"], Tui),
            (vec!["agy", "-p", "one-shot"], Other),
            (vec!["agy", "-pOneShot"], Other),
            (vec!["agy", "--print", "hello"], Other),
            (vec!["agy", "--prompt", "hello"], Other),
            (vec!["agy", "--output-format=stream-json"], Other),
            (vec!["agy", "acp"], Other),
            (vec!["agy", "conversations", "list"], Other),
            (vec!["agy", "update"], Other),
            (vec!["agy", "mcp", "list"], Other),
            (vec!["agy", "--version"], Other),
            (vec!["agy", "--model"], Unknown),
            (vec!["python", "agy"], Unknown),
            (vec!["agy-helper"], Unknown),
        ] {
            let arguments: Vec<_> = arguments.into_iter().map(str::to_owned).collect();
            assert_eq!(process_role(&arguments), expected, "{arguments:?}");
        }
    }

    #[test]
    fn unknown_agy_option_fails_closed_and_tallies_without_leaking_value() {
        let arguments = ["agy", "--FutureAgyOption", "PRIVATE-CANARY", "acp"].map(str::to_owned);
        assert_eq!(process_role(&arguments), AgyProcessRole::Unknown);
        let encoded = serde_json::to_string(&crate::drift::snapshot()).unwrap();
        assert!(encoded.contains("FutureAgyOption"));
        assert!(!encoded.contains("PRIVATE-CANARY"));
    }

    #[test]
    fn pinned_registration_is_read_only_partial_live_tail() {
        let normalized = AgyAttachedAdapter
            .decode_registration(&registration(PINNED_AGY_VERSION), Some(7))
            .unwrap();
        assert!(normalized.compatible);
        assert_eq!(normalized.adapter_family, "Agy");
        assert_eq!(normalized.topology, "attached");
        assert_eq!(normalized.version_state, "grounded");
        assert_eq!(normalized.observation.coverage, "partial");
        assert_eq!(normalized.observation.reason_code, "agy_hooks_partial");
        assert_eq!(normalized.capabilities.history, "live_tail");
        assert_eq!(
            normalized.capabilities.commands,
            CommandCapabilities::none()
        );
        assert_eq!(
            normalized.capabilities.interactions,
            InteractionCapabilities::none()
        );
        assert_eq!(normalized.control_owner, "terminal");
        assert_eq!(
            normalized.turn,
            TurnState::Unknown {
                reason_code: "agy_turn_unreported".into()
            }
        );
    }

    #[test]
    fn later_minor_is_ahead_and_major_or_below_floor_is_unsupported() {
        let ahead = AgyAttachedAdapter
            .decode_registration(&registration(&one_minor_past(PINNED_AGY_VERSION)), Some(7))
            .unwrap();
        assert!(ahead.compatible);
        assert_eq!(ahead.version_state, "ahead");
        assert_eq!(ahead.tested_version, PINNED_AGY_VERSION);

        let major = AgyAttachedAdapter
            .decode_registration(&registration("2.0.0"), Some(7))
            .unwrap();
        assert!(!major.compatible);
        assert_eq!(major.version_state, "unsupported");
        assert_eq!(major.observation.reason_code, "adapter_version_unsupported");

        let older = AgyAttachedAdapter
            .decode_registration(&registration("1.4.0"), Some(7))
            .unwrap();
        assert!(!older.compatible);
        assert_eq!(older.version_state, "unsupported");
    }

    #[test]
    fn heartbeat_drift_tallies_and_adapter_has_no_command_surface() {
        let carrying = serde_json::to_vec(&json!({
            "v": 1,
            "type": "heartbeat",
            "unrecognized_event": "AgyFutureEventTest"
        }))
        .unwrap();
        assert_eq!(
            AgyAttachedAdapter.decode_event(&carrying).unwrap(),
            NormalizedAdapterEvent::Heartbeat
        );
        let ledger = crate::drift::snapshot();
        assert!(
            ledger.vendors["agy"]
                .signatures
                .iter()
                .any(|sig| sig.name == "AgyFutureEventTest")
        );

        assert!(
            AgyAttachedAdapter
                .command_frame(
                    AgentCommand {
                        v: 1,
                        command_id: "fixture-command".into(),
                        session_id: "fixture-session".into(),
                        snapshot_epoch: 1,
                        expected_generation: 1,
                        expected_revision: None,
                        kind: AgentCommandKind::Interrupt,
                    },
                    None
                )
                .is_err()
        );
        assert_eq!(
            AgyAttachedAdapter.event_applied_frame(None).unwrap(),
            Some(json!({"type": "event_applied", "v": 1}))
        );
    }

    #[test]
    fn turn_unrecognized_reason_tallies_and_child_activity_decodes() {
        let stop = serde_json::to_vec(&json!({
            "v": 1,
            "type": "turn",
            "turn": { "state": "completed" },
            "unrecognized_reason": "AGY_FUTURE_STOP_REASON"
        }))
        .unwrap();
        assert_eq!(
            AgyAttachedAdapter.decode_event(&stop).unwrap(),
            NormalizedAdapterEvent::Turn(TurnState::Completed { run_id: None })
        );
        let ledger = crate::drift::snapshot();
        assert!(ledger.vendors["agy"].signatures.iter().any(|sig| {
            sig.surface == "stop"
                && sig.kind == "unknown_reason"
                && sig.name == "AGY_FUTURE_STOP_REASON"
        }));

        let child = serde_json::to_vec(&json!({
            "v": 1,
            "type": "child_activity",
            "report": {
                "ids": ["agy.child.0123456789abcdef"],
                "state": "started",
                "observed_us": 42
            }
        }))
        .unwrap();
        assert!(matches!(
            AgyAttachedAdapter.decode_event(&child).unwrap(),
            NormalizedAdapterEvent::ChildActivity(report)
                if report.ids == vec!["agy.child.0123456789abcdef"]
                    && report.state == crate::child_activity::ChildState::Started
                    && report.observed_us == 42
        ));
    }
}
