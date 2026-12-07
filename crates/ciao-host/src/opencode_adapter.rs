//! OpenCode attached-TUI bridge adapter, grounded at `PINNED_OPENCODE_VERSION`.
//!
//! OpenCode 2.x runs its agent loop in a shared background service (`opencode serve --service`)
//! and loads terminal (TUI) plugins inside each `opencode` TUI process. Ciao's owned plugin
//! (`integrations/opencode/ciao-agent-session/tui.js`) runs there, follows the root session the
//! TUI is showing, and holds one persistent bridge connection for it. The service has no
//! transcript file the daemon could read, so history arrives as a bounded snapshot the plugin
//! builds from OpenCode's own session store, followed by live upserts.
//!
//! Read-only by construction: no command frame encodes, and registration advertises no command or
//! interaction capability. The one thing the plugin writes into OpenCode is the Spec 025
//! whereabouts note, which the daemon answers and the plugin hands the model as a synthetic
//! message.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    agent_adapter::{
        AdapterConnectionKind, AttachedAgentAdapter, HarnessFuture, NormalizedAdapterEvent,
        RestartRecovery, WhereaboutsDelivery, WireTimelineEntry, decode_entry_frame,
        decode_unit_frame, frame_type, validate_frame_header,
    },
    agent_protocol::{
        AgentCapabilities, AgentCommand, AgentProtocolError, CommandCapabilities,
        InteractionCapabilities, Observation, TimelineBody, TurnState, classify_vendor_version,
        turn_from_bridge_frame, valid_opaque_id, valid_token,
    },
    agent_session::{NormalizedRegistration, RegisteredAgentSession},
};

/// The floor for the user's own OpenCode: the oldest build whose terminal-plugin API and session
/// message shapes this adapter is grounded against (`opencode v2.4.2`, homebrew `opencode-v2`).
/// OpenCode is ≥1.0, so Spec 017 admits later 2.x patches as `grounded`, later 2.x minors as
/// `ahead`, and refuses below-floor builds and other majors (1.x has a different plugin API).
pub(crate) const PINNED_OPENCODE_VERSION: &str = "2.4.2";
pub(crate) const OPENCODE_BRIDGE_PROTOCOL_VERSION: u8 = 1;

const MAX_WORKSPACE_PATH_BYTES: usize = 4096;

pub(crate) struct OpencodeAttachedAdapter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpencodeProcessRole {
    Tui,
    Other,
    Unknown,
}

pub(crate) fn executable_is_opencode(argument_zero: &str) -> bool {
    std::path::Path::new(argument_zero)
        .file_name()
        .is_some_and(|name| name == "opencode")
}

/// The image path a Bun-compiled OpenCode reports for itself when a platform exposes Bun's own
/// argv instead of the kernel's (`process.argv` inside the TUI reads `bun /$bunfs/root/opencode`).
const BUN_EMBEDDED_OPENCODE: &str = "/$bunfs/root/opencode";

/// Grounded against `opencode v2.4.2 --help`. Consumes kernel argv so a prompt or flag value never
/// selects a subcommand, and fails closed (`Unknown`) on unfamiliar options while recording their
/// name (never their value) in the drift ledger.
pub(crate) fn process_role(arguments: &[String]) -> OpencodeProcessRole {
    use OpencodeProcessRole::*;
    let rest = match arguments {
        [binary, rest @ ..] if executable_is_opencode(binary) => rest,
        [bun, image, rest @ ..]
            if std::path::Path::new(bun)
                .file_name()
                .is_some_and(|name| name == "bun")
                && image == BUN_EMBEDDED_OPENCODE =>
        {
            rest
        }
        _ => return Unknown,
    };
    let mut arguments = rest.iter();
    let mut directory_seen = false;
    while let Some(argument) = arguments.next() {
        let (option, inline_value) = argument
            .split_once('=')
            .map_or((argument.as_str(), false), |(name, _)| (name, true));
        if argument == "--" {
            // Everything after is the optional directory.
            return if arguments.len() <= 1 && !directory_seen {
                Tui
            } else {
                Unknown
            };
        }
        if matches!(
            option,
            "-h" | "--help" | "-v" | "--version" | "--wizard" | "--completions"
        ) {
            return Other;
        }
        // Interactive options that take one value.
        if matches!(
            option,
            "--server" | "-s" | "--session" | "--prompt" | "--log-level"
        ) {
            if !inline_value && arguments.next().is_none() {
                return Unknown;
            }
            continue;
        }
        // Interactive boolean flags.
        if matches!(
            option,
            "--standalone" | "--auto" | "-c" | "--continue" | "--print-logs"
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
            crate::drift::note(
                "opencode",
                "process_arguments",
                "unknown_option",
                name,
                None,
            );
            return Unknown;
        }
        if directory_seen {
            return Unknown;
        }
        match argument.as_str() {
            "acp" | "api" | "auth" | "debug" | "help" | "machine" | "mcp" | "mini" | "models"
            | "pair" | "plugin" | "reload" | "run" | "serve" | "service" | "session" | "stats"
            | "uninstall" | "update" | "upgrade" => return Other,
            _ => directory_seen = true,
        }
    }
    Tui
}

pub(crate) async fn process_is_interactive(pid: u32) -> bool {
    crate::process::arguments(pid)
        .await
        .as_ref()
        .is_some_and(|args| process_role(args) == OpencodeProcessRole::Tui)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpencodeBridgeRegister {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub adapter: String,
    pub adapter_version: String,
    pub mode: String,
    /// OpenCode's root session ID for the conversation the TUI is showing.
    pub session_id: String,
    pub process_nonce: String,
    pub process_id: u32,
    pub workspace_display: String,
    /// The session's absolute directory. Host-only, like the hook dialects': never copied into a
    /// descriptor, so it does not reach iOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<String>,
    /// The largest frame the plugin sends once granted. Every daemon that knows this dialect
    /// grants, so the field is required rather than negotiated.
    pub frame_bytes: u64,
    /// Spec 025: the plugin asks before each run. Required for the same reason.
    pub whereabouts: bool,
}

impl OpencodeBridgeRegister {
    pub(crate) fn normalize(
        self,
        peer_process_id: Option<u32>,
    ) -> Result<NormalizedRegistration, AgentProtocolError> {
        if self.v != OPENCODE_BRIDGE_PROTOCOL_VERSION
            || self.message_type != "register"
            || self.adapter != "opencode"
            || self.mode != "tui"
            || self.process_id == 0
            || peer_process_id != Some(self.process_id)
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        valid_opaque_id(&self.session_id)?;
        valid_opaque_id(&self.process_nonce)?;
        valid_token(&self.adapter_version)?;
        if self.workspace_display.is_empty() || self.workspace_display.len() > 256 {
            return Err(AgentProtocolError::InvalidValue);
        }
        if self.workspace_path.as_ref().is_some_and(|path| {
            path.is_empty() || path.len() > MAX_WORKSPACE_PATH_BYTES || path.contains('\0')
        }) {
            return Err(AgentProtocolError::InvalidValue);
        }
        // Spec 017 §3: the same classifier the install gate and status path run (vendor version
        // policy trap #1).
        let state = classify_vendor_version(&self.adapter_version, PINNED_OPENCODE_VERSION);
        let compatible = state.admitted();
        Ok(NormalizedRegistration {
            route_source: crate::agent_protocol::RouteSource::DirectProcess,
            history_boundary: None,
            upstream_identity: self.session_id,
            process_nonce: self.process_nonce,
            process_id: self.process_id,
            adapter_family: OPENCODE_FAMILY.into(),
            adapter_version: self.adapter_version,
            topology: "attached".into(),
            compatible,
            version_state: state.token().into(),
            tested_version: PINNED_OPENCODE_VERSION.into(),
            workspace_display: self.workspace_display,
            workspace_path: self
                .workspace_path
                .filter(|path| std::path::Path::new(path).is_absolute()),
            observation: Observation {
                coverage: "partial".into(),
                reason_code: if compatible {
                    "opencode_plugin_partial"
                } else {
                    "adapter_version_unsupported"
                }
                .into(),
                last_authoritative_at: None,
            },
            // Spec 005 §1: a registration never states a turn; the plugin reports the session's
            // execution state as its own frame once it is registered.
            turn: TurnState::Unknown {
                reason_code: if compatible {
                    "opencode_turn_unreported"
                } else {
                    "adapter_version_unsupported"
                }
                .into(),
            },
            capabilities: AgentCapabilities {
                history: "full".into(),
                commands: CommandCapabilities::none(),
                interactions: InteractionCapabilities::none(),
                pending_rehydration: "none".into(),
                terminal_continuity: "unavailable".into(),
            },
            control_owner: "terminal".into(),
        })
    }
}

/// The canonical `adapter_family` every OpenCode descriptor carries — already the product's name,
/// so an app that predates this dialect still shows something a person recognizes.
pub(crate) const OPENCODE_FAMILY: &str = "OpenCode";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpencodeBridgeInbound {
    Register(Box<OpencodeBridgeRegister>),
    SnapshotStart,
    SnapshotEntry(WireTimelineEntry),
    SnapshotEnd {
        history_complete: bool,
    },
    UpsertEntry(WireTimelineEntry),
    Turn(TurnState),
    /// Spec 025: OpenCode compacted the session, so an earlier note may be gone.
    ContextReset,
    /// Spec 025: the root session just started a run and the plugin asks what to tell it.
    WhereaboutsQuery {
        query_id: String,
    },
    Shutdown,
    Unknown,
}

pub(crate) fn decode_opencode_bridge_frame(
    body: &[u8],
) -> Result<OpencodeBridgeInbound, AgentProtocolError> {
    let (message_type, value) = frame_type(body)?;
    Ok(match message_type.as_str() {
        "register" => OpencodeBridgeInbound::Register(Box::new(
            serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?,
        )),
        "snapshot_start" => {
            decode_unit_frame(&value, OPENCODE_BRIDGE_PROTOCOL_VERSION, "snapshot_start")?;
            OpencodeBridgeInbound::SnapshotStart
        }
        "snapshot_entry" => OpencodeBridgeInbound::SnapshotEntry(tally_entry(decode_entry_frame(
            value,
            OPENCODE_BRIDGE_PROTOCOL_VERSION,
            "snapshot_entry",
        )?)),
        "snapshot_end" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Frame {
                v: u8,
                #[serde(rename = "type")]
                message_type: String,
                history_complete: bool,
            }
            let frame: Frame =
                serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
            validate_frame_header(
                frame.v,
                OPENCODE_BRIDGE_PROTOCOL_VERSION,
                &frame.message_type,
                "snapshot_end",
            )?;
            OpencodeBridgeInbound::SnapshotEnd {
                history_complete: frame.history_complete,
            }
        }
        "upsert_entry" => OpencodeBridgeInbound::UpsertEntry(tally_entry(decode_entry_frame(
            value,
            OPENCODE_BRIDGE_PROTOCOL_VERSION,
            "upsert_entry",
        )?)),
        // The one turn vocabulary every integration shares (`turn_from_bridge_frame`).
        "turn" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Frame {
                v: u8,
                #[serde(rename = "type")]
                message_type: String,
                state: String,
                #[serde(default)]
                run_id: Option<String>,
                #[serde(default)]
                activity: Option<String>,
                #[serde(default)]
                category: Option<String>,
                #[serde(default)]
                reason_code: Option<String>,
            }
            let frame: Frame =
                serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
            validate_frame_header(
                frame.v,
                OPENCODE_BRIDGE_PROTOCOL_VERSION,
                &frame.message_type,
                "turn",
            )?;
            OpencodeBridgeInbound::Turn(turn_from_bridge_frame(
                &frame.state,
                frame.run_id,
                frame.activity,
                frame.category,
                frame.reason_code,
            )?)
        }
        "context_reset" => {
            decode_unit_frame(&value, OPENCODE_BRIDGE_PROTOCOL_VERSION, "context_reset")?;
            OpencodeBridgeInbound::ContextReset
        }
        "whereabouts_query" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Frame {
                v: u8,
                #[serde(rename = "type")]
                message_type: String,
                query_id: String,
            }
            let frame: Frame =
                serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
            validate_frame_header(
                frame.v,
                OPENCODE_BRIDGE_PROTOCOL_VERSION,
                &frame.message_type,
                "whereabouts_query",
            )?;
            valid_opaque_id(&frame.query_id)?;
            OpencodeBridgeInbound::WhereaboutsQuery {
                query_id: frame.query_id,
            }
        }
        "shutdown" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Frame {
                v: u8,
                #[serde(rename = "type")]
                message_type: String,
                reason: String,
            }
            let frame: Frame =
                serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
            validate_frame_header(
                frame.v,
                OPENCODE_BRIDGE_PROTOCOL_VERSION,
                &frame.message_type,
                "shutdown",
            )?;
            valid_token(&frame.reason)?;
            OpencodeBridgeInbound::Shutdown
        }
        _ => OpencodeBridgeInbound::Unknown,
    })
}

/// Spec 017 §4.2: the plugin turns what it does not recognize into a categorical unsupported
/// entry, and the reason code is the only thing it carries — names, never values. Each known
/// reason is tallied here, at the adapter boundary, so visible novelty is also counted.
fn tally_entry(entry: WireTimelineEntry) -> WireTimelineEntry {
    if let TimelineBody::Unsupported { reason_code } = &entry.body {
        let (surface, kind, name) = match reason_code.as_str() {
            "opencode_message_unknown" => ("session_message", "unknown_enum", "type"),
            "opencode_content_unknown" => ("assistant_content", "unknown_enum", "type"),
            "opencode_tool_state_unknown" => ("tool_state", "unknown_enum", "status"),
            "opencode_idle_outcome_unknown" => ("idle_message", "unknown_enum", "outcome"),
            "opencode_compaction_status_unknown" => {
                ("compaction_message", "unknown_enum", "status")
            }
            _ => return entry,
        };
        crate::drift::note("opencode", surface, kind, name, None);
    }
    entry
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum OpencodeBridgeOutbound {
    Registered {
        v: u8,
        session_id: String,
        process_generation: u64,
        snapshot_epoch: u64,
    },
    Shutdown {
        v: u8,
        reason_code: String,
    },
    /// The answer to one `whereabouts_query` (Spec 025). No `note` means nothing to say.
    Whereabouts {
        v: u8,
        query_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
}

impl AttachedAgentAdapter for OpencodeAttachedAdapter {
    #[cfg(test)]
    fn configuration_source(&self) -> crate::agent_adapter::ConfigurationSource {
        crate::agent_adapter::ConfigurationSource::ExistingProcess
    }

    fn id(&self) -> &'static str {
        "opencode"
    }

    fn connection_kind(&self) -> AdapterConnectionKind {
        AdapterConnectionKind::PersistentBridge
    }

    /// The plugin holds a persistent bridge and reconnects on its own, backing off to 5 s, so a
    /// daemon restart costs it seconds, not a session.
    fn restart_recovery(&self) -> RestartRecovery {
        RestartRecovery::Reconnects
    }

    /// The bridge only ever speaks for a TUI: `opencode run`, `serve` and the other subcommands
    /// never load terminal plugins, and anything unfamiliar fails closed.
    fn requires_tui_process(&self) -> bool {
        true
    }

    fn is_interactive_process(&self, pid: u32) -> HarnessFuture<'_, bool> {
        Box::pin(process_is_interactive(pid))
    }

    fn decode_registration(
        &self,
        body: &[u8],
        peer_process_id: Option<u32>,
    ) -> Result<NormalizedRegistration, AgentProtocolError> {
        let OpencodeBridgeInbound::Register(register) = decode_opencode_bridge_frame(body)? else {
            return Err(AgentProtocolError::UnexpectedMessage);
        };
        register.normalize(peer_process_id)
    }

    fn decode_event(&self, body: &[u8]) -> Result<NormalizedAdapterEvent, AgentProtocolError> {
        Ok(match decode_opencode_bridge_frame(body)? {
            OpencodeBridgeInbound::Register(_) => NormalizedAdapterEvent::Registration,
            OpencodeBridgeInbound::SnapshotStart => NormalizedAdapterEvent::SnapshotStart,
            OpencodeBridgeInbound::SnapshotEntry(entry) => {
                NormalizedAdapterEvent::SnapshotEntry(entry.normalize()?)
            }
            OpencodeBridgeInbound::SnapshotEnd { history_complete } => {
                NormalizedAdapterEvent::SnapshotEnd {
                    history_complete: Some(history_complete),
                }
            }
            OpencodeBridgeInbound::UpsertEntry(entry) => {
                NormalizedAdapterEvent::UpsertEntry(entry.normalize()?)
            }
            OpencodeBridgeInbound::Turn(turn) => NormalizedAdapterEvent::Turn(turn),
            OpencodeBridgeInbound::ContextReset => NormalizedAdapterEvent::ContextReset,
            OpencodeBridgeInbound::WhereaboutsQuery { query_id } => {
                NormalizedAdapterEvent::WhereaboutsQuery { query_id }
            }
            // Leaving one conversation (the TUI switched sessions or exited) ends this bridge's
            // claim on it, the same as Pi's `session_replaced`: the row returns, under the same
            // Ciao session ID, the next time a TUI shows that conversation.
            OpencodeBridgeInbound::Shutdown => NormalizedAdapterEvent::Shutdown {
                process_exited: true,
            },
            OpencodeBridgeInbound::Unknown => NormalizedAdapterEvent::Unknown,
        })
    }

    fn registered_frame(
        &self,
        session: &RegisteredAgentSession,
    ) -> Result<Value, AgentProtocolError> {
        serde_json::to_value(OpencodeBridgeOutbound::Registered {
            v: OPENCODE_BRIDGE_PROTOCOL_VERSION,
            session_id: session.session_id.clone(),
            process_generation: session.process_generation,
            snapshot_epoch: session.snapshot_epoch,
        })
        .map_err(|_| AgentProtocolError::MalformedJson)
    }

    /// Read-only: no canonical command has an OpenCode encoding.
    fn command_frame(
        &self,
        _command: AgentCommand,
        _whereabouts: Option<String>,
    ) -> Result<Value, AgentProtocolError> {
        Err(AgentProtocolError::InvalidValue)
    }

    /// Runs start in OpenCode's own service, typed in its TUI, so only the plugin sees the moment
    /// one begins; it asks then.
    fn whereabouts_delivery(&self) -> WhereaboutsDelivery {
        WhereaboutsDelivery::BridgeQuery
    }

    fn whereabouts_asked(&self, register: &[u8]) -> bool {
        matches!(
            decode_opencode_bridge_frame(register),
            Ok(OpencodeBridgeInbound::Register(register)) if register.whereabouts
        )
    }

    fn whereabouts_frame(
        &self,
        query_id: &str,
        note: Option<String>,
    ) -> Result<Value, AgentProtocolError> {
        valid_opaque_id(query_id)?;
        serde_json::to_value(OpencodeBridgeOutbound::Whereabouts {
            v: OPENCODE_BRIDGE_PROTOCOL_VERSION,
            query_id: query_id.into(),
            note,
        })
        .map_err(|_| AgentProtocolError::MalformedJson)
    }

    fn shutdown_frame(&self, reason_code: &str) -> Result<Value, AgentProtocolError> {
        valid_token(reason_code)?;
        serde_json::to_value(OpencodeBridgeOutbound::Shutdown {
            v: OPENCODE_BRIDGE_PROTOCOL_VERSION,
            reason_code: reason_code.into(),
        })
        .map_err(|_| AgentProtocolError::MalformedJson)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent_protocol::{MAX_BRIDGE_FRAME_BYTES, one_minor_past};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn register(version: &str) -> Value {
        json!({
            "v": 1,
            "type": "register",
            "adapter": "opencode",
            "adapter_version": version,
            "mode": "tui",
            "session_id": "ses_dd07173a9ffeSW95x4I2nZCmbA",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": 4242,
            "workspace_display": "work",
            "workspace_path": "/private/tmp/work",
            "frame_bytes": MAX_BRIDGE_FRAME_BYTES,
            "whereabouts": true
        })
    }

    fn encode(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn the_tui_is_told_apart_from_every_subcommand_and_unfamiliar_option() {
        use OpencodeProcessRole::*;
        // Kernel argv as macOS reports a live TUI, and Bun's own spelling of the same image.
        assert_eq!(process_role(&args(&["opencode"])), Tui);
        assert_eq!(
            process_role(&args(&["opencode", "--standalone", "--continue"])),
            Tui
        );
        assert_eq!(
            process_role(&args(&["bun", "/$bunfs/root/opencode", "--standalone"])),
            Tui
        );
        assert_eq!(
            process_role(&args(&["/opt/homebrew/bin/opencode", "-s", "ses_1", "."])),
            Tui
        );
        assert_eq!(
            process_role(&args(&[
                "opencode",
                "--server=http://127.0.0.1:4096",
                "--prompt",
                "run the tests",
                "~/project"
            ])),
            Tui
        );
        // A prompt value naming a subcommand never selects it.
        assert_eq!(process_role(&args(&["opencode", "--prompt", "serve"])), Tui);
        for subcommand in ["serve", "run", "acp", "mini", "api", "service", "session"] {
            assert_eq!(
                process_role(&args(&["opencode", subcommand])),
                Other,
                "{subcommand}"
            );
        }
        assert_eq!(
            process_role(&args(&[
                "/opt/homebrew/Cellar/opencode-v2/2.4.2/bin/opencode",
                "serve",
                "--service"
            ])),
            Other
        );
        assert_eq!(process_role(&args(&["opencode", "--version"])), Other);
        assert_eq!(process_role(&args(&["opencode", "--prompt"])), Unknown);
        assert_eq!(process_role(&args(&["opencode", "a", "b"])), Unknown);
        assert_eq!(process_role(&args(&["opencode", "--future-flag"])), Unknown);
        assert_eq!(process_role(&args(&["node", "opencode"])), Unknown);
        assert_eq!(process_role(&args(&["bun", "opencode"])), Unknown);
        assert_eq!(process_role(&[]), Unknown);
    }

    #[test]
    fn registration_classifies_the_version_with_the_install_gate_rule() {
        let pinned =
            decode_opencode_bridge_frame(&encode(&register(PINNED_OPENCODE_VERSION))).unwrap();
        let OpencodeBridgeInbound::Register(pinned) = pinned else {
            panic!("register frame");
        };
        let normalized = pinned.normalize(Some(4242)).unwrap();
        assert!(normalized.compatible);
        assert_eq!(normalized.version_state, "grounded");
        assert_eq!(normalized.adapter_family, "OpenCode");
        assert_eq!(
            normalized.workspace_path.as_deref(),
            Some("/private/tmp/work")
        );
        assert!(!normalized.turn.is_authoritative_working());

        let adapter = OpencodeAttachedAdapter;
        let ahead = adapter
            .decode_registration(
                &encode(&register(&one_minor_past(PINNED_OPENCODE_VERSION))),
                Some(4242),
            )
            .unwrap();
        assert!(ahead.compatible);
        assert_eq!(ahead.version_state, "ahead");

        for refused in ["1.19.6", "2.3.9", "3.0.0"] {
            let registration = adapter
                .decode_registration(&encode(&register(refused)), Some(4242))
                .unwrap();
            assert!(!registration.compatible, "{refused}");
            assert_eq!(registration.version_state, "unsupported", "{refused}");
            assert_eq!(
                registration.observation.reason_code, "adapter_version_unsupported",
                "{refused}"
            );
        }
    }

    #[test]
    fn registration_is_bound_to_its_peer_and_refuses_a_foreign_or_relative_shape() {
        let adapter = OpencodeAttachedAdapter;
        let body = encode(&register(PINNED_OPENCODE_VERSION));
        assert!(adapter.decode_registration(&body, Some(4243)).is_err());
        assert!(adapter.decode_registration(&body, None).is_err());

        let mut relative = register(PINNED_OPENCODE_VERSION);
        relative["workspace_path"] = json!("relative/work");
        let registration = adapter
            .decode_registration(&encode(&relative), Some(4242))
            .unwrap();
        assert_eq!(registration.workspace_path, None);

        let mut no_path = register(PINNED_OPENCODE_VERSION);
        no_path.as_object_mut().unwrap().remove("workspace_path");
        assert_eq!(
            adapter
                .decode_registration(&encode(&no_path), Some(4242))
                .unwrap()
                .workspace_path,
            None
        );

        for (field, value) in [
            ("adapter", json!("pi")),
            ("mode", json!("tui_hook")),
            ("session_id", json!("has spaces")),
            ("workspace_path", json!("/nul\u{0}byte")),
        ] {
            let mut foreign = register(PINNED_OPENCODE_VERSION);
            foreign[field] = value;
            assert!(
                adapter
                    .decode_registration(&encode(&foreign), Some(4242))
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = register(PINNED_OPENCODE_VERSION);
        missing.as_object_mut().unwrap().remove("whereabouts");
        assert!(
            adapter
                .decode_registration(&encode(&missing), Some(4242))
                .is_err()
        );
    }

    #[test]
    fn the_full_bridge_bound_is_granted_and_whereabouts_are_confirmed() {
        // The plugin reads `registered` strictly: besides its own keys it accepts exactly
        // `frame_bytes` and `whereabouts`. The whole reply is held to the shared fixture in
        // `agent_bridge`'s `the_opencode_registered_reply_is_the_one_the_plugin_accepts`.
        let adapter = OpencodeAttachedAdapter;
        let body = encode(&register(PINNED_OPENCODE_VERSION));
        assert_eq!(adapter.frame_grant(&body), Some(MAX_BRIDGE_FRAME_BYTES));
        assert!(adapter.whereabouts_asked(&body));
    }

    #[test]
    fn unknown_message_cards_are_tallied_by_name_only() {
        let adapter = OpencodeAttachedAdapter;
        let frame = json!({
            "v": 1,
            "type": "upsert_entry",
            "entry": {
                "source_id": "opencode.unsupported.0123456789abcdef0123456789abcdef01234567",
                "source_revision": 1,
                "timestamp": 1_796_094_200,
                "state": "complete",
                "kind": "unsupported",
                "body": { "type": "unsupported", "reason_code": "opencode_message_unknown" },
                "truncation": { "truncated": false }
            }
        });
        assert!(matches!(
            adapter.decode_event(&encode(&frame)),
            Ok(NormalizedAdapterEvent::UpsertEntry(_))
        ));
        let ledger = crate::drift::snapshot();
        assert!(
            ledger.vendors["opencode"]
                .signatures
                .iter()
                .any(|signature| signature.surface == "session_message"
                    && signature.name == "type")
        );
    }

    fn bridge_fixture() -> Value {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase9/opencode-bridge-v1.json"
        )))
        .unwrap()
    }

    /// The frames the plugin sends for two real 2.4.2 sessions, one on a native model and one on
    /// a Claude Code provider plugin (`claude-code`), decode here as recognized entries. The Bun test rebuilds
    /// the same frames from the same messages, so a plugin change this decoder would refuse fails
    /// one side or the other.
    #[test]
    fn frames_from_real_sessions_in_the_shared_fixture_decode_as_recognized_entries() {
        use OpencodeBridgeInbound::*;
        let fixture = bridge_fixture();
        assert_eq!(fixture["opencode_version"], PINNED_OPENCODE_VERSION);

        let Register(register) =
            decode_opencode_bridge_frame(&encode(&fixture["register"])).unwrap()
        else {
            panic!("register frame");
        };
        assert!(register.normalize(Some(4242)).unwrap().compatible);

        for name in ["native", "claude_code"] {
            let mut kinds = Vec::new();
            for frame in fixture["snapshot_frames"][name].as_array().unwrap() {
                let SnapshotEntry(entry) = decode_opencode_bridge_frame(&encode(frame)).unwrap()
                else {
                    panic!("{name}: {frame}");
                };
                assert!(
                    matches!(
                        entry.body,
                        TimelineBody::Text { .. } | TimelineBody::Tool { .. }
                    ),
                    "{name}: {frame}"
                );
                kinds.push(entry.kind.clone());
                entry.normalize().unwrap();
            }
            // One turn natively; the provider session's `model-switched` record maps to nothing,
            // then two turns.
            let turn = ["user_message", "tool", "assistant_message"];
            let expected = match name {
                "native" => turn.to_vec(),
                _ => [turn, turn].concat(),
            };
            assert_eq!(kinds, expected, "{name}");
        }

        for frame in fixture["turn_frames"].as_array().unwrap() {
            assert!(
                matches!(
                    decode_opencode_bridge_frame(&encode(frame)).unwrap(),
                    Turn(_)
                ),
                "{frame}"
            );
        }
        let others: Vec<_> = fixture["other_frames"]
            .as_array()
            .unwrap()
            .iter()
            .map(|frame| decode_opencode_bridge_frame(&encode(frame)).unwrap())
            .collect();
        assert_eq!(
            others,
            [
                SnapshotStart,
                SnapshotEnd {
                    history_complete: true
                },
                WhereaboutsQuery {
                    query_id: "whereabouts-1".into()
                },
                ContextReset,
                Shutdown,
                Shutdown,
            ]
        );
    }
}
