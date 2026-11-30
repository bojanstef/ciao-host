//! Internal boundary between attached vendor integrations and Ciao's normalized Agent Sessions.
//!
//! Adapter-specific wire values stop at implementations of [`AttachedAgentAdapter`]. The daemon
//! and session supervisor consume only the normalized registration/events below and emit only
//! canonical Ciao commands. This boundary deliberately says nothing about how a future adapter
//! observes its vendor; a long-lived extension bridge is only one possible integration topology.

use std::{future::Future, pin::Pin};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    agent_protocol::{
        AgentCapabilities, AgentCommand, AgentProtocolError, CommandCapabilities,
        InteractionCapabilities, MAX_BRIDGE_FRAME_BYTES, MAX_WORKSPACE_DISPLAY_BYTES, Observation,
        PendingInteraction, TimelineBody, Truncation, TurnState, classify_vendor_version,
        valid_opaque_id, valid_token,
    },
    agent_route::AgentSighting,
    agent_session::{
        AgentSessionSupervisor, NormalizedRegistration, NormalizedTextDelta,
        NormalizedTimelineEntry, RegisteredAgentSession,
    },
    host_protocol::{IntegrationAgent, IntegrationState},
    storage::CiaoPaths,
};

/// Object-safe boxed future used by harness and adapter traits (`AgentHarness`, `AttachedAgentAdapter`).
pub(crate) type HarnessFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Fixed capacity for a live adapter's canonical command channel.
pub(crate) const ADAPTER_COMMAND_CHANNEL_CAPACITY: usize = 128;

/// One user-facing coding harness integrated with Ciao (Claude, Codex, Pi, Antigravity).
///
/// Centralizes detection, opt-in installation, removal, CLI status, Spec 029 wire status probing,
/// Spec 017 drift-ledger attribution, and daemon-startup refresh behind a single trait so CLI,
/// setup, status probes, and daemon startup never hardcode per-vendor match arms.
pub(crate) trait AgentHarness: Send + Sync {
    /// Stable CLI token (`ciao agent install <this>`, `ciao setup` selection).
    fn cli_name(&self) -> &'static str;

    /// Canonical `adapter_family` token on session descriptors (`"Claude"`, `"Codex"`, `"Pi"`, `"Agy"`).
    fn family(&self) -> &'static str;

    /// Wire agent identifier for `workspace.snapshot.v3` (Spec 029).
    fn integration_agent(&self) -> IntegrationAgent;

    /// Drift-ledger vendor tokens this harness reports for in `ciao agent status`.
    fn drift_vendors(&self) -> &'static [&'static str];

    /// Whether the vendor CLI or runtime is present on this host.
    fn detect(&self, paths: &CiaoPaths) -> bool;

    /// Merge-safe opt-in installation (`ciao agent install <name>` / `ciao setup`).
    fn install<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>>;

    /// Merge-safe removal (`ciao agent uninstall <name>`).
    fn uninstall<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>>;

    /// Human-readable CLI status (`ciao agent status <name>`).
    fn cli_status<'a>(&'a self, paths: &'a CiaoPaths) -> HarnessFuture<'a, Result<String>>;

    /// Machine-readable Spec 029 wire state, or `Ok(None)` if the vendor vanished between
    /// detection and status inspection.
    fn integration_state<'a>(
        &'a self,
        paths: &'a CiaoPaths,
    ) -> HarnessFuture<'a, Result<Option<IntegrationState>>>;

    /// Refreshes an already-installed integration on daemon startup without opting in hosts that
    /// never installed it. Returns `Ok(true)` if files changed on disk.
    fn refresh_installed(&self, _paths: &CiaoPaths) -> Result<bool> {
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdapterConnectionKind {
    PersistentBridge,
    TransientEvent,
}

/// Configuration belongs to the destination's user and workspace. Observers preserve an
/// already-running agent; Ciao-owned processes load the vendor's destination defaults. No
/// remote caller supplies settings, environment, plugins, or a replacement configuration home.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ConfigurationSource {
    ExistingProcess,
    Destination,
}

impl ConfigurationSource {
    pub(crate) const ENVIRONMENT_KEY: &str = "CIAO_AGENT_CONFIGURATION";

    /// Local launch protocol, also consumed by worker runtimes. The workspace has already
    /// been resolved by the destination; retaining the environment lets the vendor resolve
    /// its own config home and credentials. This is not a shell-environment synchronizer.
    pub(crate) fn configure_launch(
        self,
        command: &mut tokio::process::Command,
        workspace: Option<&std::path::Path>,
    ) -> Result<(), AgentProtocolError> {
        if self != Self::Destination
            || workspace.is_some_and(|p| !p.is_absolute() || p.as_os_str().len() > 4096)
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        command.env(Self::ENVIRONMENT_KEY, "destination");
        if let Some(workspace) = workspace {
            command.current_dir(workspace);
        }
        Ok(())
    }
}

/// How a session on an adapter comes back after the daemon restarts. The product rule is that
/// every live session returns by itself, without having to speak; this is each integration's
/// answer to it. Every adapter declares one and the parity ledger holds it there, so a new
/// dialect cannot ship without saying how it survives a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartRecovery {
    /// The integration keeps a persistent bridge and reconnects on its own (Pi's extension).
    Reconnects,
    /// The daemon finds the live process in the vendor's own record, re-registers it the way
    /// its hook would have, and accepts it only where the metadata already binds that exact
    /// process (`agent_bridge::readopt_attached`).
    Rediscovered(VendorRecord),
    /// The daemon owns the worker, stores it at startup and resumes it (managed sessions).
    Resumed,
}

/// Where a restarted daemon finds a vendor's live processes and the session ID each holds.
/// Vendor state, never Ciao's: nothing is persisted to make a restart recoverable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VendorRecord {
    /// `<claude config>/sessions/<pid>.json`, which Claude Code writes per running process.
    ClaudeSessionFiles,
    /// Standalone rollout descriptors and authenticated shared-TUI status endpoints.
    CodexOpenRollout,
    /// `<home>/.gemini/antigravity-cli/presence/<conversation-uuid>.lock`, held open by each
    /// running Antigravity CLI process.
    AgyPresenceLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NormalizedAdapterEvent {
    Registration,
    SnapshotStart,
    SnapshotEntry(NormalizedTimelineEntry),
    /// `history_complete` is the adapter's word on whether the snapshot holds the conversation
    /// from its first message, when it has one to give; `None` leaves the session's coverage as
    /// its registration set it.
    SnapshotEnd {
        history_complete: Option<bool>,
    },
    UpsertEntry(NormalizedTimelineEntry),
    AppendText(NormalizedTextDelta),
    Heartbeat,
    /// The agent's context was rebuilt — compacted, resumed, cleared — so anything Ciao told it
    /// may be gone (Spec 025). Liveness like a heartbeat. The hook dialects carry it on their
    /// heartbeat, so an older daemon refuses just this event rather than rendering a new frame
    /// type as unsupported content; Pi sends its own frame, but only once the daemon confirmed
    /// it speaks whereabouts.
    ContextReset,
    /// A `BridgeQuery` peer is about to start its agent and asks what to tell it about where its
    /// person is (Spec 025). Answered with `whereabouts_frame` under the same `query_id`.
    WhereaboutsQuery {
        query_id: String,
    },
    SessionEnded,
    CommandCapabilities(CommandCapabilities),
    /// The permission mode the adapter is now running under. Session-level, and reported by
    /// the adapter rather than assumed from what Ciao last asked for: a mode can also be
    /// changed at the vendor's own end, and the session's own word is the only truthful source.
    PermissionMode(String),
    /// The model now answering, as the adapter observed it rather than as Ciao requested it.
    /// Same rule as the mode above, and the same reason: the vendor can change this out from
    /// under a request, and only the session's own report is worth showing.
    Model(String),
    /// The reasoning effort in force, reported only when actually known.
    Effort(String),
    /// The models this session can switch to, read from the running adapter. Sent whole,
    /// because a menu is only ever correct as a complete set.
    ModelCatalogue(Vec<crate::agent_protocol::AgentModelOption>),
    CommandReceipt {
        command_id: String,
        state: String,
        evidence: Option<String>,
        reason_code: Option<String>,
    },
    /// The managed worker's real vendor session ID, reported once its first
    /// turn creates one. Until then the session has no vendor session at all.
    VendorSession(String),
    /// An adapter that can see its own turn boundaries saying one changed. Session-level, and
    /// the only sanctioned source of "working": Ciao never infers it from timing or output.
    Turn(TurnState),
    ChildActivity(crate::child_activity::ChildReport),
    ParentStop {
        run_id: Option<String>,
        background: crate::child_activity::ChildReport,
    },
    /// A blocking interaction raised by a managed worker (Spec 006 §9.5).
    UpsertInteraction(Box<PendingInteraction>),
    /// The worker's authoritative single resolution of one interaction.
    ResolveInteraction {
        interaction_id: String,
        resolution: String,
    },
    Shutdown {
        process_exited: bool,
    },
    /// The session wants its human, and the vendor's own reason for saying so
    /// (`permission_prompt`, `idle_prompt`, …). Session-level, never timeline content.
    Notification(String),
    Unknown,
}

/// How an integration hands its agent the Spec 025 whereabouts note. Part of the adapter
/// contract with no default and no "none": an integration that cannot tell its agent where its
/// person is does not get to be one. The daemon owns *what* is said and *when*
/// (`AgentSessionSupervisor::whereabouts_context`); a dialect owns only the carriage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhereaboutsDelivery {
    /// A transient hook delivers the prompt; the daemon answers its `user_message` upsert with
    /// the note in `event_applied`, and the hook prints it as the vendor's prompt context. The
    /// dialect reports `ContextReset` when the vendor rebuilt the agent's context.
    HookAcknowledgement,
    /// A persistent bridge whose peer starts the agent itself asks before each run
    /// (`WhereaboutsQuery`), after the daemon confirmed in `registered` that it answers. The
    /// dialect reports `ContextReset` too.
    BridgeQuery,
    /// The daemon starts every run with a prompt command, so the note rides in the command
    /// (`command_frame`'s `whereabouts`). Nothing else can rebuild the context behind its back.
    PromptCommand,
}

/// A bounded adapter-specific codec selected by the local bridge registry.
///
/// Implementations validate and normalize vendor-owned bridge frames. Returning JSON for outbound
/// values keeps serialization behind the adapter boundary without exposing a generic invocation
/// surface: the input is still one fixed canonical Ciao command.
pub(crate) trait AttachedAgentAdapter: Send + Sync {
    /// Stable machine token used only for local bridge dispatch, never as a capability shortcut.
    fn id(&self) -> &'static str;

    /// Required for every integration, and checked by the cross-adapter parity ledger.
    fn configuration_source(&self) -> ConfigurationSource;

    fn connection_kind(&self) -> AdapterConnectionKind {
        AdapterConnectionKind::PersistentBridge
    }

    /// How this adapter's sessions come back after a daemon restart. No default: every dialect
    /// has to answer.
    fn restart_recovery(&self) -> RestartRecovery;

    /// For `Rediscovered`: the nonce this dialect's hook presents for `process_id`, before the
    /// bridge binds it to the process start. `None` for every other recovery.
    fn hook_process_nonce(&self, _process_id: u32) -> Option<String> {
        None
    }

    /// For `Rediscovered`: the registration this dialect's hook would have sent for a live
    /// process the daemon found itself — through the dialect's own `normalize`, so it states the
    /// same facts and the same unknown turn. `None` for every other recovery.
    fn readopted_registration(
        &self,
        _sighting: &AgentSighting,
        _hook_nonce: String,
        _adapter_version: String,
    ) -> Option<Result<NormalizedRegistration, AgentProtocolError>> {
        None
    }

    fn requires_tui_process(&self) -> bool {
        false
    }

    /// Process-level interactive TUI check used when `requires_tui_process()` is true.
    /// Defaults to `false` (fail closed) so a new TUI-gated adapter must declare its policy.
    fn is_interactive_process(&self, _pid: u32) -> HarnessFuture<'_, bool> {
        Box::pin(async { false })
    }

    /// Vendor-side live process sightings for `RestartRecovery::Rediscovered`.
    fn discover_live_sightings(&self) -> HarnessFuture<'_, Vec<AgentSighting>> {
        Box::pin(async { Vec::new() })
    }

    /// Optional background history backfill started once a transient observer registers.
    fn on_observer_registered(
        &self,
        _sessions: &AgentSessionSupervisor,
        _session_id: &str,
        _upstream_id: &str,
        _process_generation: u64,
        _compatible: bool,
    ) {
    }

    /// Optional background turn reconciliation triggered when an observer reports a turn change.
    fn on_turn_event(
        &self,
        _sessions: &AgentSessionSupervisor,
        _session_id: &str,
        _upstream_id: &str,
        _process_generation: u64,
        _turn: &TurnState,
    ) {
    }

    /// Optional background history backfill started after daemon-restart re-adoption.
    fn on_readopted(
        &self,
        _sessions: &AgentSessionSupervisor,
        _session_id: &str,
        _upstream_id: &str,
        _process_generation: u64,
    ) {
    }

    /// Temporary compatibility for a bridge registration written before explicit adapter dispatch
    /// was introduced. Only a codec that can validate the complete legacy shape may opt in.
    fn accepts_legacy_registration(&self) -> bool {
        false
    }

    fn decode_registration(
        &self,
        body: &[u8],
        peer_process_id: Option<u32>,
    ) -> Result<NormalizedRegistration, AgentProtocolError>;

    fn decode_event(&self, body: &[u8]) -> Result<NormalizedAdapterEvent, AgentProtocolError>;

    fn registered_frame(
        &self,
        session: &RegisteredAgentSession,
    ) -> Result<Value, AgentProtocolError>;

    /// The frame bound this dialect's peer is told in `registered` as `frame_bytes`, or `None`
    /// when it cannot be told. The bridge reads every dialect up to [`MAX_BRIDGE_FRAME_BYTES`];
    /// the only question is whether the peer tolerates hearing so. The hooks and the managed
    /// worker read `registered` leniently, so they always hear it. A Pi extension built before
    /// the grant refuses any key it does not know, so only a Pi that asked in its own
    /// `register` is answered.
    fn frame_grant(&self, _register: &[u8]) -> Option<usize> {
        Some(MAX_BRIDGE_FRAME_BYTES)
    }

    /// Pi's legacy flattened turns carried only running/completed. A peer must ask before
    /// `registered` can confirm it may report waiting, idle, cancellation and failure too.
    fn turn_states_asked(&self, _register: &[u8]) -> bool {
        false
    }

    /// `whereabouts` is the Spec 025 note for a `PromptCommand` dialect to send with a prompt.
    /// The bridge hands one only to such a dialect and only with a prompt; every other dialect
    /// is always given `None`.
    fn command_frame(
        &self,
        command: AgentCommand,
        whereabouts: Option<String>,
    ) -> Result<Value, AgentProtocolError>;

    /// How this dialect hands its agent the Spec 025 note. Required: see [`WhereaboutsDelivery`].
    fn whereabouts_delivery(&self) -> WhereaboutsDelivery;

    /// `BridgeQuery`: whether this peer's `register` asked to be answered. The daemon confirms
    /// with `whereabouts: true` in `registered`, which a peer that did not ask would refuse.
    fn whereabouts_asked(&self, _register: &[u8]) -> bool {
        false
    }

    /// `BridgeQuery`: the answer to one `WhereaboutsQuery`, with or without a note. Every other
    /// dialect is never asked.
    fn whereabouts_frame(
        &self,
        _query_id: &str,
        _note: Option<String>,
    ) -> Result<Value, AgentProtocolError> {
        Err(AgentProtocolError::InvalidValue)
    }

    /// `additional_context` is text for the hook to hand its agent with the event it just
    /// delivered (Spec 025). Only a `HookAcknowledgement` dialect has anyone to hand it to.
    fn event_applied_frame(
        &self,
        _additional_context: Option<String>,
    ) -> Result<Option<Value>, AgentProtocolError> {
        Ok(None)
    }

    fn shutdown_frame(&self, reason_code: &str) -> Result<Value, AgentProtocolError>;
}

/// One timeline entry as every dialect spells it on the wire. Four field-identical copies of
/// this struct used to live in the four adapter modules; what keeps a dialect's vocabulary
/// distinct is which frames it decodes, not how an entry payload is shaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireTimelineEntry {
    pub source_id: String,
    pub source_revision: u64,
    pub timestamp: u64,
    pub state: String,
    pub kind: String,
    pub body: TimelineBody,
    pub truncation: Truncation,
}

impl WireTimelineEntry {
    pub(crate) fn normalize(self) -> Result<NormalizedTimelineEntry, AgentProtocolError> {
        let entry = NormalizedTimelineEntry {
            source_id: self.source_id,
            source_revision: self.source_revision,
            timestamp: self.timestamp,
            state: self.state,
            kind: self.kind,
            body: self.body,
            truncation: self.truncation,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// One streamed text delta as the dialects that stream spell it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireTextDelta {
    pub source_id: String,
    pub source_revision: u64,
    pub timestamp: u64,
    pub kind: String,
    pub delta: String,
    pub final_chunk: bool,
    pub truncation: Truncation,
}

impl WireTextDelta {
    pub(crate) fn normalize(self) -> Result<NormalizedTextDelta, AgentProtocolError> {
        let delta = NormalizedTextDelta {
            source_id: self.source_id,
            source_revision: self.source_revision,
            timestamp: self.timestamp,
            kind: self.kind,
            delta: self.delta,
            final_chunk: self.final_chunk,
            truncation: self.truncation,
        };
        delta.validate()?;
        Ok(delta)
    }
}

pub(crate) fn validate_frame_header(
    version: u8,
    protocol_version: u8,
    actual: &str,
    expected: &str,
) -> Result<(), AgentProtocolError> {
    if version != protocol_version {
        return Err(AgentProtocolError::UnsupportedVersion);
    }
    if actual != expected {
        return Err(AgentProtocolError::UnexpectedMessage);
    }
    Ok(())
}

pub(crate) fn decode_unit_frame(
    value: &Value,
    protocol_version: u8,
    expected: &str,
) -> Result<(), AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
    }
    let frame: Frame =
        serde_json::from_value(value.clone()).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(frame.v, protocol_version, &frame.message_type, expected)
}

pub(crate) fn decode_entry_frame(
    value: Value,
    protocol_version: u8,
    expected: &str,
) -> Result<WireTimelineEntry, AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        entry: WireTimelineEntry,
    }
    let frame: Frame =
        serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(frame.v, protocol_version, &frame.message_type, expected)?;
    Ok(frame.entry)
}

pub(crate) fn decode_delta_frame(
    value: Value,
    protocol_version: u8,
) -> Result<WireTextDelta, AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        delta: WireTextDelta,
    }
    let frame: Frame =
        serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(
        frame.v,
        protocol_version,
        &frame.message_type,
        "append_text",
    )?;
    Ok(frame.delta)
}

pub(crate) fn decode_notification_frame(
    value: Value,
    protocol_version: u8,
) -> Result<String, AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        kind: String,
    }
    let frame: Frame =
        serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(
        frame.v,
        protocol_version,
        &frame.message_type,
        "notification",
    )?;
    valid_token(&frame.kind)?;
    Ok(frame.kind)
}

/// The turn edge an attached hook reports, spelled as a nested [`TurnState`].
///
/// Shared because two dialects send it identically. Pi and the managed worker flatten the state
/// onto the frame itself and keep their own decoders; a hook has one event per connection and
/// nothing to flatten around, so `codex` and `claude` send the canonical shape and read it here.
/// The state is validated rather than trusted: a `running` with no run to point at is refused,
/// not degraded into something harmless.
pub(crate) fn decode_turn_frame(
    value: Value,
    protocol_version: u8,
) -> Result<TurnState, AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        turn: TurnState,
    }
    let frame: Frame =
        serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(frame.v, protocol_version, &frame.message_type, "turn")?;
    frame.turn.validate()?;
    Ok(frame.turn)
}

/// What distinguishes one attached-hook dialect at registration: the tokens and the reason
/// codes. Everything else about an attached hook registration is shared shape, so a fix to it
/// lands for every dialect or for none.
pub(crate) struct AttachedHookDialect {
    pub(crate) adapter: &'static str,
    pub(crate) family: &'static str,
    pub(crate) pinned_version: &'static str,
    /// The dialect's prover, when one exists (Spec 017 §4.3): asked only after the classifier
    /// refuses, and answering `true` means independently gathered evidence covers this exact
    /// version — the state becomes `carried` rather than `unsupported`. Codex points this at
    /// its schema-extract verdict; Claude has nothing to interrogate and leaves it `None`.
    pub(crate) carry: Option<fn(&str) -> bool>,
    pub(crate) protocol_version: u8,
    /// Observation reason when a supported build registers.
    pub(crate) partial_reason: &'static str,
    /// Turn reason on a supported / unsupported build. Both attached dialects name their own
    /// turns, so a supported build says which one is unreported and an unsupported one says the
    /// version is why.
    pub(crate) turn_reason_supported: &'static str,
    pub(crate) turn_reason_unsupported: &'static str,
}

/// The registration frame every attached hook dialect sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AttachedHookRegister {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub adapter: String,
    pub adapter_version: String,
    pub mode: String,
    pub session_id: String,
    pub process_nonce: String,
    pub process_id: u32,
    pub workspace_display: String,
    /// The session's absolute working directory. Host-only: promotion needs somewhere to
    /// launch a managed worker, and a basename cannot say where that is. It is never copied
    /// into a descriptor, so it does not reach iOS.
    pub workspace_path: String,
    /// Hook-local vendor home, never forwarded to the phone. Only Codex uses this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_status_directory: Option<String>,
}

impl AttachedHookRegister {
    pub(crate) fn normalize(
        self,
        peer_process_id: Option<u32>,
        dialect: &AttachedHookDialect,
    ) -> Result<NormalizedRegistration, AgentProtocolError> {
        if self.v != dialect.protocol_version
            || self.message_type != "register"
            || self.adapter != dialect.adapter
            || self.mode != "tui_hook"
            || self.process_id == 0
            || peer_process_id.is_none()
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        valid_opaque_id(&self.session_id)?;
        valid_opaque_id(&self.process_nonce)?;
        valid_token(&self.adapter_version)?;
        if self.workspace_display.is_empty() || self.workspace_display.len() > 256 {
            return Err(AgentProtocolError::InvalidValue);
        }
        if self
            .terminal_status_directory
            .as_ref()
            .is_some_and(|directory| {
                dialect.adapter != "codex"
                    || directory.len() > 4096
                    || !std::path::Path::new(directory).is_absolute()
                    || std::path::Path::new(directory).file_name()
                        != Some(std::ffi::OsStr::new("tui-status"))
                    || directory.contains('\0')
            })
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        // Spec 017 §3: one classifier for the install path, the hook path, and this
        // registration — the policy doc's trap #1 demands they never diverge. The pin's own
        // major decides whether a later minor is admitted as `ahead` (2.x Claude) or refused
        // (0.x Codex), so the two dialects share this line without per-dialect configuration.
        let mut state = classify_vendor_version(&self.adapter_version, dialect.pinned_version);
        // A prover is only ever asked about the band it can honestly speak for: a later minor
        // of the tested major. The shell enforces the band so no prover — present or future —
        // can vouch a major or a below-floor build into admission.
        if state == crate::agent_protocol::VendorVersionState::Unsupported
            && crate::agent_protocol::later_minor_of_tested_major(
                &self.adapter_version,
                dialect.pinned_version,
            )
            && let Some(carry) = dialect.carry
            && carry(&self.adapter_version)
        {
            state = crate::agent_protocol::VendorVersionState::Carried;
        }
        let compatible = state.admitted();
        Ok(NormalizedRegistration {
            terminal_binding: None,
            history_boundary: None,
            upstream_identity: self.session_id,
            process_nonce: self.process_nonce,
            process_id: self.process_id,
            adapter_family: dialect.family.into(),
            adapter_version: self.adapter_version,
            topology: "attached".into(),
            compatible,
            version_state: state.token().into(),
            tested_version: dialect.pinned_version.into(),
            workspace_display: self.workspace_display,
            // Only an absolute directory is usable as a launch target; anything else is
            // dropped rather than carried as a value promotion would later have to refuse.
            workspace_path: std::path::Path::new(&self.workspace_path)
                .is_absolute()
                .then_some(self.workspace_path),
            observation: Observation {
                coverage: "partial".into(),
                reason_code: if compatible {
                    dialect.partial_reason
                } else {
                    "adapter_version_unsupported"
                }
                .into(),
                last_authoritative_at: None,
            },
            // A registration never states a turn. Spec 005 §1 makes turn provenance structural
            // rather than validated — "no registration path produces a `running` turn" — and
            // `NormalizedRegistration::validate` enforces it by refusing a working turn from a
            // partially-observed session. Turns travel as their own events, from the dialects
            // that can see them.
            turn: TurnState::Unknown {
                reason_code: if compatible {
                    dialect.turn_reason_supported
                } else {
                    dialect.turn_reason_unsupported
                }
                .into(),
            },
            capabilities: AgentCapabilities {
                history: "live_tail".into(),
                commands: CommandCapabilities::none(),
                interactions: InteractionCapabilities::none(),
                pending_rehydration: "none".into(),
                terminal_continuity: "unavailable".into(),
            },
            control_owner: "terminal".into(),
        })
    }
}

/// The last path component, control characters removed, bounded — the name a person recognizes
/// without the directory tree it sits in.
pub(crate) fn workspace_display(cwd: &str) -> String {
    let display = std::path::Path::new(cwd)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("Workspace");
    let sanitized: String = display
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    let sanitized = sanitized.trim();
    if sanitized.is_empty() {
        return "Workspace".into();
    }
    sanitized[..sanitized.floor_char_boundary(MAX_WORKSPACE_DISPLAY_BYTES)].into()
}

/// The registration an attached hook of `dialect` would have sent for a process a restarted
/// daemon found itself. One owner for the rebuild, so a restored Claude and a restored Codex
/// state exactly what their hooks state. The caller vouches for the process — it is accepted
/// only where the metadata already binds it — which is why its pid stands in for the peer a
/// hook connection presents.
pub(crate) fn readopted_hook_registration(
    dialect: &AttachedHookDialect,
    sighting: &AgentSighting,
    hook_nonce: String,
    adapter_version: String,
) -> Result<NormalizedRegistration, AgentProtocolError> {
    AttachedHookRegister {
        v: dialect.protocol_version,
        message_type: "register".into(),
        adapter: dialect.adapter.into(),
        adapter_version,
        mode: "tui_hook".into(),
        session_id: sighting.vendor_session_id.clone(),
        process_nonce: hook_nonce,
        process_id: sighting.process_id,
        workspace_display: workspace_display(&sighting.cwd),
        workspace_path: sighting.cwd.clone(),
        terminal_status_directory: None,
    }
    .normalize(Some(sighting.process_id), dialect)
}

/// The service frames every attached hook dialect answers with — identical across dialects by
/// construction now, instead of by two copies staying identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AttachedHookOutbound {
    Registered {
        v: u8,
        session_id: String,
        process_generation: u64,
        snapshot_epoch: u64,
    },
    EventApplied {
        v: u8,
        /// Absent unless the daemon has something for the agent, so the canonical bytes — and an
        /// older hook reading them — are unchanged.
        #[serde(skip_serializing_if = "Option::is_none")]
        additional_context: Option<String>,
    },
    Shutdown {
        v: u8,
        reason_code: String,
    },
}

impl AttachedHookOutbound {
    pub(crate) fn registered_frame(
        session: &RegisteredAgentSession,
        protocol_version: u8,
    ) -> Result<Value, AgentProtocolError> {
        serde_json::to_value(Self::Registered {
            v: protocol_version,
            session_id: session.session_id.clone(),
            process_generation: session.process_generation,
            snapshot_epoch: session.snapshot_epoch,
        })
        .map_err(|_| AgentProtocolError::MalformedJson)
    }

    pub(crate) fn event_applied_frame(
        protocol_version: u8,
        additional_context: Option<String>,
    ) -> Result<Option<Value>, AgentProtocolError> {
        serde_json::to_value(Self::EventApplied {
            v: protocol_version,
            additional_context,
        })
        .map(Some)
        .map_err(|_| AgentProtocolError::MalformedJson)
    }

    pub(crate) fn shutdown_frame(
        reason_code: &str,
        protocol_version: u8,
    ) -> Result<Value, AgentProtocolError> {
        valid_token(reason_code)?;
        serde_json::to_value(Self::Shutdown {
            v: protocol_version,
            reason_code: reason_code.into(),
        })
        .map_err(|_| AgentProtocolError::MalformedJson)
    }
}

/// Splits one adapter frame into its dispatch token and body. The `type` field is the only
/// thing a dialect needs before choosing an arm.
pub(crate) fn frame_type(body: &[u8]) -> Result<(String, Value), AgentProtocolError> {
    let value: Value = crate::agent_protocol::decode_bridge_body(body)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(AgentProtocolError::MalformedJson)?
        .to_owned();
    Ok((message_type, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_name_is_the_basename_without_control_characters() {
        assert_eq!(workspace_display("/private/synthetic/Fixture"), "Fixture");
        assert_eq!(workspace_display("/"), "Workspace");
        assert_eq!(workspace_display("/a/we\u{7}ird"), "weird");
        let head = "a".repeat(MAX_WORKSPACE_DISPLAY_BYTES - 1);
        assert_eq!(workspace_display(&format!("/a/{head}é")), head);
        let exact = "é".repeat(MAX_WORKSPACE_DISPLAY_BYTES / 2);
        assert_eq!(workspace_display(&format!("/a/{exact}x")), exact);
    }
}
