//! Adapter-neutral live Agent Session supervisor (Spec 005 §8).
//!
//! Canonical content is held in memory only. The accompanying metadata store contains only keyed
//! upstream identity digests, opaque Ciao IDs, generations/epochs/revision seeds, adapter tokens,
//! and bounded command receipts.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use rand::random;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Mutex as AsyncMutex, broadcast, mpsc},
    task::JoinSet,
};

use crate::{
    agent_protocol::{
        AGENT_PROTOCOL_VERSION, AgentAdapterMetadata, AgentCapabilities, AgentCommand,
        AgentDeltaChange, AgentModelOption, AgentProtocolError, AgentServerFrame,
        AgentSessionDelta, AgentSessionDescriptor, AgentSessionList, AgentSessionSnapshot,
        BackendLineage, CommandCapabilities, CommandReceipt, ContractFuture, DerivedAdmissionProof,
        DriftNote, MAX_COMMAND_RECEIPTS, MAX_PENDING_INTERACTIONS, MAX_RECENT_PROMPT_BYTES,
        MAX_RETAINED_TEXT_BYTES, MAX_TIMELINE_PAGE_BYTES, MAX_TIMELINE_PAGE_ENTRIES,
        NotificationFacts, Observation, PendingInteraction, TRUNCATION_BODY_AVAILABLE,
        TerminalBinding, TerminalBindingProbe, TerminalFallback, TimelineBody, TimelineEntry,
        TimelinePage, TimelineWindow, Truncation, TurnState, bounded_session_list,
        encoded_frame_len, fit_entry_alone, fit_entry_to_frame, fit_snapshot_to_frame,
        valid_opaque_id, valid_token,
    },
    agent_route::{
        AgentRouteProof, AgentSighting, AgentTerminalPlan, RouteCheck, RouteContinuity,
        TerminalRouteResolver,
    },
    host_protocol::AgentTabIndex,
    process::exists as process_exists,
    storage::{atomic_write_private, validate_private_file},
    whereabouts::{Announced, Whereabouts},
    workspace::WorkspaceConfig,
};

const METADATA_VERSION: u8 = 1;
const MAX_IDENTITY_MAPPINGS: usize = 256;
const RECEIPT_TTL_SECONDS: u64 = 24 * 60 * 60;
const SUBSCRIPTION_FRAME_CAPACITY: usize = 16; // 16 × 64 KiB = the 1 MiB queue bound.
const MAX_HOST_TIMELINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HOST_TIMELINE_ENTRIES: usize = 4096;
const MAX_CARRIED_HISTORY_ENTRIES: usize = 16;
const MAX_AGENT_METADATA_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_UPSTREAM_SOURCE_ID_BYTES: usize = 128;
/// How long a hook-reported `Running` survives without a single further hook event before the
/// claim is withdrawn (Spec 019 §8).
///
/// Measured, not chosen: across 47,861 hook events in the owner's own trace the p99 gap between
/// consecutive events is ~254 s, including the idle stretches *between* turns. Fifteen minutes is
/// roughly 3.5× that tail, and sits under Spec 018's 20-minute Live Activity stale deadline so
/// the Agents tab is never the last surface still claiming. Erring long is deliberate: too tight
/// costs a withdrawn claim, which is only ever today's behavior, while too loose costs a false one.
const TURN_CLAIM_EXPIRY_SECONDS: u64 = 15 * 60;

/// Ended-session verdicts kept for Live Activity projection (Spec 018 §7, amended 2026-08-19).
/// In-memory on purpose: a verdict is something this daemon *observed* — a pid it watched die, a
/// SessionEnd it decoded — and a restarted daemon observed nothing, so it honestly reports
/// `unknown` until the adapters speak again. Capped because a long-lived daemon ends thousands of
/// sessions and only the handful still selected on someone's Lock Screen ever matter.
const MAX_ENDED_VERDICTS: usize = 256;
/// How long a held route survives checks that get no answer before it is withdrawn.
///
/// Measured on the owner's Mac (2026-11-26): while the machine was busy, every check of a live
/// Orca pane slowed to 3–7 s against a 5 s deadline, then got no answer at all for 57–60 s,
/// twice, before answering `Current` again with the pane unchanged. An Orca relaunch costs
/// about 10 s. Two minutes covers both with margin and still bounds a stale advertisement.
/// Opening a terminal never relies on this: it requires a `Current` answer of its own.
const ROUTE_UNANSWERED_WINDOW: Duration = Duration::from_secs(120);

/// What a vendor notification kind is allowed to do to the turn. The alert is delivered for
/// every kind regardless; this only decides the state claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttentionKind {
    /// A person is needed: latch `AwaitingInteraction`.
    Latches,
    /// The vendor announced it is idle and waiting: may correct a stranded `Running`, only.
    ReportsIdle,
    /// Recognized and deliberately stateless.
    Informational,
    /// Outside the pinned vocabulary: stateless, and the caller tallies it as drift.
    Unrecognized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedRegistration {
    /// `resume` when the adapter picked up a conversation whose earlier turns are not in its
    /// snapshot, so the timeline can say where the visible part begins. Silence where known
    /// history should be reads as a broken session rather than an explicitly bounded one.
    pub(crate) history_boundary: Option<String>,
    pub(crate) upstream_identity: String,
    pub(crate) process_nonce: String,
    pub(crate) process_id: u32,
    /// A separately authenticated terminal for a shared Codex event producer. Host-only and
    /// ephemeral: a PID or a cached route alone cannot preserve this association.
    pub(crate) terminal_binding: Option<TerminalBinding>,
    pub(crate) adapter_family: String,
    pub(crate) adapter_version: String,
    /// `attached` for user-owned TUI bridges; `managed` for daemon-owned workers; `adopted`
    /// for a user-owned persisted thread the daemon holds while the phone has it open
    /// (Spec 013).
    pub(crate) topology: String,
    pub(crate) compatible: bool,
    /// Spec 017 §3: `grounded`, `ahead`, or `unsupported` — where the sighted vendor version
    /// stands against this adapter's own admission rule. `unsupported` if and only if
    /// `!compatible`; `ahead` is what puts a drift note on the descriptor.
    pub(crate) version_state: String,
    /// The pin the state was computed against, carried so the drift note can say what
    /// "tested" meant without the session layer knowing any vendor's constant.
    pub(crate) tested_version: String,
    pub(crate) workspace_display: String,
    /// Absolute working directory when the adapter reports one. Host-only, and the reason
    /// promotion can launch a managed worker where the attached session actually lives.
    pub(crate) workspace_path: Option<String>,
    pub(crate) observation: Observation,
    pub(crate) turn: TurnState,
    pub(crate) capabilities: AgentCapabilities,
    pub(crate) control_owner: String,
}

impl NormalizedRegistration {
    pub(crate) fn validate(&self) -> Result<(), AgentProtocolError> {
        valid_source_id(&self.upstream_identity)?;
        valid_opaque_id(&self.process_nonce)?;
        valid_token(&self.adapter_family)?;
        valid_token(&self.adapter_version)?;
        valid_token(&self.control_owner)?;
        self.observation.validate()?;
        self.turn.validate()?;
        self.capabilities.validate()?;
        valid_token(&self.tested_version)?;
        if self.process_id == 0
            || self.workspace_display.is_empty()
            || self.workspace_display.len() > 256
            || !matches!(self.topology.as_str(), "attached" | "managed" | "adopted")
            || !matches!(
                self.version_state.as_str(),
                "grounded" | "carried" | "ahead" | "unsupported"
            )
            || (self.version_state == "unsupported") == self.compatible
            || (matches!(self.topology.as_str(), "managed" | "adopted")
                && self.control_owner != "none")
            || self.capabilities.terminal_continuity != "unavailable"
            || (!self.observation.is_authoritative() && self.turn.is_authoritative_working())
            || (!self.compatible && self.capabilities.commands != CommandCapabilities::none())
            || self.terminal_binding.as_ref().is_some_and(|binding| {
                self.adapter_family != "Codex"
                    || !self.compatible
                    || self.topology != "attached"
                    || binding.tui_pid != self.process_id
                    || binding.thread_id != self.upstream_identity
                    || self.capabilities.commands != CommandCapabilities::none()
            })
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedTimelineEntry {
    pub(crate) source_id: String,
    pub(crate) source_revision: u64,
    pub(crate) timestamp: u64,
    pub(crate) state: String,
    pub(crate) kind: String,
    pub(crate) body: TimelineBody,
    pub(crate) truncation: Truncation,
}

impl NormalizedTimelineEntry {
    /// What an adapter may hand the host: the whole body up to [`MAX_RETAINED_TEXT_BYTES`], not
    /// the wire head, because the host keeps it and cuts only the copy it sends. `body_available`
    /// is the host's claim to make, never an adapter's.
    pub(crate) fn validate(&self) -> Result<(), AgentProtocolError> {
        valid_source_id(&self.source_id)?;
        valid_token(&self.state)?;
        valid_token(&self.kind)?;
        self.body.validate_within(MAX_RETAINED_TEXT_BYTES)?;
        self.truncation.validate()?;
        refuse_adapter_body_available(&self.truncation)?;
        if self.source_revision == 0 || self.timestamp == 0 {
            return Err(AgentProtocolError::InvalidValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedTextDelta {
    pub(crate) source_id: String,
    pub(crate) source_revision: u64,
    pub(crate) timestamp: u64,
    pub(crate) kind: String,
    pub(crate) delta: String,
    pub(crate) final_chunk: bool,
    pub(crate) truncation: Truncation,
}

impl NormalizedTextDelta {
    /// A delta is bounded by the body it grows rather than by the old live-delta size: an
    /// adapter that learned the bridge takes larger frames may hand over a display chunk whole,
    /// and one that did not still sends
    /// [`MAX_LIVE_TEXT_DELTA_BYTES`](crate::agent_protocol::MAX_LIVE_TEXT_DELTA_BYTES) at most.
    /// The bridge frame bound is what actually limits it.
    pub(crate) fn validate(&self) -> Result<(), AgentProtocolError> {
        valid_source_id(&self.source_id)?;
        valid_token(&self.kind)?;
        self.truncation.validate()?;
        refuse_adapter_body_available(&self.truncation)?;
        if self.source_revision == 0
            || self.timestamp == 0
            || self.delta.len() > MAX_RETAINED_TEXT_BYTES
        {
            return Err(AgentProtocolError::InvalidValue);
        }
        Ok(())
    }
}

fn refuse_adapter_body_available(truncation: &Truncation) -> Result<(), AgentProtocolError> {
    if truncation.reason_code.as_deref() == Some(TRUNCATION_BODY_AVAILABLE) {
        return Err(AgentProtocolError::InvalidValue);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct BridgeCommandEnvelope {
    pub(crate) command: AgentCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegisteredAgentSession {
    pub(crate) session_id: String,
    pub(crate) process_generation: u64,
    pub(crate) snapshot_epoch: u64,
    pub(crate) disconnect_token: String,
}

#[derive(Clone)]
struct CodeModeTerminalOnlyProbe(Arc<dyn Fn() -> bool + Send + Sync>);

impl std::fmt::Debug for CodeModeTerminalOnlyProbe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CodeModeTerminalOnlyProbe")
    }
}

#[derive(Debug, Default)]
struct FailClosedTerminalBindingProbe;

impl TerminalBindingProbe for FailClosedTerminalBindingProbe {
    fn revalidate<'a>(&'a self, _binding: &'a TerminalBinding) -> ContractFuture<'a, bool> {
        Box::pin(async { false })
    }

    fn live_bindings<'a>(
        &'a self,
        _directory: &'a Path,
    ) -> ContractFuture<'a, Vec<TerminalBinding>> {
        Box::pin(async { Vec::new() })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AgentSessionSupervisor {
    inner: Arc<Mutex<SupervisorInner>>,
    metadata: Arc<Mutex<AgentMetadataStore>>,
    /// Serializes `atomic_write_private` (`fsync`) calls for `agent-metadata.json` outside
    /// `inner` and `metadata` locks so disk I/O never stalls reads or in-memory session updates.
    metadata_persist: Arc<Mutex<()>>,
    registration_gate: Arc<AsyncMutex<()>>,
    routes: TerminalRouteResolver,
    terminal_binding_probe: Arc<dyn TerminalBindingProbe>,
    code_mode_terminal_only: CodeModeTerminalOnlyProbe,
    /// Where the person is, as the daemon last observed it (Spec 025). One per daemon: the
    /// evidence is about the host and its paired devices, not about any one session.
    whereabouts: Whereabouts,
}

#[derive(Debug)]
struct SupervisorInner {
    sessions: HashMap<String, LiveSession>,
    routes: HashMap<String, RouteRecord>,
    server_epoch: u64,
    /// Transcript held for a session that does not exist yet, keyed by the ID it will register
    /// under. Takeover mints a new session for a conversation Ciao was already observing, and
    /// without this the owner watches their own history disappear at the moment they adopt it.
    /// Consumed by the first bridge snapshot and never persisted.
    carried_history: HashMap<String, Vec<TimelineEntry>>,
    carried_history_order: VecDeque<String>,
    /// Sessions this daemon watched end, keyed to when. Removal alone erased the evidence: a
    /// Live Activity row whose session vanished read `unknown` ("Watching") forever, when the
    /// daemon had stood there and seen the process die. Any registration for the ID revokes the
    /// verdict — a resumed session is alive, whatever was observed before.
    ended: HashMap<String, u64>,
    /// Bounded, no-authority evidence survives selection invalidation/session erasure.
    shared_recovery: HashMap<String, SharedRecoveryCandidate>,
    /// When each held route's checks stopped getting answers, keyed by route ID. Present only
    /// while a route is inside its unanswered window; a `Current` answer removes it.
    unanswered_routes: HashMap<String, Instant>,
}

#[derive(Debug, Clone)]
struct SharedRecoveryCandidate {
    ticket: String,
    registration: NormalizedRegistration,
    derived: Option<Arc<dyn DerivedAdmissionProof>>,
}

/// Immutable pre-I/O receipt, including absence. Only a final locked CAS may replace it.
#[derive(Clone, Debug)]
pub(crate) struct SharedRecoveryReceipt {
    mapping: IdentityMapping,
    candidate: Option<SharedRecoveryCandidate>,
    live: Option<SessionFence>,
    derived: Option<Arc<dyn DerivedAdmissionProof>>,
}

impl SharedRecoveryReceipt {
    pub(crate) fn lineage(&self) -> &BackendLineage {
        self.mapping.backend_lineage.as_ref().unwrap()
    }
    pub(crate) fn directory(&self) -> Option<&Path> {
        self.lineage().status_directory.as_deref().or_else(|| {
            self.candidate
                .as_ref()?
                .registration
                .terminal_binding
                .as_ref()
                .map(|binding| binding.status_directory.as_path())
        })
    }
    pub(crate) fn unchanged(&self, binding: &TerminalBinding) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.binding.as_ref() == Some(binding))
    }
    pub(crate) fn derived(&self) -> Option<&Arc<dyn DerivedAdmissionProof>> {
        self.derived.as_ref()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RecoveredSharedRow {
    pub(crate) registered: RegisteredAgentSession,
    pub(crate) binding: TerminalBinding,
    fence: SessionFence,
}

/// Plan plus ORIGINAL opaque-route receipt. Carried across independently scheduled PTY/Core
/// allocation; never refreshed from a later hook or history epoch before Opened.
#[derive(Clone, Debug)]
pub(crate) struct PendingAgentTerminal {
    pub(crate) plan: AgentTerminalPlan,
    route_id: String,
    record: RouteRecord,
    fence: SessionFence,
}

/// Captured before I/O, checked at commit. Binding equality alone misses same-binding
/// reconnects; a route ID alone misses renewed authentication of an unchanged route.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionFence {
    registered: RegisteredAgentSession,
    process_id: u32,
    proof_revision: u64,
    binding: Option<TerminalBinding>,
}

impl SessionFence {
    fn capture(session: &LiveSession) -> Self {
        Self {
            registered: RegisteredAgentSession {
                session_id: session.snapshot.session_id.clone(),
                process_generation: session.snapshot.process_generation,
                snapshot_epoch: session.snapshot.snapshot_epoch,
                disconnect_token: session.bridge_disconnect_token.clone(),
            },
            process_id: session.process_id,
            proof_revision: session.proof_revision,
            binding: session.terminal_binding.clone(),
        }
    }
    fn matches(&self, session: &LiveSession) -> bool {
        *self == Self::capture(session)
    }
}

#[derive(Debug)]
struct LiveSession {
    snapshot: AgentSessionSnapshot,
    workspace_display: String,
    /// Host-only launch target, present only for adapters that report one. Promotion needs
    /// it to start the managed worker where the attached session actually lives.
    workspace_path: Option<String>,
    /// The adapter's own session identity, kept raw and in memory only. Everything else
    /// works from its digest; promotion is the one caller that needs the real value, because
    /// the SDK resumes Claude's session by Claude's ID, not by Ciao's.
    upstream_identity: String,
    bridge_disconnect_token: String,
    /// Incremented by fresh hook proof even when its binding is unchanged, fencing
    /// negative scans started during this very connection's pending event.
    proof_revision: u64,
    process_id: u32,
    terminal_binding: Option<TerminalBinding>,
    /// The conversation is in Claude Code's experimental Code Mode, as its transcript last
    /// said. The directory tests headless capability before offering promotion.
    code_mode: bool,
    /// Required at-use evidence belongs to live authority, never solely to an evictable
    /// recovery candidate. Only an actual hook may replace it with hook authority.
    derived_admission: Option<Arc<dyn DerivedAdmissionProof>>,
    compatible: bool,
    offered_commands: CommandCapabilities,
    bridge_sender: Option<mpsc::Sender<BridgeCommandEnvelope>>,
    adapter_active: bool,
    /// The last `Running` turn an adapter reported and has not yet closed (Spec 019).
    ///
    /// Kept beside the snapshot rather than read back out of it because a state that outranks a
    /// run — an attention latch, an expired claim — overwrites the turn field while the run
    /// itself is still open. This is what the session hands back afterwards, so a temporary
    /// override borrows the turn instead of ending it. Cleared by any other reported turn, by
    /// session end, and by every downgrade.
    open_run: Option<TurnState>,
    directory_reply: Option<directory_preview::ObservedReply>,
    children: crate::child_activity::ChildActivity,
    /// Only a hook-derived wait can be cleared by transcript progress. A native UI wait is
    /// owned by the adapter until it explicitly reports that the dialog ended.
    hook_attention: bool,
    source_entries: HashMap<String, SourceEntryMapping>,
    history: Vec<TimelineEntry>,
    next_sequence: u64,
    updated_at: u64,
    route_id: Option<String>,
    in_flight_commands: HashSet<String>,
    updates: broadcast::Sender<AgentServerFrame>,
    /// What this conversation's agent was last told about where its person is (Spec 025).
    whereabouts: Announced,
}

impl LiveSession {
    fn visible_turn(&self) -> TurnState {
        if self.adapter_active && !self.snapshot.pending_interactions.is_empty() {
            return TurnState::AwaitingInteraction {
                run_id: self.snapshot.turn.run_id().cloned(),
            };
        }
        self.children.turn(&self.snapshot.turn)
    }

    fn blocks_adoption(&self) -> bool {
        self.terminal_binding.is_some()
    }
}

/// An attached session that can become a managed one, resolved before any worker is spawned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromotionTarget {
    /// Claude's own session ID, which the SDK resumes. `None` when the attached session never
    /// prompted: there is no conversation in Claude's store to resume, so the takeover starts a
    /// fresh managed session in the same workspace instead of refusing. The two are the same
    /// outcome — an empty worker in that directory — and refusing only made the person do it
    /// themselves from the New agent sheet.
    pub(crate) vendor_session_id: Option<String>,
    pub(crate) workspace_path: String,
    /// The terminal Claude holding this session. Taking over means ending it: two processes
    /// appending to one session fork silently, so exactly one has to own it.
    pub(crate) process_id: u32,
}

#[derive(Debug, Clone)]
struct SourceEntryMapping {
    entry_id: String,
    sequence: u64,
    /// A live-only source (a Claude display) whose row a turn reconcile re-keyed onto the
    /// vendor's own record. It still names that row, so a chunk arriving after the repair
    /// finds it rather than starting a second copy — and it no longer writes to it, because
    /// the row now holds the finished text.
    settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteRecord {
    session_id: String,
    process_generation: u64,
    terminal_binding: Option<TerminalBinding>,
    proof: AgentRouteProof,
}

impl AgentSessionSupervisor {
    pub(crate) fn load(path: &Path, workspace: WorkspaceConfig) -> Result<Self> {
        let metadata = AgentMetadataStore::load(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(SupervisorInner {
                sessions: HashMap::new(),
                routes: HashMap::new(),
                server_epoch: nonzero_random_u64(),
                carried_history: HashMap::new(),
                carried_history_order: VecDeque::new(),
                ended: HashMap::new(),
                shared_recovery: HashMap::new(),
                unanswered_routes: HashMap::new(),
            })),
            metadata: Arc::new(Mutex::new(metadata)),
            metadata_persist: Arc::new(Mutex::new(())),
            registration_gate: Arc::new(AsyncMutex::new(())),
            routes: TerminalRouteResolver::new(workspace)
                .with_orca_pairing(path.with_file_name(crate::storage::ORCA_PAIRING_FILE)),
            terminal_binding_probe: Arc::new(FailClosedTerminalBindingProbe),
            code_mode_terminal_only: CodeModeTerminalOnlyProbe(Arc::new(|| true)),
            whereabouts: Whereabouts::default(),
        })
    }

    pub(crate) fn with_terminal_binding_probe(
        mut self,
        probe: Arc<dyn TerminalBindingProbe>,
    ) -> Self {
        self.terminal_binding_probe = probe;
        self
    }

    pub(crate) fn with_code_mode_terminal_only(
        mut self,
        probe: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        self.code_mode_terminal_only = CodeModeTerminalOnlyProbe(probe);
        self
    }

    pub(crate) fn server_epoch(&self) -> u64 {
        self.inner.lock().server_epoch
    }

    pub(crate) fn active_count(&self) -> usize {
        self.inner
            .lock()
            .sessions
            .values()
            .filter(|session| session.adapter_active)
            .count()
    }

    pub(crate) async fn register(
        &self,
        registration: NormalizedRegistration,
        sender: mpsc::Sender<BridgeCommandEnvelope>,
    ) -> Result<RegisteredAgentSession> {
        let _registration_guard = self.registration_gate.lock().await;
        let registered = self.register_new(registration, Some(sender))?;
        self.refresh_route(&registered.session_id).await;
        Ok(registered)
    }

    /// Registers a process-scoped event source whose individual IPC connections are transient.
    /// Repeated events for the same live process retain canonical history and subscribers.
    pub(crate) async fn register_observer(
        &self,
        registration: NormalizedRegistration,
    ) -> Result<RegisteredAgentSession> {
        let _registration_guard = self.registration_gate.lock().await;
        self.register_observer_locked(registration)
    }

    /// Keep registration and its one event in the same scheduling critical section.
    /// The bounded socket read owns this guard; polling can never strand a pending Stop.
    pub(crate) async fn register_shared_observer(
        &self,
        registration: NormalizedRegistration,
    ) -> Result<(RegisteredAgentSession, tokio::sync::OwnedMutexGuard<()>)> {
        let guard = self.shared_hook_guard().await;
        Ok((self.register_observer_locked(registration)?, guard))
    }

    fn register_observer_locked(
        &self,
        mut registration: NormalizedRegistration,
    ) -> Result<RegisteredAgentSession> {
        // A child hook omits its workspace. Carry the known parent facts through refresh and
        // recovery metadata, including when the child works in its own isolated checkout.
        if registration.workspace_path.is_none() {
            let mapped = self
                .metadata
                .lock()
                .mapping_for_process(&registration.upstream_identity, &registration.process_nonce);
            if let Some((id, generation, epoch)) = mapped
                && let Some(session) = self.inner.lock().sessions.get(&id)
                && session.snapshot.process_generation == generation
                && session.snapshot.snapshot_epoch == epoch
                && session.workspace_path.is_some()
            {
                registration
                    .workspace_display
                    .clone_from(&session.workspace_display);
                registration
                    .workspace_path
                    .clone_from(&session.workspace_path);
            }
        }
        registration
            .validate()
            .map_err(|_| anyhow!("normalized observer registration is invalid"))?;
        if registration.capabilities.commands != CommandCapabilities::none() {
            bail!("a transient observer cannot advertise native commands");
        }
        let registered = match self.refresh_observer_registration(&registration)? {
            Some(registered) => registered,
            None => self.register_new(registration.clone(), None)?,
        };
        self.metadata
            .lock()
            .record_hook_lineage_in_memory(&registration);
        self.flush_metadata()?;
        self.remember_shared_recovery(&registered.session_id, registration);
        if self
            .inner
            .lock()
            .sessions
            .get(&registered.session_id)
            .is_some_and(|session| session.route_id.is_none())
        {
            let supervisor = self.clone();
            let session_id = registered.session_id.clone();
            tokio::spawn(async move {
                supervisor.refresh_route(&session_id).await;
            });
        }
        Ok(registered)
    }

    fn remember_shared_recovery(&self, session_id: &str, registration: NormalizedRegistration) {
        let mut inner = self.inner.lock();
        if registration.terminal_binding.is_none() {
            inner.shared_recovery.remove(session_id);
            return;
        }
        if inner.shared_recovery.len() >= MAX_IDENTITY_MAPPINGS
            && !inner.shared_recovery.contains_key(session_id)
        {
            // Eviction withdraws recovery, never grants authority.
            if let Some(id) = inner.shared_recovery.keys().next().cloned() {
                inner.shared_recovery.remove(&id);
            }
        }
        inner.shared_recovery.insert(
            session_id.into(),
            SharedRecoveryCandidate {
                ticket: random_id(),
                registration,
                derived: None,
            },
        );
    }

    /// Rediscovery is not a connection. Validate prior hook lineage under the same gate
    /// as registration; never replace an active token, epoch, turn or history.
    pub(crate) async fn rediscover_observer(
        &self,
        registration: NormalizedRegistration,
    ) -> Result<RegisteredAgentSession> {
        let _guard = self.shared_hook_guard().await;
        self.rediscover_observer_locked(registration)
    }

    fn rediscover_observer_locked(
        &self,
        registration: NormalizedRegistration,
    ) -> Result<RegisteredAgentSession> {
        registration
            .validate()
            .map_err(|_| anyhow!("invalid rediscovery"))?;
        let metadata = self.metadata.lock();
        let (id, _, _) = metadata
            .mapping_for_process(&registration.upstream_identity, &registration.process_nonce)
            .ok_or_else(|| anyhow!("rediscovery lacks prior hook identity"))?;
        let mapping = metadata
            .mapping_for(&registration.upstream_identity)
            .unwrap();
        if mapping.adapter_family != registration.adapter_family
            || mapping.adapter_version != registration.adapter_version
            || (mapping.backend_lineage.is_some() && registration.terminal_binding.is_none())
            || registration
                .terminal_binding
                .as_ref()
                .is_some_and(|binding| {
                    !mapping.backend_lineage.as_ref().is_some_and(|lineage| {
                        lineage.matches(binding, &registration.adapter_version)
                    })
                })
        {
            bail!("rediscovery lacks prior hook backend lineage");
        }
        drop(metadata);
        let mut inner = self.inner.lock();
        if let Some(candidate) = inner.shared_recovery.get(&id)
            && let (Some(known), Some(discovered)) = (
                candidate.registration.terminal_binding.as_ref(),
                registration.terminal_binding.as_ref(),
            )
            && (!known.same_incarnations(discovered) || discovered.generation < known.generation)
        {
            bail!("rediscovery predates retained hook evidence");
        }
        if let Some(session) = inner.sessions.get_mut(&id) {
            if session.process_id != registration.process_id
                || session.terminal_binding != registration.terminal_binding
            {
                // Active discovery must not silently replace a connection's association.
                // The periodic recovery path first revokes its old binding with a full fence.
                bail!("rediscovery superseded by active registration");
            }
            return Ok(SessionFence::capture(session).registered);
        }
        drop(inner);
        let registered = self.register_new(registration.clone(), None)?;
        self.remember_shared_recovery(&registered.session_id, registration);
        Ok(registered)
    }

    /// Hook-authenticated lineage only; not independently measured executable provenance.
    pub(crate) fn registered_backend_lineage(
        &self,
        upstream: &str,
        nonce: &str,
    ) -> Option<BackendLineage> {
        let metadata = self.metadata.lock();
        metadata.mapping_for_process(upstream, nonce)?;
        metadata.mapping_for(upstream)?.backend_lineage.clone()
    }

    pub(crate) fn shared_recovery_receipts(&self) -> Vec<SharedRecoveryReceipt> {
        // Same lock order as history: inner, then metadata.
        let inner = self.inner.lock();
        self.metadata
            .lock()
            .mappings
            .iter()
            .filter(|mapping| {
                mapping.adapter_family == "Codex" && mapping.backend_lineage.is_some()
            })
            .map(|mapping| SharedRecoveryReceipt {
                candidate: inner.shared_recovery.get(&mapping.session_id).cloned(),
                live: inner
                    .sessions
                    .get(&mapping.session_id)
                    .map(SessionFence::capture),
                derived: inner
                    .sessions
                    .get(&mapping.session_id)
                    .and_then(|session| session.derived_admission.clone())
                    .or_else(|| {
                        inner
                            .shared_recovery
                            .get(&mapping.session_id)
                            .and_then(|candidate| candidate.derived.clone())
                    }),
                mapping: mapping.clone(),
            })
            .collect()
    }

    pub(crate) fn recovery_matches_thread(
        &self,
        receipt: &SharedRecoveryReceipt,
        binding: &TerminalBinding,
    ) -> bool {
        receipt.mapping.upstream_digest == self.metadata.lock().digest(&binding.thread_id)
            && receipt.lineage().matches_backend(binding)
            && receipt
                .directory()
                .is_none_or(|directory| directory == binding.status_directory)
    }

    pub(crate) fn recovery_needs_native(
        &self,
        receipt: &SharedRecoveryReceipt,
        registration: &NormalizedRegistration,
    ) -> bool {
        receipt.derived().is_some()
            || receipt.mapping.adapter_version != receipt.lineage().adapter_version
            || receipt.mapping.process_nonce_digest
                != self.metadata.lock().digest(&registration.process_nonce)
            || !registration
                .terminal_binding
                .as_ref()
                .is_some_and(|binding| {
                    receipt
                        .lineage()
                        .matches(binding, &registration.adapter_version)
                })
    }

    pub(crate) fn commit_shared_recovery(
        &self,
        receipt: &SharedRecoveryReceipt,
        registration: NormalizedRegistration,
        derived: Option<Arc<dyn DerivedAdmissionProof>>,
    ) -> Option<RecoveredSharedRow> {
        // Never wait behind a pending hook, nor hold this gate over native I/O.
        let _guard = self.registration_gate.try_lock().ok()?;
        let row = {
            let mut inner = self.inner.lock();
            self.commit_shared_recovery_locked(&mut inner, receipt, registration, derived)
        };
        if row.is_some() {
            self.flush_metadata().ok()?;
        }
        row
    }

    fn commit_shared_recovery_locked(
        &self,
        inner: &mut SupervisorInner,
        receipt: &SharedRecoveryReceipt,
        mut registration: NormalizedRegistration,
        derived: Option<Arc<dyn DerivedAdmissionProof>>,
    ) -> Option<RecoveredSharedRow> {
        let binding = registration.terminal_binding.as_ref()?.clone();
        // FINAL CAS and replacement share this one inner critical section. History, proof
        // refresh, eviction and candidate replacement cannot interleave after this check.
        if self
            .metadata
            .lock()
            .mappings
            .iter()
            .find(|mapping| mapping.session_id == receipt.mapping.session_id)
            != Some(&receipt.mapping)
            || inner
                .sessions
                .get(&receipt.mapping.session_id)
                .map(SessionFence::capture)
                != receipt.live
            || inner
                .shared_recovery
                .get(&receipt.mapping.session_id)
                .map(|candidate| &candidate.ticket)
                != receipt
                    .candidate
                    .as_ref()
                    .map(|candidate| &candidate.ticket)
            || !self.recovery_matches_thread(receipt, &binding)
            || receipt.unchanged(&binding)
            || registration.process_id != binding.tui_pid
            || registration.upstream_identity != binding.thread_id
            || registration.adapter_family != "Codex"
            || registration.topology != "attached"
            || registration.capabilities.commands != CommandCapabilities::none()
        {
            return None;
        }
        if self.recovery_needs_native(receipt, &registration)
            && (!registration.compatible
                || !derived.as_ref().is_some_and(|proof| {
                    let (_, tui_version) = proof.versions();
                    registration.adapter_version == tui_version
                        && proof.covers(receipt.lineage(), &binding)
                }))
        {
            return None;
        }
        if let Some(old) = receipt
            .candidate
            .as_ref()
            .and_then(|candidate| candidate.registration.terminal_binding.as_ref())
            && old.same_incarnations(&binding)
            && binding.generation < old.generation
        {
            return None;
        }
        registration.validate().ok()?;
        if let Some(old) = inner.sessions.remove(&receipt.mapping.session_id)
            && let Some(route) = old.route_id
        {
            inner.routes.remove(&route);
        }
        registration.turn = TurnState::Unknown {
            reason_code: "observer_recovered".into(),
        };
        let registered = self
            .register_new_locked(
                inner,
                registration.clone(),
                None,
                Some(receipt.lineage().clone()),
            )
            .ok()?;
        if inner.shared_recovery.len() >= MAX_IDENTITY_MAPPINGS
            && !inner.shared_recovery.contains_key(&registered.session_id)
            && let Some(id) = inner.shared_recovery.keys().next().cloned()
        {
            inner.shared_recovery.remove(&id);
        }
        inner
            .sessions
            .get_mut(&registered.session_id)?
            .derived_admission = derived.clone();
        inner.shared_recovery.insert(
            registered.session_id.clone(),
            SharedRecoveryCandidate {
                ticket: random_id(),
                registration,
                derived,
            },
        );
        let fence = SessionFence::capture(inner.sessions.get(&registered.session_id)?);
        Some(RecoveredSharedRow {
            registered,
            binding,
            fence,
        })
    }

    pub(crate) async fn resolve_recovered_route(&self, row: &RecoveredSharedRow) {
        self.refresh_route_for(&row.registered.session_id, Some(&row.fence))
            .await;
    }

    /// Reconcile and issue the successor receipt in the SAME critical section. Only this
    /// history transaction may advance the epoch; hooks/proof changes still refuse it.
    pub(crate) fn backfill_recovered_shared(
        &self,
        row: &RecoveredSharedRow,
        entries: Vec<NormalizedTimelineEntry>,
        complete: bool,
    ) -> Result<RecoveredSharedRow> {
        let (dirty, recovered) = {
            let mut inner = self.inner.lock();
            let dirty = self.reconcile_bridge_history_locked(
                &mut inner,
                &row.registered.session_id,
                Some(row.registered.process_generation),
                entries,
                ReconcileMode::Backfill { complete },
                None,
                TurnScope::default(),
                Some(&row.fence),
            )?;
            let fence = SessionFence::capture(
                inner
                    .sessions
                    .get(&row.registered.session_id)
                    .ok_or_else(|| anyhow!("recovered row unavailable"))?,
            );
            (
                dirty,
                RecoveredSharedRow {
                    registered: fence.registered.clone(),
                    binding: row.binding.clone(),
                    fence,
                },
            )
        };
        if dirty {
            self.flush_metadata()?;
        }
        Ok(recovered)
    }

    /// Agents herdr says are running, for a startup re-adoption to check against the metadata.
    pub(crate) async fn herdr_agent_sightings(&self, adapter: &str) -> Vec<AgentSighting> {
        self.routes.herdr_agent_sightings(adapter).await
    }

    /// The adapter family and version this exact process last registered with, or `None`
    /// unless the metadata maps `upstream_identity` to a session whose process nonce is this
    /// one. The nonce binds pid and process start (`agent_bridge`), so a match is proof that
    /// the process passed a live registration before — which is what lets a restart re-adopt
    /// it without the hook, and without the metadata ever holding a raw vendor ID.
    pub(crate) fn registered_process(
        &self,
        upstream_identity: &str,
        process_nonce: &str,
    ) -> Option<(String, String)> {
        let metadata = self.metadata.lock();
        metadata.mapping_for_process(upstream_identity, process_nonce)?;
        metadata.mapping_for(upstream_identity).map(|mapping| {
            (
                mapping.adapter_family.clone(),
                mapping.adapter_version.clone(),
            )
        })
    }

    fn refresh_observer_registration(
        &self,
        registration: &NormalizedRegistration,
    ) -> Result<Option<RegisteredAgentSession>> {
        let Some((session_id, process_generation, snapshot_epoch)) = self
            .metadata
            .lock()
            .mapping_for_process(&registration.upstream_identity, &registration.process_nonce)
        else {
            return Ok(None);
        };
        let now = unix_now();
        let mut revision_to_persist = None;
        let registered = {
            let mut inner = self.inner.lock();
            // An event arrived for this process: it is alive, so any observed end is stale.
            inner.ended.remove(&session_id);
            let Some(session) = inner.sessions.get_mut(&session_id) else {
                return Ok(None);
            };
            if session.snapshot.process_generation != process_generation
                || session.snapshot.snapshot_epoch != snapshot_epoch
            {
                return Ok(None);
            }

            // A fresh observation may replace its association, but never lends that new
            // authority to a previously issued route (including an unsampled focus ABA).
            let revoked_route = if session.terminal_binding != registration.terminal_binding {
                let route = session.route_id.take();
                downgrade_route(session, "terminal_binding_changed");
                revision_to_persist = Some(session.snapshot.revision);
                route
            } else {
                None
            };

            let adapter = AgentAdapterMetadata {
                family: registration.adapter_family.clone(),
                version: registration.adapter_version.clone(),
                compatibility: if registration.compatible {
                    "compatible"
                } else {
                    "unsupported_version"
                }
                .into(),
            };
            let mut capabilities = registration.capabilities.clone();
            capabilities.commands = CommandCapabilities::none();
            capabilities.terminal_continuity =
                session.snapshot.capabilities.terminal_continuity.clone();
            // How much of the conversation the session holds is the history reader's finding
            // (`backfill_bridge_history`), not something one hook event can know; the
            // registration's own claim is only the starting point.
            capabilities
                .history
                .clone_from(&session.snapshot.capabilities.history);
            // The turn is deliberately not compared or copied. A registration describes the
            // process, not what it is doing: an observer re-registers on every event, so
            // carrying the turn here would reset whatever the last `Turn` event established —
            // and `NormalizedRegistration::validate` refuses a working turn anyway, which is
            // what makes Spec 005 §1's "no registration path produces a `running` turn" true.
            // A genuinely new process gets a fresh session, and `register_new` sets the turn there.
            // The drift note's *identity* (state, versions, fix) is an adapter fact; its gap
            // count is not. Counting a new unrecognized shape must not fire ResyncRequired —
            // the note is refreshed below regardless, so the next natural delta carries the
            // newer number without forcing the phone to refetch anything.
            let drift = drift_note_for(registration);
            let drift_identity_changed = match (&session.snapshot.drift, &drift) {
                (Some(old), Some(new)) => {
                    old.state != new.state
                        || old.vendor_version != new.vendor_version
                        || old.tested != new.tested
                        || old.fix != new.fix
                }
                (None, None) => false,
                _ => true,
            };
            let facts_changed = session.snapshot.adapter != adapter
                || session.snapshot.control_owner != registration.control_owner
                || session.snapshot.observation != registration.observation
                || session.snapshot.capabilities != capabilities
                || session.workspace_display != registration.workspace_display
                || drift_identity_changed;

            session.process_id = registration.process_id;
            // Each shared hook is its own correlation. A later registration must not lend
            // its association to an event still waiting on an older connection.
            if registration.terminal_binding.is_some() {
                session.bridge_disconnect_token = random_id();
            }
            session.terminal_binding = registration.terminal_binding.clone();
            session.derived_admission = None;
            session.snapshot.drift = drift;
            session.compatible = registration.compatible;
            session.offered_commands = CommandCapabilities::none();
            session.adapter_active = true;
            session.updated_at = now;
            session
                .workspace_display
                .clone_from(&registration.workspace_display);
            if session.workspace_path.is_none() {
                session
                    .workspace_path
                    .clone_from(&registration.workspace_path);
            }
            if facts_changed {
                session.snapshot.adapter = adapter;
                session.snapshot.control_owner = registration.control_owner.clone();
                session.snapshot.observation = registration.observation.clone();
                session.snapshot.capabilities = capabilities;
                bump_revision(session);
                revision_to_persist = Some(session.snapshot.revision);
                let _ = session.updates.send(AgentServerFrame::ResyncRequired {
                    v: AGENT_PROTOCOL_VERSION,
                    session_id: session_id.clone(),
                    reason_code: "adapter_facts_changed".into(),
                });
            }
            let registered = RegisteredAgentSession {
                session_id: session_id.clone(),
                process_generation,
                snapshot_epoch,
                disconnect_token: session.bridge_disconnect_token.clone(),
            };
            if let Some(route) = revoked_route {
                inner.routes.remove(&route);
            }
            registered
        };
        if let Some(revision) = revision_to_persist {
            self.metadata
                .lock()
                .update_revision_in_memory(&session_id, revision);
            self.flush_metadata()?;
        }
        Ok(Some(registered))
    }

    fn flush_metadata(&self) -> Result<()> {
        let _persist = self.metadata_persist.lock();
        let (path, encoded) = {
            let metadata = self.metadata.lock();
            metadata.encode_for_persist()?
        };
        atomic_write_private(&path, &encoded)
    }

    fn register_new(
        &self,
        registration: NormalizedRegistration,
        sender: Option<mpsc::Sender<BridgeCommandEnvelope>>,
    ) -> Result<RegisteredAgentSession> {
        let registered = {
            let mut inner = self.inner.lock();
            self.register_new_locked(&mut inner, registration, sender, None)?
        };
        self.flush_metadata()?;
        Ok(registered)
    }

    fn register_new_locked(
        &self,
        inner: &mut SupervisorInner,
        registration: NormalizedRegistration,
        sender: Option<mpsc::Sender<BridgeCommandEnvelope>>,
        lineage: Option<BackendLineage>,
    ) -> Result<RegisteredAgentSession> {
        registration
            .validate()
            .map_err(|_| anyhow!("normalized adapter registration is invalid"))?;
        let now = unix_now();
        let process_nonce_digest = {
            let metadata = self.metadata.lock();
            metadata.digest(&registration.process_nonce)
        };
        let mapped_session_id = self
            .metadata
            .lock()
            .mapping_for(&registration.upstream_identity)
            .map(|mapping| mapping.session_id.clone());
        // Superseding a still-registered bridge is an ambiguity boundary. Fence every accepted
        // in-flight command before replacing its sender, and carry the highest in-memory
        // revision into metadata so a same-process reconnect cannot move backward in one epoch.
        let live_revision = if let Some(session_id) = mapped_session_id.as_ref() {
            if let Some(session) = inner.sessions.get_mut(session_id) {
                let in_flight: Vec<_> = session.in_flight_commands.iter().cloned().collect();
                for command_id in in_flight {
                    let receipt = CommandReceipt {
                        command_id,
                        session_id: session_id.clone(),
                        process_generation: session.snapshot.process_generation,
                        snapshot_epoch: session.snapshot.snapshot_epoch,
                        state: "outcome_unknown".into(),
                        updated_at: now,
                        reason_code: Some("bridge_superseded".into()),
                        application_evidence: None,
                    };
                    self.record_and_publish_receipt(session, receipt);
                }
                session.in_flight_commands.clear();
                Some(session.snapshot.revision)
            } else {
                None
            }
        } else {
            None
        };
        // Attached upstream IDs are vendor identities and stay behind a random Ciao mapping.
        // A managed worker is different: its upstream identity is already the random Ciao ID
        // minted by ManagedSessionDirectory before launch. Preserving it keeps lifecycle and
        // live-stream operations on one stable session identity.
        let preferred_session_id = matches!(registration.topology.as_str(), "managed" | "adopted")
            .then_some(registration.upstream_identity.as_str());
        let (session_id, process_generation, snapshot_epoch, revision) =
            self.metadata.lock().register_with_lineage_in_memory(
                &registration.upstream_identity,
                preferred_session_id,
                &process_nonce_digest,
                &registration.adapter_family,
                &registration.adapter_version,
                live_revision,
                now,
                lineage,
            )?;
        let bridge_disconnect_token = random_id();

        let fallback = if registration.topology == "adopted" {
            // Spec 013 §9: adopted continuity is structural — the conversation is resumable
            // by identity, not by a proven route — so the supervisor grants it atomically
            // with the registration, and the descriptor invariant that requires it never
            // sees an intermediate state. The route resolver learns this ID when Resume in
            // Terminal lands (§7).
            TerminalFallback {
                continuity: "resumable_session".into(),
                route_id: Some(random_id()),
                availability_reason: Some("adopted_resume".into()),
                handback_session: None,
                resume_command: None,
            }
        } else {
            TerminalFallback {
                continuity: "unavailable".into(),
                route_id: None,
                availability_reason: Some("route_resolving".into()),
                handback_session: None,
                resume_command: None,
            }
        };
        let mut capabilities = registration.capabilities.clone();
        capabilities.terminal_continuity = fallback.continuity.clone();
        let snapshot = AgentSessionSnapshot {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session_id.clone(),
            snapshot_epoch,
            revision,
            process_generation,
            adapter: AgentAdapterMetadata {
                family: registration.adapter_family.clone(),
                version: registration.adapter_version.clone(),
                compatibility: if registration.compatible {
                    "compatible"
                } else {
                    "unsupported_version"
                }
                .into(),
            },
            drift: drift_note_for(&registration),
            topology: registration.topology.clone(),
            presence: "live".into(),
            stored_reason: None,
            control_owner: registration.control_owner.clone(),
            observation: registration.observation.clone(),
            turn: registration.turn.clone(),
            // Reported by the adapter over the bridge once it is up, never assumed at
            // registration: an adapter that says nothing leaves this absent, and absent
            // means unknown rather than `default`.
            permission_mode: None,
            // Same rule, and it bites harder here: a managed worker has no model until its
            // first turn names one, so there is a real window where the honest answer is that
            // Ciao does not know. The catalogue arrives on the same bridge once the worker has
            // asked the SDK what this account can run.
            model: None,
            effort: None,
            models: None,
            capabilities,
            pending_interactions: Vec::new(),
            timeline_window: TimelineWindow {
                entries: Vec::new(),
                has_older: false,
                history_boundary: registration.history_boundary.clone(),
                oldest_sequence: None,
                newest_sequence: None,
                truncated: false,
            },
            terminal_fallback: fallback,
            latest_command_receipts: self.metadata.lock().receipts_for(
                &session_id,
                process_generation,
                snapshot_epoch,
            ),
        };
        let (updates, _) = broadcast::channel(SUBSCRIPTION_FRAME_CAPACITY);
        {
            // A re-registering process supersedes any other bridge-less session it left
            // behind: an identity change across reconnects would otherwise orphan the old
            // session forever, since its process never reports a clean exit for it.
            let superseded: Vec<String> = inner
                .sessions
                .iter()
                .filter(|(id, session)| {
                    session.bridge_sender.is_none()
                        && session.process_id == registration.process_id
                        && id.as_str() != session_id
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in superseded {
                if let Some(old) = inner.sessions.remove(&id) {
                    if let Some(route_id) = old.route_id {
                        inner.routes.remove(&route_id);
                    }
                    record_ended_verdict(&mut inner.ended, &id);
                }
            }
            // Migrate mappings written by builds that remapped an already-Ciao managed ID.
            // The daemon normally restarts into this code with an empty live directory, but
            // removing an in-memory predecessor too makes the invariant local and complete.
            if let Some(previous_id) = mapped_session_id.as_ref()
                && previous_id != &session_id
                && let Some(old) = inner.sessions.remove(previous_id)
            {
                if let Some(route_id) = old.route_id {
                    inner.routes.remove(&route_id);
                }
                record_ended_verdict(&mut inner.ended, previous_id);
            }
            let mut source_entries = HashMap::new();
            let mut history = Vec::new();
            let mut next_sequence = 1;
            let mut whereabouts = Announced::default();
            let mut code_mode = false;
            if let Some(mut previous) = inner.sessions.remove(&session_id) {
                code_mode = previous.code_mode;
                // What the agent was told belongs to the conversation, not the process: a resumed
                // Claude carries its old notes in its history, so a new process inherits them.
                whereabouts = std::mem::take(&mut previous.whereabouts);
                if let Some(route_id) = previous.route_id.take() {
                    inner.routes.remove(&route_id);
                }
                if previous.snapshot.process_generation == process_generation
                    && previous.snapshot.snapshot_epoch == snapshot_epoch
                {
                    // Same-process reconnect retains only in-memory canonical history and opaque
                    // source mappings. A new process/epoch starts clean and cannot inherit them.
                    source_entries = previous.source_entries;
                    history = previous.history;
                    next_sequence = previous.next_sequence;
                }
            }
            let mut session = LiveSession {
                snapshot,
                workspace_display: registration.workspace_display,
                workspace_path: registration.workspace_path,
                upstream_identity: registration.upstream_identity.clone(),
                bridge_disconnect_token: bridge_disconnect_token.clone(),
                proof_revision: 0,
                process_id: registration.process_id,
                terminal_binding: registration.terminal_binding,
                code_mode,
                derived_admission: None,
                compatible: registration.compatible,
                offered_commands: registration.capabilities.commands,
                bridge_sender: sender,
                adapter_active: true,
                open_run: None,
                directory_reply: None,
                children: Default::default(),
                hook_attention: false,
                source_entries,
                history,
                next_sequence,
                updated_at: now,
                route_id: None,
                in_flight_commands: HashSet::new(),
                updates,
                whereabouts,
            };
            refresh_snapshot_window(&mut session);
            inner.sessions.insert(session_id.clone(), session);
            // A registration is life: whatever end this daemon once observed for the ID, the
            // session is back, and a stale `stopped` verdict must not outlive that fact.
            inner.ended.remove(&session_id);
        }

        Ok(RegisteredAgentSession {
            session_id,
            process_generation,
            snapshot_epoch,
            disconnect_token: bridge_disconnect_token,
        })
    }

    /// The adapter's own word on the mode it is now running under, which is the only truthful
    /// source: a mode can be changed at the vendor's end too, so Ciao never assumes the last
    /// thing it asked for took effect.
    pub(crate) fn update_bridge_permission_mode(&self, session_id: &str, mode: String) {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        if session.snapshot.permission_mode.as_deref() == Some(mode.as_str()) {
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.permission_mode = Some(mode.clone());
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::PermissionMode {
                permission_mode: mode,
            }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    /// The model the adapter says is answering. Same contract as the mode above: reported, not
    /// requested, and idempotent so a worker restating it costs no revision.
    /// Records whether the conversation is in Claude Code's Code Mode, as its transcript says.
    ///
    /// Deliberately not a snapshot delta: what changes is the directory row's takeover offer,
    /// which the phone re-reads with the list, not the open conversation's state.
    pub(crate) fn note_code_mode(&self, session_id: &str, code_mode: bool) {
        if let Some(session) = self.inner.lock().sessions.get_mut(session_id) {
            session.code_mode = code_mode;
        }
    }

    pub(crate) fn update_bridge_model(&self, session_id: &str, model: String) {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        if session.snapshot.model.as_deref() == Some(model.as_str()) {
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.model = Some(model.clone());
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::Model { model }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    pub(crate) fn update_bridge_effort(&self, session_id: &str, effort: String) {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        if session.snapshot.effort.as_deref() == Some(effort.as_str()) {
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.effort = Some(effort.clone());
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::Effort { effort }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    /// The whole catalogue, replaced rather than merged. An adapter reads it once per process,
    /// so this normally fires exactly once; restating an identical list changes no revision.
    pub(crate) fn update_bridge_model_catalogue(
        &self,
        session_id: &str,
        models: Vec<AgentModelOption>,
    ) {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        if session.snapshot.models.as_deref() == Some(models.as_slice()) {
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.models = Some(models.clone());
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::ModelCatalogue { models }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    pub(crate) fn update_bridge_commands(&self, session_id: &str, commands: CommandCapabilities) {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        session.offered_commands = commands.clone();
        // Native commands are bridge-gated, not route-gated: the authenticated bridge stream is
        // the mutation authority, while terminal continuity gates only "Continue in Terminal".
        let effective = if session.compatible && session.bridge_sender.is_some() {
            commands
        } else {
            CommandCapabilities::none()
        };
        if session.snapshot.capabilities.commands == effective {
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.capabilities.commands = effective;
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::Capabilities {
                capabilities: session.snapshot.capabilities.clone(),
            }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    /// A complete bridge snapshot reconciles source entries in one transaction. Existing
    /// subscribers resync instead of receiving a guessed delta assembled from a partial tail.
    /// The transcript Ciao is currently holding for a session, for handing to the session that
    /// replaces it. Bounded by whatever the live window already enforces, so this can never carry
    /// more than the host was already willing to hold.
    pub(crate) fn timeline_for_handover(&self, session_id: &str) -> Vec<TimelineEntry> {
        let inner = self.inner.lock();
        inner
            .sessions
            .get(session_id)
            .map(|session| session.history.clone())
            .unwrap_or_default()
    }

    /// Hold a transcript for a session that has not registered yet. Must be called before the
    /// worker is spawned: its first snapshot consumes this, and a snapshot that arrives first
    /// would leave the history behind for good. Bounded so failed promotions cannot leak buffers.
    pub(crate) fn carry_history_into(&self, session_id: &str, history: Vec<TimelineEntry>) {
        if history.is_empty() {
            return;
        }
        let mut inner = self.inner.lock();
        if inner.carried_history.contains_key(session_id) {
            inner.carried_history_order.retain(|id| id != session_id);
        } else {
            while inner.carried_history.len() >= MAX_CARRIED_HISTORY_ENTRIES {
                let Some(evicted) = inner.carried_history_order.pop_front() else {
                    break;
                };
                inner.carried_history.remove(&evicted);
            }
        }
        inner.carried_history_order.push_back(session_id.to_owned());
        inner.carried_history.insert(session_id.to_owned(), history);
    }

    /// Drops buffered handover history if a promotion fails before its worker ever registers.
    pub(crate) fn discard_carried_history(&self, session_id: &str) {
        let mut inner = self.inner.lock();
        if inner.carried_history.remove(session_id).is_some() {
            inner.carried_history_order.retain(|id| id != session_id);
        }
    }

    /// The snapshot with no word on coverage, which is how the reconcile tests drive it; the
    /// bridge always passes along what the adapter said.
    #[cfg(test)]
    pub(crate) fn replace_bridge_snapshot(
        &self,
        session_id: &str,
        entries: Vec<NormalizedTimelineEntry>,
    ) -> Result<()> {
        self.replace_bridge_snapshot_covering(session_id, entries, None)
    }

    /// [`Self::replace_bridge_snapshot`] with the adapter's word on coverage. `Some(complete)`
    /// sets the session's `history` capability and boundary through [`history_coverage`] —
    /// `full` only if the snapshot held the conversation from its first message and this host's
    /// own bound kept all of it. `None` leaves both as registration set them.
    pub(crate) fn replace_bridge_snapshot_covering(
        &self,
        session_id: &str,
        entries: Vec<NormalizedTimelineEntry>,
        history_complete: Option<bool>,
    ) -> Result<()> {
        if entries.len() > 4096 {
            bail!("bridge snapshot entry count exceeds the host memory bound");
        }
        for entry in &entries {
            entry
                .validate()
                .map_err(|_| anyhow!("normalized bridge entry is invalid"))?;
        }
        {
            let mut inner = self.inner.lock();
            let mut inner_carried = inner.carried_history.remove(session_id);
            if inner_carried.is_some() {
                inner.carried_history_order.retain(|id| id != session_id);
            }
            let session = inner
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| anyhow!("registered session is unavailable"))?;
            let held = held_sequences(session);
            let mut source_ids = HashSet::new();
            let mut history = Vec::with_capacity(entries.len());
            for mut entry in entries {
                source_ids.insert(entry.source_id.clone());
                if let Some(previous_revision) = previous_source_revision(session, &entry.source_id)
                    && entry.source_revision <= previous_revision
                {
                    entry.source_revision = previous_revision.saturating_add(1).max(1);
                }
                history.push(normalize_entry(session, entry));
            }
            history.sort_by_key(|entry| entry.sequence);
            session
                .source_entries
                .retain(|source_id, _| source_ids.contains(source_id));
            // A promoted session inherits the transcript Ciao already had only when the worker could
            // not supply complete history itself. A current managed worker's full snapshot is the
            // authoritative copy of that same conversation; prepending the attached adapter's copy
            // would draw every turn twice under unrelated source IDs. A live-tail fallback still puts
            // the carried entries ahead of the worker's boundary, which is where they happened.
            //
            // Both sides of that fallback were numbered from their own session's counter, so both
            // start at 1. A client requires one strictly increasing order over the window, so the
            // worker's entries are shifted above the inherited ones — and the source mapping and the
            // counter move with them, or the next upsert would reuse a sequence behind the window.
            if session.snapshot.capabilities.history != "full"
                && let Some(carried) = inner_carried.take()
            {
                let carried_count = carried.len() as u64;
                for mapping in session.source_entries.values_mut() {
                    mapping.sequence = mapping.sequence.saturating_add(carried_count);
                }
                for entry in &mut history {
                    entry.sequence = entry.sequence.saturating_add(carried_count);
                }
                session.next_sequence = session.next_sequence.saturating_add(carried_count);
                let mut combined = Vec::with_capacity(carried.len() + history.len());
                for (index, mut entry) in carried.into_iter().enumerate() {
                    entry.sequence = index as u64 + 1;
                    combined.push(entry);
                }
                combined.extend(history);
                history = combined;
            }
            session.history = history;
            // The adapter's word on whether its snapshot was whole, and the host's own bound either
            // way: evicting the start withdraws `full` whatever the adapter said. Run bound eviction
            // *before* `fence_rewritten_history` so an interior eviction (when index 0 stays streaming)
            // bumps `snapshot_epoch`.
            let eviction = enforce_history_bound(session);
            let _ = fence_rewritten_history(&self.metadata, session, &held);
            let cut_by_bound = eviction.any;
            match history_complete {
                Some(complete) => {
                    set_history_coverage(session, complete && !cut_by_bound);
                }
                None if cut_by_bound => {
                    set_history_coverage(session, false);
                }
                None => {}
            }
            bump_revision(session);
            refresh_snapshot_window(session);
            let _ = session.updates.send(AgentServerFrame::ResyncRequired {
                v: AGENT_PROTOCOL_VERSION,
                session_id: session.snapshot.session_id.clone(),
                reason_code: "snapshot_reconciled".into(),
            });
            self.metadata
                .lock()
                .update_revision_in_memory(session_id, session.snapshot.revision);
        }
        self.flush_metadata()?;
        Ok(())
    }

    /// Lays history the adapter read from the vendor's own store beneath what the live tail
    /// already delivered, and says how much of the conversation the session now holds.
    ///
    /// Spec 012 §6 reads a Codex thread's persisted history once, and that read races the live
    /// hook tail — a prompt event landed ~20ms after session start on the grounded machine,
    /// while the read takes about a second. `replace_bridge_snapshot` would drop the live
    /// entries it does not contain, so read entries are numbered beneath them instead, which is
    /// where they happened. A Claude transcript read at registration lands the same way.
    ///
    /// An entry whose source is already present is the same row, not a second one: the live
    /// tail's version of an event is kept unless the authoritative copy repairs it.
    ///
    /// `complete` is the reader's word that it holds the conversation from its first message;
    /// only then does the session advertise `full` history with no boundary. Anything less —
    /// a read window, a canonical bound, this host's own bound — advertises `live_tail` with the
    /// `resume` boundary, the same pair a managed worker's partial resume already sends, so the
    /// phone says the earlier part is in the vendor rather than drawing silence as the start.
    pub(crate) fn backfill_bridge_history(
        &self,
        session_id: &str,
        process_generation: Option<u64>,
        entries: Vec<NormalizedTimelineEntry>,
        complete: bool,
        live_only_prefix: Option<&str>,
    ) -> Result<()> {
        self.reconcile_bridge_history(
            session_id,
            process_generation,
            entries,
            ReconcileMode::Backfill { complete },
            live_only_prefix,
            TurnScope::default(),
        )
    }

    /// Repairs the newest turns from the vendor's own record once a turn has ended.
    ///
    /// Hook delivery is best-effort: a prompt or tool whose delivery missed its budget never
    /// arrives, a lost completion leaves a tool running forever, and a lost display chunk
    /// leaves a reply cut with `adapter_delta_gap`. The transcript has all of it. Rows the
    /// session holds keep their identity and place; a live display row that the record now
    /// names is re-keyed onto it in place, so a finished reply is corrected without being
    /// redrawn. Nothing older than the first row both sides share is touched, and a record
    /// that cannot be aligned with the live tail is left alone rather than guessed into it.
    pub(crate) fn reconcile_bridge_turn(
        &self,
        session_id: &str,
        process_generation: Option<u64>,
        entries: Vec<NormalizedTimelineEntry>,
        live_only_prefix: Option<&str>,
        scope: TurnScope,
    ) -> Result<()> {
        self.reconcile_bridge_history(
            session_id,
            process_generation,
            entries,
            ReconcileMode::Turn {
                from_turn_start: false,
                after: None,
            },
            live_only_prefix,
            scope,
        )
    }

    /// Where the timeline stood when a turn ended: every row created after this belongs to what
    /// came next. Taken when the turn edge is applied, before the reconcile it starts reads
    /// anything, so a prompt that lands in between is not mistaken for part of the ended turn.
    pub(crate) fn whereabouts(&self) -> &Whereabouts {
        &self.whereabouts
    }

    /// Spec 025: the note this session's agent should read with the prompt it is about to answer,
    /// when where its person is has changed since the agent was last told. Locates first, outside
    /// the lock, because the host probe is a subprocess.
    pub(crate) async fn whereabouts_context(&self, session_id: &str) -> Option<String> {
        let evidence = self.whereabouts.observe().await;
        let location = evidence.location();
        let announced = {
            let mut inner = self.inner.lock();
            let session = inner.sessions.get_mut(session_id)?;
            location.and_then(|location| session.whereabouts.on_prompt(location))
        };
        tracing::info!(
            session = %session_id,
            host_input = evidence.host.token(),
            host_idle_ms = ?evidence.host.idle_ms(),
            device_idle_ms = ?evidence.device_idle.map(|idle| idle.as_millis()),
            location = location.map_or("unknown", |location| location.token()),
            announced = announced.is_some(),
            "agent whereabouts evaluated"
        );
        announced.map(crate::whereabouts::note)
    }

    /// Spec 025: the agent's context was rebuilt, so the next prompt says where its person is
    /// again.
    pub(crate) fn reset_whereabouts(&self, session_id: &str) {
        if let Some(session) = self.inner.lock().sessions.get_mut(session_id) {
            session.whereabouts.reset();
        }
    }

    pub(crate) fn turn_mark(&self, session_id: &str) -> Option<TurnMark> {
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        Some(TurnMark {
            snapshot_epoch: session.snapshot.snapshot_epoch,
            next_sequence: session.next_sequence,
        })
    }

    /// Whether the live tail delivered a row under `source_id`.
    pub(crate) fn holds_source(&self, session_id: &str, source_id: &str) -> bool {
        self.inner
            .lock()
            .sessions
            .get(session_id)
            .is_some_and(|session| session.source_entries.contains_key(source_id))
    }

    fn reconcile_bridge_history(
        &self,
        session_id: &str,
        process_generation: Option<u64>,
        authority: Vec<NormalizedTimelineEntry>,
        mode: ReconcileMode,
        live_only_prefix: Option<&str>,
        scope: TurnScope,
    ) -> Result<()> {
        let dirty = {
            let mut inner = self.inner.lock();
            self.reconcile_bridge_history_locked(
                &mut inner,
                session_id,
                process_generation,
                authority,
                mode,
                live_only_prefix,
                scope,
                None,
            )?
        };
        if dirty {
            self.flush_metadata()?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_bridge_history_locked(
        &self,
        inner: &mut SupervisorInner,
        session_id: &str,
        process_generation: Option<u64>,
        authority: Vec<NormalizedTimelineEntry>,
        mode: ReconcileMode,
        live_only_prefix: Option<&str>,
        scope: TurnScope,
        recovery_fence: Option<&SessionFence>,
    ) -> Result<bool> {
        if authority.len() > MAX_HOST_TIMELINE_ENTRIES {
            bail!("bridge history entry count exceeds the host memory bound");
        }
        for entry in &authority {
            entry
                .validate()
                .map_err(|_| anyhow!("normalized bridge history entry is invalid"))?;
        }
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if recovery_fence.is_some_and(|fence| !fence.matches(session)) {
            bail!("recovered history receipt was superseded");
        }
        // A read that finished after its process was replaced describes a conversation this
        // incarnation may not be showing; the new process's own read will land instead.
        if process_generation
            .is_some_and(|generation| generation != session.snapshot.process_generation)
        {
            return Ok(false);
        }
        // A mark taken under another epoch was taken over other numbers; without it, every held
        // row counts as part of the ended turn, which is the old, merely less precise, reading.
        let mode = match mode {
            ReconcileMode::Turn { .. } => ReconcileMode::Turn {
                from_turn_start: scope.from_turn_start,
                after: scope
                    .mark
                    .filter(|mark| mark.snapshot_epoch == session.snapshot.snapshot_epoch)
                    .map(|mark| mark.next_sequence),
            },
            backfill => backfill,
        };
        // A settled display alias names a row the record already names; anchoring is by the
        // record's own source.
        let source_of: HashMap<&str, &str> = session
            .source_entries
            .iter()
            .filter(|(_, mapping)| !mapping.settled)
            .map(|(source, mapping)| (mapping.entry_id.as_str(), source.as_str()))
            .collect();
        let held: Vec<HeldEntry<'_>> = session
            .history
            .iter()
            .map(|entry| HeldEntry {
                entry,
                source: source_of.get(entry.entry_id.as_str()).copied(),
            })
            .collect();
        let Some(plan) = plan_reconcile(&held, &authority, mode, live_only_prefix) else {
            tracing::debug!(
                session = %session_id,
                "vendor history could not be aligned with the live tail; left as delivered"
            );
            return Ok(false);
        };
        let before = held_sequences(session);
        let rewritten = apply_reconcile_plan(session, &plan, &authority);
        let eviction = enforce_history_bound(session);
        let cut_by_bound = eviction.any;
        let fenced = fence_rewritten_history(&self.metadata, session, &before);
        let coverage_changed = match mode {
            ReconcileMode::Backfill { complete } => {
                set_history_coverage(session, complete && !cut_by_bound)
            }
            ReconcileMode::Turn { .. } => cut_by_bound && set_history_coverage(session, false),
        };
        if !rewritten && !fenced && !cut_by_bound && !coverage_changed {
            return Ok(false);
        }
        bump_revision(session);
        refresh_snapshot_window(session);
        let _ = session.updates.send(AgentServerFrame::ResyncRequired {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            reason_code: "history_reconciled".into(),
        });
        self.metadata
            .lock()
            .update_revision_in_memory(session_id, session.snapshot.revision);
        Ok(true)
    }

    pub(crate) fn upsert_bridge_entry(
        &self,
        session_id: &str,
        entry: NormalizedTimelineEntry,
    ) -> Result<()> {
        entry
            .validate()
            .map_err(|_| anyhow!("normalized bridge entry is invalid"))?;
        let mut flush_epoch = false;
        {
            let mut inner = self.inner.lock();
            let session = inner
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| anyhow!("registered session is unavailable"))?;
            let canonical = normalize_entry(session, entry);
            if let Some(existing) = session
                .history
                .iter_mut()
                .find(|candidate| candidate.entry_id == canonical.entry_id)
            {
                if canonical.entry_revision <= existing.entry_revision {
                    return Ok(());
                }
                *existing = canonical.clone();
            } else {
                directory_preview::observe_new_entry(session, &canonical);
                session.history.push(canonical.clone());
                session.history.sort_by_key(|candidate| candidate.sequence);
            }
            let eviction = enforce_history_bound(session);
            let base_revision = session.snapshot.revision;
            bump_revision(session);
            if eviction.interior {
                if eviction.any {
                    set_history_coverage(session, false);
                }
                bump_snapshot_epoch(&self.metadata, session);
                flush_epoch = true;
                refresh_snapshot_window(session);
                let _ = clear_hook_attention(session);
                let _ = session.updates.send(AgentServerFrame::ResyncRequired {
                    v: AGENT_PROTOCOL_VERSION,
                    session_id: session.snapshot.session_id.clone(),
                    reason_code: "history_reconciled".into(),
                });
            } else {
                refresh_snapshot_window(session);
                let attention = clear_hook_attention(session);
                let _ = session.updates.send(entry_delta(
                    session,
                    base_revision,
                    &canonical,
                    attention,
                ));
                publish_evicted_start(session, eviction.any);
            }
        }
        if flush_epoch {
            self.flush_metadata()?;
        }
        Ok(())
    }

    /// Publishes a blocking interaction raised by a managed worker. The turn is
    /// gated by the canonical reducer invariant, never by the adapter.
    pub(crate) fn upsert_bridge_interaction(
        &self,
        session_id: &str,
        interaction: PendingInteraction,
    ) -> Result<()> {
        interaction
            .validate()
            .map_err(|_| anyhow!("normalized bridge interaction is invalid"))?;
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if let Some(existing) = session
            .snapshot
            .pending_interactions
            .iter_mut()
            .find(|candidate| candidate.interaction_id == interaction.interaction_id)
        {
            if interaction.interaction_revision <= existing.interaction_revision {
                return Ok(());
            }
            *existing = interaction.clone();
        } else {
            if session.snapshot.pending_interactions.len() >= MAX_PENDING_INTERACTIONS {
                bail!("pending interactions exceeded their bound");
            }
            session
                .snapshot
                .pending_interactions
                .push(interaction.clone());
        }
        if session.children.turn(&session.snapshot.turn) == session.snapshot.turn
            && !matches!(
                session.snapshot.turn,
                TurnState::Running { .. } | TurnState::AwaitingInteraction { .. }
            )
        {
            session.snapshot.turn = TurnState::AwaitingInteraction {
                run_id: session.snapshot.turn.run_id().cloned(),
            };
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![
                AgentDeltaChange::UpsertInteraction { interaction },
                AgentDeltaChange::Turn {
                    turn: session.visible_turn(),
                },
            ],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
        Ok(())
    }

    /// Resolves an interaction exactly once. A resolution the worker reports for
    /// an already-removed interaction is dropped rather than re-published.
    pub(crate) fn resolve_bridge_interaction(
        &self,
        session_id: &str,
        interaction_id: &str,
        resolution: &str,
    ) -> Result<()> {
        valid_opaque_id(interaction_id)
            .and_then(|()| valid_token(resolution))
            .map_err(|_| anyhow!("normalized bridge resolution is invalid"))?;
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if !session
            .snapshot
            .pending_interactions
            .iter()
            .any(|candidate| candidate.interaction_id == interaction_id)
        {
            return Ok(());
        }
        session
            .snapshot
            .pending_interactions
            .retain(|candidate| candidate.interaction_id != interaction_id);
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        // Resolution hands the turn back to whatever was running, exactly as `clear_hook_attention`
        // already does for the hook-side latch: the run the adapter opened is not erased by the
        // card it raised mid-way. Dropping to `Unknown` here made every answered permission show
        // "Watching" until the worker's next delta. Another still-pending card keeps the latch;
        // with nothing pending and no open run, unknown remains the honest answer.
        if session.snapshot.pending_interactions.is_empty()
            && matches!(
                session.snapshot.turn,
                TurnState::AwaitingInteraction { .. } | TurnState::Unknown { .. }
            )
        {
            session.snapshot.turn = session.open_run.clone().unwrap_or(TurnState::Unknown {
                reason_code: "awaiting_worker_state".into(),
            });
        }
        session.hook_attention = false;
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![
                AgentDeltaChange::RemoveInteraction {
                    interaction_id: interaction_id.to_owned(),
                    resolution: resolution.to_owned(),
                },
                AgentDeltaChange::Turn {
                    turn: session.visible_turn(),
                },
            ],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
        Ok(())
    }

    pub(crate) fn append_bridge_text(
        &self,
        session_id: &str,
        delta: NormalizedTextDelta,
    ) -> Result<()> {
        delta
            .validate()
            .map_err(|_| anyhow!("normalized adapter text delta is invalid"))?;
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if previous_source_revision(session, &delta.source_id)
            .is_some_and(|revision| delta.source_revision <= revision)
            || session
                .source_entries
                .get(&delta.source_id)
                .is_some_and(|mapping| mapping.settled)
        {
            return Ok(());
        }

        let canonical = if let Some(mapping) = session.source_entries.get(&delta.source_id).cloned()
        {
            let existing = session
                .history
                .iter_mut()
                .find(|entry| entry.entry_id == mapping.entry_id)
                .ok_or_else(|| anyhow!("adapter source mapping has no timeline entry"))?;
            if existing.kind != delta.kind {
                bail!("adapter text delta changed entry kind");
            }
            let expected_revision = existing.entry_revision.saturating_add(1);
            let gap = delta.source_revision != expected_revision;
            let TimelineBody::Text { text } = &mut existing.body else {
                bail!("adapter text delta targeted a non-text entry");
            };
            let original_bytes = existing
                .truncation
                .original_bytes
                .and_then(|bytes| usize::try_from(bytes).ok())
                .unwrap_or(text.len())
                .saturating_add(delta.delta.len());
            text.push_str(&delta.delta);
            // The host keeps the whole message up to the retained bound; only the wire copy is
            // cut to a head. Past this bound the text really is gone, and says so.
            let overflowed = truncate_utf8(text, MAX_RETAINED_TEXT_BYTES);
            if !existing.truncation.truncated {
                if gap {
                    existing.truncation = Truncation {
                        truncated: true,
                        reason_code: Some("adapter_delta_gap".into()),
                        original_bytes: Some(original_bytes as u64),
                    };
                } else if delta.truncation.truncated {
                    existing.truncation = delta.truncation.clone();
                }
            }
            if overflowed {
                existing.truncation = Truncation {
                    truncated: true,
                    reason_code: Some("adapter_bound".into()),
                    original_bytes: Some(original_bytes as u64),
                };
            }
            existing.entry_revision = delta.source_revision;
            existing.timestamp = delta.timestamp;
            existing.state = if delta.final_chunk {
                "complete"
            } else {
                "streaming"
            }
            .into();
            existing.clone()
        } else {
            let truncation = if delta.source_revision != 1 && !delta.truncation.truncated {
                Truncation {
                    truncated: true,
                    reason_code: Some("adapter_delta_gap".into()),
                    original_bytes: Some(delta.delta.len() as u64),
                }
            } else {
                delta.truncation
            };
            normalize_entry(
                session,
                NormalizedTimelineEntry {
                    source_id: delta.source_id,
                    source_revision: delta.source_revision,
                    timestamp: delta.timestamp,
                    state: if delta.final_chunk {
                        "complete"
                    } else {
                        "streaming"
                    }
                    .into(),
                    kind: delta.kind,
                    body: TimelineBody::Text { text: delta.delta },
                    truncation,
                },
            )
        };
        if !session
            .history
            .iter()
            .any(|entry| entry.entry_id == canonical.entry_id)
        {
            directory_preview::observe_new_entry(session, &canonical);
            session.history.push(canonical.clone());
            session.history.sort_by_key(|entry| entry.sequence);
        }
        let eviction = enforce_history_bound(session);
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        if eviction.interior {
            if eviction.any {
                set_history_coverage(session, false);
            }
            bump_snapshot_epoch(&self.metadata, session);
            refresh_snapshot_window(session);
            let _ = clear_hook_attention(session);
            let _ = session.updates.send(AgentServerFrame::ResyncRequired {
                v: AGENT_PROTOCOL_VERSION,
                session_id: session.snapshot.session_id.clone(),
                reason_code: "history_reconciled".into(),
            });
            drop(inner);
            self.flush_metadata()?;
            return Ok(());
        }
        refresh_snapshot_window(session);
        let attention = clear_hook_attention(session);
        let _ = session
            .updates
            .send(entry_delta(session, base_revision, &canonical, attention));
        publish_evicted_start(session, eviction.any);
        Ok(())
    }

    /// Where one registered session is working, for a caller that has only its ID.
    ///
    /// Spec 008's review screen is the reason this exists: a diff opened from the Agents tab
    /// names a session rather than a terminal, and the host resolves that to a directory the
    /// same way it resolves every other phone-supplied token — by looking up something it
    /// minted itself. `None` for a managed row, whose path lives in the managed record rather
    /// than in registration (`claude_managed_adapter.rs`), and for an adapter that reports no
    /// path at all.
    pub(crate) fn workspace_path(&self, session_id: &str) -> Option<String> {
        self.inner
            .lock()
            .sessions
            .get(session_id)?
            .workspace_path
            .clone()
    }

    /// What promotion needs from an attached session, or why it cannot have it.
    ///
    /// The vendor session ID is Claude's own, forwarded raw by the hook, so a managed worker
    /// resumes the real conversation rather than being told about it. Refuses while the TUI
    /// still holds the session: two operating-system processes appending to one Claude
    /// session have nothing arbitrating between them, and the result is a silent fork rather
    /// than an error, which is worse.
    pub(crate) fn promotion_target(&self, session_id: &str) -> Result<PromotionTarget, &str> {
        let (workspace_path, upstream_identity, process_id, observed_a_prompt) = {
            let inner = self.inner.lock();
            let session = inner.sessions.get(session_id).ok_or("unknown_session")?;
            if session.snapshot.topology != "attached" {
                return Err("not_attached");
            }
            if session.snapshot.adapter.family != "Claude" {
                // Pi already accepts native control in-process; there is nothing to promote.
                return Err("promotion_unsupported");
            }
            let workspace_path = session
                .workspace_path
                .clone()
                .ok_or("workspace_path_unknown")?;
            // A session that never prompted has nothing in Claude's store to resume, the same
            // condition release refuses on from the other direction.
            //
            // In-memory history alone is not evidence of that. Hook delivery is best-effort and is
            // dropped under load — a single IPC step blowing its deadline loses the frame, and a
            // lost `UserPromptSubmit` never comes back, so a conversation with turns behind it can
            // hold no `user_message` here at all. Refusing on that made a dropped hook cost the
            // whole takeover, permanently, for a session Claude still has on disk. Falling back to
            // the transcript is the same one Ciao already trusts to *name* these rows, so a row
            // showing a title can no longer refuse to be promoted.
            let observed_a_prompt = session
                .history
                .iter()
                .any(|entry| entry.kind == "user_message");
            (
                workspace_path,
                session.upstream_identity.clone(),
                session.process_id,
                observed_a_prompt,
            )
        };
        let resumable = has_resumable_conversation(observed_a_prompt, || {
            crate::claude_transcript::recent_prompt(&upstream_identity, MAX_RECENT_PROMPT_BYTES)
        });
        // A live terminal is no longer a refusal. Taking over means Ciao ends it, which the
        // caller does after this resolves — together with `promotion_preflight`, which settles
        // the reasons this cannot see. Only the launch itself can still fail after the terminal
        // is gone, because it cannot be attempted any earlier.
        Ok(PromotionTarget {
            // The adapter's identity, not Ciao's: resuming Ciao's opaque session ID would
            // ask Claude for a conversation that never existed. Absent entirely when the
            // conversation itself never existed, which starts one rather than refusing.
            vendor_session_id: resumable.then_some(upstream_identity),
            workspace_path,
            process_id,
        })
    }

    /// A live shared terminal's binding is positive ownership evidence even if a vendor
    /// stops holding rollout files. Presentation capabilities never authorize adoption.
    pub(crate) fn adoption_refusal(&self, session_id: &str) -> Option<&'static str> {
        self.inner
            .lock()
            .sessions
            .get(session_id)
            .filter(|session| session.blocks_adoption())
            .map(|_| "terminal_holds_conversation")
    }

    pub(crate) fn thread_adoption_refusal(&self, thread_id: &str) -> Option<&'static str> {
        self.inner
            .lock()
            .sessions
            .values()
            .any(|session| session.upstream_identity == thread_id && session.blocks_adoption())
            .then_some("terminal_holds_conversation")
    }

    /// The live list, with attached rows told which managed session already owns their
    /// conversation.
    ///
    /// Only an attached session's `upstream_identity` is the vendor's own ID — a managed
    /// worker's is the Ciao ID minted before launch — so this match is one-directional by
    /// construction and cannot pair two managed rows with each other.
    pub(crate) fn list_with_managed_owners(
        &self,
        live_vendor_owners: &std::collections::HashMap<String, String>,
    ) -> AgentSessionList {
        self.list_with_prompt_reader(live_vendor_owners, read_transcript_prompt, || {
            (self.code_mode_terminal_only.0)()
        })
    }

    pub(crate) fn list(&self) -> AgentSessionList {
        self.list_with_managed_owners(&HashMap::new())
    }

    fn list_with_prompt_reader(
        &self,
        live_vendor_owners: &HashMap<String, String>,
        read_prompt: impl Fn(&str) -> Option<String>,
        terminal_only: impl FnOnce() -> bool,
    ) -> AgentSessionList {
        // Capture each descriptor and the identity that supplied it together. Transcript I/O
        // enriches only this returned list; a later registration cannot be changed by the read.
        let rows: Vec<_> = self
            .inner
            .lock()
            .sessions
            .values()
            .map(|session| {
                let (mut descriptor, prompt) = descriptor_for(session);
                if descriptor.topology == "attached" {
                    descriptor.managed_session_id =
                        live_vendor_owners.get(&session.upstream_identity).cloned();
                }
                (descriptor, prompt, session.code_mode)
            })
            .collect();
        let terminal_only = std::cell::LazyCell::new(terminal_only);
        let descriptors = rows
            .into_iter()
            .map(|(mut descriptor, prompt, code_mode)| {
                if code_mode && descriptor.takeover.as_deref() == Some("promote") && *terminal_only
                {
                    descriptor.takeover = None;
                    descriptor.takeover_refusal =
                        Some(crate::agent_protocol::CODE_MODE_TERMINAL_ONLY.into());
                }
                descriptor.recent_prompt = prompt.resolve(&read_prompt);
                descriptor
            })
            .collect();
        bounded_session_list(descriptors, 0)
    }

    /// What an ADR 005 notification says about a session: where it is and what it last said. All
    /// of it is sealed under the pairing key, so none of it reaches the relay.
    ///
    /// Both the transcript lookup and the provider's live tab lookup run after the snapshot.
    pub(crate) async fn notification_facts(&self, session_id: &str) -> Option<NotificationFacts> {
        let (mut facts, prompt, proof) = {
            let inner = self.inner.lock();
            let session = inner.sessions.get(session_id)?;
            let facts = NotificationFacts {
                workspace: session.workspace_display.clone(),
                tab: None,
                subject: None,
                reply: recent_reply_for(session),
            };
            let proof = inner
                .routes
                .values()
                .find(|record| record.session_id == session_id)
                .map(|record| record.proof.clone());
            (facts, recent_prompt_for(session, |_| true), proof)
        };
        facts.subject = prompt.resolve(read_transcript_prompt);
        if let Some(proof) = proof {
            facts.tab = self.routes.tab_label(&proof).await;
        }
        Some(facts)
    }

    /// Records that an attached agent is blocked on the person rather than working.
    ///
    /// The `Notification` hook is the only signal an attached session gives for this, so without
    /// it a session that stopped to ask permission still reads as `Unknown` on the phone — the
    /// alert and the session row disagreeing about the same moment. Managed workers report their
    /// own turn authoritatively and are untouched: this only ever moves the turn *into*
    /// `AwaitingInteraction`, and `clear_hook_attention` only ever moves it out when nothing is
    /// actually pending.
    /// An adapter reporting its own turn boundary. Unlike attention, this replaces whatever the
    /// turn was: the worker sees the edges and Ciao does not, so a stale local guess never wins.
    /// A repeat of the current state emits nothing, so a chatty adapter cannot churn revisions.
    ///
    /// Answers whether the turn actually moved. A notification is owed to a turn *edge*, and an
    /// adapter re-reporting the state it is already in must not buzz a phone for it — the rate
    /// gate would usually swallow the repeat, but "usually" is not a fence.
    pub(crate) fn note_bridge_turn(
        &self,
        session_id: &str,
        turn: TurnState,
    ) -> Result<Option<TurnState>> {
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        let before = session.visible_turn();
        if let TurnState::Running { run_id, .. } = &turn
            && session.open_run.as_ref().and_then(TurnState::run_id) != Some(run_id)
        {
            session.directory_reply = None;
        }
        session.open_run = matches!(turn, TurnState::Running { .. }).then(|| turn.clone());
        session.hook_attention = false;
        session.snapshot.turn = turn;
        Ok(publish_turn_if_changed(session, before))
    }

    pub(crate) fn knows_child(&self, registered: &RegisteredAgentSession, id: &str) -> bool {
        self.inner
            .lock()
            .sessions
            .get(&registered.session_id)
            .is_some_and(|s| {
                s.snapshot.snapshot_epoch == registered.snapshot_epoch
                    && s.snapshot.process_generation == registered.process_generation
                    && s.children.contains(id)
            })
    }

    pub(crate) fn note_child_activity(
        &self,
        registered: &RegisteredAgentSession,
        report: crate::child_activity::ChildReport,
    ) -> Result<Option<TurnState>> {
        self.note_family_state(registered, [report], None)
    }

    pub(crate) fn note_family_state(
        &self,
        registered: &RegisteredAgentSession,
        reports: impl IntoIterator<Item = crate::child_activity::ChildReport>,
        parent: Option<TurnState>,
    ) -> Result<Option<TurnState>> {
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(&registered.session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if !session.compatible
            || !session.adapter_active
            || session.snapshot.process_generation != registered.process_generation
            || session.snapshot.snapshot_epoch != registered.snapshot_epoch
        {
            return Ok(None);
        }
        let before = session.visible_turn();
        let now = unix_now();
        let mut applied = false;
        for report in reports {
            applied |= session.children.apply(report, now);
        }
        if let Some(turn) = parent
            && applied
            && session
                .open_run
                .as_ref()
                .and_then(TurnState::run_id)
                .zip(turn.run_id())
                .is_none_or(|(open, stopped)| open == stopped)
        {
            session.open_run = None;
            session.hook_attention = false;
            session.snapshot.turn = turn;
        }
        Ok(publish_turn_if_changed(session, before))
    }

    /// What a vendor notification kind means for the turn (Spec 019, amended 2026-08-19).
    ///
    /// Every kind used to latch `AwaitingInteraction`, so Claude's own 60-second idle reminder —
    /// 104 of the 117 latches in the owner's daemon log, 89 of them right after a `Completed` —
    /// pinned finished sessions at the Lock Screen's highest-priority "Needs input" until the
    /// next timeline entry, which for a walked-away session is never. The kind decides now, and
    /// only a kind that names a person being needed may claim one.
    pub(crate) fn classify_attention_kind(kind: &str) -> AttentionKind {
        match kind {
            "permission_prompt" | "agent_needs_input" => AttentionKind::Latches,
            "idle_prompt" => AttentionKind::ReportsIdle,
            "auth_success" | "agent_completed" | "unspecified" => AttentionKind::Informational,
            _ => AttentionKind::Unrecognized,
        }
    }

    pub(crate) fn note_bridge_attention(&self, session_id: &str, kind: &str) -> Result<()> {
        match Self::classify_attention_kind(kind) {
            AttentionKind::Latches => {}
            AttentionKind::ReportsIdle => return self.note_bridge_idle_report(session_id),
            // Delivered as an alert by the caller; deliberately stateless here. `auth_success`
            // and `agent_completed` latching "needs input" were semantic inversions, and an
            // unrecognized kind asserting one would resurrect them under a new name.
            AttentionKind::Informational | AttentionKind::Unrecognized => return Ok(()),
        }
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if !session.snapshot.pending_interactions.is_empty()
            || matches!(session.snapshot.turn, TurnState::AwaitingInteraction { .. })
        {
            return Ok(());
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.turn = TurnState::AwaitingInteraction { run_id: None };
        session.hook_attention = true;
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::Turn {
                turn: session.visible_turn(),
            }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
        Ok(())
    }

    /// The vendor said it is waiting for input. That is an adapter-reported idle edge, and its
    /// one job is correcting a stranded `Running` claim — a lost `Stop` (6% of closes in the
    /// owner's trace) or an interrupt no hook announces. Measured before being trusted: across
    /// two days of the owner's daemon log, `idle_prompt` arrived 14 times while a turn claimed
    /// `Running`, and not one of those turns ever completed — the reminder only ever followed a
    /// close that was lost, never a turn still in flight. It corrects within ~60 s what the
    /// 15-minute expiry bounded in theory and fired once for in practice.
    ///
    /// It may never outrank `AwaitingInteraction`: a permission prompt left unanswered draws the
    /// same reminder, and "needs input" is the truth there. And it never touches `Completed` or
    /// `Idle` — a clean close stays "done"; this is a correction, not a new lifecycle.
    fn note_bridge_idle_report(&self, session_id: &str) -> Result<()> {
        let mut inner = self.inner.lock();
        let session = inner
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| anyhow!("registered session is unavailable"))?;
        if !matches!(session.snapshot.turn, TurnState::Running { .. }) {
            return Ok(());
        }
        session.open_run = None;
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.turn = TurnState::Idle;
        tracing::info!(
            session = %session.snapshot.session_id,
            "agent stranded turn idled by vendor idle report"
        );
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::Turn {
                turn: session.visible_turn(),
            }],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
        Ok(())
    }

    pub(crate) fn snapshot(&self, session_id: &str) -> Option<AgentSessionSnapshot> {
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        Some(snapshot_for_wire(session))
    }

    pub(crate) fn page(
        &self,
        session_id: &str,
        before_sequence: u64,
        limit: usize,
    ) -> Option<TimelinePage> {
        if limit == 0 || limit > MAX_TIMELINE_PAGE_ENTRIES {
            return None;
        }
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        let candidates: Vec<_> = session
            .history
            .iter()
            .filter(|entry| entry.sequence < before_sequence)
            .rev()
            .take(limit)
            .map(fit_entry_alone)
            .collect();
        let mut entries: Vec<_> = candidates.into_iter().rev().collect();
        while page_bytes(&entries) > MAX_TIMELINE_PAGE_BYTES {
            if !entries.is_empty() {
                entries.remove(0);
            } else {
                break;
            }
        }
        let has_older = entries.first().is_some_and(|first| {
            session
                .history
                .iter()
                .any(|entry| entry.sequence < first.sequence)
        });
        let next = has_older.then(|| {
            entries
                .first()
                .map_or(before_sequence, |entry| entry.sequence)
        });
        Some(TimelinePage {
            v: AGENT_PROTOCOL_VERSION,
            message_type: "agent_timeline_page".into(),
            session_id: session_id.to_owned(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            aggregate_bytes: u32::try_from(page_bytes(&entries)).unwrap_or(u32::MAX),
            entries,
            has_older,
            next_before_sequence: next,
        })
    }

    /// The whole retained body of one text entry, as the frames that answer
    /// `agent.timeline.entry`. `None` for a session or entry this host does not hold — evicted,
    /// never seen, or not text — which the caller refuses as `entry_unavailable`.
    pub(crate) fn entry_body_frames(
        &self,
        session_id: &str,
        entry_id: &str,
    ) -> Option<Vec<AgentServerFrame>> {
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        let entry = session
            .history
            .iter()
            .find(|entry| entry.entry_id == entry_id)?;
        let TimelineBody::Text { text } = &entry.body else {
            return None;
        };
        Some(crate::agent_protocol::entry_body_frames(
            session_id,
            session.snapshot.snapshot_epoch,
            session.snapshot.process_generation,
            entry_id,
            entry.entry_revision,
            entry.truncation.clone(),
            text,
        ))
    }

    /// Whether a session opened on nothing but the marker that earlier history exists — a
    /// resumed managed worker whose own reader refused the transcript. Anything already on the
    /// timeline (a promoted session's carried copy, say) is a different source-ID domain, and
    /// laying a second copy beside it would draw every turn twice.
    pub(crate) fn awaits_history(&self, session_id: &str) -> bool {
        self.inner
            .lock()
            .sessions
            .get(session_id)
            .is_some_and(|session| {
                session.history.is_empty()
                    && session.snapshot.timeline_window.history_boundary.as_deref()
                        == Some("resume")
            })
    }

    /// A snapshot and the stream that continues it, taken under one lock.
    ///
    /// Taken separately, a delta applied between the two reached neither: the snapshot predated
    /// it and the receiver did not exist yet, so a phone sat one revision behind until some
    /// later delta happened to trip its revision check. Every update is published under this
    /// same lock, so here the first frame the receiver sees is exactly the one after this
    /// snapshot's revision.
    pub(crate) fn subscribe_from_snapshot(
        &self,
        session_id: &str,
    ) -> Option<(AgentSessionSnapshot, broadcast::Receiver<AgentServerFrame>)> {
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        Some((snapshot_for_wire(session), session.updates.subscribe()))
    }

    pub(crate) async fn submit_command(&self, command: AgentCommand) -> CommandReceipt {
        self.submit_command_from(command, true).await
    }

    pub(crate) async fn submit_peer_command(&self, command: AgentCommand) -> CommandReceipt {
        self.submit_command_from(command, false).await
    }

    async fn submit_command_from(
        &self,
        command: AgentCommand,
        human_device: bool,
    ) -> CommandReceipt {
        let now = unix_now();
        if command.validate().is_err() {
            return rejected_receipt(&command, "rejected", "invalid_command", now);
        }
        // Spec 025: a paired-device command is the same evidence as a keystroke in one of
        // its terminals. Peer automation must not claim that the person is using the phone.
        if human_device {
            self.whereabouts.note_device_input();
        }
        let (sender, receipt) = {
            let mut inner = self.inner.lock();
            // Duplicate detection and admission share one critical section. Another stream
            // cannot insert a receipt between this lookup and the record-before-forward.
            if let Some(existing) = self.metadata.lock().receipt(&command.command_id) {
                if existing.session_id == command.session_id
                    && existing.snapshot_epoch == command.snapshot_epoch
                    && existing.process_generation == command.expected_generation
                {
                    return existing;
                }
                return rejected_receipt(&command, "rejected", "duplicate_command_id", now);
            }
            let Some(session) = inner.sessions.get_mut(&command.session_id) else {
                return rejected_receipt(&command, "unavailable", "session_unavailable", now);
            };
            let stale = command.snapshot_epoch != session.snapshot.snapshot_epoch
                || command.expected_generation != session.snapshot.process_generation
                || command
                    .expected_revision
                    .is_some_and(|revision| revision != session.snapshot.revision);
            if stale {
                let receipt = rejected_receipt(&command, "stale", "snapshot_stale", now);
                self.record_and_publish_receipt(session, receipt.clone());
                drop(inner);
                let _ = self.flush_metadata();
                return receipt;
            }
            // `AgentCapabilities::permits`, not the inner `commands.permits`. The outer one
            // exists precisely because an interaction response is gated by *interaction*
            // capabilities rather than command ones; the inner one answers `false` for it
            // unconditionally, so reaching past the wrapper refused every Allow and every Deny
            // with `command_not_advertised` and told the phone the message could not be
            // delivered. The distinction was already covered by a unit test on the type — which
            // passed throughout, because the only call site that matters never went through it.
            if !session.snapshot.capabilities.permits(&command.kind) {
                let receipt =
                    rejected_receipt(&command, "unavailable", "command_not_advertised", now);
                self.record_and_publish_receipt(session, receipt.clone());
                drop(inner);
                let _ = self.flush_metadata();
                return receipt;
            }
            let receipt = CommandReceipt {
                command_id: command.command_id.clone(),
                session_id: command.session_id.clone(),
                process_generation: command.expected_generation,
                snapshot_epoch: command.snapshot_epoch,
                state: "sending".into(),
                updated_at: now,
                reason_code: None,
                application_evidence: None,
            };
            self.record_and_publish_receipt(session, receipt.clone());
            session
                .in_flight_commands
                .insert(command.command_id.clone());
            (session.bridge_sender.clone(), receipt)
        };
        if self.flush_metadata().is_err() {
            let rejected =
                rejected_receipt(&command, "unavailable", "receipt_store_unavailable", now);
            let mut inner = self.inner.lock();
            if let Some(session) = inner.sessions.get_mut(&command.session_id) {
                session.in_flight_commands.remove(&command.command_id);
                self.record_and_publish_receipt(session, rejected.clone());
            } else {
                self.metadata
                    .lock()
                    .upsert_receipt_in_memory(rejected.clone());
            }
            return rejected;
        }

        let Some(sender) = sender else {
            return self.mark_outcome_unknown(&command, "bridge_disconnected");
        };
        if sender
            .try_send(BridgeCommandEnvelope {
                command: command.clone(),
            })
            .is_err()
        {
            return self.mark_outcome_unknown(&command, "bridge_backpressure");
        }
        receipt
    }

    pub(crate) fn record_bridge_receipt(
        &self,
        session_id: &str,
        command_id: &str,
        state: &str,
        evidence: Option<&str>,
        reason_code: Option<&str>,
    ) -> Option<CommandReceipt> {
        // `outcome_unknown` is in the union deliberately: it is the worker's honest word for a
        // command whose fate it cannot know (a slash-command prompt the SDK consumed without a
        // replay, a set-model the vendor never answered), and the daemon already publishes the
        // same state from `mark_outcome_unknown`. Dropping it pinned the phone on "accepted"
        // forever — the /status spinner (2026-08-09), and the 2026-08-04 Codex wall that got
        // papered over by calling its unknowns "rejected".
        if valid_opaque_id(command_id).is_err()
            || valid_token(state).is_err()
            || evidence.is_some_and(|value| valid_token(value).is_err())
            || reason_code.is_some_and(|value| valid_token(value).is_err())
            || !matches!(
                state,
                "accepted" | "applied" | "rejected" | "outcome_unknown"
            )
            || (state == "applied" && evidence.is_none())
        {
            return None;
        }
        let receipt = {
            let mut inner = self.inner.lock();
            let session = inner.sessions.get_mut(session_id)?;
            if !session.in_flight_commands.contains(command_id) {
                return session
                    .snapshot
                    .latest_command_receipts
                    .iter()
                    .find(|receipt| receipt.command_id == command_id)
                    .cloned();
            }
            let receipt = CommandReceipt {
                command_id: command_id.to_owned(),
                session_id: session_id.to_owned(),
                process_generation: session.snapshot.process_generation,
                snapshot_epoch: session.snapshot.snapshot_epoch,
                state: state.into(),
                updated_at: unix_now(),
                reason_code: reason_code.map(str::to_owned),
                application_evidence: evidence.map(str::to_owned),
            };
            self.record_and_publish_receipt(session, receipt.clone());
            // Unknown is as final as applied or rejected: the peer has said its last word about
            // this command, and an entry left in flight would leak until the session ends.
            if matches!(state, "applied" | "rejected" | "outcome_unknown") {
                session.in_flight_commands.remove(command_id);
            }
            receipt
        };
        self.flush_metadata().ok()?;
        Some(receipt)
    }

    fn settle_in_flight_commands(&self, session: &mut LiveSession, reason_code: &str) -> bool {
        let in_flight: Vec<_> = session.in_flight_commands.drain().collect();
        let dirty = !in_flight.is_empty();
        for command_id in in_flight {
            let receipt = CommandReceipt {
                command_id,
                session_id: session.snapshot.session_id.clone(),
                process_generation: session.snapshot.process_generation,
                snapshot_epoch: session.snapshot.snapshot_epoch,
                state: "outcome_unknown".into(),
                updated_at: unix_now(),
                reason_code: Some(reason_code.into()),
                application_evidence: None,
            };
            self.record_and_publish_receipt(session, receipt);
        }
        dirty
    }

    pub(crate) fn bridge_disconnected(
        &self,
        session_id: &str,
        disconnect_token: &str,
        process_exited: bool,
    ) {
        let dirty = {
            let mut inner = self.inner.lock();
            let Some(session) = inner.sessions.get_mut(session_id) else {
                return;
            };
            if session.bridge_disconnect_token != disconnect_token {
                return;
            }
            if process_exited {
                let dirty = self.settle_in_flight_commands(session, "bridge_disconnected");
                if let Some(route_id) = session.route_id.take() {
                    inner.routes.remove(&route_id);
                }
                inner.sessions.remove(session_id);
                record_ended_verdict(&mut inner.ended, session_id);
                dirty
            } else {
                session.bridge_sender = None;
                session.adapter_active = false;
                let mut dirty = self.settle_in_flight_commands(session, "bridge_disconnected");
                let topology_changed = session.snapshot.topology == "adopted";
                if topology_changed {
                    // An abrupt bridge loss ends the hold as surely as a clean release; the record
                    // left behind takes the attached shape, mirroring end_adopted_session, so the
                    // adopted-implies-resumable invariant never sees a downgraded row. Because
                    // SessionDelta cannot mutate `topology`, bump the epoch and request a resync.
                    session.snapshot.topology = "attached".into();
                }
                let cleared_interactions: Vec<String> = session
                    .snapshot
                    .pending_interactions
                    .drain(..)
                    .map(|interaction| interaction.interaction_id)
                    .collect();
                if topology_changed {
                    bump_snapshot_epoch(&self.metadata, session);
                    dirty = true;
                    downgrade_session_requiring_resync(session, "bridge_disconnected");
                } else {
                    downgrade_session_clearing(
                        session,
                        "bridge_disconnected",
                        cleared_interactions,
                    );
                }
                dirty
            }
        };
        if dirty {
            let _ = self.flush_metadata();
        }
    }

    pub(crate) fn end_observed_session(&self, session_id: &str, process_generation: u64) {
        let mut inner = self.inner.lock();
        let route_id = {
            let Some(session) = inner.sessions.get_mut(session_id) else {
                return;
            };
            if session.bridge_sender.is_some()
                || session.snapshot.process_generation != process_generation
            {
                return;
            }
            session.adapter_active = false;
            let route_id = session.route_id.take();
            downgrade_session(session, "session_ended");
            route_id
        };
        if let Some(route_id) = route_id {
            inner.routes.remove(&route_id);
        }
        // The row stays in the map for the Agents list, but its turn is now `Unknown` forever.
        // The verdict is what lets a Live Activity row say `stopped` instead — the vendor
        // announced this end; `/clear` keeps the process alive, so the pid sweep never would.
        record_ended_verdict(&mut inner.ended, session_id);
    }

    /// Ends an adopted session on release (Spec 013 §5). The session becomes the user's own
    /// unheld conversation again, which is the attached shape — the flip happens before the
    /// downgrade so the adopted live-and-resumable invariant never sees downgraded values.
    /// The raw Codex thread behind an attached session row, when that is what the row is.
    /// Pick-up resolves the row a person actually tapped — live tail, ended record, either —
    /// back to its conversation, instead of requiring them to find a twin row.
    pub(crate) fn codex_thread_for_session(&self, session_id: &str) -> Option<String> {
        let inner = self.inner.lock();
        let session = inner.sessions.get(session_id)?;
        (session.snapshot.adapter.family == "Codex" && session.snapshot.topology == "attached")
            .then(|| session.upstream_identity.clone())
    }

    /// Whether any session — live or record — speaks for this upstream identity. The discovery
    /// merge uses it so one conversation is one row: the attached row carries the pick-up
    /// verb, and a duplicate unheld row never appears beside it.
    pub(crate) fn has_upstream(&self, upstream_identity: &str) -> bool {
        let inner = self.inner.lock();
        inner
            .sessions
            .values()
            .any(|session| session.upstream_identity == upstream_identity)
    }

    pub(crate) fn end_adopted_session(
        &self,
        session_id: &str,
        process_generation: u64,
        reason: &str,
    ) {
        {
            let mut inner = self.inner.lock();
            let route_id = {
                let Some(session) = inner.sessions.get_mut(session_id) else {
                    return;
                };
                if session.snapshot.topology != "adopted"
                    || session.snapshot.process_generation != process_generation
                {
                    return;
                }
                session.bridge_sender = None;
                session.adapter_active = false;
                let _ = self.settle_in_flight_commands(session, reason);
                let route_id = session.route_id.take();
                session.snapshot.topology = "attached".into();
                session.snapshot.pending_interactions.clear();
                bump_snapshot_epoch(&self.metadata, session);
                downgrade_session_requiring_resync(session, reason);
                route_id
            };
            if let Some(route_id) = route_id {
                inner.routes.remove(&route_id);
            }
        }
        let _ = self.flush_metadata();
    }

    pub(crate) async fn terminal_plan(
        &self,
        route_id: &str,
        expected_session: &str,
        expected_generation: u64,
    ) -> Option<PendingAgentTerminal> {
        self.terminal_plan_with(route_id, expected_session, expected_generation, |proof| {
            let routes = self.routes.clone();
            async move { routes.terminal_plan(&proof).await }
        })
        .await
    }

    async fn terminal_plan_with<P, Fut>(
        &self,
        route_id: &str,
        expected_session: &str,
        expected_generation: u64,
        plan: P,
    ) -> Option<PendingAgentTerminal>
    where
        P: FnOnce(AgentRouteProof) -> Fut,
        Fut: std::future::Future<Output = Result<AgentTerminalPlan, RouteCheck>>,
    {
        if valid_opaque_id(route_id).is_err() {
            return None;
        }
        let (record, fence) = {
            let inner = self.inner.lock();
            let record = inner.routes.get(route_id)?.clone();
            let fence = SessionFence::capture(inner.sessions.get(&record.session_id)?);
            (record, fence)
        };
        if record.session_id != expected_session
            || record.process_generation != expected_generation
            || !self.route_record_is_current(route_id, &record)
        {
            return None;
        }
        if !self.revalidate_terminal_binding(&record.session_id).await {
            return None;
        }
        if !self.route_record_is_current(route_id, &record) {
            return None;
        }
        let plan = plan(record.proof.clone()).await;
        if !self.revalidate_terminal_binding(&record.session_id).await
            || !self.route_record_is_current(route_id, &record)
            || !self
                .inner
                .lock()
                .sessions
                .get(&record.session_id)
                .is_some_and(|s| fence.matches(s))
        {
            return None;
        }
        // An open is refused unless proven current right now, but only a disproof revokes:
        // an open that could not get an answer leaves the route for the sweep to settle.
        if matches!(plan, Err(RouteCheck::Disproved)) {
            self.downgrade_if_current(route_id, &fence, "route_invalidated");
        }
        plan.ok().map(|plan| PendingAgentTerminal {
            plan,
            route_id: route_id.into(),
            record,
            fence,
        })
    }

    fn terminal_open_is_current(&self, pending: &PendingAgentTerminal) -> bool {
        let inner = self.inner.lock();
        inner.routes.get(&pending.route_id) == Some(&pending.record)
            && inner
                .sessions
                .get(&pending.record.session_id)
                .is_some_and(|session| {
                    pending.fence.matches(session)
                        && session.route_id.as_ref() == Some(&pending.route_id)
                })
    }

    pub(crate) async fn revalidate_terminal_open(&self, pending: &PendingAgentTerminal) -> bool {
        self.revalidate_terminal_open_with(pending, |proof| async move {
            self.routes.revalidate(&proof).await
        })
        .await
    }

    async fn revalidate_terminal_open_with<F, Fut>(
        &self,
        pending: &PendingAgentTerminal,
        provider: F,
    ) -> bool
    where
        F: FnOnce(AgentRouteProof) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        self.terminal_open_is_current(pending)
            && self
                .revalidate_terminal_binding(&pending.record.session_id)
                .await
            && provider(pending.record.proof.clone()).await
            && self
                .revalidate_terminal_binding(&pending.record.session_id)
                .await
            && self.terminal_open_is_current(pending)
    }

    /// Recheck the token itself after asynchronous inspection, not just the session's newest
    /// association. A fresh registration may have revoked it while provider I/O was pending.
    fn route_record_is_current(&self, route_id: &str, record: &RouteRecord) -> bool {
        let inner = self.inner.lock();
        inner.routes.get(route_id) == Some(record)
            && inner
                .sessions
                .get(&record.session_id)
                .is_some_and(|session| {
                    session.route_id.as_deref() == Some(route_id)
                        && session.snapshot.process_generation == record.process_generation
                        && session.terminal_binding == record.terminal_binding
                })
    }

    /// Serialize a shared hook's final proof/application with observer registration. Status
    /// and provider invalidation still use the CAS below; this guard is not ownership proof.
    pub(crate) async fn shared_hook_guard(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.registration_gate.clone().lock_owned().await
    }

    pub(crate) fn finish_readonly_hook_association(
        &self,
        registered: &RegisteredAgentSession,
        expected: &TerminalBinding,
        fresh: Option<TerminalBinding>,
    ) -> Option<RegisteredAgentSession> {
        // Hook bodies carry no UI cursor/epoch. Only fresh, complete endpoint proof may
        // mint a current-epoch receipt for this SAME opaque connection and process. History
        // reconciliation can change its epoch without replacing that connection. Never
        // refresh an old command/cursor, borrow another registration, or retry a failed CAS.
        let mut current = registered.clone();
        if let Some(proof) = fresh.as_ref() {
            if !expected.same_incarnations(proof) || proof.generation < expected.generation {
                return None;
            }
            let inner = self.inner.lock();
            let session = inner.sessions.get(&registered.session_id)?;
            if session.snapshot.process_generation != registered.process_generation
                || session.bridge_disconnect_token != registered.disconnect_token
                || session.terminal_binding.as_ref() != Some(expected)
            {
                return None;
            }
            current.snapshot_epoch = session.snapshot.snapshot_epoch;
        }
        // Atomic CAS retains the epoch check against the explicitly issued current receipt;
        // even a concurrent change after issuance refuses rather than replaying the event.
        self.commit_readonly_hook_association(&current, expected, fresh)
            .then_some(current)
    }

    fn commit_readonly_hook_association(
        &self,
        registered: &RegisteredAgentSession,
        expected: &TerminalBinding,
        fresh: Option<TerminalBinding>,
    ) -> bool {
        let mut inner = self.inner.lock();
        let Some(session) = inner.sessions.get_mut(&registered.session_id) else {
            return false;
        };
        if session.snapshot.process_generation != registered.process_generation
            || session.snapshot.snapshot_epoch != registered.snapshot_epoch
            || session.bridge_disconnect_token != registered.disconnect_token
            || session.terminal_binding.as_ref() != Some(expected)
        {
            return false;
        }
        let Some(fresh) = fresh else {
            if let Some(old) = inner.sessions.remove(&registered.session_id) {
                if let Some(route) = old.route_id {
                    inner.routes.remove(&route);
                }
                record_ended_verdict(&mut inner.ended, &registered.session_id);
            }
            return false;
        };
        // The resolver, not this commit, supplies kernel-peer/foreground/attachment proof.
        // Only the aggregate selection generation may advance; this is never a route-use
        // exception. Old tokens are revoked even when both samples surround a focus ABA.
        if !expected.same_incarnations(&fresh) || fresh.generation < expected.generation {
            return false;
        }
        session.proof_revision = session.proof_revision.saturating_add(1);
        if fresh != *expected {
            let revoked = session.route_id.take();
            session.terminal_binding = Some(fresh.clone());
            downgrade_route(session, "terminal_binding_changed");
            if let Some(candidate) = inner.shared_recovery.get_mut(&registered.session_id) {
                candidate.registration.terminal_binding = Some(fresh);
                candidate.ticket = random_id();
            }
            if let Some(route) = revoked {
                inner.routes.remove(&route);
            }
        }
        true
    }

    /// A shared hook's writer may outlive its terminal selection. Keep that independently
    /// authenticated association live only while its complete generation still agrees.
    pub(crate) async fn revalidate_terminal_binding(&self, session_id: &str) -> bool {
        self.revalidate_terminal_binding_with(session_id, |proof, binding| async move {
            match crate::storage::CiaoPaths::discover() {
                Ok(paths) => proof.revalidate(&paths, &binding).await,
                Err(_) => false,
            }
        })
        .await
    }

    async fn revalidate_terminal_binding_with<F, Fut>(&self, session_id: &str, native: F) -> bool
    where
        F: FnOnce(Arc<dyn DerivedAdmissionProof>, TerminalBinding) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let (fence, derived) = {
            let inner = self.inner.lock();
            let Some(session) = inner.sessions.get(session_id) else {
                return false;
            };
            (
                SessionFence::capture(session),
                session.derived_admission.clone(),
            )
        };
        let Some(binding) = fence.binding.as_ref() else {
            return true;
        };
        let image_current = match derived {
            Some(proof) => native(proof, binding.clone()).await,
            None => true,
        };
        if image_current && self.terminal_binding_probe.revalidate(binding).await {
            return self
                .inner
                .lock()
                .sessions
                .get(session_id)
                .is_some_and(|session| fence.matches(session));
        }
        let _guard = self.shared_hook_guard().await;
        self.remove_terminal_binding_if_current(&fence);
        false
    }

    fn remove_terminal_binding_if_current(&self, fence: &SessionFence) {
        let session_id = &fence.registered.session_id;
        let mut inner = self.inner.lock();
        if !inner
            .sessions
            .get(session_id)
            .is_some_and(|session| fence.matches(session))
        {
            return;
        }
        if let Some(old) = inner.sessions.remove(session_id) {
            if let Some(route) = old.route_id {
                inner.routes.remove(&route);
            }
            record_ended_verdict(&mut inner.ended, session_id);
        }
    }

    /// Removes sessions whose registered process no longer exists. A killed persistent bridge
    /// and a killed process-scoped observer both need this bounded fallback because neither is
    /// guaranteed to deliver its explicit shutdown event.
    pub(crate) fn sweep_dead_sessions(&self) {
        let mut dirty = false;
        {
            let mut inner = self.inner.lock();
            let dead: Vec<String> = inner
                .sessions
                .iter()
                .filter(|(_, session)| !process_exists(session.process_id))
                .map(|(id, _)| id.clone())
                .collect();
            for id in dead {
                if let Some(mut old) = inner.sessions.remove(&id) {
                    dirty |= self.settle_in_flight_commands(&mut old, "process_exited");
                    if let Some(route_id) = old.route_id {
                        inner.routes.remove(&route_id);
                    }
                    record_ended_verdict(&mut inner.ended, &id);
                }
            }
        }
        if dirty {
            let _ = self.flush_metadata();
        }
    }

    /// Session IDs this daemon watched end, for the Live Activity projection. A selected row
    /// whose session is simply absent stays `unknown` — absence proves nothing — but one the
    /// daemon saw die or heard end may honestly say `stopped`.
    pub(crate) fn ended_session_ids(&self) -> HashSet<String> {
        self.inner.lock().ended.keys().cloned().collect()
    }

    /// Withdraws a working claim whose evidence has aged out (Spec 019 §3).
    ///
    /// A turn edge from a hook adapter rides a transient, fire-and-forget connection: roughly one
    /// delivery in thirty-five is lost to the delivery deadline, and a lost close leaves a session
    /// claiming work it finished. This is the bound on that. It only ever *withdraws* — the sole
    /// state it can produce is `Unknown` — because deriving `Idle` from silence would be exactly
    /// the inference ADR 003 forbids, while admitting the evidence is stale is a fact about Ciao.
    ///
    /// Scoped by structure, not by vendor: only a session with no persistent bridge can strand a
    /// claim this way. A bridge that dies takes its session's turn down with it through
    /// `downgrade_session`, so Pi, managed, and adopted sessions are never candidates and a long
    /// authoritative turn is never demoted.
    pub(crate) fn expire_stale_turn_claims(&self) {
        let now = unix_now();
        let mut inner = self.inner.lock();
        for session in inner.sessions.values_mut() {
            if session.bridge_sender.is_some() {
                continue;
            }
            let before = session.visible_turn();
            session.children.expire(now, TURN_CLAIM_EXPIRY_SECONDS);
            if matches!(session.snapshot.turn, TurnState::Running { .. })
                && now.saturating_sub(session.updated_at) >= TURN_CLAIM_EXPIRY_SECONDS
            {
                session.open_run = None;
                session.snapshot.turn = TurnState::Unknown {
                    reason_code: "turn_claim_expired".into(),
                };
                tracing::info!(session = %session.snapshot.session_id, "agent turn claim expired");
            }
            publish_turn_if_changed(session, before);
        }
    }

    /// Revalidates every live route without holding the supervisor lock across provider I/O.
    /// The daemon calls this periodically so a replaced pane removes native controls even when
    /// no command or terminal request happens to expose the loss first.
    pub(crate) async fn revalidate_live_routes(&self) {
        let probe = self.terminal_binding_probe.clone();
        self.revalidate_shared_with(|directory| {
            let probe = probe.clone();
            async move { probe.live_bindings(&directory).await }
        })
        .await;
        self.revalidate_provider_routes().await;
    }

    async fn revalidate_shared_with<F, Fut>(&self, mut discover: F)
    where
        F: FnMut(PathBuf) -> Fut,
        Fut: std::future::Future<Output = Vec<TerminalBinding>>,
    {
        // A live TUI can change its displayed thread without exiting or moving panes. Such
        // a change invalidates the observation itself, including rows with no resolved route.
        let mut directories: HashMap<PathBuf, Vec<_>> = HashMap::new();
        for (id, session) in &self.inner.lock().sessions {
            if let Some(binding) = &session.terminal_binding {
                directories
                    .entry(binding.status_directory.clone())
                    .or_default()
                    .push((id.clone(), SessionFence::capture(session)));
            }
        }
        // A single discovery already inspects every TUI in this directory. Sharing it across
        // this sweep keeps N live conversations from causing N full process/socket scans.
        for (directory, recorded) in directories {
            let current = discover(directory).await;
            let _guard = self.shared_hook_guard().await;
            for (_, fence) in recorded {
                if !current.contains(fence.binding.as_ref().unwrap()) {
                    self.remove_terminal_binding_if_current(&fence);
                }
            }
        }
    }

    async fn revalidate_provider_routes(&self) {
        self.revalidate_providers_with(
            |proof| {
                let routes = self.routes.clone();
                async move { routes.check(&proof).await }
            },
            |process_id| {
                let routes = self.routes.clone();
                async move { routes.resolve(process_id).await }
            },
        )
        .await;
    }

    async fn revalidate_providers_with<F, Fut, R, RFut>(&self, mut inspect: F, mut resolve: R)
    where
        F: FnMut(AgentRouteProof) -> Fut,
        Fut: std::future::Future<Output = RouteCheck> + Send + 'static,
        R: FnMut(u32) -> RFut,
        RFut: std::future::Future<Output = Option<AgentRouteProof>>,
    {
        let records: Vec<_> = {
            let inner = self.inner.lock();
            inner
                .routes
                .iter()
                .filter_map(|(route_id, record)| {
                    Some((
                        route_id.clone(),
                        record.clone(),
                        SessionFence::capture(inner.sessions.get(&record.session_id)?),
                    ))
                })
                .collect()
        };
        let mut checks = JoinSet::new();
        for (route_id, record, fence) in records {
            let inspection = inspect(record.proof);
            checks.spawn(async move {
                let verdict = inspection.await;
                (route_id, fence, verdict)
            });
        }
        while let Some(Ok((route_id, fence, verdict))) = checks.join_next().await {
            match verdict {
                RouteCheck::Current => {
                    self.inner.lock().unanswered_routes.remove(&route_id);
                }
                RouteCheck::Unanswered => {
                    if self.unanswered_window_open(&route_id, &fence) {
                        continue;
                    }
                    self.downgrade_if_current(&route_id, &fence, "route_unanswered");
                }
                RouteCheck::Disproved => {
                    // Re-resolve now rather than publish `unavailable` and wait for recovery:
                    // an Orca relaunch disproves every held proof while every pane lives on.
                    // Unlike `refresh_route_for`, this does not recheck a shared Codex binding
                    // around the resolve. `revalidate_shared_with` checked it earlier in this
                    // same sweep, and the commit is fenced on the binding captured before the
                    // inspection.
                    match resolve(fence.process_id).await {
                        Some(proof) => self.replace_route_if_current(&route_id, &fence, proof),
                        None => self.downgrade_if_current(&route_id, &fence, "route_invalidated"),
                    }
                }
            }
        }
        let mut inner = self.inner.lock();
        let SupervisorInner {
            routes,
            unanswered_routes,
            ..
        } = &mut *inner;
        unanswered_routes.retain(|route_id, _| routes.contains_key(route_id));
    }

    /// Retries sessions that are live but hold no route. Resolution is attempted exactly once,
    /// at registration, and an observer re-registers into `refresh_observer_registration`, which
    /// returns before reaching it — so a single lost attempt left the session with no Continue in
    /// Terminal and no terminal-preferring notification for the rest of its life. Measured
    /// 2026-08-19: the same pid and pane resolved, failed, then resolved again across three
    /// daemon starts, and the failing one stuck.
    ///
    /// Bounded by the caller's interval rather than per-session state: a session with genuinely
    /// no pane costs one resolve per interval, against the per-second revalidation that every
    /// session holding a route already pays.
    pub(crate) async fn recover_missing_routes(&self) {
        let candidates: Vec<String> = {
            let inner = self.inner.lock();
            inner
                .sessions
                .iter()
                .filter(|(_, session)| {
                    session.adapter_active
                        && session.route_id.is_none()
                        && session.snapshot.topology != "adopted"
                })
                .map(|(session_id, _)| session_id.clone())
                .collect()
        };
        for session_id in candidates {
            self.refresh_route(&session_id).await;
        }
    }

    /// Test driver for same-TUI peer controls; production polling lives in agent_bridge.
    #[cfg(test)]
    async fn recover_known_shared(&self) {
        let probe = self.terminal_binding_probe.clone();
        self.recover_shared_with(|directory| {
            let probe = probe.clone();
            async move { probe.live_bindings(&directory).await }
        })
        .await;
    }

    #[cfg(test)]
    async fn recover_shared_with<F, Fut>(&self, mut discover: F)
    where
        F: FnMut(PathBuf) -> Fut,
        Fut: std::future::Future<Output = Vec<TerminalBinding>>,
    {
        let mut directories: HashMap<PathBuf, Vec<_>> = HashMap::new();
        for receipt in self.shared_recovery_receipts() {
            if let Some(directory) = receipt.directory() {
                directories
                    .entry(directory.to_owned())
                    .or_default()
                    .push(receipt);
            }
        }
        for (directory, receipts) in directories {
            let bindings = discover(directory).await;
            for receipt in receipts {
                let Some(candidate) = &receipt.candidate else {
                    continue;
                };
                let old = candidate.registration.terminal_binding.as_ref().unwrap();
                let mut matches = bindings.iter().filter(|fresh| {
                    old.same_incarnations(fresh) && fresh.generation >= old.generation
                });
                let Some(fresh) = matches.next().cloned() else {
                    continue;
                };
                if matches.next().is_some() {
                    continue;
                }
                let mut registration = candidate.registration.clone();
                registration.terminal_binding = Some(fresh);
                let _ = self.commit_shared_recovery(&receipt, registration, None);
            }
        }
    }

    /// Which agent session each live pane holds, keyed the way a workspace tab row names itself.
    /// The snapshot builder uses this to say "this tab is that conversation", which is the only
    /// thing that lets a terminal attached from the Hosts tab offer the controls a terminal
    /// opened at an agent route already offers.
    ///
    /// Read off `routes`, which `revalidate_live_routes` clears of a disproved route at once and
    /// of an unanswered one after `ROUTE_UNANSWERED_WINDOW`. So a pane can stay annotated for
    /// that window while its provider cannot answer. Opening it still requires fresh proof.
    /// A pane the proof cannot name a tab for is simply absent; the tab lists unannotated.
    pub(crate) fn agent_tabs(&self) -> AgentTabIndex {
        self.inner
            .lock()
            .routes
            .values()
            .filter_map(|record| Some((record.proof.tab_key()?, record.session_id.clone())))
            .collect()
    }

    pub(crate) fn session_for_route(&self, route_id: &str) -> Option<(String, u64)> {
        let inner = self.inner.lock();
        let route = inner.routes.get(route_id)?;
        Some((route.session_id.clone(), route.process_generation))
    }

    async fn refresh_route(&self, session_id: &str) {
        self.refresh_route_for(session_id, None).await;
    }

    async fn refresh_route_for(&self, session_id: &str, expected: Option<&SessionFence>) {
        let captured = {
            let inner = self.inner.lock();
            inner
                .sessions
                .get(session_id)
                // Adopted continuity is structural (Spec 013 §9): granted at registration,
                // revoked only by release. The resolver can never prove a pane behind the
                // daemon's own vendor child, and its None verdict must not rewrite the grant
                // — one adopted-and-unavailable row makes phones reject the whole list.
                .filter(|session| session.adapter_active && session.snapshot.topology != "adopted")
                .map(|session| (SessionFence::capture(session), session.route_id.clone()))
        };
        let Some((route_fence, expected_route)) = captured else {
            return;
        };
        if expected.is_some_and(|expected| *expected != route_fence)
            || !self.revalidate_terminal_binding(session_id).await
        {
            return;
        }
        let process_id = route_fence.process_id;
        let proof = self.routes.resolve(process_id).await;
        if !self.revalidate_terminal_binding(session_id).await {
            return;
        }
        self.commit_route_refresh(session_id, &route_fence, expected_route.as_deref(), proof);
    }

    /// Commits one resolution as the session's route. `expected_route` is the route the
    /// resolution set out to replace: a slower resolution that finishes after another one
    /// committed must not overwrite it, and above all a late miss must not revoke a route
    /// minted after it started.
    fn commit_route_refresh(
        &self,
        session_id: &str,
        route_fence: &SessionFence,
        expected_route: Option<&str>,
        proof: Option<AgentRouteProof>,
    ) {
        let process_id = route_fence.process_id;
        let route_verdict = match proof.as_ref() {
            Some(proof) => proof.continuity().wire(),
            None => "none",
        };
        let mut inner = self.inner.lock();
        if !inner.sessions.get(session_id).is_some_and(|session| {
            session.adapter_active
                && route_fence.matches(session)
                && session.route_id.as_deref() == expected_route
        }) {
            return;
        }
        let old_route = inner
            .sessions
            .get_mut(session_id)
            .and_then(|session| session.route_id.take());
        if let Some(old_route) = old_route {
            inner.routes.remove(&old_route);
            inner.unanswered_routes.remove(&old_route);
        }
        let Some(session) = inner.sessions.get_mut(session_id) else {
            return;
        };
        // Commands follow the bridge, not the route: a session with no provable terminal
        // context still accepts native prompts over the authenticated bridge stream.
        let commands = if session.compatible && session.bridge_sender.is_some() {
            session.offered_commands.clone()
        } else {
            CommandCapabilities::none()
        };
        let (fallback, route_record) = match proof {
            Some(proof) => {
                let route_id = random_id();
                let continuity = proof.continuity();
                session.route_id = Some(route_id.clone());
                (
                    TerminalFallback {
                        continuity: continuity.wire().into(),
                        route_id: Some(route_id.clone()),
                        availability_reason: (continuity == RouteContinuity::WorkspaceOnly)
                            .then(|| "exact_context_unqualified".into()),
                        handback_session: None,
                        resume_command: None,
                    },
                    Some((
                        route_id,
                        RouteRecord {
                            session_id: session_id.to_owned(),
                            process_generation: session.snapshot.process_generation,
                            terminal_binding: session.terminal_binding.clone(),
                            proof,
                        },
                    )),
                )
            }
            None => (
                TerminalFallback {
                    continuity: "unavailable".into(),
                    route_id: None,
                    availability_reason: Some("durable_context_unavailable".into()),
                    handback_session: None,
                    resume_command: None,
                },
                None,
            ),
        };
        if route_record.is_none()
            && session.snapshot.terminal_fallback == fallback
            && session.snapshot.capabilities.terminal_continuity == fallback.continuity
            && session.snapshot.capabilities.commands == commands
        {
            tracing::debug!(
                session = session_id,
                pid = process_id,
                route = route_verdict,
                "agent route resolve"
            );
            return;
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        session.snapshot.terminal_fallback = fallback.clone();
        session.snapshot.capabilities.terminal_continuity = fallback.continuity.clone();
        session.snapshot.capabilities.commands = commands.clone();
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session_id.to_owned(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![
                AgentDeltaChange::TerminalFallback {
                    terminal_fallback: fallback,
                },
                AgentDeltaChange::Capabilities {
                    capabilities: session.snapshot.capabilities.clone(),
                },
            ],
        };
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
        if let Some((route_id, record)) = route_record {
            inner.routes.insert(route_id, record);
        }
        // Report committed state, not a provider result that can still lose its CAS.
        // Missing routes remain retryable by `recover_missing_routes`.
        tracing::debug!(
            session = session_id,
            pid = process_id,
            route = route_verdict,
            "agent route resolve"
        );
    }

    /// Whether a route whose check got no answer is still inside its window, opening the
    /// window on the first such check.
    fn unanswered_window_open(&self, route_id: &str, fence: &SessionFence) -> bool {
        let mut inner = self.inner.lock();
        let held = inner
            .sessions
            .get(&fence.registered.session_id)
            .is_some_and(|session| {
                session.route_id.as_deref() == Some(route_id) && fence.matches(session)
            });
        if !held {
            return true; // Superseded meanwhile; nothing of this route's left to withdraw.
        }
        let now = Instant::now();
        let since = *inner
            .unanswered_routes
            .entry(route_id.to_owned())
            .or_insert_with(|| {
                tracing::debug!(
                    session = %fence.registered.session_id,
                    "agent route check unanswered"
                );
                now
            });
        now.duration_since(since) < ROUTE_UNANSWERED_WINDOW
    }

    /// Swaps a disproved route for a freshly proven one in a single delta, so subscribers never
    /// see the session without a route while its pane is still there.
    fn replace_route_if_current(
        &self,
        route_id: &str,
        fence: &SessionFence,
        proof: AgentRouteProof,
    ) {
        self.commit_route_refresh(
            &fence.registered.session_id,
            fence,
            Some(route_id),
            Some(proof),
        );
    }

    fn downgrade_if_current(&self, route_id: &str, fence: &SessionFence, reason: &str) {
        let session_id = &fence.registered.session_id;
        let mut inner = self.inner.lock();
        let current = inner.sessions.get(session_id).is_some_and(|session| {
            session.route_id.as_deref() == Some(route_id) && fence.matches(session)
        });
        if !current {
            return;
        }
        // Withdrawal used to be silent: only the later recovery logged, so a loss could not be
        // told from a route that never resolved.
        tracing::info!(session = %session_id, reason, "agent route withdrawn");
        inner.unanswered_routes.remove(route_id);
        inner.routes.remove(route_id);
        if let Some(session) = inner.sessions.get_mut(session_id) {
            session.route_id = None;
            // Route loss removes only terminal continuity. Observation, turn, and native
            // commands stay bridge-owned; downgrading them is reserved for bridge loss.
            downgrade_route(session, reason);
        }
    }

    fn record_and_publish_receipt(&self, session: &mut LiveSession, receipt: CommandReceipt) {
        self.metadata
            .lock()
            .upsert_receipt_in_memory(receipt.clone());
        self.publish_receipt(session, receipt);
    }

    fn publish_receipt(&self, session: &mut LiveSession, receipt: CommandReceipt) {
        if let Some(existing) = session
            .snapshot
            .latest_command_receipts
            .iter_mut()
            .find(|existing| existing.command_id == receipt.command_id)
        {
            *existing = receipt.clone();
        } else {
            session
                .snapshot
                .latest_command_receipts
                .push(receipt.clone());
            if session.snapshot.latest_command_receipts.len() > MAX_COMMAND_RECEIPTS {
                session.snapshot.latest_command_receipts.remove(0);
            }
        }
        let base_revision = session.snapshot.revision;
        bump_revision(session);
        let delta = AgentSessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            session_id: session.snapshot.session_id.clone(),
            snapshot_epoch: session.snapshot.snapshot_epoch,
            process_generation: session.snapshot.process_generation,
            base_revision,
            revision: session.snapshot.revision,
            changes: vec![AgentDeltaChange::CommandReceipt {
                receipt: receipt.clone(),
            }],
        };
        let _ = session.updates.send(AgentServerFrame::CommandReceipt {
            v: AGENT_PROTOCOL_VERSION,
            receipt,
        });
        let _ = session.updates.send(AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta,
        });
    }

    fn mark_outcome_unknown(&self, command: &AgentCommand, reason: &str) -> CommandReceipt {
        let receipt = {
            let mut inner = self.inner.lock();
            let Some(session) = inner.sessions.get_mut(&command.session_id) else {
                return rejected_receipt(command, "outcome_unknown", reason, unix_now());
            };
            session.in_flight_commands.remove(&command.command_id);
            let receipt = rejected_receipt(command, "outcome_unknown", reason, unix_now());
            self.record_and_publish_receipt(session, receipt.clone());
            receipt
        };
        let _ = self.flush_metadata();
        receipt
    }
}

fn previous_source_revision(session: &LiveSession, source_id: &str) -> Option<u64> {
    let entry_id = &session.source_entries.get(source_id)?.entry_id;
    session
        .history
        .iter()
        .find(|entry| &entry.entry_id == entry_id)
        .map(|entry| entry.entry_revision)
}

fn normalize_entry(session: &mut LiveSession, entry: NormalizedTimelineEntry) -> TimelineEntry {
    let mapping = session
        .source_entries
        .entry(entry.source_id)
        .or_insert_with(|| {
            let mapping = SourceEntryMapping {
                entry_id: random_id(),
                sequence: session.next_sequence,
                settled: false,
            };
            session.next_sequence = session.next_sequence.saturating_add(1).max(1);
            mapping
        })
        .clone();
    TimelineEntry {
        entry_id: mapping.entry_id,
        entry_revision: entry.source_revision,
        sequence: mapping.sequence,
        timestamp: entry.timestamp,
        state: entry.state,
        kind: entry.kind,
        body: entry.body,
        truncation: entry.truncation,
    }
}

/// The one rule for what a history read lets a session claim, as the `history` capability and
/// the window's boundary: `full` with no boundary only when the read holds the conversation from
/// its first message, and otherwise `live_tail` with the `resume` boundary — the pair a managed
/// worker's partial resume has always sent, and what the phone draws as "earlier messages stay
/// in" the vendor rather than as a conversation that began mid-thought.
pub(crate) fn history_coverage(complete: bool) -> (&'static str, Option<String>) {
    if complete {
        ("full", None)
    } else {
        ("live_tail", Some("resume".to_owned()))
    }
}

/// Sets the history coverage a read (or an eviction) established, by the one rule above.
/// Returns whether anything a client reads changed.
fn set_history_coverage(session: &mut LiveSession, complete: bool) -> bool {
    let (history, boundary) = history_coverage(complete);
    let changed = session.snapshot.capabilities.history != history
        || session.snapshot.timeline_window.history_boundary != boundary;
    history.clone_into(&mut session.snapshot.capabilities.history);
    session.snapshot.timeline_window.history_boundary = boundary;
    changed
}

/// After a live append or upsert pushed the oldest rows past the host bound: the session no
/// longer holds its conversation's start, so it stops claiming it, and the phone — which reads
/// the boundary only from a snapshot — is sent for one.
fn publish_evicted_start(session: &mut LiveSession, start_evicted: bool) {
    if !start_evicted || !set_history_coverage(session, false) {
        return;
    }
    bump_revision(session);
    let _ = session.updates.send(AgentServerFrame::ResyncRequired {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        reason_code: "history_bounded".into(),
    });
}

/// Where the timeline stood when a turn ended (`AgentSessionSupervisor::turn_mark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TurnMark {
    snapshot_epoch: u64,
    next_sequence: u64,
}

/// What a turn-end reconcile knows about the read it was handed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TurnScope {
    /// The read begins at the ended turn's own prompt, so everything in it belongs to that
    /// turn — including rows that precede the first one the live tail holds, which are then
    /// restored in front of it instead of being left out as possibly older than the turn.
    pub(crate) from_turn_start: bool,
    /// Rows created after this belong to what followed the turn; restored rows go before them.
    pub(crate) mark: Option<TurnMark>,
}

/// How a vendor-side read lines up with what a session already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconcileMode {
    /// Registration: history older than everything held goes beneath it, and the read says how
    /// much of the conversation the session now shows. Live rows are left exactly as they are.
    Backfill { complete: bool },
    /// A turn ended: repair what the live tail lost or garbled. `from_turn_start` and `after`
    /// are `TurnScope`'s, the mark resolved to a sequence.
    Turn {
        from_turn_start: bool,
        after: Option<u64>,
    },
}

/// One held timeline row and the adapter source it was delivered under.
struct HeldEntry<'a> {
    entry: &'a TimelineEntry,
    source: Option<&'a str>,
}

/// One row of a reconciled timeline, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Planned {
    /// A row the session holds, by its index in `history`. `refresh` names the authoritative
    /// entry to repair it from; `rekey` moves its source mapping to that entry's, which is how a
    /// live display row becomes the reply the record names without being redrawn.
    Held {
        index: usize,
        refresh: Option<usize>,
        rekey: bool,
    },
    /// An authoritative entry the session did not hold, by its index in the read.
    New { authority: usize },
}

/// Lines a vendor-side read up with the held timeline.
///
/// Rows that share a source are matches. The longest chain of matches that both sides order
/// the same way are the anchors; a match off that chain (parallel tools whose hooks landed
/// reversed, a tool first seen at its completion) stays exactly where it is, and its record
/// copy is never added a second time. Refusing the whole read instead switched turn repair off
/// for as long as the pair stayed in the read window.
///
/// Between consecutive anchors (and after the last) the gaps are merged: held rows keep their
/// order, missing record rows go before the next held row they precede, and — after a turn has
/// ended — live display rows (sources under `live_only_prefix`) are paired with the replies the
/// record holds for the same gap. Pairing is positional when both sides counted the same number
/// of replies, which is exactly the case a lost display chunk leaves; otherwise a display pairs
/// only with a reply that begins with its text. An unpaired display whose text the record holds
/// as a reply in that same gap (or as the anchor opening it) is the same reply drawn twice and
/// is dropped; one it does not hold is newer than everything it does, and follows the restored
/// rows. Any other held row is kept. Rows created after the turn ended (`after`) are never
/// paired or dropped, and restored rows always go before them.
fn plan_reconcile(
    held: &[HeldEntry<'_>],
    authority: &[NormalizedTimelineEntry],
    mode: ReconcileMode,
    live_only_prefix: Option<&str>,
) -> Option<Vec<Planned>> {
    let by_source: HashMap<&str, usize> = authority
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.source_id.as_str(), index))
        .collect();
    let matches: Vec<(usize, usize)> = held
        .iter()
        .enumerate()
        .filter_map(|(index, row)| {
            row.source
                .and_then(|source| by_source.get(source))
                .map(|authority| (index, *authority))
        })
        .collect();
    let held_authority: HashSet<usize> = matches.iter().map(|(_, authority)| *authority).collect();
    let anchors = longest_increasing_chain(&matches);
    let new_rows = |range: std::ops::Range<usize>| {
        range
            .filter(|index| !held_authority.contains(index))
            .map(|authority| Planned::New { authority })
            .collect::<Vec<_>>()
    };
    let (turn, from_turn_start, after) = match mode {
        ReconcileMode::Turn {
            from_turn_start,
            after,
        } => (true, from_turn_start, after),
        ReconcileMode::Backfill { .. } => (false, false, None),
    };
    let after_turn = |index: usize| after.is_some_and(|mark| held[index].entry.sequence >= mark);
    let is_display = |index: usize| {
        turn && !after_turn(index)
            && live_only_prefix
                .zip(held[index].source)
                .is_some_and(|(prefix, source)| source.starts_with(prefix))
    };
    let held_row = |index| Planned::Held {
        index,
        refresh: None,
        rekey: false,
    };
    let mut plan = Vec::with_capacity(held.len() + authority.len());
    let Some(&(first_held, first_authority)) = anchors.first() else {
        if turn {
            return None;
        }
        plan.extend(new_rows(0..authority.len()));
        plan.extend((0..held.len()).map(held_row));
        return Some(plan);
    };
    if turn {
        // A read that starts at the ended turn's prompt holds nothing older than the turn, so
        // what precedes its first anchor is the turn's own lost beginning. An unscoped read may
        // reach back past rows the live tail no longer holds, and leaves that part alone.
        plan.extend((0..first_held).map(held_row));
        if from_turn_start {
            plan.extend(new_rows(0..first_authority));
        }
    } else {
        plan.extend(new_rows(0..first_authority));
        plan.extend((0..first_held).map(held_row));
    }
    for (position, &(held_index, authority_index)) in anchors.iter().enumerate() {
        plan.push(Planned::Held {
            index: held_index,
            refresh: refreshes(held[held_index].entry, &authority[authority_index], mode)
                .then_some(authority_index),
            rekey: false,
        });
        let (held_end, authority_end) = anchors
            .get(position + 1)
            .map_or((held.len(), authority.len()), |next| (next.0, next.1));
        let gap_authority = authority_index + 1..authority_end;
        let gap_new: Vec<usize> = gap_authority
            .clone()
            .filter(|index| !held_authority.contains(index))
            .collect();
        let displays: Vec<usize> = (held_index + 1..held_end)
            .filter(|index| is_display(*index))
            .collect();
        let replies: Vec<usize> = gap_new
            .iter()
            .copied()
            .filter(|index| authority[*index].kind == "assistant_message")
            .collect();
        let pairs = pair_displays_with_replies(held, authority, &displays, &replies);
        // Only this gap's replies, and the anchor opening it: an earlier reply with the same
        // words is a different message.
        let gap_replies: HashSet<&str> = std::iter::once(authority_index)
            .chain(gap_authority)
            .map(|index| &authority[index])
            .filter(|entry| entry.kind == "assistant_message")
            .filter_map(|entry| match &entry.body {
                TimelineBody::Text { text } => Some(text.trim()),
                _ => None,
            })
            .collect();
        let mut pending = gap_new.iter().copied().peekable();
        for (index, row) in held.iter().enumerate().take(held_end).skip(held_index + 1) {
            if after_turn(index) {
                plan.extend(pending.by_ref().map(|authority| Planned::New { authority }));
                plan.push(held_row(index));
            } else if let Some(&reply) = pairs.get(&index) {
                while let Some(authority) = pending.next_if(|authority| *authority < reply) {
                    plan.push(Planned::New { authority });
                }
                pending.next_if_eq(&reply);
                plan.push(Planned::Held {
                    index,
                    refresh: Some(reply),
                    rekey: true,
                });
            } else if is_display(index)
                && text_of(row.entry).is_some_and(|text| gap_replies.contains(text.trim()))
            {
                // The same reply, already on the timeline under the record's own source.
            } else {
                if is_display(index) {
                    // A reply the record does not hold yet was written after everything it
                    // does hold in this gap.
                    plan.extend(pending.by_ref().map(|authority| Planned::New { authority }));
                }
                plan.push(held_row(index));
            }
        }
        plan.extend(pending.map(|authority| Planned::New { authority }));
    }
    Some(plan)
}

/// The longest run of `(held, authority)` matches, in held order, whose authority indices also
/// increase: the rows both sides agree on the order of. Patience sorting, O(n log n).
fn longest_increasing_chain(matches: &[(usize, usize)]) -> Vec<(usize, usize)> {
    // tails[length - 1] is the index into `matches` ending the best chain of that length.
    let mut tails: Vec<usize> = Vec::new();
    let mut previous: Vec<Option<usize>> = vec![None; matches.len()];
    for (position, &(_, authority)) in matches.iter().enumerate() {
        let length = tails.partition_point(|&tail| matches[tail].1 < authority);
        previous[position] = length.checked_sub(1).map(|shorter| tails[shorter]);
        if length == tails.len() {
            tails.push(position);
        } else {
            tails[length] = position;
        }
    }
    let mut chain = Vec::with_capacity(tails.len());
    let mut cursor = tails.last().copied();
    while let Some(position) = cursor {
        chain.push(matches[position]);
        cursor = previous[position];
    }
    chain.reverse();
    chain
}

/// Whether an anchored row takes the record's copy. A reply always does — the record is the
/// finished text, and a live copy may carry a gap. A tool does only once its turn has ended
/// and the live tail never delivered its completion; before that, the live completion is still
/// coming and must not be pre-empted. A prompt is what the person typed and is never rewritten.
fn refreshes(
    held: &TimelineEntry,
    authority: &NormalizedTimelineEntry,
    mode: ReconcileMode,
) -> bool {
    let differs = held.body != authority.body
        || held.truncation != authority.truncation
        || held.state != authority.state;
    differs
        && match authority.kind.as_str() {
            "assistant_message" => true,
            "tool" => matches!(mode, ReconcileMode::Turn { .. }) && held.state == "streaming",
            _ => false,
        }
}

fn text_of(entry: &TimelineEntry) -> Option<&str> {
    match &entry.body {
        TimelineBody::Text { text } => Some(text),
        _ => None,
    }
}

fn pair_displays_with_replies(
    held: &[HeldEntry<'_>],
    authority: &[NormalizedTimelineEntry],
    displays: &[usize],
    replies: &[usize],
) -> HashMap<usize, usize> {
    if displays.len() == replies.len() {
        return displays
            .iter()
            .copied()
            .zip(replies.iter().copied())
            .collect();
    }
    let mut pairs = HashMap::new();
    let mut cursor = 0;
    for &display in displays {
        let Some(shown) = text_of(held[display].entry).map(str::trim) else {
            continue;
        };
        if shown.is_empty() {
            continue;
        }
        let found = replies[cursor..].iter().position(|&reply| {
            matches!(&authority[reply].body, TimelineBody::Text { text } if text.trim_start().starts_with(shown))
        });
        if let Some(offset) = found {
            pairs.insert(display, replies[cursor + offset]);
            cursor += offset + 1;
        }
    }
    pairs
}

/// Carries out a reconcile plan: repaired rows keep their entry IDs, new rows get fresh ones.
///
/// Every held row keeps its number — they stay in order, so they can — and a restored row takes
/// a number nothing else holds: past the end for rows after the last held one, otherwise one
/// free between its held neighbours. Only a restored row with no free number between its
/// neighbours renumbers the timeline densely, which `fence_rewritten_history` answers with a new
/// epoch. Reading a hole eviction left as a renumbering minted an epoch at every Stop, and the
/// phone reloaded the whole conversation each turn. Returns whether a client could see any
/// difference.
fn apply_reconcile_plan(
    session: &mut LiveSession,
    plan: &[Planned],
    authority: &[NormalizedTimelineEntry],
) -> bool {
    let old = std::mem::take(&mut session.history);
    let mut source_of: HashMap<String, String> = HashMap::new();
    // Settled display aliases, (source, entry): carried to wherever their row goes.
    let mut aliases: Vec<(String, String)> = Vec::new();
    for (source, mapping) in session.source_entries.drain() {
        if mapping.settled {
            aliases.push((source, mapping.entry_id));
        } else {
            source_of.insert(mapping.entry_id, source);
        }
    }
    let mut visible = plan
        .iter()
        .filter(|item| matches!(item, Planned::Held { .. }))
        .count()
        != old.len();
    let mut rows: Vec<(TimelineEntry, Option<String>)> = Vec::with_capacity(plan.len());
    for item in plan {
        match *item {
            Planned::Held {
                index,
                refresh,
                rekey,
            } => {
                let mut entry = old[index].clone();
                let mut source = source_of.remove(&entry.entry_id);
                if let Some(authority) = refresh.map(|index| &authority[index]) {
                    if entry.body != authority.body
                        || entry.truncation != authority.truncation
                        || entry.state != authority.state
                    {
                        entry.body = authority.body.clone();
                        entry.truncation = authority.truncation.clone();
                        entry.state.clone_from(&authority.state);
                        entry.timestamp = authority.timestamp;
                        entry.entry_revision = entry
                            .entry_revision
                            .saturating_add(1)
                            .max(authority.source_revision);
                        visible = true;
                    }
                    if rekey && let Some(display) = source.replace(authority.source_id.clone()) {
                        aliases.push((display, entry.entry_id.clone()));
                    }
                }
                rows.push((entry, source));
            }
            Planned::New { authority: index } => {
                let authority = &authority[index];
                visible = true;
                rows.push((
                    TimelineEntry {
                        entry_id: random_id(),
                        entry_revision: authority.source_revision,
                        sequence: 0,
                        timestamp: authority.timestamp,
                        state: authority.state.clone(),
                        kind: authority.kind.clone(),
                        body: authority.body.clone(),
                        truncation: authority.truncation.clone(),
                    },
                    Some(authority.source_id.clone()),
                ));
            }
        }
    }
    let renumbered = !number_restored_rows(&mut rows, session.next_sequence);
    if renumbered {
        let start = rows
            .iter()
            .position(|(entry, _)| entry.sequence != 0)
            .map_or(1, |position| {
                (i128::from(rows[position].0.sequence) - position as i128).max(1)
            });
        for (position, (entry, _)) in rows.iter_mut().enumerate() {
            entry.sequence = u64::try_from(start + position as i128).unwrap_or(u64::MAX);
        }
    }
    let mut sequence_of = HashMap::with_capacity(rows.len());
    for (entry, source) in &mut rows {
        sequence_of.insert(entry.entry_id.clone(), entry.sequence);
        if let Some(source) = source.take() {
            session.source_entries.insert(
                source,
                SourceEntryMapping {
                    entry_id: entry.entry_id.clone(),
                    sequence: entry.sequence,
                    settled: false,
                },
            );
        }
    }
    for (source, entry_id) in aliases {
        if let Some(&sequence) = sequence_of.get(&entry_id) {
            session.source_entries.insert(
                source,
                SourceEntryMapping {
                    entry_id,
                    sequence,
                    settled: true,
                },
            );
        }
    }
    let newest = rows.last().map_or(0, |(entry, _)| entry.sequence);
    session.next_sequence = if renumbered {
        newest.saturating_add(1)
    } else {
        session.next_sequence.max(newest.saturating_add(1))
    };
    session.history = rows.into_iter().map(|(entry, _)| entry).collect();
    visible || renumbered
}

/// Gives every restored row (sequence 0) a number without moving a held one: past `next` after
/// the last held row, otherwise free between its held neighbours. `false` when some run of
/// restored rows has no room, or the held rows are out of order, and the caller must renumber.
fn number_restored_rows(rows: &mut [(TimelineEntry, Option<String>)], next: u64) -> bool {
    let mut previous = 0_u64;
    let mut position = 0;
    while position < rows.len() {
        let sequence = rows[position].0.sequence;
        if sequence != 0 {
            if sequence <= previous {
                return false;
            }
            previous = sequence;
            position += 1;
            continue;
        }
        let run = position;
        while position < rows.len() && rows[position].0.sequence == 0 {
            position += 1;
        }
        let count = (position - run) as u64;
        let first = match rows.get(position).map(|(entry, _)| entry.sequence) {
            None => next.max(previous.saturating_add(1)),
            Some(above) if above.saturating_sub(previous) > count => previous + 1,
            Some(_) => return false,
        };
        for (offset, (entry, _)) in rows[run..position].iter_mut().enumerate() {
            entry.sequence = first + offset as u64;
        }
        previous = first + count - 1;
    }
    true
}

/// Where every entry a client may already hold sits, taken before a history rewrite so
/// [`fence_rewritten_history`] can tell whether the rewrite moved any of them.
fn held_sequences(session: &LiveSession) -> HashMap<String, u64> {
    session
        .history
        .iter()
        .map(|entry| (entry.entry_id.clone(), entry.sequence))
        .collect()
}

/// The one owner of the rule that keeps a client's retained history truthful.
///
/// A client keeps the entries older than a fresh snapshot window across a resync in the same
/// epoch (the phone's answer to preloaded history collapsing on every resync). That is only
/// sound while an entry's sequence never changes once a client may have seen it. A rewrite
/// that renumbers or drops such an entry therefore mints a new epoch, which tells every client
/// to start clean, and moves the metadata with it — re-registration compares against the
/// stored epoch, and a stale one would read the next hook event as a new incarnation and drop
/// the session's history. Receipts are bound to the epoch they were issued under, so the
/// snapshot sheds the old ones; the durable store keeps them for idempotent resubmission.
///
/// Dropping only the oldest entries is the shape bound eviction already has, and a client
/// tolerates it the same way; dropping one from the middle leaves the client a row the host no
/// longer has, which is a rewrite like any other.
fn bump_snapshot_epoch(metadata: &Mutex<AgentMetadataStore>, session: &mut LiveSession) {
    let previous = session.snapshot.snapshot_epoch;
    let epoch = std::iter::repeat_with(nonzero_random_u64)
        .find(|candidate| *candidate != previous)
        .unwrap_or(previous.wrapping_add(1).max(1));
    session.snapshot.snapshot_epoch = epoch;
    session.snapshot.latest_command_receipts.clear();
    metadata
        .lock()
        .update_epoch_in_memory(&session.snapshot.session_id, epoch);
}

fn fence_rewritten_history(
    metadata: &Mutex<AgentMetadataStore>,
    session: &mut LiveSession,
    before: &HashMap<String, u64>,
) -> bool {
    let after = held_sequences(session);
    let renumbered = before.iter().any(|(entry_id, sequence)| {
        after
            .get(entry_id)
            .is_some_and(|current| current != sequence)
    });
    let oldest_survivor = before
        .iter()
        .filter(|(entry_id, _)| after.contains_key(*entry_id))
        .map(|(_, sequence)| *sequence)
        .min();
    let removed_from_the_middle = before.iter().any(|(entry_id, sequence)| {
        !after.contains_key(entry_id) && oldest_survivor.is_some_and(|oldest| *sequence > oldest)
    });
    if !renumbered && !removed_from_the_middle {
        return false;
    }
    bump_snapshot_epoch(metadata, session);
    true
}

fn truncate_utf8(value: &mut String, maximum_bytes: usize) -> bool {
    if value.len() <= maximum_bytes {
        return false;
    }
    let mut boundary = maximum_bytes;
    while !value.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    value.truncate(boundary);
    true
}

#[derive(Debug, Clone, Copy, Default)]
struct HistoryEviction {
    any: bool,
    interior: bool,
}

/// Evicts to the host bound. Tracks whether anything went and whether an interior entry had to be
/// removed (e.g. because index 0 remained `"streaming"`), which requires fencing the epoch.
fn enforce_history_bound(session: &mut LiveSession) -> HistoryEviction {
    let mut bytes: usize = session
        .history
        .iter()
        .map(TimelineEntry::decoded_bytes)
        .sum();
    let mut result = HistoryEviction::default();
    while bytes > MAX_HOST_TIMELINE_BYTES || session.history.len() > MAX_HOST_TIMELINE_ENTRIES {
        result.any = true;
        let index = session
            .history
            .iter()
            .position(|entry| entry.state != "streaming")
            // A hostile bridge cannot make process memory unbounded with thousands of streaming
            // records. If no complete item exists, evict the oldest item and force subscribers
            // through the normal bounded window/resync path rather than exceed the hard cap.
            .unwrap_or(0);
        if index > 0 {
            result.interior = true;
        }
        let removed = session.history.remove(index);
        bytes = bytes.saturating_sub(removed.decoded_bytes());
        session
            .source_entries
            .retain(|_, mapping| mapping.entry_id != removed.entry_id);
    }
    result
}

fn refresh_snapshot_window(session: &mut LiveSession) {
    // The snapshot is the phone's copy, so it holds wire entries: heads, not retained bodies.
    // Sizing a large entry means encoding it, and this runs on every live append, so an entry
    // the window already sized is reused while nothing that identifies its content moved:
    // every content change bumps the revision, and a renumbering moves the sequence.
    let sized: HashMap<(&str, u64, u64), &TimelineEntry> = session
        .snapshot
        .timeline_window
        .entries
        .iter()
        .map(|entry| {
            (
                (
                    entry.entry_id.as_str(),
                    entry.entry_revision,
                    entry.sequence,
                ),
                entry,
            )
        })
        .collect();
    let mut entries: Vec<_> = session
        .history
        .iter()
        .rev()
        .take(MAX_TIMELINE_PAGE_ENTRIES)
        .map(|entry| {
            match sized.get(&(
                entry.entry_id.as_str(),
                entry.entry_revision,
                entry.sequence,
            )) {
                Some(wire) if still_sized_for(wire, entry) => (*wire).clone(),
                _ => fit_entry_alone(entry),
            }
        })
        .collect();
    entries.reverse();
    session.snapshot.timeline_window = TimelineWindow {
        has_older: session.history.len() > entries.len(),
        history_boundary: session.snapshot.timeline_window.history_boundary.clone(),
        oldest_sequence: entries.first().map(|entry| entry.sequence),
        newest_sequence: entries.last().map(|entry| entry.sequence),
        truncated: session.history.len() > entries.len(),
        entries,
    };
}

/// Whether a window entry sized earlier is still the wire form of this history entry. The key
/// already matched identity, revision, and sequence; this rechecks what the phone would see
/// change, and the length the head stands for.
fn still_sized_for(wire: &TimelineEntry, entry: &TimelineEntry) -> bool {
    wire.state == entry.state
        && wire.kind == entry.kind
        && wire.timestamp == entry.timestamp
        && match (&wire.body, &entry.body) {
            (TimelineBody::Text { text: head }, TimelineBody::Text { text }) => {
                if wire.truncation.reason_code.as_deref() == Some(TRUNCATION_BODY_AVAILABLE) {
                    wire.truncation.original_bytes == Some(text.len() as u64)
                        && text.starts_with(head.as_str())
                } else {
                    wire.truncation == entry.truncation && head == text
                }
            }
            _ => wire == entry,
        }
}

fn snapshot_for_wire(session: &LiveSession) -> AgentSessionSnapshot {
    let mut snapshot = session.snapshot.clone();
    snapshot.turn = session.visible_turn();
    fit_snapshot_to_frame(snapshot)
}

/// The live delta that publishes one entry, its wire copy sized against this very frame —
/// including whatever else rides in it — so no append or upsert can build a frame the phone's
/// reader refuses.
fn entry_delta(
    session: &LiveSession,
    base_revision: u64,
    entry: &TimelineEntry,
    also: Option<AgentDeltaChange>,
) -> AgentServerFrame {
    let frame = |entry: TimelineEntry| {
        let mut changes = vec![AgentDeltaChange::UpsertEntry { entry }];
        changes.extend(also.clone());
        AgentServerFrame::SessionDelta {
            v: AGENT_PROTOCOL_VERSION,
            delta: AgentSessionDelta {
                v: AGENT_PROTOCOL_VERSION,
                session_id: session.snapshot.session_id.clone(),
                snapshot_epoch: session.snapshot.snapshot_epoch,
                process_generation: session.snapshot.process_generation,
                base_revision,
                revision: session.snapshot.revision,
                changes,
            },
        }
    };
    frame(fit_entry_to_frame(entry, |candidate| {
        encoded_frame_len(&frame(candidate.clone()))
    }))
}

/// The takeover verb an attached row offers, decided in the one place vendor knowledge
/// belongs. Claude promotes — a managed worker resumes the conversation by Claude's own
/// session ID. Codex is picked up — the daemon adopts the thread through the app-server. Pi
/// offers nothing: its bridge already accepts native control inside the Pi process, so there
/// is no second writer to resolve and nothing to take over. The phone renders exactly what
/// this advertises and infers nothing from the family name.
pub(crate) fn takeover_verb(topology: &str, family: &str) -> Option<&'static str> {
    if topology != "attached" {
        return None;
    }
    match family {
        "Claude" => Some("promote"),
        "Codex" => Some("pickup"),
        _ => None,
    }
}

/// The drift note a registration puts on its snapshot and descriptor (Spec 017 §4.5), and the
/// place every registration reports its sighting for release-meta resolution (§4.4). Grounded
/// and carried rows carry no note — nothing to say, or CLI-only news; `ahead` always carries
/// one; `unsupported` carries one exactly when a released Ciao is known to ground the sighted
/// version, because "Fixed in 0.1.X" is worth a line even where the legacy banner already
/// blocks. The gap count is read at registration time, which stays fresh for the sessions that
/// can be ahead — an attached observer re-registers on every event.
fn drift_note_for(registration: &NormalizedRegistration) -> Option<DriftNote> {
    let vendor = if registration.topology == "managed" {
        "claude-managed".to_owned()
    } else {
        registration.adapter_family.to_lowercase()
    };
    crate::release_meta::sighted(
        &vendor,
        &registration.adapter_version,
        &registration.version_state,
        &registration.tested_version,
    );
    let fix = crate::release_meta::fix_for(&vendor);
    match registration.version_state.as_str() {
        "ahead" => {}
        "unsupported" if fix.is_some() => {}
        _ => return None,
    }
    let gaps = crate::drift::live_distinct_for(&vendor).min(4096) as u32;
    Some(DriftNote {
        state: registration.version_state.clone(),
        vendor_version: registration.adapter_version.clone(),
        tested: registration.tested_version.clone(),
        gaps,
        fix,
    })
}

mod directory_preview;

fn descriptor_for(session: &LiveSession) -> (AgentSessionDescriptor, RecentPrompt) {
    let takeover = session
        .terminal_binding
        .is_none()
        .then(|| takeover_verb(&session.snapshot.topology, &session.snapshot.adapter.family))
        .flatten();
    let turn = session.visible_turn();
    let context_preview = directory_preview::for_session(session, &turn);
    let descriptor = AgentSessionDescriptor {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        adapter_family: session.snapshot.adapter.family.clone(),
        adapter_version: session.snapshot.adapter.version.clone(),
        topology: session.snapshot.topology.clone(),
        presence: session.snapshot.presence.clone(),
        stored_reason: session.snapshot.stored_reason.clone(),
        process_generation: session.snapshot.process_generation,
        observation: session.snapshot.observation.clone(),
        turn,
        context_preview,
        capabilities: session.snapshot.capabilities.clone(),
        workspace_display: session.workspace_display.clone(),
        terminal_fallback: session.snapshot.terminal_fallback.clone(),
        recent_prompt: None,
        // Filled in by the caller, which is the only place that can see both directories.
        managed_session_id: None,
        takeover: takeover.map(str::to_owned),
        takeover_refusal: None,
        drift: session.snapshot.drift.clone(),
        revision: session.snapshot.revision,
        updated_at: session.updated_at,
    };
    let prompt = recent_prompt_for(session, |text| {
        directory_preview::incoming(&session.snapshot.adapter.family, text).is_none()
    });
    (descriptor, prompt)
}

/// Undoes `note_bridge_attention` once the conversation actually moves again.
///
/// Claude Code has no "the prompt was answered" hook, so progress is the signal: an entry or a
/// text delta means it is working again. Guarded on there being no `pending_interactions`, which
/// is what keeps a managed worker's genuinely blocking question from being cleared by its own
/// streaming output.
///
/// Where a run is still open, the attention latch borrowed the turn rather than ended it, so the
/// session hands it back (Spec 019). That is not an inference about the agent: the adapter opened
/// that run, never closed it, and the permission prompt that outranked it is gone.
/// Records that a session ended, bounded. Eviction is oldest-first so a fresh verdict — the one
/// most likely to be on someone's Lock Screen — is never the casualty of the cap.
fn record_ended_verdict(ended: &mut HashMap<String, u64>, session_id: &str) {
    ended.insert(session_id.to_owned(), unix_now());
    while ended.len() > MAX_ENDED_VERDICTS {
        let Some(oldest) = ended
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(id, _)| id.clone())
        else {
            break;
        };
        ended.remove(&oldest);
    }
}

fn clear_hook_attention(session: &mut LiveSession) -> Option<AgentDeltaChange> {
    if !session.hook_attention
        || !matches!(session.snapshot.turn, TurnState::AwaitingInteraction { .. })
        || !session.snapshot.pending_interactions.is_empty()
    {
        return None;
    }
    session.hook_attention = false;
    session.snapshot.turn = session.open_run.clone().unwrap_or(TurnState::Unknown {
        reason_code: "awaiting_agent_state".into(),
    });
    Some(AgentDeltaChange::Turn {
        turn: session.visible_turn(),
    })
}

/// The newest user message, first line only, bounded. History is already canonical and
/// sequence-sorted, so the last matching entry is the current subject of the conversation.
/// Prompt text is content the phone is already authorized to read in full over this same
/// stream; it never reaches the control service.
/// Whether there is a Claude conversation to resume. Taken as a lazily-read fallback rather than
/// a value so the transcript is only touched when Ciao has nothing observed — that read walks
/// Claude's project directories, and the common case must not pay for it.
fn has_resumable_conversation(
    observed_a_prompt: bool,
    transcript_prompt: impl FnOnce() -> Option<String>,
) -> bool {
    observed_a_prompt || transcript_prompt().is_some()
}

/// A missing Claude prompt may be read from its upstream transcript once the lock is released.
enum RecentPrompt {
    Observed(Option<String>),
    Transcript(String),
}

impl RecentPrompt {
    fn resolve(self, read: impl FnOnce(&str) -> Option<String>) -> Option<String> {
        match self {
            Self::Observed(prompt) => prompt,
            Self::Transcript(id) => read(&id),
        }
    }
}

fn read_transcript_prompt(id: &str) -> Option<String> {
    crate::claude_transcript::recent_prompt(id, MAX_RECENT_PROMPT_BYTES)
}

fn recent_prompt_for(session: &LiveSession, prefer: impl Fn(&str) -> bool) -> RecentPrompt {
    let mut prompts = session.history.iter().rev().filter_map(|entry| {
        if entry.kind != "user_message" {
            return None;
        }
        match &entry.body {
            TimelineBody::Text { text } => Some(text.as_str()),
            _ => None,
        }
    });

    let latest = prompts.next();
    let Some(text) = latest
        .filter(|text| prefer(text))
        .or_else(|| prompts.find(|text| prefer(text)))
        .or(latest)
    else {
        // Hooks report only what was submitted while Ciao was watching, so a registration that
        // outlived its last prompt — a daemon restart, a `--resume` — leaves the conversation
        // unnamed here while Claude still holds it on disk. Claude only: another adapter's
        // upstream identity names nothing in Claude's store, and searching for it is wasted.
        return if session.snapshot.adapter.family == "Claude" {
            RecentPrompt::Transcript(session.upstream_identity.clone())
        } else {
            RecentPrompt::Observed(None)
        };
    };

    let line = text.lines().map(str::trim).find(|line| !line.is_empty());
    RecentPrompt::Observed(
        line.map(|line| truncate_on_char_boundary(line, MAX_RECENT_PROMPT_BYTES)),
    )
}

/// The beginning of what the agent last said, which is what a person reads to decide whether the
/// interruption is worth picking the phone up for. The prompt above answers "which conversation";
/// this answers "what happened".
///
/// Newlines collapse to spaces rather than taking the first line alone: an agent's reply opens
/// with a heading or a one-word acknowledgement often enough that the first line is frequently
/// the least informative part of it. A streaming entry counts — a permission prompt interrupts
/// mid-answer, and the half already written is exactly the context the alert is for.
fn recent_reply_for(session: &LiveSession) -> Option<String> {
    let text = session.history.iter().rev().find_map(|entry| {
        if entry.kind != "assistant_message" {
            return None;
        }
        match &entry.body {
            TimelineBody::Text { text } => Some(text.as_str()),
            _ => None,
        }
    })?;
    directory_preview::summary(text)
}

/// Byte bounds cannot split a UTF-8 scalar, and prompts are arbitrary user text.
pub(crate) fn truncate_on_char_boundary(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].trim_end().to_string()
}

fn publish_turn_if_changed(session: &mut LiveSession, before: TurnState) -> Option<TurnState> {
    let turn = session.visible_turn();
    if turn == before {
        return None;
    }
    let base_revision = session.snapshot.revision;
    bump_revision(session);
    let delta = AgentSessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        snapshot_epoch: session.snapshot.snapshot_epoch,
        process_generation: session.snapshot.process_generation,
        base_revision,
        revision: session.snapshot.revision,
        changes: vec![AgentDeltaChange::Turn { turn: turn.clone() }],
    };
    let _ = session.updates.send(AgentServerFrame::SessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        delta,
    });
    Some(turn)
}

fn bump_revision(session: &mut LiveSession) {
    session.snapshot.revision = session.snapshot.revision.saturating_add(1).max(1);
    session.updated_at = unix_now();
}

fn apply_downgrade_fields(session: &mut LiveSession, reason: &str) {
    bump_revision(session);
    // Whatever run was open belonged to the adapter that just went away. Nothing may hand it
    // back afterwards.
    session.open_run = None;
    session.hook_attention = false;
    session.children = Default::default();
    session.snapshot.observation = Observation {
        coverage: "stale".into(),
        reason_code: reason.into(),
        last_authoritative_at: session.snapshot.observation.last_authoritative_at,
    };
    session.snapshot.turn = TurnState::Unknown {
        reason_code: reason.into(),
    };
    session.snapshot.capabilities.commands = CommandCapabilities::none();
    session.snapshot.capabilities.terminal_continuity = "unavailable".into();
    session.snapshot.terminal_fallback = TerminalFallback {
        continuity: "unavailable".into(),
        route_id: None,
        availability_reason: Some(reason.into()),
        handback_session: None,
        resume_command: None,
    };
}

fn downgrade_session_requiring_resync(session: &mut LiveSession, reason: &str) {
    apply_downgrade_fields(session, reason);
    let _ = session.updates.send(AgentServerFrame::ResyncRequired {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        reason_code: reason.into(),
    });
}

fn downgrade_session(session: &mut LiveSession, reason: &str) {
    downgrade_session_clearing(session, reason, Vec::new());
}

fn downgrade_session_clearing(
    session: &mut LiveSession,
    reason: &str,
    cleared_interactions: Vec<String>,
) {
    let base_revision = session.snapshot.revision;
    apply_downgrade_fields(session, reason);
    let mut changes = Vec::with_capacity(4 + cleared_interactions.len());
    for interaction_id in cleared_interactions {
        changes.push(AgentDeltaChange::RemoveInteraction {
            interaction_id,
            resolution: "cancelled".into(),
        });
    }
    changes.push(AgentDeltaChange::Observation {
        observation: session.snapshot.observation.clone(),
    });
    changes.push(AgentDeltaChange::TerminalFallback {
        terminal_fallback: session.snapshot.terminal_fallback.clone(),
    });
    changes.push(AgentDeltaChange::Capabilities {
        capabilities: session.snapshot.capabilities.clone(),
    });
    changes.push(AgentDeltaChange::Turn {
        turn: session.visible_turn(),
    });
    let delta = AgentSessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        snapshot_epoch: session.snapshot.snapshot_epoch,
        process_generation: session.snapshot.process_generation,
        base_revision,
        revision: session.snapshot.revision,
        changes,
    };
    let _ = session.updates.send(AgentServerFrame::SessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        delta,
    });
}

fn downgrade_route(session: &mut LiveSession, reason: &str) {
    let base_revision = session.snapshot.revision;
    bump_revision(session);
    session.snapshot.terminal_fallback = TerminalFallback {
        continuity: "unavailable".into(),
        route_id: None,
        availability_reason: Some(reason.into()),
        handback_session: None,
        resume_command: None,
    };
    session.snapshot.capabilities.terminal_continuity = "unavailable".into();
    let delta = AgentSessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        session_id: session.snapshot.session_id.clone(),
        snapshot_epoch: session.snapshot.snapshot_epoch,
        process_generation: session.snapshot.process_generation,
        base_revision,
        revision: session.snapshot.revision,
        changes: vec![
            AgentDeltaChange::TerminalFallback {
                terminal_fallback: session.snapshot.terminal_fallback.clone(),
            },
            AgentDeltaChange::Capabilities {
                capabilities: session.snapshot.capabilities.clone(),
            },
        ],
    };
    let _ = session.updates.send(AgentServerFrame::SessionDelta {
        v: AGENT_PROTOCOL_VERSION,
        delta,
    });
}

fn rejected_receipt(command: &AgentCommand, state: &str, reason: &str, now: u64) -> CommandReceipt {
    CommandReceipt {
        command_id: command.command_id.clone(),
        session_id: command.session_id.clone(),
        process_generation: command.expected_generation,
        snapshot_epoch: command.snapshot_epoch,
        state: state.into(),
        updated_at: now,
        reason_code: Some(reason.into()),
        application_evidence: None,
    }
}

fn page_bytes(entries: &[TimelineEntry]) -> usize {
    serde_json::to_vec(entries).map_or(usize::MAX, |bytes| bytes.len())
}

fn valid_source_id(value: &str) -> Result<(), AgentProtocolError> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_UPSTREAM_SOURCE_ID_BYTES
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
    {
        return Err(AgentProtocolError::InvalidValue);
    }
    Ok(())
}

fn random_id() -> String {
    format!("{:032x}", random::<u128>())
}

fn nonzero_random_u64() -> u64 {
    random::<u64>().max(1)
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |duration| duration.as_secs().max(1))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentMetadataFile {
    v: u8,
    key: String,
    mappings: Vec<IdentityMapping>,
    receipts: Vec<CommandReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityMapping {
    upstream_digest: String,
    session_id: String,
    process_nonce_digest: String,
    adapter_family: String,
    adapter_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backend_lineage: Option<BackendLineage>,
    process_generation: u64,
    snapshot_epoch: u64,
    revision_seed: u64,
    updated_at: u64,
}

#[derive(Debug)]
struct AgentMetadataStore {
    path: PathBuf,
    key: [u8; 32],
    mappings: Vec<IdentityMapping>,
    receipts: Vec<CommandReceipt>,
}

impl AgentMetadataStore {
    fn load(path: &Path) -> Result<Self> {
        let file = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() {
                    bail!("Agent metadata must be a regular file");
                }
                validate_private_file(path)?;
                if metadata.len() == 0 || metadata.len() > MAX_AGENT_METADATA_FILE_BYTES {
                    bail!("Agent metadata file violates its byte bound");
                }
                let bytes = fs::read(path).context("read Agent metadata")?;
                serde_json::from_slice::<AgentMetadataFile>(&bytes)
                    .context("Agent metadata is malformed")?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => AgentMetadataFile {
                v: METADATA_VERSION,
                key: hex(&random::<[u8; 32]>()),
                mappings: Vec::new(),
                receipts: Vec::new(),
            },
            Err(error) => return Err(error).context("inspect Agent metadata"),
        };
        if file.v != METADATA_VERSION
            || file.mappings.len() > MAX_IDENTITY_MAPPINGS
            || file.receipts.len() > MAX_IDENTITY_MAPPINGS * MAX_COMMAND_RECEIPTS
        {
            bail!("Agent metadata violates its bounds");
        }
        let key =
            decode_hex_32(&file.key).ok_or_else(|| anyhow!("Agent metadata key is invalid"))?;
        for mapping in &file.mappings {
            if decode_hex_32(&mapping.upstream_digest).is_none()
                || decode_hex_32(&mapping.process_nonce_digest).is_none()
                || valid_opaque_id(&mapping.session_id).is_err()
                || valid_token(&mapping.adapter_family).is_err()
                || valid_token(&mapping.adapter_version).is_err()
                || mapping.process_generation == 0
                || mapping.snapshot_epoch == 0
                || mapping.revision_seed == 0
                || mapping
                    .backend_lineage
                    .as_ref()
                    .is_some_and(|lineage| !lineage.valid() || mapping.adapter_family != "Codex")
            {
                bail!("Agent metadata mapping is invalid");
            }
        }
        let now = unix_now();
        let receipts = file
            .receipts
            .into_iter()
            .filter(|receipt| now.saturating_sub(receipt.updated_at) <= RECEIPT_TTL_SECONDS)
            .collect();
        let store = Self {
            path: path.to_owned(),
            key,
            mappings: file.mappings,
            receipts,
        };
        store.persist()?;
        Ok(store)
    }

    fn digest(&self, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"ciao-agent-identity-v1\0");
        hasher.update(self.key);
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
        hex(&hasher.finalize())
    }

    fn mapping_for(&self, upstream_identity: &str) -> Option<&IdentityMapping> {
        let digest = self.digest(upstream_identity);
        self.mappings
            .iter()
            .find(|mapping| mapping.upstream_digest == digest)
    }

    fn mapping_for_process(
        &self,
        upstream_identity: &str,
        process_nonce: &str,
    ) -> Option<(String, u64, u64)> {
        let process_nonce_digest = self.digest(process_nonce);
        let mapping = self.mapping_for(upstream_identity)?;
        (mapping.process_nonce_digest == process_nonce_digest).then(|| {
            (
                mapping.session_id.clone(),
                mapping.process_generation,
                mapping.snapshot_epoch,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn register_with_lineage_in_memory(
        &mut self,
        upstream_identity: &str,
        preferred_session_id: Option<&str>,
        process_nonce_digest: &str,
        adapter_family: &str,
        adapter_version: &str,
        live_revision: Option<u64>,
        now: u64,
        preserved_lineage: Option<BackendLineage>,
    ) -> Result<(String, u64, u64, u64)> {
        if let Some(preferred) = preferred_session_id {
            valid_opaque_id(preferred).map_err(|_| anyhow!("preferred session ID is invalid"))?;
        }
        let upstream_digest = self.digest(upstream_identity);
        let position = self
            .mappings
            .iter()
            .position(|mapping| mapping.upstream_digest == upstream_digest);
        if let Some(preferred) = preferred_session_id
            && self
                .mappings
                .iter()
                .enumerate()
                .any(|(index, mapping)| Some(index) != position && mapping.session_id == preferred)
        {
            bail!("preferred session ID is already mapped");
        }
        let values = if let Some(position) = position {
            let old_session_id = self.mappings[position].session_id.clone();
            if let Some(preferred) = preferred_session_id
                && old_session_id != preferred
            {
                self.receipts
                    .retain(|receipt| receipt.session_id != old_session_id);
                self.mappings[position].session_id = preferred.into();
            }
            let mapping = &mut self.mappings[position];
            let same_process = mapping.process_nonce_digest == process_nonce_digest;
            if let Some(lineage) = preserved_lineage {
                mapping.backend_lineage = Some(lineage);
            } else if !same_process || mapping.adapter_version != adapter_version {
                mapping.backend_lineage = None;
            }
            if !same_process {
                mapping.process_generation = mapping.process_generation.saturating_add(1).max(1);
            }
            // No in-memory state means daemon continuity was lost even if the same process
            // reconnects after restart; fence old cursors with a fresh epoch.
            if !same_process || live_revision.is_none() {
                mapping.snapshot_epoch = nonzero_random_u64();
            }
            mapping.revision_seed = mapping
                .revision_seed
                .max(live_revision.unwrap_or(0))
                .saturating_add(1)
                .max(1);
            mapping.process_nonce_digest = process_nonce_digest.into();
            mapping.adapter_family = adapter_family.into();
            mapping.adapter_version = adapter_version.into();
            mapping.updated_at = now;
            (
                mapping.session_id.clone(),
                mapping.process_generation,
                mapping.snapshot_epoch,
                mapping.revision_seed,
            )
        } else {
            if self.mappings.len() >= MAX_IDENTITY_MAPPINGS {
                self.mappings.sort_by_key(|mapping| mapping.updated_at);
                self.mappings.remove(0);
            }
            let mapping = IdentityMapping {
                upstream_digest,
                session_id: preferred_session_id
                    .map(str::to_owned)
                    .unwrap_or_else(random_id),
                process_nonce_digest: process_nonce_digest.into(),
                adapter_family: adapter_family.into(),
                adapter_version: adapter_version.into(),
                backend_lineage: None,
                process_generation: 1,
                snapshot_epoch: nonzero_random_u64(),
                revision_seed: 1,
                updated_at: now,
            };
            let values = (
                mapping.session_id.clone(),
                mapping.process_generation,
                mapping.snapshot_epoch,
                mapping.revision_seed,
            );
            self.mappings.push(mapping);
            values
        };
        Ok(values)
    }

    fn record_hook_lineage_in_memory(&mut self, registration: &NormalizedRegistration) {
        let digest = self.digest(&registration.upstream_identity);
        if let Some(mapping) = self
            .mappings
            .iter_mut()
            .find(|m| m.upstream_digest == digest)
        {
            mapping.backend_lineage = registration.terminal_binding.as_ref().map(|binding| {
                BackendLineage::from_hook(binding, registration.adapter_version.clone())
            });
            mapping
                .adapter_family
                .clone_from(&registration.adapter_family);
            mapping
                .adapter_version
                .clone_from(&registration.adapter_version);
        }
    }

    #[cfg(test)]
    fn record_hook_lineage(&mut self, registration: &NormalizedRegistration) -> Result<()> {
        self.record_hook_lineage_in_memory(registration);
        self.persist()
    }

    fn update_revision_in_memory(&mut self, session_id: &str, revision: u64) {
        if let Some(mapping) = self
            .mappings
            .iter_mut()
            .find(|mapping| mapping.session_id == session_id)
        {
            mapping.revision_seed = mapping.revision_seed.max(revision);
            mapping.updated_at = unix_now();
        }
    }

    /// Moves a live mapping to the epoch its session was just fenced into, so the next
    /// registration of the same process still recognises it (see `fence_rewritten_history`).
    fn update_epoch_in_memory(&mut self, session_id: &str, epoch: u64) {
        if let Some(mapping) = self
            .mappings
            .iter_mut()
            .find(|mapping| mapping.session_id == session_id)
        {
            mapping.snapshot_epoch = epoch;
            mapping.updated_at = unix_now();
        }
    }

    fn receipt(&self, command_id: &str) -> Option<CommandReceipt> {
        self.receipts
            .iter()
            .find(|receipt| receipt.command_id == command_id)
            .cloned()
    }

    fn receipts_for(&self, session_id: &str, generation: u64, epoch: u64) -> Vec<CommandReceipt> {
        self.receipts
            .iter()
            .filter(|receipt| {
                receipt.session_id == session_id
                    && receipt.process_generation == generation
                    && receipt.snapshot_epoch == epoch
            })
            .rev()
            .take(MAX_COMMAND_RECEIPTS)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    fn upsert_receipt_in_memory(&mut self, receipt: CommandReceipt) {
        if let Some(existing) = self
            .receipts
            .iter_mut()
            .find(|existing| existing.command_id == receipt.command_id)
        {
            if receipt.updated_at >= existing.updated_at {
                *existing = receipt;
            }
        } else {
            self.receipts.push(receipt);
        }
        let now = unix_now();
        self.receipts
            .retain(|receipt| now.saturating_sub(receipt.updated_at) <= RECEIPT_TTL_SECONDS);
        self.receipts.sort_by_key(|receipt| receipt.updated_at);
        while self.receipts.len() > MAX_IDENTITY_MAPPINGS * MAX_COMMAND_RECEIPTS {
            self.receipts.remove(0);
        }
    }

    fn encode_for_persist(&self) -> Result<(PathBuf, Vec<u8>)> {
        let encoded = serde_json::to_vec_pretty(&AgentMetadataFile {
            v: METADATA_VERSION,
            key: hex(&self.key),
            mappings: self.mappings.clone(),
            receipts: self.receipts.clone(),
        })?;
        if encoded.len() as u64 > MAX_AGENT_METADATA_FILE_BYTES {
            bail!("Agent metadata encoding exceeds its byte bound");
        }
        Ok((self.path.clone(), encoded))
    }

    fn persist(&self) -> Result<()> {
        let (path, encoded) = self.encode_for_persist()?;
        atomic_write_private(&path, &encoded)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = [0_u8; 32];
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for (index, pair) in pairs.iter().enumerate() {
        output[index] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use tempfile::tempdir;

    use crate::agent_protocol::{
        AgentCommandKind, InteractionCapabilities, MAX_LIVE_TEXT_DELTA_BYTES,
        MAX_TIMELINE_TEXT_BYTES, ResponseSchema,
    };

    use super::*;

    #[test]
    fn a_transcript_name_is_resolved_outside_the_supervisor_lock() {
        let tmp = tempdir().unwrap();
        let supervisor = supervisor(&tmp.path().join("metadata.json"));
        let mut registration = observer_registration("directory-fallback");
        registration.adapter_family = "Claude".into();
        let original_turn = registration.turn.clone();
        let registered = supervisor.register_new(registration, None).unwrap();
        let listed = supervisor.list_with_prompt_reader(
            &HashMap::new(),
            |upstream| {
                assert_eq!(upstream, "fixture-upstream-a");
                assert!(
                    supervisor.inner.try_lock().is_some(),
                    "transcript I/O blocks other sessions"
                );
                supervisor
                    .note_bridge_turn(
                        &registered.session_id,
                        TurnState::Completed { run_id: None },
                    )
                    .unwrap();
                Some("Recovered topic".into())
            },
            || false,
        );
        assert_eq!(listed.sessions.len(), 1);
        assert_eq!(listed.sessions[0].session_id, registered.session_id);
        assert_eq!(listed.sessions[0].turn, original_turn);
        assert_eq!(
            supervisor.snapshot(&registered.session_id).unwrap().turn,
            TurnState::Completed { run_id: None }
        );
        assert_eq!(
            listed.sessions[0].recent_prompt.as_deref(),
            Some("Recovered topic")
        );
    }

    fn registration(nonce: &str) -> NormalizedRegistration {
        registration_with(nonce, "fixture-upstream-a", std::process::id())
    }

    fn registration_with(nonce: &str, upstream: &str, process_id: u32) -> NormalizedRegistration {
        NormalizedRegistration {
            terminal_binding: None,
            history_boundary: None,
            upstream_identity: upstream.into(),
            process_nonce: nonce.into(),
            process_id,
            adapter_family: "Fixture".into(),
            adapter_version: "1.0.0".into(),
            topology: "attached".into(),
            compatible: true,
            version_state: "grounded".into(),
            tested_version: "1.0.0".into(),
            workspace_display: "Fixture workspace".into(),
            workspace_path: None,
            observation: Observation {
                coverage: "partial".into(),
                reason_code: "partial_fixture".into(),
                last_authoritative_at: None,
            },
            turn: TurnState::Unknown {
                reason_code: "partial_observation".into(),
            },
            capabilities: AgentCapabilities {
                history: "full".into(),
                commands: CommandCapabilities {
                    prompt: true,
                    steer: true,
                    follow_up: true,
                    interrupt: true,
                    permission_mode: false,
                    model: false,
                    effort: false,
                },
                interactions: InteractionCapabilities::none(),
                pending_rehydration: "current_process".into(),
                terminal_continuity: "unavailable".into(),
            },
            control_owner: "shared".into(),
        }
    }

    #[tokio::test]
    async fn sweep_reaps_only_bridgeless_sessions_of_dead_processes() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender_a, _receiver_a) = mpsc::channel(4);
        let alive = supervisor
            .register(registration("nonce-a"), sender_a)
            .await
            .unwrap();
        let (sender_b, _receiver_b) = mpsc::channel(4);
        let dead = supervisor
            .register(
                registration_with("nonce-b", "fixture-upstream-b", 4_000_000_000),
                sender_b,
            )
            .await
            .unwrap();
        supervisor.bridge_disconnected(&alive.session_id, &alive.disconnect_token, false);
        supervisor.bridge_disconnected(&dead.session_id, &dead.disconnect_token, false);
        supervisor.sweep_dead_sessions();
        assert!(
            supervisor.snapshot(&alive.session_id).is_some(),
            "a live process with a broken bridge stays visible"
        );
        assert!(supervisor.snapshot(&dead.session_id).is_none());
    }

    #[tokio::test]
    async fn reregistering_process_supersedes_its_bridgeless_sessions() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender_a, _receiver_a) = mpsc::channel(4);
        let old = supervisor
            .register(registration("nonce-a"), sender_a)
            .await
            .unwrap();
        supervisor.bridge_disconnected(&old.session_id, &old.disconnect_token, false);
        let (sender_b, _receiver_b) = mpsc::channel(4);
        let new = supervisor
            .register(
                registration_with("nonce-b", "fixture-upstream-b", std::process::id()),
                sender_b,
            )
            .await
            .unwrap();
        assert_ne!(old.session_id, new.session_id);
        assert_eq!(supervisor.active_count(), 1);
        assert!(supervisor.snapshot(&old.session_id).is_none());
    }

    fn managed_registration(nonce: &str, session_id: &str) -> NormalizedRegistration {
        let mut registration = registration_with(nonce, session_id, std::process::id());
        registration.topology = "managed".into();
        registration.observation = Observation {
            coverage: "authoritative".into(),
            reason_code: "worker_stream".into(),
            last_authoritative_at: None,
        };
        registration.turn = TurnState::Idle;
        registration.capabilities.history = "live_tail".into();
        registration.capabilities.commands.steer = false;
        registration.capabilities.commands.follow_up = false;
        registration.control_owner = "none".into();
        registration
    }

    /// The worker's vocabulary for a command whose fate it genuinely cannot know —
    /// `outcome_unknown` — was silently dropped by `record_bridge_receipt`, so the phone
    /// waited on "accepted" forever: the /status spinner of 2026-08-09, and the same wall
    /// Codex hit on 2026-08-04 and papered over by calling its unknowns "rejected". The
    /// daemon already publishes this state from `mark_outcome_unknown`, so carrying it from
    /// a bridge peer widens nothing a phone can receive.
    #[tokio::test]
    async fn a_workers_outcome_unknown_receipt_reaches_the_phone_and_settles_the_command() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, mut receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(managed_registration("nonce-a", "fixture-managed-a"), sender)
            .await
            .unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        let submitted = supervisor
            .submit_command(AgentCommand {
                v: AGENT_PROTOCOL_VERSION,
                command_id: "fixture-command-a".into(),
                session_id: registered.session_id.clone(),
                snapshot_epoch: snapshot.snapshot_epoch,
                expected_generation: snapshot.process_generation,
                expected_revision: None,
                kind: AgentCommandKind::Prompt {
                    text: "/status".into(),
                },
            })
            .await;
        assert_eq!(submitted.state, "sending");
        assert!(
            receiver.recv().await.is_some(),
            "the prompt reaches the bridge"
        );

        let recorded = supervisor.record_bridge_receipt(
            &registered.session_id,
            "fixture-command-a",
            "outcome_unknown",
            None,
            Some("turn_ended"),
        );
        let receipt = recorded.expect("an unknown outcome is a final answer, not a dropped frame");
        assert_eq!(receipt.state, "outcome_unknown");
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert!(
            snapshot
                .latest_command_receipts
                .iter()
                .any(|receipt| receipt.command_id == "fixture-command-a"
                    && receipt.state == "outcome_unknown"),
            "the settled receipt is what a re-subscribing phone recovers its composer from"
        );
    }

    fn adopted_registration(nonce: &str, upstream: &str) -> NormalizedRegistration {
        let mut registration = registration_with(nonce, upstream, std::process::id());
        registration.topology = "adopted".into();
        registration.observation = Observation {
            coverage: "authoritative".into(),
            reason_code: "adopted_stream".into(),
            last_authoritative_at: None,
        };
        registration.turn = TurnState::Idle;
        registration.capabilities.history = "live_tail".into();
        registration.capabilities.commands.follow_up = false;
        registration.control_owner = "none".into();
        registration
    }

    #[tokio::test]
    async fn adopted_session_keeps_resumable_continuity_when_no_route_resolves() {
        // Spec 013 §9: adopted continuity is structural — resumable by identity, not by a
        // proven route. The route resolver can never prove a pane behind the daemon's own
        // headless vendor child, and its verdict must not revoke the registration grant:
        // one adopted-and-unavailable row makes every phone reject the entire session list.
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(
                adopted_registration("nonce-adopt-route", "fixture-upstream-adopt-route"),
                sender,
            )
            .await
            .unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.topology, "adopted");
        assert_eq!(
            snapshot.capabilities.terminal_continuity,
            "resumable_session"
        );
        assert_eq!(snapshot.terminal_fallback.continuity, "resumable_session");
    }

    #[tokio::test]
    async fn adopted_session_leaves_the_adopted_shape_before_any_downgrade() {
        // A supervisor crash is a bridge loss, not a release. Whatever record is left behind
        // must not be the adopted-and-unavailable shape (Spec 013 §9) — the clean release
        // path flips to attached before downgrading, and the crash path must match.
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(
                adopted_registration("nonce-adopt-drop", "fixture-upstream-adopt-drop"),
                sender,
            )
            .await
            .unwrap();
        supervisor.bridge_disconnected(&registered.session_id, &registered.disconnect_token, false);
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert!(
            snapshot.topology != "adopted"
                || snapshot.capabilities.terminal_continuity == "resumable_session",
            "adopted implies resumable_session; a downgraded record must leave the adopted shape"
        );
    }

    #[test]
    fn adopted_registration_is_accepted_only_with_no_control_owner() {
        // Spec 013 §9: the daemon itself is the vendor client for an adopted thread. Like a
        // managed worker it registers with no external control owner — a terminal claiming
        // one would contradict the adoption preconditions the supervisor just checked.
        adopted_registration("nonce-adopt-a", "fixture-upstream-adopt-a")
            .validate()
            .unwrap();
        let mut owned = adopted_registration("nonce-adopt-b", "fixture-upstream-adopt-b");
        owned.control_owner = "terminal".into();
        assert!(owned.validate().is_err());
    }

    #[tokio::test]
    async fn managed_registration_preserves_and_migrates_the_directory_session_id() {
        let temp = tempdir().unwrap();
        let metadata = temp.path().join("agent-metadata.json");
        let first = supervisor(&metadata);
        let managed_id = "managed-directory-session";

        // Reproduce metadata written by the old path: it treated the already-Ciao managed ID
        // as a vendor identity and minted a second random ID for the live row.
        let (old_sender, _old_receiver) = mpsc::channel(4);
        let old = first
            .register(
                registration_with("nonce-old", managed_id, std::process::id()),
                old_sender,
            )
            .await
            .unwrap();
        assert_ne!(old.session_id, managed_id);
        first.bridge_disconnected(&old.session_id, &old.disconnect_token, false);

        let (sender, _receiver) = mpsc::channel(4);
        let registered = first
            .register(managed_registration("nonce-managed", managed_id), sender)
            .await
            .unwrap();
        assert_eq!(registered.session_id, managed_id);
        assert!(first.snapshot(&old.session_id).is_none());
        assert_eq!(first.snapshot(managed_id).unwrap().session_id, managed_id);

        // The repaired identity is metadata, not an in-memory alias: a daemon reload keeps it.
        drop(first);
        let reloaded = supervisor(&metadata);
        let (sender, _receiver) = mpsc::channel(4);
        let registered = reloaded
            .register(managed_registration("nonce-next", managed_id), sender)
            .await
            .unwrap();
        assert_eq!(registered.session_id, managed_id);
    }

    fn observer_registration(nonce: &str) -> NormalizedRegistration {
        let mut registration = registration(nonce);
        registration.capabilities.history = "live_tail".into();
        registration.capabilities.commands = CommandCapabilities::none();
        registration.capabilities.pending_rehydration = "none".into();
        registration.control_owner = "terminal".into();
        registration
    }

    fn shared_codex_registration() -> NormalizedRegistration {
        let mut registration = observer_registration("shared-terminal-nonce");
        registration.adapter_family = "Codex".into();
        registration.terminal_binding = Some(crate::codex_terminal_status::TerminalBinding {
            tui_pid: registration.process_id,
            tui_identity: "fixture-tui-incarnation".into(),
            server_pid: registration.process_id.saturating_add(1),
            server_identity: "fixture-server-incarnation".into(),
            generation: 1,
            thread_id: registration.upstream_identity.clone(),
            status_directory: "/synthetic/missing-tui-status".into(),
        });
        registration
    }

    fn seed_shared_recovery(
        s: &AgentSessionSupervisor,
        registration: &NormalizedRegistration,
    ) -> RegisteredAgentSession {
        let registered = s.register_new(registration.clone(), None).unwrap();
        s.metadata.lock().record_hook_lineage(registration).unwrap();
        s.remember_shared_recovery(&registered.session_id, registration.clone());
        registered
    }

    fn recovered_entries() -> Vec<NormalizedTimelineEntry> {
        vec![entry("codex.history.fixture", 1, "fixture history")]
    }

    #[tokio::test]
    async fn idle_terminal_open_original_receipt_survives_neither_spawn_nor_provider_races() {
        for core in [false, true] {
            for change in 0..6 {
                let tmp = tempdir().unwrap();
                let s = supervisor(&tmp.path().join("metadata.json"));
                let registered = s
                    .register_new(observer_registration("closing-fixture"), None)
                    .unwrap();
                let old_token = install_fixture_route(&s, &registered);
                let make_pending = |token: String| {
                    let inner = s.inner.lock();
                    PendingAgentTerminal {
                        plan: if core {
                            AgentTerminalPlan::Core {
                                session: "fixture".into(),
                                tab: "fixture-tab".into(),
                            }
                        } else {
                            AgentTerminalPlan::Command {
                                program: "/bin/sleep".into(),
                                args: vec!["60".into()],
                                provider: crate::host_protocol::ProviderKind::Herdr,
                            }
                        },
                        record: inner.routes[&token].clone(),
                        fence: SessionFence::capture(&inner.sessions[&registered.session_id]),
                        route_id: token,
                    }
                };
                let pending = make_pending(old_token.clone());
                let dimensions = crate::host_protocol::Dimensions {
                    cols: 80,
                    rows: 24,
                    pixel_width: 0,
                    pixel_height: 0,
                };
                let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                let task_s = s.clone();
                let closing = tokio::spawn(async move {
                    let mut viewer = crate::terminal_session::TerminalSession::spawn_fixed_argv(
                        dimensions,
                        "/bin/sleep".into(),
                        vec!["60".into()],
                    )
                    .await
                    .unwrap();
                    let mut exit = viewer.exit_watcher();
                    let valid = task_s.revalidate_terminal_open_with(&pending, |_| async move {
                        started_tx.send(()).unwrap();
                        release_rx.await.unwrap()
                    });
                    let result = crate::daemon::terminal_opened_after_spawn(
                        &mut viewer,
                        dimensions,
                        None,
                        valid,
                    )
                    .await;
                    // Refusal itself must have closed/reaped our viewer before it reports.
                    assert!(matches!(result, Err(("stale_agent_route", _))));
                    tokio::time::timeout(std::time::Duration::from_secs(3), exit.wait())
                        .await
                        .unwrap()
                        .unwrap();
                });
                started_rx.await.unwrap();
                {
                    let mut inner = s.inner.lock();
                    let live = inner.sessions.get_mut(&registered.session_id).unwrap();
                    match change {
                        0 => live.snapshot.snapshot_epoch = nonzero_random_u64(),
                        1 => live.bridge_disconnect_token = random_id(),
                        2 => live.proof_revision += 1,
                        3 => live.snapshot.process_generation += 1,
                        4 => {
                            inner.routes.remove(&old_token);
                        }
                        _ => {} // provider negative while identity is unchanged
                    }
                }
                release_tx.send(change != 5).unwrap();
                closing.await.unwrap();
                assert!(
                    process_exists(std::process::id()),
                    "viewer cleanup must not signal owner"
                );
                // A freshly minted token and snapshot receipt, never the old pending plan.
                let current =
                    SessionFence::capture(&s.inner.lock().sessions[&registered.session_id])
                        .registered;
                let fresh_token = install_fixture_route(&s, &current);
                let fresh = make_pending(fresh_token);
                let mut viewer = crate::terminal_session::TerminalSession::spawn_fixed_argv(
                    dimensions,
                    "/bin/sleep".into(),
                    vec!["60".into()],
                )
                .await
                .unwrap();
                let mut exit = viewer.exit_watcher();
                let result = crate::daemon::terminal_opened_after_spawn(
                    &mut viewer,
                    dimensions,
                    None,
                    s.revalidate_terminal_open_with(&fresh, |_| std::future::ready(true)),
                )
                .await;
                assert!(matches!(
                    result,
                    Ok(crate::host_protocol::TerminalFrame::Opened(_))
                ));
                viewer
                    .cleanup(crate::pty::CleanupReason::ExplicitClose)
                    .await
                    .unwrap();
                exit.wait().await.unwrap();
            }
        }
    }

    #[test]
    fn idle_recreated_row_handoff_restores_history_without_reusing_epoch_or_route() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let mut registration = shared_codex_registration();
        let first = seed_shared_recovery(&s, &registration);
        let old_route = install_fixture_route(&s, &first);
        s.backfill_bridge_history(
            &first.session_id,
            Some(first.process_generation),
            recovered_entries(),
            true,
            None,
        )
        .unwrap();
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        let old_epoch = s.snapshot(&first.session_id).unwrap().snapshot_epoch;
        registration.terminal_binding.as_mut().unwrap().generation += 2;
        let row = s
            .commit_shared_recovery(&receipt, registration.clone(), None)
            .unwrap();
        assert_eq!(row.registered.session_id, first.session_id);
        assert_eq!(row.registered.process_generation, first.process_generation);
        assert_ne!(row.registered.snapshot_epoch, old_epoch);
        assert!(s.session_for_route(&old_route).is_none());
        let current = s
            .backfill_recovered_shared(&row, recovered_entries(), true)
            .unwrap();
        assert_eq!(s.inner.lock().sessions[&first.session_id].history.len(), 1);
        assert_eq!(
            s.snapshot(&first.session_id).unwrap().capabilities.history,
            "full"
        );
        assert_eq!(
            current.fence,
            SessionFence::capture(&s.inner.lock().sessions[&first.session_id])
        );
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        assert!(
            s.commit_shared_recovery(&receipt, registration, None)
                .is_none()
        );
    }

    #[test]
    fn idle_final_critical_section_refuses_history_proof_and_candidate_changes() {
        for change in 0..4 {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let mut registration = shared_codex_registration();
            let first = seed_shared_recovery(&s, &registration);
            s.upsert_bridge_entry(&first.session_id, entry("live-tail", 1, "live fixture"))
                .unwrap();
            let receipt = s.shared_recovery_receipts().pop().unwrap();
            registration.terminal_binding.as_mut().unwrap().generation += 2;
            let mut inner = s.inner.lock();
            // Deterministic final-lock boundary, not a pre-await check. The exact production
            // commit primitive receives this same lock, held continuously through replacement.
            match change {
                0 => {
                    let _ = s
                        .reconcile_bridge_history_locked(
                            &mut inner,
                            &first.session_id,
                            Some(first.process_generation),
                            recovered_entries(),
                            ReconcileMode::Backfill { complete: true },
                            None,
                            TurnScope::default(),
                            None,
                        )
                        .unwrap();
                }
                1 => {
                    inner
                        .sessions
                        .get_mut(&first.session_id)
                        .unwrap()
                        .bridge_disconnect_token = random_id()
                }
                2 => {
                    inner
                        .sessions
                        .get_mut(&first.session_id)
                        .unwrap()
                        .proof_revision += 1
                }
                _ => {
                    inner
                        .shared_recovery
                        .get_mut(&first.session_id)
                        .unwrap()
                        .ticket = random_id()
                }
            }
            assert!(
                s.commit_shared_recovery_locked(&mut inner, &receipt, registration.clone(), None)
                    .is_none()
            );
            let fence = SessionFence::capture(&inner.sessions[&first.session_id]);
            drop(inner);
            assert_eq!(
                SessionFence::capture(&s.inner.lock().sessions[&first.session_id]),
                fence
            );
            let fresh = s.shared_recovery_receipts().pop().unwrap();
            let mut inner = s.inner.lock();
            let other = s.clone();
            std::thread::scope(|scope| {
                scope
                    .spawn(move || assert!(other.inner.try_lock().is_none()))
                    .join()
                    .unwrap();
                assert!(
                    s.commit_shared_recovery_locked(&mut inner, &fresh, registration, None)
                        .is_some()
                );
                // No remove/reacquire gap: contenders still cannot mutate the replacement.
                let other = s.clone();
                scope
                    .spawn(move || assert!(other.inner.try_lock().is_none()))
                    .join()
                    .unwrap();
            });
        }
    }

    #[tokio::test]
    async fn idle_history_before_and_during_provider_issues_only_exact_successor_receipt() {
        for during_provider in [false, true] {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let mut registration = shared_codex_registration();
            let first = seed_shared_recovery(&s, &registration);
            let old_route = install_fixture_route(&s, &first);
            let proof = s.inner.lock().routes[&old_route].proof.clone();
            let receipt = s.shared_recovery_receipts().pop().unwrap();
            registration.terminal_binding.as_mut().unwrap().generation += 2;
            let row = s
                .commit_shared_recovery(&receipt, registration, None)
                .unwrap();
            s.upsert_bridge_entry(&first.session_id, entry("live-tail", 1, "live fixture"))
                .unwrap();
            let (release, withheld) = tokio::sync::oneshot::channel();
            let pending_s = s.clone();
            let pending_row = row.clone();
            let pending_old = s.inner.lock().sessions[&first.session_id].route_id.clone();
            let pending = tokio::spawn(async move {
                let proof = withheld.await.unwrap();
                pending_s.commit_route_refresh(
                    &pending_row.registered.session_id,
                    &pending_row.fence,
                    pending_old.as_deref(),
                    proof,
                );
            });
            let current = s
                .backfill_recovered_shared(&row, recovered_entries(), true)
                .unwrap();
            assert_ne!(
                row.registered.snapshot_epoch,
                current.registered.snapshot_epoch
            );
            assert_eq!(
                row.registered.disconnect_token,
                current.registered.disconnect_token
            );
            assert_eq!(row.binding, current.binding);
            if during_provider {
                release.send(Some(proof.clone())).unwrap();
                pending.await.unwrap();
                assert!(
                    s.snapshot(&first.session_id)
                        .unwrap()
                        .terminal_fallback
                        .route_id
                        .is_none()
                );
            } else {
                drop(release);
                pending.abort();
                let _ = pending.await;
            }
            // Ordered production handoff begins provider work with this successor. A fresh
            // positive is immediate, without weakening the fence or waiting 15 ticks.
            let held = s.inner.lock().sessions[&first.session_id].route_id.clone();
            s.commit_route_refresh(
                &first.session_id,
                &current.fence,
                held.as_deref(),
                Some(proof),
            );
            assert!(
                s.snapshot(&first.session_id)
                    .unwrap()
                    .terminal_fallback
                    .route_id
                    .is_some()
            );
            assert!(s.session_for_route(&old_route).is_none());
            assert!(
                s.backfill_recovered_shared(&row, recovered_entries(), true)
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn idle_withheld_provider_positive_and_negative_cannot_cross_receipt_changes() {
        for change in 0..3 {
            for positive in [false, true] {
                let tmp = tempdir().unwrap();
                let s = supervisor(&tmp.path().join("metadata.json"));
                let registered = seed_shared_recovery(&s, &shared_codex_registration());
                let old = install_fixture_route(&s, &registered);
                let fence = SessionFence::capture(&s.inner.lock().sessions[&registered.session_id]);
                let proof = s.inner.lock().routes[&old].proof.clone();
                let (release, withheld) = tokio::sync::oneshot::channel();
                let pending_s = s.clone();
                let id = registered.session_id.clone();
                let pending_old = old.clone();
                let pending = tokio::spawn(async move {
                    pending_s.commit_route_refresh(
                        &id,
                        &fence,
                        Some(&pending_old),
                        withheld.await.unwrap(),
                    );
                });
                {
                    let mut inner = s.inner.lock();
                    let live = inner.sessions.get_mut(&registered.session_id).unwrap();
                    match change {
                        0 => live.bridge_disconnect_token = random_id(),
                        1 => live.snapshot.snapshot_epoch = nonzero_random_u64(),
                        _ => live.proof_revision += 1,
                    }
                }
                release.send(positive.then_some(proof.clone())).unwrap();
                pending.await.unwrap();
                assert!(s.session_for_route(&old).is_some());
                let current =
                    SessionFence::capture(&s.inner.lock().sessions[&registered.session_id]);
                s.commit_route_refresh(&registered.session_id, &current, Some(&old), Some(proof));
                assert!(s.session_for_route(&old).is_none());
            }
        }
    }

    #[tokio::test]
    async fn idle_pending_hook_and_new_tui_without_native_proof_refuse() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let mut registration = shared_codex_registration();
        seed_shared_recovery(&s, &registration);
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        registration.terminal_binding.as_mut().unwrap().generation += 2;
        let guard = s.shared_hook_guard().await;
        assert!(
            s.commit_shared_recovery(&receipt, registration.clone(), None)
                .is_none()
        );
        drop(guard);
        assert!(
            s.commit_shared_recovery(&receipt, registration.clone(), None)
                .is_some()
        );
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        registration.process_nonce.push_str("-new");
        registration
            .terminal_binding
            .as_mut()
            .unwrap()
            .tui_identity
            .push_str("-new");
        assert!(s.recovery_needs_native(&receipt, &registration));
        assert!(
            s.commit_shared_recovery(&receipt, registration, None)
                .is_none()
        );
    }

    #[test]
    fn idle_join_refuses_backend_directory_unknown_thread_and_missing_lineage() {
        for change in 0..5 {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let mut original = shared_codex_registration();
            seed_shared_recovery(&s, &original);
            let receipt = s.shared_recovery_receipts().pop().unwrap();
            original.terminal_binding.as_mut().unwrap().generation += 2;
            let mut changed = original.clone();
            let binding = changed.terminal_binding.as_mut().unwrap();
            match change {
                0 => binding.server_pid += 1,
                1 => binding.server_identity.push_str("-replacement"),
                2 => binding.status_directory = "/synthetic/different-directory".into(),
                3 => {
                    binding.thread_id.push_str("-unknown");
                    changed.upstream_identity.clone_from(&binding.thread_id);
                }
                _ => s.metadata.lock().mappings[0].backend_lineage = None,
            }
            assert!(s.commit_shared_recovery(&receipt, changed, None).is_none());
            if change == 4 {
                assert!(s.shared_recovery_receipts().is_empty());
                s.metadata.lock().record_hook_lineage(&original).unwrap();
            }
            let fresh = s.shared_recovery_receipts().pop().unwrap();
            assert!(s.commit_shared_recovery(&fresh, original, None).is_some());
        }
    }

    #[test]
    fn idle_legacy_metadata_roundtrip_requires_original_directory_for_new_tui() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("metadata.json");
        let s = supervisor(&path);
        let original = shared_codex_registration();
        seed_shared_recovery(&s, &original);
        let lineage = s.shared_recovery_receipts()[0].lineage().clone();
        let mut disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        disk["mappings"][0]["backend_lineage"]
            .as_object_mut()
            .unwrap()
            .remove("status_directory");
        std::fs::write(&path, serde_json::to_vec(&disk).unwrap()).unwrap();
        let legacy = supervisor(&path);
        let receipt = legacy.shared_recovery_receipts().pop().unwrap();
        assert!(receipt.lineage().status_directory.is_none());
        assert!(
            !receipt
                .lineage()
                .admits_native_join(original.terminal_binding.as_ref().unwrap())
        );
        // Legacy exact-known-TUI rules survive; no legacy row can grant a new TUI.
        assert!(receipt.lineage().matches(
            original.terminal_binding.as_ref().unwrap(),
            &original.adapter_version
        ));
        let mut replacement = original.clone();
        replacement.process_nonce.push_str("-new");
        replacement
            .terminal_binding
            .as_mut()
            .unwrap()
            .tui_identity
            .push_str("-new");
        assert!(
            legacy
                .commit_shared_recovery(&receipt, replacement, None)
                .is_none()
        );
        legacy
            .metadata
            .lock()
            .record_hook_lineage(&original)
            .unwrap();
        assert_eq!(
            supervisor(&path).shared_recovery_receipts()[0].lineage(),
            &lineage
        );
        let mut disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        disk["mappings"][0]
            .as_object_mut()
            .unwrap()
            .remove("backend_lineage");
        std::fs::write(&path, serde_json::to_vec(&disk).unwrap()).unwrap();
        assert!(supervisor(&path).shared_recovery_receipts().is_empty());
    }

    #[test]
    fn idle_history_rejects_replaced_token_generation_and_proof() {
        for change in 0..3 {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let mut registration = shared_codex_registration();
            let first = seed_shared_recovery(&s, &registration);
            let receipt = s.shared_recovery_receipts().pop().unwrap();
            registration.terminal_binding.as_mut().unwrap().generation += 2;
            let row = s
                .commit_shared_recovery(&receipt, registration, None)
                .unwrap();
            {
                let mut inner = s.inner.lock();
                let live = inner.sessions.get_mut(&first.session_id).unwrap();
                match change {
                    0 => live.bridge_disconnect_token = random_id(),
                    1 => live.snapshot.process_generation += 1,
                    _ => live.proof_revision += 1,
                }
            }
            assert!(
                s.backfill_recovered_shared(&row, recovered_entries(), true)
                    .is_err()
            );
            assert!(
                s.inner.lock().sessions[&first.session_id]
                    .history
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn missing_shared_binding_closes_the_observation_without_signalling_a_process() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        registration.validate().unwrap();
        // Avoid background route work: the test drives the exact invalidation boundary.
        let registered = supervisor.register_new(registration, None).unwrap();
        assert!(supervisor.snapshot(&registered.session_id).is_some());
        assert!(supervisor.list().sessions[0].takeover.is_none());
        assert_eq!(
            supervisor.adoption_refusal(&registered.session_id),
            Some("terminal_holds_conversation")
        );
        assert!(
            !supervisor
                .revalidate_terminal_binding(&registered.session_id)
                .await
        );
        assert!(supervisor.snapshot(&registered.session_id).is_none());
        assert!(process_exists(std::process::id()));
        assert_eq!(supervisor.active_count(), 0);
        assert_eq!(supervisor.adoption_refusal(&registered.session_id), None);
    }

    #[test]
    fn standalone_codex_keeps_the_existing_kernel_ownership_check() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let mut registration = observer_registration("standalone-kernel-owner");
        registration.adapter_family = "Codex".into();
        assert!(registration.terminal_binding.is_none());
        let registered = supervisor.register_new(registration, None).unwrap();
        assert_eq!(supervisor.adoption_refusal(&registered.session_id), None);
        assert_eq!(
            supervisor.list().sessions[0].takeover.as_deref(),
            Some("pickup")
        );
    }

    /// How many times a subscriber has been told the session's terminal route is gone.
    fn withdrawn_frames(updates: &mut broadcast::Receiver<AgentServerFrame>) -> usize {
        let mut count = 0;
        while let Ok(frame) = updates.try_recv() {
            if let AgentServerFrame::SessionDelta { delta, .. } = frame {
                count += delta
                    .changes
                    .iter()
                    .filter(|change| {
                        matches!(
                            change,
                            AgentDeltaChange::TerminalFallback { terminal_fallback }
                                if terminal_fallback.continuity == "unavailable"
                        )
                    })
                    .count();
            }
        }
        count
    }

    /// A live attached observer holding an exact route, with a subscriber watching it.
    fn held_route() -> (
        tempfile::TempDir,
        AgentSessionSupervisor,
        RegisteredAgentSession,
        String,
        broadcast::Receiver<AgentServerFrame>,
    ) {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let registered = s
            .register_new(observer_registration("held-route"), None)
            .unwrap();
        let route = install_fixture_route(&s, &registered);
        let updates = s.inner.lock().sessions[&registered.session_id]
            .updates
            .subscribe();
        (tmp, s, registered, route, updates)
    }

    fn replacement_proof(s: &AgentSessionSupervisor, session_id: &str) -> AgentRouteProof {
        let pid = s.inner.lock().sessions[session_id].process_id;
        AgentRouteProof::HerdrCore {
            bridge_pid: pid,
            session_name: "fixture".into(),
            tab_id: "replacement-tab".into(),
            terminal_pid: pid,
        }
    }

    // The owner's bug: a live Orca agent's route flapped to `unavailable` whenever a check
    // could not get an answer in time, and Home then opened the transcript.
    #[tokio::test]
    async fn unanswered_check_keeps_a_live_route_without_an_unavailable_frame() {
        let (_tmp, s, registered, route, mut updates) = held_route();
        for _ in 0..3 {
            s.revalidate_providers_with(|_| async { RouteCheck::Unanswered }, |_| async { None })
                .await;
        }
        assert_eq!(
            withdrawn_frames(&mut updates),
            0,
            "a check with no answer told the phone the route was gone"
        );
        assert!(s.session_for_route(&route).is_some());
        assert_eq!(
            s.snapshot(&registered.session_id)
                .unwrap()
                .terminal_fallback
                .continuity,
            "exact_live"
        );
    }

    #[tokio::test]
    async fn unanswered_route_is_withdrawn_once_its_window_closes() {
        let (_tmp, s, _registered, route, mut updates) = held_route();
        s.revalidate_providers_with(|_| async { RouteCheck::Unanswered }, |_| async { None })
            .await;
        assert!(s.session_for_route(&route).is_some());
        s.inner.lock().unanswered_routes.insert(
            route.clone(),
            Instant::now().checked_sub(ROUTE_UNANSWERED_WINDOW).unwrap(),
        );
        s.revalidate_providers_with(|_| async { RouteCheck::Unanswered }, |_| async { None })
            .await;
        assert!(
            s.session_for_route(&route).is_none(),
            "a route nobody can vouch for outlived its window"
        );
        assert_eq!(withdrawn_frames(&mut updates), 1);
        assert!(s.inner.lock().unanswered_routes.is_empty());
    }

    #[tokio::test]
    async fn current_answer_closes_the_unanswered_window() {
        let (_tmp, s, _registered, route, _updates) = held_route();
        s.revalidate_providers_with(|_| async { RouteCheck::Unanswered }, |_| async { None })
            .await;
        s.revalidate_providers_with(|_| async { RouteCheck::Current }, |_| async { None })
            .await;
        assert!(s.session_for_route(&route).is_some());
        assert!(
            s.inner.lock().unanswered_routes.is_empty(),
            "a later answer must restart the window, not inherit the old one"
        );
    }

    // An Orca relaunch changes the runtime ID, so the held proof can never match again while
    // the pane itself lives on. Re-resolving at once replaces it without a gap.
    #[tokio::test]
    async fn disproved_route_is_replaced_in_place_without_an_unavailable_frame() {
        let (_tmp, s, registered, route, mut updates) = held_route();
        let replacement = replacement_proof(&s, &registered.session_id);
        let minted = replacement.clone();
        s.revalidate_providers_with(
            |_| async { RouteCheck::Disproved },
            move |_| {
                let minted = minted.clone();
                async move { Some(minted) }
            },
        )
        .await;
        assert_eq!(withdrawn_frames(&mut updates), 0);
        assert!(s.session_for_route(&route).is_none());
        let fresh = s
            .snapshot(&registered.session_id)
            .unwrap()
            .terminal_fallback
            .route_id
            .expect("the replacement route is advertised");
        assert_ne!(fresh, route);
        assert_eq!(s.inner.lock().routes[&fresh].proof, replacement);
    }

    #[tokio::test]
    async fn disproved_route_with_no_replacement_is_withdrawn_in_the_same_sweep() {
        let (_tmp, s, registered, route, mut updates) = held_route();
        s.revalidate_providers_with(|_| async { RouteCheck::Disproved }, |_| async { None })
            .await;
        assert!(s.session_for_route(&route).is_none());
        assert_eq!(withdrawn_frames(&mut updates), 1);
        assert_eq!(
            s.snapshot(&registered.session_id)
                .unwrap()
                .terminal_fallback
                .availability_reason
                .as_deref(),
            Some("route_invalidated")
        );
    }

    #[tokio::test]
    async fn repeated_missing_route_recovery_does_not_emit_noop_deltas() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let registered = s
            .register_new(observer_registration("no-pane"), None)
            .unwrap();
        let mut updates = s.inner.lock().sessions[&registered.session_id]
            .updates
            .subscribe();
        let fence = SessionFence::capture(&s.inner.lock().sessions[&registered.session_id]);
        // Initial miss transitions from route_resolving -> durable_context_unavailable once.
        s.commit_route_refresh(&registered.session_id, &fence, None, None);
        let settled = s.snapshot(&registered.session_id).unwrap();
        assert_eq!(
            settled.terminal_fallback.availability_reason.as_deref(),
            Some("durable_context_unavailable")
        );
        assert!(updates.try_recv().is_ok());

        // Subsequent recovery misses must not churn revision or broadcast no-op deltas.
        s.commit_route_refresh(&registered.session_id, &fence, None, None);
        let after = s.snapshot(&registered.session_id).unwrap();
        assert_eq!(after.revision, settled.revision);
        assert!(updates.try_recv().is_err());
    }

    // Registration, hook re-registration and recovery each start a resolution. Under load the
    // slowest can finish last with a miss; it must not revoke the route another one minted.
    #[tokio::test]
    async fn a_late_miss_cannot_revoke_a_route_minted_after_it_started() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let registered = s
            .register_new(observer_registration("late-miss"), None)
            .unwrap();
        let started = SessionFence::capture(&s.inner.lock().sessions[&registered.session_id]);
        let minted = install_fixture_route(&s, &registered);
        s.commit_route_refresh(&registered.session_id, &started, None, None);
        assert!(
            s.session_for_route(&minted).is_some(),
            "a resolution that started before the route existed revoked it"
        );
        let replacement = replacement_proof(&s, &registered.session_id);
        s.commit_route_refresh(&registered.session_id, &started, None, Some(replacement));
        assert!(
            s.session_for_route(&minted).is_some(),
            "a late resolution rotated the route under the phone"
        );
    }

    #[tokio::test]
    async fn unanswered_open_refuses_without_revoking_the_route() {
        let (_tmp, s, registered, route, mut updates) = held_route();
        let plan = s
            .terminal_plan_with(
                &route,
                &registered.session_id,
                registered.process_generation,
                |_| async { Err(RouteCheck::Unanswered) },
            )
            .await;
        assert!(plan.is_none(), "an open must be proven current right now");
        assert!(s.session_for_route(&route).is_some());
        assert_eq!(withdrawn_frames(&mut updates), 0);
    }

    #[tokio::test]
    async fn disproved_open_revokes_the_route() {
        let (_tmp, s, registered, route, mut updates) = held_route();
        let plan = s
            .terminal_plan_with(
                &route,
                &registered.session_id,
                registered.process_generation,
                |_| async { Err(RouteCheck::Disproved) },
            )
            .await;
        assert!(plan.is_none());
        assert!(s.session_for_route(&route).is_none());
        assert_eq!(withdrawn_frames(&mut updates), 1);
    }

    /// An attached Code Mode row offers takeover only on a capable destination.
    #[test]
    fn a_code_mode_claude_row_withholds_its_takeover_and_says_why() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let mut registration = observer_registration("code-mode-claude");
        registration.adapter_family = "Claude".into();
        let registered = supervisor.register_new(registration.clone(), None).unwrap();
        let row = || {
            supervisor
                .list_with_prompt_reader(&HashMap::new(), |_| None, || true)
                .sessions[0]
                .clone()
        };
        assert_eq!(row().takeover.as_deref(), Some("promote"));
        assert_eq!(row().takeover_refusal, None);

        supervisor.note_code_mode(&registered.session_id, true);
        let supported = supervisor.list_with_prompt_reader(&HashMap::new(), |_| None, || false);
        assert_eq!(supported.sessions[0].takeover.as_deref(), Some("promote"));
        assert_eq!(supported.sessions[0].takeover_refusal, None);
        assert_eq!(row().takeover, None);
        assert_eq!(
            row().takeover_refusal.as_deref(),
            Some(crate::agent_protocol::CODE_MODE_TERMINAL_ONLY)
        );
        row().validate().unwrap();

        // The mode belongs to the conversation, not the process: a new process registering the
        // same conversation keeps it until a transcript read says otherwise.
        let mut next = registration.clone();
        next.process_nonce = "code-mode-claude-next".into();
        supervisor.register_new(next, None).unwrap();
        assert_eq!(row().takeover, None);
        supervisor.note_code_mode(&registered.session_id, false);
        assert_eq!(row().takeover.as_deref(), Some("promote"));
        assert_eq!(row().takeover_refusal, None);
    }

    fn install_fixture_route(
        supervisor: &AgentSessionSupervisor,
        registered: &RegisteredAgentSession,
    ) -> String {
        let route_id = random_id();
        let mut inner = supervisor.inner.lock();
        let session = inner.sessions.get_mut(&registered.session_id).unwrap();
        session.route_id = Some(route_id.clone());
        session.snapshot.terminal_fallback.route_id = Some(route_id.clone());
        session.snapshot.terminal_fallback.continuity = "exact_live".into();
        session.snapshot.capabilities.terminal_continuity = "exact_live".into();
        let record = RouteRecord {
            session_id: registered.session_id.clone(),
            process_generation: registered.process_generation,
            terminal_binding: session.terminal_binding.clone(),
            proof: AgentRouteProof::HerdrCore {
                bridge_pid: session.process_id,
                session_name: "fixture".into(),
                tab_id: "fixture-tab".into(),
                terminal_pid: session.process_id,
            },
        };
        inner.routes.insert(route_id.clone(), record);
        route_id
    }

    #[tokio::test]
    async fn readonly_hook_history_reconcile_during_proof_issues_current_receipt_only() {
        for changed_context in 0..5 {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let expected = registration.terminal_binding.clone().unwrap();
            let registered = supervisor.register_new(registration.clone(), None).unwrap();
            supervisor
                .backfill_bridge_history(
                    &registered.session_id,
                    None,
                    vec![entry("history-early", 1, "early")],
                    true,
                    None,
                )
                .unwrap();
            supervisor
                .upsert_bridge_entry(&registered.session_id, entry("live-prompt", 1, "live"))
                .unwrap();
            let (release, resolved) = tokio::sync::oneshot::channel();
            let (waiting, started) = tokio::sync::oneshot::channel();
            let pending_supervisor = supervisor.clone();
            let pending_registered = registered.clone();
            let pending_expected = expected.clone();
            let pending = tokio::spawn(async move {
                waiting.send(()).unwrap();
                let proof = resolved.await.unwrap();
                pending_supervisor.finish_readonly_hook_association(
                    &pending_registered,
                    &pending_expected,
                    proof,
                )
            });
            started.await.unwrap();
            // Actual reconciliation, not a synthetic epoch increment: renumber held rows
            // while the asynchronous endpoint proof is withheld.
            supervisor
                .backfill_bridge_history(
                    &registered.session_id,
                    Some(registered.process_generation),
                    vec![entry("history-older", 1, "older")],
                    true,
                    None,
                )
                .unwrap();
            let current_epoch = supervisor
                .snapshot(&registered.session_id)
                .unwrap()
                .snapshot_epoch;
            assert_ne!(current_epoch, registered.snapshot_epoch);
            match changed_context {
                1 => {
                    supervisor
                        .inner
                        .lock()
                        .sessions
                        .get_mut(&registered.session_id)
                        .unwrap()
                        .snapshot
                        .process_generation += 1
                }
                2 => {
                    supervisor
                        .refresh_observer_registration(&registration)
                        .unwrap()
                        .unwrap();
                }
                3 => {
                    supervisor
                        .inner
                        .lock()
                        .sessions
                        .get_mut(&registered.session_id)
                        .unwrap()
                        .terminal_binding
                        .as_mut()
                        .unwrap()
                        .generation += 1
                }
                _ => {}
            }
            release
                .send((changed_context != 4).then_some(expected.clone()))
                .unwrap();
            let receipt = pending.await.unwrap();
            if changed_context == 0 {
                let receipt = receipt.expect("history-only epoch change refused fresh proof");
                assert_eq!(receipt.snapshot_epoch, current_epoch);
                assert_eq!(receipt.process_generation, registered.process_generation);
                assert_eq!(receipt.disconnect_token, registered.disconnect_token);
                // The original receipt is not upgraded, and the strict CAS still refuses it.
                assert!(!supervisor.commit_readonly_hook_association(
                    &registered,
                    &expected,
                    Some(expected.clone())
                ));
            } else {
                assert!(receipt.is_none(), "changed context borrowed a new receipt");
            }
        }
    }

    #[test]
    fn readonly_hook_fresh_association_revokes_routes_after_generation_change_and_aba() {
        for delta in [0, 1, 2] {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let expected = registration.terminal_binding.clone().unwrap();
            let registered = supervisor.register_new(registration, None).unwrap();
            let old_route = install_fixture_route(&supervisor, &registered);
            let before = supervisor.snapshot(&registered.session_id).unwrap();
            let mut fresh = expected.clone();
            fresh.generation += delta;
            assert!(
                supervisor.commit_readonly_hook_association(
                    &registered,
                    &expected,
                    Some(fresh.clone())
                ),
                "fresh read-only proof was rejected"
            );
            let after = supervisor.snapshot(&registered.session_id).unwrap();
            assert_eq!(before.process_generation, after.process_generation);
            assert_eq!(before.snapshot_epoch, after.snapshot_epoch);
            assert_eq!(
                supervisor.session_for_route(&old_route).is_some(),
                delta == 0
            );
            if delta != 0 {
                assert_eq!(after.terminal_fallback.continuity, "unavailable");
                assert!(supervisor.commit_readonly_hook_association(
                    &registered,
                    &fresh,
                    Some(fresh.clone())
                ));
                assert!(supervisor.session_for_route(&old_route).is_none());
                let new_route = install_fixture_route(&supervisor, &registered);
                assert_ne!(old_route, new_route);
                assert!(supervisor.session_for_route(&new_route).is_some());
            }
        }
    }

    #[test]
    fn readonly_hook_commit_never_changes_thread_or_process_incarnation() {
        for change in 0..7 {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let expected = registration.terminal_binding.clone().unwrap();
            let registered = supervisor.register_new(registration, None).unwrap();
            let mut fresh = expected.clone();
            match change {
                0 => fresh.tui_pid += 1,
                1 => fresh.tui_identity.push_str("-replacement"),
                2 => fresh.server_pid += 1,
                3 => fresh.server_identity.push_str("-replacement"),
                4 => fresh.thread_id.push_str("-other"),
                5 => fresh.status_directory = "/other-status".into(),
                _ => fresh.generation = 0,
            }
            assert!(!supervisor.commit_readonly_hook_association(
                &registered,
                &expected,
                Some(fresh)
            ));
            assert_eq!(
                supervisor.inner.lock().sessions[&registered.session_id].terminal_binding,
                Some(expected)
            );
        }
    }

    #[tokio::test]
    async fn readonly_hook_cas_refuses_a_registration_replaced_during_resolution() {
        for success in [false, true] {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let expected = registration.terminal_binding.clone().unwrap();
            let registered = supervisor.register_new(registration.clone(), None).unwrap();
            let (release, resolved) = tokio::sync::oneshot::channel();
            let pending_supervisor = supervisor.clone();
            let pending_registered = registered.clone();
            let pending = tokio::spawn(async move {
                let proof = resolved.await.unwrap();
                pending_supervisor.commit_readonly_hook_association(
                    &pending_registered,
                    &expected,
                    proof,
                )
            });
            // A different connection registers the SAME association while proof is pending.
            let current = supervisor
                .refresh_observer_registration(&registration)
                .unwrap()
                .unwrap();
            assert_ne!(current.disconnect_token, registered.disconnect_token);
            let current_route = install_fixture_route(&supervisor, &current);
            release
                .send(success.then(|| registration.terminal_binding.clone().unwrap()))
                .unwrap();
            assert!(!pending.await.unwrap());
            assert!(supervisor.session_for_route(&current_route).is_some());
        }
    }

    #[test]
    fn readonly_hook_cas_refuses_changed_generation_epoch_binding_and_missing_proof() {
        for change in 0..4 {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let expected = registration.terminal_binding.clone().unwrap();
            let registered = supervisor.register_new(registration, None).unwrap();
            let route = install_fixture_route(&supervisor, &registered);
            {
                let mut inner = supervisor.inner.lock();
                let session = inner.sessions.get_mut(&registered.session_id).unwrap();
                match change {
                    0 => session.snapshot.process_generation += 1,
                    1 => session.snapshot.snapshot_epoch += 1,
                    2 => session.terminal_binding.as_mut().unwrap().generation += 1,
                    _ => {}
                }
            }
            assert!(!supervisor.commit_readonly_hook_association(&registered, &expected, None));
            assert_eq!(
                supervisor.snapshot(&registered.session_id).is_some(),
                change != 3
            );
            assert_eq!(supervisor.session_for_route(&route).is_some(), change != 3);
        }
    }

    #[test]
    fn fresh_observer_binding_revokes_old_route_even_after_focus_aba() {
        // No provider/socket timing: reproduce the authenticated registration commit itself.
        for generation_delta in [1, 2] {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let mut registration = shared_codex_registration();
            let registered = supervisor.register_new(registration.clone(), None).unwrap();
            let route = install_fixture_route(&supervisor, &registered);
            let before = supervisor.snapshot(&registered.session_id).unwrap();
            registration.terminal_binding.as_mut().unwrap().generation += generation_delta;
            supervisor
                .refresh_observer_registration(&registration)
                .unwrap()
                .unwrap();
            assert!(
                supervisor.session_for_route(&route).is_none(),
                "old selection token survived a fresh registration"
            );
            let after = supervisor.snapshot(&registered.session_id).unwrap();
            assert_eq!(after.process_generation, before.process_generation);
            assert_eq!(after.snapshot_epoch, before.snapshot_epoch);
            assert!(after.revision > before.revision);
            assert_eq!(after.terminal_fallback.continuity, "unavailable");
            assert!(after.terminal_fallback.route_id.is_none());
            supervisor
                .refresh_observer_registration(&registration)
                .unwrap()
                .unwrap();
            assert!(supervisor.session_for_route(&route).is_none());
        }
    }

    #[test]
    fn route_fence_rejects_replacement_while_inspection_is_pending() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let mut registration = shared_codex_registration();
        let registered = supervisor.register_new(registration.clone(), None).unwrap();
        let old_route = install_fixture_route(&supervisor, &registered);
        // This is the record terminal_plan holds across status/provider awaits. Commit the
        // competing registration before resuming its final check; no scheduler sleeps.
        let pending = supervisor.inner.lock().routes[&old_route].clone();
        assert!(supervisor.route_record_is_current(&old_route, &pending));
        registration.terminal_binding.as_mut().unwrap().generation += 2;
        supervisor
            .refresh_observer_registration(&registration)
            .unwrap()
            .unwrap();
        let new_route = install_fixture_route(&supervisor, &registered);
        let current = supervisor.inner.lock().routes[&new_route].clone();
        assert!(!supervisor.route_record_is_current(&old_route, &pending));
        assert!(!supervisor.route_record_is_current(&new_route, &pending));
        assert!(supervisor.route_record_is_current(&new_route, &current));
    }

    #[test]
    fn route_binding_fence_covers_incarnations_and_association_loss() {
        for change in 0..5 {
            let temp = tempdir().unwrap();
            let supervisor = supervisor(&temp.path().join("metadata.json"));
            let mut registration = shared_codex_registration();
            let registered = supervisor.register_new(registration.clone(), None).unwrap();
            let route = install_fixture_route(&supervisor, &registered);
            let pending = supervisor.inner.lock().routes[&route].clone();
            let binding = registration.terminal_binding.as_mut().unwrap();
            match change {
                0 => binding.tui_identity.push_str("-reused-pid"),
                1 => binding.server_identity.push_str("-reused-pid"),
                2 => binding.server_pid += 1,
                3 => binding.status_directory = "/synthetic/replaced-status".into(),
                _ => registration.terminal_binding = None,
            }
            supervisor
                .refresh_observer_registration(&registration)
                .unwrap()
                .unwrap();
            assert!(!supervisor.route_record_is_current(&route, &pending));
            assert!(supervisor.session_for_route(&route).is_none());
        }
    }

    #[test]
    fn unchanged_observer_binding_keeps_its_current_route() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        let registered = supervisor.register_new(registration.clone(), None).unwrap();
        let route = install_fixture_route(&supervisor, &registered);
        supervisor
            .refresh_observer_registration(&registration)
            .unwrap()
            .unwrap();
        assert!(supervisor.session_for_route(&route).is_some());
    }

    // Native peer credentials cannot be simulated by an in-process PID assertion. This
    // bounded owned process ports the independent review's Unix-status reproduction.
    const RECOVERY_NATIVE_MOCK: &str = r#"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#ifndef VERSION
#define VERSION "0.169.0"
#endif
static void replace_image(int sig) {
 char *p=getenv("IMAGE_REPLACEMENT");
 // exec preserves the handler's blocked signal mask; permit the second real exec.
 sigset_t set;sigemptyset(&set);sigaddset(&set,sig);sigprocmask(SIG_UNBLOCK,&set,NULL);
 if(p){char *args[]={p,"app-server",NULL};execv(p,args);} _exit(4);
}
int main(int argc,char **argv) {
 alarm(60); signal(SIGUSR1,replace_image);
 if(argc>1 && !strcmp(argv[1],"--version")){ puts("codex-cli " VERSION);return 0; }
 if(argc>1 && !strcmp(argv[1],"app-server")){ puts("READY");fflush(stdout);for(;;)pause(); }
 char name[104]; if(snprintf(name,sizeof(name),"%s/%d.sock",getenv("STATUS_DIR"),getpid()) >= sizeof(name))return 3;
 int s=socket(AF_UNIX,SOCK_STREAM,0);struct sockaddr_un a={0};a.sun_family=AF_UNIX;strcpy(a.sun_path,name);
 if(bind(s,(struct sockaddr*)&a,sizeof(a))||chmod(name,0600)||listen(s,8))return 2;
 puts("READY");fflush(stdout);
 for(;;){int c=accept(s,0,0);if(c<0)continue;char req[256];read(c,req,sizeof(req));FILE*f=fopen(getenv("STATUS_JSON"),"r");if(f){char b[16385];size_t n=fread(b,1,sizeof(b),f);fclose(f);write(c,b,n);}close(c);}
}
"#;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    #[ignore = "requires explicitly built ordinary Ciao; owns compiled native/status peers"]
    async fn idle_owned_native_composition_restart_and_actual_hook_lineage() {
        use crate::{
            codex_terminal_status::{self as status, DerivedAdmission},
            native_codex_image as image,
        };
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, BufReader};
        let executable = PathBuf::from(
            std::env::var_os("CIAO_TEST_NATIVE_IMAGE_CIAO").expect("ordinary Ciao required"),
        );
        assert!(executable.is_absolute());
        let tmp = tempfile::Builder::new()
            .prefix("cii-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let source = root.join("fixture.c");
        let binary = root.join("codex");
        let other_dir = root.join("other");
        std::fs::create_dir(&other_dir).unwrap();
        let other = other_dir.join("codex");
        std::fs::write(&source, RECOVERY_NATIVE_MOCK).unwrap();
        for (path, version) in [(&binary, "0.169.0"), (&other, "0.168.0")] {
            assert!(
                tokio::process::Command::new("cc")
                    .arg(&source)
                    .arg(format!("-DVERSION=\"{version}\""))
                    .arg("-o")
                    .arg(path)
                    .status()
                    .await
                    .unwrap()
                    .success()
            );
        }
        let dir = root.join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut paths = crate::storage::CiaoPaths::for_home(&root);
        paths.run_dir = root.join("run");
        std::fs::create_dir(&paths.run_dir).unwrap();
        std::fs::set_permissions(&paths.run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let json = root.join("status.json");
        let mut backend = tokio::process::Command::new(&binary)
            .arg("app-server")
            .env_clear()
            .env("IMAGE_REPLACEMENT", &other)
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(backend.stdout.take().unwrap());
        async fn ready(reader: &mut BufReader<tokio::process::ChildStdout>) {
            let mut line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                reader.read_line(&mut line),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(line, "READY\n");
        }
        ready(&mut reader).await;
        let pid = backend.id().unwrap();
        let identity = crate::process::terminal_identity(pid).await.unwrap();
        let thread = "22222222-2222-4222-8222-222222222222";
        let doc = serde_json::json!({"v":1,"generation":10,"displayed_thread_id":thread,"attached_thread_ids":[thread],"connection":{"kind":"local_daemon","state":"connected","server":{"pid":pid,"identity":identity}}});
        std::fs::write(&json, format!("{doc}\n")).unwrap();
        let mut old_tui = recovery_mock(&binary, &dir, &json, false).await;
        let old_binding = status::resolve_shared(&dir, pid, thread)
            .await
            .unwrap()
            .unwrap();
        let metadata = root.join("metadata.json");
        let s = supervisor(&metadata);
        let mut registration = shared_codex_registration();
        registration.adapter_version = "0.169.0".into();
        registration.upstream_identity = thread.into();
        registration.process_id = old_tui.id().unwrap();
        registration.process_nonce = "old-owned-tui".into();
        registration.terminal_binding = Some(old_binding);
        let old = seed_shared_recovery(&s, &registration);
        let token = install_fixture_route(&s, &old);
        old_tui.kill().await.unwrap();
        old_tui.wait().await.unwrap();
        let mut tui = recovery_mock(&binary, &dir, &json, false).await;
        let binding = status::resolve_shared(&dir, pid, thread)
            .await
            .unwrap()
            .unwrap();
        registration.process_id = tui.id().unwrap();
        registration.process_nonce = "new-owned-tui".into();
        registration.terminal_binding = Some(binding.clone());
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        let original_lineage = receipt.lineage().clone();
        assert!(s.recovery_needs_native(&receipt, &registration));
        assert!(
            s.commit_shared_recovery(&receipt, registration.clone(), None)
                .is_none()
        );
        let observe = |pid, identity: String| {
            let paths = paths.clone();
            let executable = executable.clone();
            async move { image::observe_fixture(&paths, pid, &identity, executable).await }
        };
        // Failure of either helper/identity is not version or association authority.
        assert!(
            image::observe_fixture(&paths, pid, &identity, root.join("missing-helper"))
                .await
                .is_none()
        );
        let backend_fact = observe(pid, identity.clone()).await.unwrap();
        assert!(observe(pid, format!("{identity}0")).await.is_none());
        assert!(image::revalidate_fixture(pid, &identity, &backend_fact, executable.clone()).await);
        let tui_fact = observe(binding.tui_pid, binding.tui_identity.clone())
            .await
            .unwrap();
        assert!(
            !image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &backend_fact,
                executable.clone()
            )
            .await
        );
        assert!(
            image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &tui_fact,
                executable.clone()
            )
            .await
        );
        let mut legacy = original_lineage.clone();
        legacy.status_directory = None;
        assert!(
            DerivedAdmission::from_images(
                &legacy,
                &binding,
                backend_fact.clone(),
                tui_fact.clone()
            )
            .is_none()
        );
        let proof = DerivedAdmission::from_images(
            &original_lineage,
            &binding,
            backend_fact.clone(),
            tui_fact.clone(),
        )
        .unwrap();
        let mut other_version = registration.clone();
        other_version.adapter_version = "0.168.0".into();
        assert!(
            s.commit_shared_recovery(&receipt, other_version, Some(Arc::new(proof.clone())))
                .is_none()
        );
        assert!(status::revalidate(&binding).await);
        let row = s
            .commit_shared_recovery(&receipt, registration.clone(), Some(Arc::new(proof)))
            .unwrap();
        assert!(s.session_for_route(&token).is_none());
        assert!(row.registered.process_generation > old.process_generation);
        assert_ne!(row.registered.snapshot_epoch, old.snapshot_epoch);
        assert_eq!(s.shared_recovery_receipts()[0].lineage(), &original_lineage);
        assert!(s.shared_recovery_receipts()[0].derived().is_some());
        // Derived evidence is not serialized. Restart reacquires BOTH native facts, retaining
        // original real-hook lineage instead of rewriting it to the admitted TUI.
        let restarted = supervisor(&metadata);
        let receipt = restarted.shared_recovery_receipts().pop().unwrap();
        assert!(receipt.derived().is_none());
        assert_eq!(receipt.lineage(), &original_lineage);
        assert!(
            restarted
                .commit_shared_recovery(&receipt, registration.clone(), None)
                .is_none()
        );
        let (backend_now, tui_now) = tokio::join!(
            observe(pid, identity.clone()),
            observe(binding.tui_pid, binding.tui_identity.clone())
        );
        let proof = DerivedAdmission::from_images(
            &original_lineage,
            &binding,
            backend_now.unwrap(),
            tui_now.unwrap(),
        )
        .unwrap();
        assert!(status::revalidate(&binding).await);
        assert!(image::revalidate_fixture(pid, &identity, &backend_fact, executable.clone()).await);
        assert!(
            image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &tui_fact,
                executable.clone()
            )
            .await
        );
        assert!(status::revalidate(&binding).await);
        let recovered = restarted
            .commit_shared_recovery(&receipt, registration.clone(), Some(Arc::new(proof)))
            .unwrap();
        assert_eq!(
            recovered.registered.process_generation,
            row.registered.process_generation
        );
        assert_ne!(
            recovered.registered.snapshot_epoch,
            row.registered.snapshot_epoch
        );
        install_fixture_route(&restarted, &recovered.registered);
        let guard = restarted.shared_hook_guard().await;
        restarted
            .register_observer_locked(registration.clone())
            .unwrap();
        drop(guard);
        let hooked = restarted.shared_recovery_receipts().pop().unwrap();
        assert!(hooked.derived().is_none());
        assert_eq!(hooked.lineage().tui_pid, binding.tui_pid);
        assert_ne!(hooked.lineage(), &original_lineage);
        // Exercise the REAL bounded-cache insertion: choose its actual next victim, then
        // native-admit that existing key without resizing/reordering the map.
        let evicted = supervisor(&root.join("eviction-metadata.json"));
        for index in 0..MAX_IDENTITY_MAPPINGS {
            let mut known = registration.clone();
            known.upstream_identity = format!("{index:08x}-2222-4222-8222-222222222222");
            known.process_id = original_lineage.tui_pid;
            known.process_nonce = "old-capacity-tui".into();
            let known_binding = known.terminal_binding.as_mut().unwrap();
            known_binding.thread_id.clone_from(&known.upstream_identity);
            known_binding.tui_pid = original_lineage.tui_pid;
            known_binding
                .tui_identity
                .clone_from(&original_lineage.tui_identity);
            seed_shared_recovery(&evicted, &known);
        }
        let victim = evicted
            .inner
            .lock()
            .shared_recovery
            .keys()
            .next()
            .unwrap()
            .clone();
        let mut admitted = evicted.inner.lock().shared_recovery[&victim]
            .registration
            .clone();
        let receipt = evicted
            .shared_recovery_receipts()
            .into_iter()
            .find(|r| r.mapping.session_id == victim)
            .unwrap();
        let mut victim_doc = doc.clone();
        victim_doc["displayed_thread_id"] = admitted.upstream_identity.clone().into();
        victim_doc["attached_thread_ids"] = serde_json::json!([admitted.upstream_identity]);
        std::fs::write(&json, format!("{victim_doc}\n")).unwrap();
        let victim_binding = status::resolve_shared(&dir, pid, &admitted.upstream_identity)
            .await
            .unwrap()
            .unwrap();
        admitted.process_id = victim_binding.tui_pid;
        admitted.process_nonce = "native-capacity-tui".into();
        admitted.terminal_binding = Some(victim_binding.clone());
        let native = DerivedAdmission::from_images(
            receipt.lineage(),
            &victim_binding,
            backend_fact.clone(),
            tui_fact.clone(),
        )
        .unwrap();
        assert!(image::revalidate_fixture(pid, &identity, &backend_fact, executable.clone()).await);
        assert!(
            image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &tui_fact,
                executable.clone()
            )
            .await
        );
        let victim_row = evicted
            .commit_shared_recovery(&receipt, admitted.clone(), Some(Arc::new(native)))
            .unwrap();
        let victim_route = install_fixture_route(&evicted, &victim_row.registered);
        assert_eq!(
            evicted.inner.lock().shared_recovery.keys().next(),
            Some(&victim)
        );
        evicted.remember_shared_recovery("ordinary-new-candidate", registration.clone());
        assert!(!evicted.inner.lock().shared_recovery.contains_key(&victim));
        assert!(evicted.session_for_route(&victim_route).is_some());
        assert!(
            evicted
                .shared_recovery_receipts()
                .iter()
                .find(|r| r.mapping.session_id == victim)
                .unwrap()
                .derived()
                .is_some()
        );
        assert!(
            evicted
                .revalidate_terminal_binding_with(&victim, |proof, binding| {
                    let executable = executable.clone();
                    async move {
                        proof
                            .as_any()
                            .downcast_ref::<DerivedAdmission>()
                            .unwrap()
                            .revalidate_fixture(&binding, executable)
                            .await
                    }
                })
                .await
        );

        // Same PID/kernel incarnation, genuinely different executable/version. Old image
        // proof fails; a fresh measured 0.168 pair cannot enter this candidate lane.
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGUSR1,
        )
        .unwrap();
        ready(&mut reader).await;
        assert_eq!(
            crate::process::terminal_identity(pid).await.as_ref(),
            Some(&identity)
        );
        assert!(
            !image::revalidate_fixture(pid, &identity, &backend_fact, executable.clone()).await
        );
        assert!(
            status::revalidate(&victim_binding).await,
            "status alone survives exec"
        );
        assert!(
            !evicted
                .revalidate_terminal_binding_with(&victim, |proof, binding| {
                    let executable = executable.clone();
                    async move {
                        proof
                            .as_any()
                            .downcast_ref::<DerivedAdmission>()
                            .unwrap()
                            .revalidate_fixture(&binding, executable)
                            .await
                    }
                })
                .await,
            "capacity eviction must not convert native-required authority to hook authority"
        );
        assert!(evicted.session_for_route(&victim_route).is_none());
        let replaced = observe(pid, identity.clone()).await.unwrap();
        assert_eq!(replaced.version().as_str(), "0.168.0");
        assert!(
            DerivedAdmission::from_images(&original_lineage, &binding, replaced, tui_fact.clone())
                .is_none()
        );
        assert!(
            image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &tui_fact,
                executable.clone()
            )
            .await
        );
        // Return through a real exec to A and prove a complete fresh admission, not merely
        // another negative nor a reused cached hook/version. Only owned fixture paths change.
        let replacement = root.join("replacement");
        std::fs::copy(&binary, &replacement).unwrap();
        std::fs::rename(&replacement, &other).unwrap();
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGUSR1,
        )
        .unwrap();
        ready(&mut reader).await;
        let backend_again = observe(pid, identity.clone()).await.unwrap();
        assert_eq!(backend_again.version().as_str(), "0.169.0");
        let mut doc = doc;
        doc["generation"] = 12.into();
        std::fs::write(&json, format!("{doc}\n")).unwrap();
        let binding = status::resolve_shared(&dir, pid, thread)
            .await
            .unwrap()
            .unwrap();
        let proof = DerivedAdmission::from_images(
            &original_lineage,
            &binding,
            backend_again.clone(),
            tui_fact.clone(),
        )
        .unwrap();
        assert!(
            image::revalidate_fixture(pid, &identity, &backend_again, executable.clone()).await
        );
        assert!(
            image::revalidate_fixture(
                binding.tui_pid,
                &binding.tui_identity,
                &tui_fact,
                executable.clone()
            )
            .await
        );
        assert!(status::revalidate(&binding).await);
        registration.terminal_binding = Some(binding);
        let receipt = s.shared_recovery_receipts().pop().unwrap();
        assert!(
            s.commit_shared_recovery(&receipt, registration, Some(Arc::new(proof)))
                .is_some()
        );
        victim_doc["generation"] = 14.into();
        std::fs::write(&json, format!("{victim_doc}\n")).unwrap();
        let victim_binding = status::resolve_shared(&dir, pid, &admitted.upstream_identity)
            .await
            .unwrap()
            .unwrap();
        admitted.terminal_binding = Some(victim_binding.clone());
        for helper_available in [true, false, true] {
            if evicted.snapshot(&victim).is_none() {
                let receipt = evicted
                    .shared_recovery_receipts()
                    .into_iter()
                    .find(|r| r.mapping.session_id == victim)
                    .unwrap();
                let proof = DerivedAdmission::from_images(
                    receipt.lineage(),
                    &victim_binding,
                    backend_again.clone(),
                    tui_fact.clone(),
                )
                .unwrap();
                assert!(
                    proof
                        .revalidate_fixture(&victim_binding, executable.clone())
                        .await
                );
                assert!(status::revalidate(&victim_binding).await);
                let row = evicted
                    .commit_shared_recovery(&receipt, admitted.clone(), Some(Arc::new(proof)))
                    .unwrap();
                install_fixture_route(&evicted, &row.registered);
            }
            let helper = if helper_available {
                executable.clone()
            } else {
                root.join("missing-helper")
            };
            let valid = evicted
                .revalidate_terminal_binding_with(&victim, |proof, binding| async move {
                    proof
                        .as_any()
                        .downcast_ref::<DerivedAdmission>()
                        .unwrap()
                        .revalidate_fixture(&binding, helper)
                        .await
                })
                .await;
            assert_eq!(valid, helper_available);
        }
        tui.kill().await.unwrap();
        tui.wait().await.unwrap();
        backend.kill().await.unwrap();
        backend.wait().await.unwrap();
        assert!(
            std::fs::read_dir(paths.run_dir.join(if cfg!(target_os = "macos") {
                "native-codex-image-v1"
            } else {
                "native-codex-linux-v1"
            }))
            .unwrap()
            .all(|entry| entry.unwrap().file_name() == "lock")
        );
        println!(
            "owned native facts: both images; helper/identity/legacy refusals; new TUI, restart, actual hook; same-PID exec refusal; children reaped"
        );
    }

    async fn recovery_mock(
        binary: &Path,
        dir: &Path,
        json: &Path,
        backend: bool,
    ) -> tokio::process::Child {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut command = tokio::process::Command::new(binary);
        if backend {
            command.arg("app-server");
        }
        let mut child = command
            .env_clear()
            .env("STATUS_DIR", dir)
            .env("STATUS_JSON", json)
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(line.trim(), "READY");
        child
    }

    #[tokio::test]
    async fn recovery_real_same_tui_aba_and_status_negatives() {
        use std::os::unix::fs::PermissionsExt;
        // Short root is intentional: Darwin sockaddr_un has a 104-byte pathname bound.
        let tmp = tempfile::Builder::new()
            .prefix("cr-")
            .tempdir_in("/tmp")
            .unwrap();
        let source = tmp.path().join("mock.c");
        let binary = tmp.path().join("codex");
        std::fs::write(&source, RECOVERY_NATIVE_MOCK).unwrap();
        assert!(
            tokio::process::Command::new("cc")
                .arg(&source)
                .arg("-o")
                .arg(&binary)
                .status()
                .await
                .unwrap()
                .success()
        );
        let dir = tmp.path().join("s");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let json = tmp.path().join("response.json");
        let mut backend = recovery_mock(&binary, &dir, &json, true).await;
        let pid = backend.id().unwrap();
        let identity = crate::process::terminal_identity(pid).await.unwrap();
        let thread = "22222222-2222-4222-8222-222222222222";
        let mut doc = serde_json::json!({"v":1,"generation":10,"displayed_thread_id":thread,"attached_thread_ids":[thread],"connection":{"kind":"local_daemon","state":"connected","server":{"pid":pid,"identity":identity}}});
        let save = |value: &serde_json::Value| std::fs::write(&json, format!("{value}\n")).unwrap();
        save(&doc);
        let mut tui = recovery_mock(&binary, &dir, &json, false).await;
        let binding = crate::codex_terminal_status::resolve_shared(&dir, pid, thread)
            .await
            .unwrap()
            .unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let mut registration = shared_codex_registration();
        registration.upstream_identity = thread.into();
        registration.process_id = tui.id().unwrap();
        registration.terminal_binding = Some(binding.clone());
        let registered = s.register_observer(registration).await.unwrap();
        let old = install_fixture_route(&s, &registered);
        doc["generation"] = 12.into();
        save(&doc);
        s.revalidate_live_routes().await;
        assert!(s.session_for_route(&old).is_none());
        assert!(s.snapshot(&registered.session_id).is_none());
        assert!(
            s.inner
                .lock()
                .shared_recovery
                .contains_key(&registered.session_id)
        );
        s.recover_known_shared().await;
        s.recover_missing_routes().await;
        assert!(
            s.snapshot(&registered.session_id).is_some(),
            "known candidate must survive the sweep and recover without a hook"
        );
        assert_eq!(
            s.inner.lock().sessions[&registered.session_id]
                .terminal_binding
                .as_ref()
                .unwrap()
                .generation,
            12
        );
        assert!(
            s.session_for_route(&old).is_none(),
            "ABA must never resurrect a token"
        );
        let association = crate::codex_terminal_status::HookAssociation {
            binding,
            peer_pid: pid,
            peer_identity: identity.clone(),
        };
        assert!(association.resolve().await.is_some());
        for case in 0..7 {
            let mut bad = doc.clone();
            match case {
                0 => bad["displayed_thread_id"] = serde_json::Value::Null,
                1 => bad["attached_thread_ids"] = serde_json::json!([]),
                2 => bad["connection"]["kind"] = "remote".into(),
                3 => bad["connection"]["state"] = "disconnected".into(),
                4 => bad["connection"]["server"]["identity"] = format!("{identity}0").into(),
                5 => bad["displayed_thread_id"] = "33333333-3333-4333-8333-333333333333".into(),
                _ => bad["generation"] = 9.into(),
            }
            save(&bad);
            assert!(association.resolve().await.is_none(), "negative {case}");
            save(&doc);
            assert!(
                association.resolve().await.is_some(),
                "restored control {case}"
            );
        }
        let mut duplicate = recovery_mock(&binary, &dir, &json, false).await;
        assert!(association.resolve().await.is_none());
        duplicate.kill().await.unwrap();
        duplicate.wait().await.unwrap();
        assert!(association.resolve().await.is_some());
        let mut wrong = association.clone();
        wrong.peer_identity.push('0');
        assert!(wrong.resolve().await.is_none());
        wrong = association.clone();
        wrong.binding.server_identity.push('0');
        assert!(wrong.resolve().await.is_none());
        tui.kill().await.unwrap();
        tui.wait().await.unwrap();
        assert!(association.resolve().await.is_none());
        backend.kill().await.unwrap();
        backend.wait().await.unwrap();
    }

    #[tokio::test]
    async fn recovery_withheld_discovery_cannot_erase_new_hook_or_history_epoch() {
        for change in 0..3 {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let original = s.register_new(registration.clone(), None).unwrap();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let task_s = s.clone();
            let pending = tokio::spawn(async move {
                let mut channels = Some((started_tx, release_rx));
                task_s
                    .revalidate_shared_with(|_| {
                        let (started, release) = channels.take().unwrap();
                        async move {
                            started.send(()).unwrap();
                            release.await.unwrap();
                            Vec::new()
                        }
                    })
                    .await;
            });
            started_rx.await.unwrap();
            match change {
                0 => {
                    s.refresh_observer_registration(&registration)
                        .unwrap()
                        .unwrap();
                }
                1 => {
                    s.inner
                        .lock()
                        .sessions
                        .get_mut(&original.session_id)
                        .unwrap()
                        .snapshot
                        .snapshot_epoch += 1;
                }
                _ => {
                    let binding = registration.terminal_binding.as_ref().unwrap();
                    assert!(s.commit_readonly_hook_association(
                        &original,
                        binding,
                        Some(binding.clone())
                    ));
                }
            }
            let route = install_fixture_route(&s, &original);
            release_tx.send(()).unwrap();
            pending.await.unwrap();
            assert!(s.snapshot(&original.session_id).is_some());
            assert!(s.session_for_route(&route).is_some());
        }
    }

    #[tokio::test]
    async fn recovery_withheld_provider_negative_is_registration_and_epoch_fenced() {
        for change_epoch in [false, true] {
            let tmp = tempdir().unwrap();
            let s = supervisor(&tmp.path().join("metadata.json"));
            let registration = shared_codex_registration();
            let original = s.register_new(registration.clone(), None).unwrap();
            let route = install_fixture_route(&s, &original);
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let task_s = s.clone();
            let task = tokio::spawn(async move {
                let mut channels = Some((started_tx, release_rx));
                task_s
                    .revalidate_providers_with(
                        |_| {
                            let (started, release) = channels.take().unwrap();
                            async move {
                                started.send(()).unwrap();
                                release.await.unwrap();
                                RouteCheck::Disproved
                            }
                        },
                        |_| async { None },
                    )
                    .await;
            });
            started_rx.await.unwrap();
            if change_epoch {
                s.inner
                    .lock()
                    .sessions
                    .get_mut(&original.session_id)
                    .unwrap()
                    .snapshot
                    .snapshot_epoch += 1;
            } else {
                s.refresh_observer_registration(&registration)
                    .unwrap()
                    .unwrap();
            }
            release_tx.send(()).unwrap();
            task.await.unwrap();
            assert!(
                s.session_for_route(&route).is_some(),
                "obsolete provider negative erased renewed authority"
            );
        }
    }

    #[tokio::test]
    async fn recovery_pending_hook_and_unchanged_polling_preserve_stop_receipt() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        let binding = registration.terminal_binding.clone().unwrap();
        let (receipt, guard) = s
            .register_shared_observer(registration.clone())
            .await
            .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task_s = s.clone();
        let discovered = binding.clone();
        let task = tokio::spawn(async move {
            let mut channels = Some((started_tx, release_rx));
            task_s
                .recover_shared_with(|_| {
                    let (started, release) = channels.take().unwrap();
                    let discovered = discovered.clone();
                    async move {
                        started.send(()).unwrap();
                        release.await.unwrap();
                        vec![discovered]
                    }
                })
                .await;
        });
        started_rx.await.unwrap();
        release_tx.send(()).unwrap();
        // A history epoch changes while the same hook waits. Its fresh proof may issue a
        // current receipt, but neither polling nor startup may borrow its connection.
        s.inner
            .lock()
            .sessions
            .get_mut(&receipt.session_id)
            .unwrap()
            .snapshot
            .snapshot_epoch += 1;
        let current = s
            .finish_readonly_hook_association(&receipt, &binding, Some(binding.clone()))
            .unwrap();
        assert_eq!(current.disconnect_token, receipt.disconnect_token);
        assert_ne!(current.snapshot_epoch, receipt.snapshot_epoch);
        drop(guard);
        task.await.unwrap();
        let after = SessionFence::capture(&s.inner.lock().sessions[&receipt.session_id]).registered;
        assert_eq!(after, current);
        assert!(s.commit_readonly_hook_association(&current, &binding, Some(binding.clone())));
        let completed = TurnState::Completed {
            run_id: Some("recovered-stop".into()),
        };
        s.note_bridge_turn(&current.session_id, completed.clone())
            .unwrap();
        assert_eq!(s.snapshot(&current.session_id).unwrap().turn, completed);
        assert!(!s.commit_readonly_hook_association(
            &receipt,
            registration.terminal_binding.as_ref().unwrap(),
            registration.terminal_binding.clone()
        ));
    }

    #[tokio::test]
    async fn recovery_withheld_positive_cannot_overwrite_new_registration() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        // Typed commit-boundary test: no background real provider discovery against the
        // intentionally synthetic endpoint (the native test above covers that layer).
        let original = s.register_new(registration.clone(), None).unwrap();
        s.metadata
            .lock()
            .record_hook_lineage(&registration)
            .unwrap();
        s.remember_shared_recovery(&original.session_id, registration.clone());
        let mut fresh = registration.terminal_binding.clone().unwrap();
        fresh.generation += 2;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task_s = s.clone();
        let task = tokio::spawn(async move {
            let mut channels = Some((started_tx, release_rx));
            task_s
                .recover_shared_with(|_| {
                    let (started, release) = channels.take().unwrap();
                    let fresh = fresh.clone();
                    async move {
                        started.send(()).unwrap();
                        release.await.unwrap();
                        vec![fresh]
                    }
                })
                .await;
        });
        started_rx.await.unwrap();
        let replacement = s
            .refresh_observer_registration(&registration)
            .unwrap()
            .unwrap();
        s.remember_shared_recovery(&replacement.session_id, registration);
        assert_ne!(original.disconnect_token, replacement.disconnect_token);
        release_tx.send(()).unwrap();
        task.await.unwrap();
        assert_eq!(
            SessionFence::capture(&s.inner.lock().sessions[&original.session_id]).registered,
            replacement
        );
    }

    #[tokio::test]
    async fn recovery_startup_sample_cannot_regress_retained_generation_after_erasure() {
        let tmp = tempdir().unwrap();
        let s = supervisor(&tmp.path().join("metadata.json"));
        let old = shared_codex_registration();
        let mut newer = old.clone();
        newer.terminal_binding.as_mut().unwrap().generation += 2;
        let receipt = s.register_new(newer.clone(), None).unwrap();
        s.metadata.lock().record_hook_lineage(&newer).unwrap();
        s.remember_shared_recovery(&receipt.session_id, newer.clone());
        let fence = SessionFence::capture(&s.inner.lock().sessions[&receipt.session_id]);
        s.remove_terminal_binding_if_current(&fence);
        assert!(s.rediscover_observer(old).await.is_err());
        assert!(s.snapshot(&receipt.session_id).is_none());
        assert!(s.rediscover_observer(newer).await.is_ok());
    }

    #[tokio::test]
    async fn recovery_lineage_roundtrip_and_legacy_fail_closed() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("metadata.json");
        let registration = shared_codex_registration();
        let s = supervisor(&path);
        s.register_observer(registration.clone()).await.unwrap();
        let lineage = s
            .registered_backend_lineage(
                &registration.upstream_identity,
                &registration.process_nonce,
            )
            .unwrap();
        let loaded = supervisor(&path);
        assert_eq!(
            loaded.registered_backend_lineage(
                &registration.upstream_identity,
                &registration.process_nonce
            ),
            Some(lineage)
        );
        assert!(
            loaded
                .rediscover_observer(registration.clone())
                .await
                .is_ok()
        );
        let mut disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        disk["mappings"][0]
            .as_object_mut()
            .unwrap()
            .remove("backend_lineage");
        std::fs::write(&path, serde_json::to_vec(&disk).unwrap()).unwrap();
        let legacy = supervisor(&path);
        assert!(
            legacy
                .rediscover_observer(registration.clone())
                .await
                .is_err()
        );
        legacy
            .register_observer(registration.clone())
            .await
            .unwrap();
        assert!(
            legacy
                .registered_backend_lineage(
                    &registration.upstream_identity,
                    &registration.process_nonce
                )
                .is_some()
        );
        assert!(legacy.rediscover_observer(registration).await.is_ok());
        let valid: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for invalid in [serde_json::json!(null), serde_json::json!(0)] {
            let mut bad = valid.clone();
            bad["mappings"][0]["backend_lineage"]["backend_pid"] = invalid;
            std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(
                AgentSessionSupervisor::load(&path, WorkspaceConfig::with_binary_dirs(Vec::new()))
                    .is_err()
            );
        }
    }

    #[test]
    fn recovery_stale_sweep_cannot_remove_new_same_binding_hook() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        let first = supervisor.register_new(registration.clone(), None).unwrap();
        let pending = SessionFence::capture(&supervisor.inner.lock().sessions[&first.session_id]);
        let current = supervisor
            .refresh_observer_registration(&registration)
            .unwrap()
            .unwrap();
        assert_ne!(first.disconnect_token, current.disconnect_token);
        let route = install_fixture_route(&supervisor, &current);
        supervisor.remove_terminal_binding_if_current(&pending);
        assert!(supervisor.snapshot(&current.session_id).is_some());
        assert!(supervisor.session_for_route(&route).is_some());
    }

    #[test]
    fn old_terminal_binding_verdict_cannot_remove_a_new_selection_generation() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("metadata.json"));
        let registration = shared_codex_registration();
        let old = registration.terminal_binding.clone().unwrap();
        let registered = supervisor.register_new(registration, None).unwrap();
        let pending =
            SessionFence::capture(&supervisor.inner.lock().sessions[&registered.session_id]);
        let mut current = old.clone();
        current.generation += 1;
        supervisor
            .inner
            .lock()
            .sessions
            .get_mut(&registered.session_id)
            .unwrap()
            .terminal_binding = Some(current.clone());
        supervisor.remove_terminal_binding_if_current(&pending);
        assert_eq!(supervisor.active_count(), 1);
        let current =
            SessionFence::capture(&supervisor.inner.lock().sessions[&registered.session_id]);
        supervisor.remove_terminal_binding_if_current(&current);
        assert_eq!(supervisor.active_count(), 0);
        assert!(process_exists(std::process::id()));
    }

    fn text_delta(
        source: &str,
        revision: u64,
        text: &str,
        final_chunk: bool,
    ) -> NormalizedTextDelta {
        NormalizedTextDelta {
            source_id: source.into(),
            source_revision: revision,
            timestamp: revision,
            kind: "assistant_message".into(),
            delta: text.into(),
            final_chunk,
            truncation: Truncation {
                truncated: false,
                reason_code: None,
                original_bytes: None,
            },
        }
    }

    #[tokio::test]
    async fn a_child_registration_cannot_replace_the_parent_workspace_in_either_arrival_order() {
        let temp = tempdir().unwrap();
        let s = supervisor(&temp.path().join("metadata"));
        let mut root = observer_registration("scope");
        root.workspace_path = Some("/work/parent".into());
        root.workspace_display = "parent".into();
        let mut child = root.clone();
        child.workspace_path = None;
        child.workspace_display = "Workspace".into();
        let reg = s.register_observer(child.clone()).await.unwrap();
        assert!(s.workspace_path(&reg.session_id).is_none());
        s.register_observer(root).await.unwrap();
        s.register_observer(child).await.unwrap();
        assert_eq!(
            s.workspace_path(&reg.session_id).as_deref(),
            Some("/work/parent")
        );
        assert_eq!(s.list().sessions[0].workspace_display, "parent");
    }

    #[tokio::test]
    async fn a_parent_reply_waits_for_every_child_on_the_directory_snapshot_delta_and_alert_paths()
    {
        use crate::child_activity::{ChildReport, ChildState::*};
        let tmp = tempdir().unwrap();
        let supervisor = supervisor(&tmp.path().join("agent-metadata.json"));
        let reg = supervisor
            .register_observer(observer_registration("family"))
            .await
            .unwrap();
        let id = &reg.session_id;
        let done = TurnState::Completed {
            run_id: Some("root".into()),
        };
        let work = TurnState::Running {
            run_id: "root".into(),
            activity: "subagents".into(),
        };
        let wait = TurnState::AwaitingInteraction {
            run_id: Some("root".into()),
        };
        supervisor
            .note_bridge_turn(
                id,
                TurnState::Running {
                    run_id: "root".into(),
                    activity: "responding".into(),
                },
            )
            .unwrap();
        supervisor
            .upsert_bridge_entry(id, entry("parent-reply", 2, "The parent answered."))
            .unwrap();
        let (_, mut updates) = supervisor.subscribe_from_snapshot(id).unwrap();
        let visible = |expected: &TurnState| {
            assert_eq!(&supervisor.snapshot(id).unwrap().turn, expected);
            assert_eq!(&supervisor.list().sessions[0].turn, expected);
        };
        let child = |who: &str, state, stamp| {
            supervisor
                .note_child_activity(&reg, ChildReport::one(who.into(), state, stamp))
                .unwrap()
        };
        let background = ChildReport {
            ids: vec!["a".into(), "b".into()],
            state: BackgroundSnapshot,
            observed_us: 2,
            overflow: false,
        };
        let edge = supervisor
            .note_family_state(&reg, [background], Some(done.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(crate::agent_attention::attention_kind_for_turn(&edge), None);
        visible(&work);
        assert_eq!(child("b", Waiting, 3), Some(wait.clone()));
        assert_eq!(child("a", Finished, 4), None);
        visible(&wait);
        assert_eq!(
            supervisor.list().sessions[0]
                .context_preview
                .as_ref()
                .map(|p| p.kind),
            Some(crate::agent_protocol::DirectoryPreviewKind::SubagentInput)
        );
        let mut stale = reg.clone();
        stale.process_generation += 1;
        assert_eq!(
            supervisor
                .note_child_activity(&stale, ChildReport::one("b".into(), Finished, 5))
                .unwrap(),
            None
        );
        visible(&wait);
        assert_eq!(child("b", Progress, 6), Some(work.clone()));
        let edge = child("b", Finished, 7).unwrap();
        assert_eq!(
            crate::agent_attention::attention_kind_for_turn(&edge),
            Some("idle_prompt")
        );
        assert_eq!(child("b", Finished, 7), None);
        visible(&done);
        let reply = supervisor.list().sessions[0]
            .context_preview
            .clone()
            .unwrap();
        assert_eq!(
            reply.kind,
            crate::agent_protocol::DirectoryPreviewKind::Reply
        );
        assert_eq!(reply.text.as_deref(), Some("The parent answered."));
        let mut turns = Vec::new();
        while let Ok(frame) = updates.try_recv() {
            if let AgentServerFrame::SessionDelta { delta, .. } = frame {
                for change in delta.changes {
                    if let AgentDeltaChange::Turn { turn } = change {
                        turns.push(turn);
                    }
                }
            }
        }
        assert_eq!(turns, vec![work.clone(), wait, work, done]);
        assert_eq!(
            supervisor
                .snapshot(id)
                .unwrap()
                .timeline_window
                .entries
                .len(),
            1
        );
        let next = TurnState::Running {
            run_id: "new-root".into(),
            activity: "working".into(),
        };
        supervisor.note_bridge_turn(id, next.clone()).unwrap();
        let late = ChildReport {
            ids: vec![],
            state: BackgroundSnapshot,
            observed_us: 8,
            overflow: false,
        };
        assert_eq!(
            supervisor
                .note_family_state(
                    &reg,
                    [late],
                    Some(TurnState::Completed {
                        run_id: Some("root".into())
                    })
                )
                .unwrap(),
            None
        );
        visible(&next);
    }

    #[tokio::test]
    async fn home_reply_requires_a_new_live_message_in_the_completed_run() {
        use crate::agent_protocol::DirectoryPreviewKind;

        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let mut registration = observer_registration("preview");
        registration.adapter_family = "Claude".into();
        let session = supervisor.register_observer(registration).await.unwrap();
        let id = &session.session_id;
        let start = |run: &str| {
            supervisor
                .note_bridge_turn(
                    id,
                    TurnState::Running {
                        run_id: run.into(),
                        activity: "responding".into(),
                    },
                )
                .unwrap();
        };
        let stop = |run: &str| {
            supervisor
                .note_bridge_turn(
                    id,
                    TurnState::Completed {
                        run_id: Some(run.into()),
                    },
                )
                .unwrap();
        };
        let preview = || supervisor.list().sessions[0].context_preview.clone();
        let quoted = "Another Claude session sent a message: this is an example.";
        start("first");
        supervisor
            .upsert_bridge_entry(id, prompt_entry("user", 1, quoted))
            .unwrap();
        assert_eq!(preview().unwrap().kind, DirectoryPreviewKind::AgentMessage);
        supervisor
            .upsert_bridge_entry(id, entry("answer", 2, "The build passed"))
            .unwrap();
        stop("first");
        let reply = preview().unwrap();
        assert_eq!(reply.kind, DirectoryPreviewKind::Reply);
        assert_eq!(reply.text.as_deref(), Some("The build passed"));

        start("empty");
        stop("empty");
        assert!(preview().is_none());

        start("late-update");
        supervisor
            .upsert_bridge_entry(id, entry("answer", 3, "Earlier reply revised"))
            .unwrap();
        stop("late-update");
        assert!(preview().is_none());

        start("quote");
        supervisor
            .upsert_bridge_entry(id, entry("quotation", 2, quoted))
            .unwrap();
        stop("quote");
        let reply = preview().unwrap();
        assert_eq!(reply.kind, DirectoryPreviewKind::Reply);
        assert_eq!(reply.text.as_deref(), Some(quoted));
    }

    #[tokio::test]
    async fn home_keeps_the_human_task_when_an_agent_message_arrives() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let mut registration = observer_registration("peer-message");
        registration.adapter_family = "Codex".into();
        let session = supervisor.register_observer(registration).await.unwrap();
        let id = &session.session_id;
        supervisor
            .upsert_bridge_entry(id, prompt_entry("human", 1, "Fix refunds"))
            .unwrap();
        let message = "Message Type: MESSAGE\nTask name: /root\nSender: /root/review\nPayload:\nThe tests passed.";
        supervisor
            .upsert_bridge_entry(id, prompt_entry("peer", 1, message))
            .unwrap();
        let row = supervisor.list().sessions.remove(0);
        assert_eq!(row.recent_prompt.as_deref(), Some("Fix refunds"));
        assert_eq!(
            row.context_preview.unwrap().text.as_deref(),
            Some("The tests passed.")
        );
        assert_eq!(
            supervisor
                .notification_facts(id)
                .await
                .unwrap()
                .subject
                .as_deref(),
            Some("Message Type: MESSAGE")
        );
    }

    fn entry(source: &str, revision: u64, text: &str) -> NormalizedTimelineEntry {
        NormalizedTimelineEntry {
            source_id: source.into(),
            source_revision: revision,
            timestamp: 1,
            state: if revision == 1 {
                "streaming"
            } else {
                "complete"
            }
            .into(),
            kind: "assistant_message".into(),
            body: TimelineBody::Text { text: text.into() },
            truncation: Truncation {
                truncated: false,
                reason_code: None,
                original_bytes: None,
            },
        }
    }

    fn prompt_entry(source: &str, revision: u64, text: &str) -> NormalizedTimelineEntry {
        NormalizedTimelineEntry {
            kind: "user_message".into(),
            ..entry(source, revision, text)
        }
    }

    fn supervisor(path: &Path) -> AgentSessionSupervisor {
        AgentSessionSupervisor::load(path, WorkspaceConfig::with_binary_dirs(Vec::new()))
            .unwrap()
            .with_terminal_binding_probe(Arc::new(
                crate::codex_terminal_status::CodexTerminalBindingProbe,
            ))
    }

    /// An attached row kept advertising the takeover that had already created a managed
    /// session, so tapping it could only come back `already_live`. The list has to name the
    /// session that owns the conversation instead.
    #[tokio::test]
    async fn an_attached_row_names_the_managed_session_already_running_its_conversation() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let vendor = "fixture-upstream-a";
        let (sender, _receiver) = mpsc::channel(4);
        let attached = supervisor
            .register(registration("nonce-attached"), sender)
            .await
            .unwrap();

        // Nothing is running this conversation yet, so the row stays promotable.
        let untouched = supervisor.list_with_managed_owners(&HashMap::new());
        assert_eq!(
            untouched
                .sessions
                .iter()
                .find(|row| row.session_id == attached.session_id)
                .and_then(|row| row.managed_session_id.as_deref()),
            None
        );

        let owners = HashMap::from([(vendor.to_string(), "managed-owner-1".to_string())]);
        let taken = supervisor.list_with_managed_owners(&owners);
        assert_eq!(
            taken
                .sessions
                .iter()
                .find(|row| row.session_id == attached.session_id)
                .and_then(|row| row.managed_session_id.as_deref()),
            Some("managed-owner-1"),
            "the attached row must point at the session that took its conversation over"
        );
    }

    /// The `Notification` hook has to move the row the phone shows, or the alert and the session
    /// disagree about the same moment — which is what shipped before this.
    #[tokio::test]
    async fn a_notification_hook_moves_the_turn_and_progress_moves_it_back() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-attention"), sender)
            .await
            .unwrap();
        let turn = |id: &str| supervisor.snapshot(id).unwrap().turn;

        assert!(!matches!(
            turn(&registered.session_id),
            TurnState::AwaitingInteraction { .. }
        ));
        supervisor
            .note_bridge_attention(&registered.session_id, "permission_prompt")
            .unwrap();
        assert!(matches!(
            turn(&registered.session_id),
            TurnState::AwaitingInteraction { .. }
        ));

        // Claude Code has no "the prompt was answered" hook, so progress is the signal.
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("source-a", 2, "back to work"))
            .unwrap();
        assert!(!matches!(
            turn(&registered.session_id),
            TurnState::AwaitingInteraction { .. }
        ));

        // Repeating the hook is idempotent rather than a second revision bump per prompt.
        supervisor
            .note_bridge_attention(&registered.session_id, "permission_prompt")
            .unwrap();
        let revision = supervisor
            .snapshot(&registered.session_id)
            .unwrap()
            .revision;
        supervisor
            .note_bridge_attention(&registered.session_id, "permission_prompt")
            .unwrap();
        assert_eq!(
            supervisor
                .snapshot(&registered.session_id)
                .unwrap()
                .revision,
            revision
        );
    }

    /// Spec 019 §6.2. A permission prompt outranks the run it interrupts, but it borrows the turn
    /// rather than ending it: the adapter opened that run and never closed it, so once the human
    /// answers the session hands it back instead of falling to `unknown` for the rest of the turn.
    #[tokio::test]
    async fn attention_borrows_a_running_turn_and_gives_it_back() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-borrow"), sender)
            .await
            .unwrap();
        let turn = |id: &str| supervisor.snapshot(id).unwrap().turn;
        let running = TurnState::Running {
            run_id: "fixture.turn.a".into(),
            activity: "responding".into(),
        };

        supervisor
            .note_bridge_turn(&registered.session_id, running.clone())
            .unwrap();
        supervisor
            .note_bridge_attention(&registered.session_id, "permission_prompt")
            .unwrap();
        assert!(matches!(
            turn(&registered.session_id),
            TurnState::AwaitingInteraction { .. }
        ));
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("source-a", 2, "granted"))
            .unwrap();
        assert_eq!(
            turn(&registered.session_id),
            running,
            "the run the adapter never closed comes back"
        );

        // A closed run is not handed back. After `Completed` the same sequence falls to unknown,
        // because there is nothing open to return to.
        supervisor
            .note_bridge_turn(
                &registered.session_id,
                TurnState::Completed { run_id: None },
            )
            .unwrap();
        supervisor
            .note_bridge_attention(&registered.session_id, "permission_prompt")
            .unwrap();
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("source-b", 2, "idle chatter"))
            .unwrap();
        assert_eq!(
            turn(&registered.session_id),
            TurnState::Unknown {
                reason_code: "awaiting_agent_state".into()
            }
        );
    }

    #[tokio::test]
    async fn native_ui_wait_is_not_released_by_progress_or_a_hook_attention_latch() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("native-ui-wait"), sender)
            .await
            .unwrap();
        let id = &registered.session_id;
        let waiting = TurnState::AwaitingInteraction {
            run_id: Some("native-run".into()),
        };
        supervisor
            .note_bridge_attention(id, "permission_prompt")
            .unwrap();
        supervisor.note_bridge_turn(id, waiting.clone()).unwrap();
        assert!(
            supervisor
                .snapshot(id)
                .unwrap()
                .pending_interactions
                .is_empty()
        );
        supervisor
            .upsert_bridge_entry(id, entry("native-progress", 1, "Synthetic progress"))
            .unwrap();
        supervisor
            .append_bridge_text(id, text_delta("native-stream", 1, "Synthetic delta", false))
            .unwrap();
        supervisor
            .note_bridge_attention(id, "agent_needs_input")
            .unwrap();
        supervisor
            .upsert_bridge_entry(id, entry("native-progress", 2, "More progress"))
            .unwrap();
        assert_eq!(supervisor.snapshot(id).unwrap().turn, waiting);
        let resumed = TurnState::Running {
            run_id: "native-run".into(),
            activity: "thinking".into(),
        };
        supervisor.note_bridge_turn(id, resumed.clone()).unwrap();
        assert_eq!(supervisor.snapshot(id).unwrap().turn, resumed);
    }

    /// Spec 019 §3. A hook's turn edge rides a transient connection that loses roughly one
    /// delivery in thirty-five, so a lost close would leave a session claiming work it finished.
    /// The claim expires — and expiry may only ever *withdraw*. Deriving `idle` from silence
    /// would be the inference ADR 003 forbids; admitting the evidence is stale is a fact about
    /// Ciao, and `unknown` is the vocabulary's word for it.
    #[tokio::test]
    async fn a_stranded_working_claim_expires_to_unknown_and_never_to_anything_else() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let observer = supervisor
            .register_observer(observer_registration("nonce-expiry"))
            .await
            .unwrap();
        let running = TurnState::Running {
            run_id: "fixture.turn.a".into(),
            activity: "responding".into(),
        };
        supervisor
            .note_bridge_turn(&observer.session_id, running.clone())
            .unwrap();

        // Fresh evidence is not stale evidence.
        supervisor.expire_stale_turn_claims();
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            running
        );

        let age = |supervisor: &AgentSessionSupervisor, seconds: u64| {
            let mut inner = supervisor.inner.lock();
            let session = inner.sessions.get_mut(&observer.session_id).unwrap();
            session.updated_at = session.updated_at.saturating_sub(seconds);
        };
        age(&supervisor, TURN_CLAIM_EXPIRY_SECONDS - 1);
        supervisor.expire_stale_turn_claims();
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            running,
            "a turn inside the bound is still the adapter's own claim"
        );

        age(&supervisor, 2);
        supervisor.expire_stale_turn_claims();
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            TurnState::Unknown {
                reason_code: "turn_claim_expired".into()
            }
        );
        // Withdrawn, not reinterpreted. The open run is gone too, so nothing hands it back.
        supervisor
            .note_bridge_attention(&observer.session_id, "permission_prompt")
            .unwrap();
        supervisor
            .upsert_bridge_entry(&observer.session_id, entry("source-a", 2, "later"))
            .unwrap();
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            TurnState::Unknown {
                reason_code: "awaiting_agent_state".into()
            }
        );

        // Every other state is left alone at any age: only a working claim can be stranded, and
        // expiry is not a general-purpose aging of the turn field.
        for settled in [
            TurnState::Idle,
            TurnState::Completed { run_id: None },
            TurnState::Interrupted { run_id: None },
            TurnState::AwaitingInteraction { run_id: None },
            TurnState::Failed {
                run_id: None,
                category: "fixture".into(),
            },
        ] {
            supervisor
                .note_bridge_turn(&observer.session_id, settled.clone())
                .unwrap();
            age(&supervisor, TURN_CLAIM_EXPIRY_SECONDS * 4);
            supervisor.expire_stale_turn_claims();
            assert_eq!(
                supervisor.snapshot(&observer.session_id).unwrap().turn,
                settled
            );
        }
    }

    /// The expiry is scoped by structure rather than by vendor: only a session with no persistent
    /// bridge can strand a claim, because a bridge that dies takes its turn down with it. A
    /// managed worker thinking for an hour must never be demoted by this.
    #[tokio::test]
    async fn a_session_holding_a_live_bridge_is_never_expired() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(
                managed_registration("nonce-bridge", "fixture-upstream-managed"),
                sender,
            )
            .await
            .unwrap();
        let running = TurnState::Running {
            run_id: "fixture.turn.a".into(),
            activity: "thinking".into(),
        };
        supervisor
            .note_bridge_turn(&registered.session_id, running.clone())
            .unwrap();
        {
            let mut inner = supervisor.inner.lock();
            let session = inner.sessions.get_mut(&registered.session_id).unwrap();
            session.updated_at = session
                .updated_at
                .saturating_sub(TURN_CLAIM_EXPIRY_SECONDS * 10);
        }
        supervisor.expire_stale_turn_claims();
        assert_eq!(
            supervisor.snapshot(&registered.session_id).unwrap().turn,
            running
        );
    }

    /// A managed worker reports its own turn authoritatively. Its streaming output must not clear
    /// a question it is genuinely still blocked on.
    #[tokio::test]
    async fn a_managed_workers_pending_question_survives_its_own_output() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-managed-turn"), sender)
            .await
            .unwrap();
        supervisor
            .upsert_bridge_interaction(
                &registered.session_id,
                PendingInteraction {
                    interaction_id: "interaction-0001".into(),
                    interaction_revision: 1,
                    kind: "permission".into(),
                    blocking: true,
                    created_at: 1,
                    expires_at: None,
                    title: None,
                    body: "Allow writing to the file?".into(),
                    response_schema: ResponseSchema::FreeText {
                        maximum_bytes: 1024,
                    },
                    terminal_fallback: TerminalFallback {
                        continuity: "unavailable".into(),
                        route_id: None,
                        availability_reason: Some("managed_headless".into()),
                        handback_session: None,
                        resume_command: None,
                    },
                    state: "pending".into(),
                },
            )
            .unwrap();

        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("source-a", 2, "thinking"))
            .unwrap();
        assert!(matches!(
            supervisor.snapshot(&registered.session_id).unwrap().turn,
            TurnState::AwaitingInteraction { .. }
        ));
        let preview = supervisor.list().sessions[0]
            .context_preview
            .clone()
            .unwrap();
        assert_eq!(
            preview.kind,
            crate::agent_protocol::DirectoryPreviewKind::Permission
        );
        assert_eq!(
            preview.text, None,
            "a missing title never exposes the raw tool arguments"
        );
    }

    /// Spec 019 amendment (2026-08-19): only a kind that names a person being needed may latch
    /// `needs_input`. Every kind used to, so Claude's idle reminder — 104 of the 117 latches in
    /// the owner's daemon log, 89 right after a completed turn — pinned finished sessions at the
    /// Lock Screen's top-priority word until the next timeline entry, which for a walked-away
    /// session never comes. `auth_success` and `agent_completed` latching it were inversions.
    #[tokio::test]
    async fn only_a_person_needed_kind_may_latch_needs_input() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let observer = supervisor
            .register_observer(observer_registration("nonce-kinds"))
            .await
            .unwrap();
        let turn = |supervisor: &AgentSessionSupervisor| {
            supervisor.snapshot(&observer.session_id).unwrap().turn
        };
        let completed = TurnState::Completed {
            run_id: Some("fixture.turn.a".into()),
        };
        supervisor
            .note_bridge_turn(&observer.session_id, completed.clone())
            .unwrap();

        // A finished session stays finished, whatever notice the vendor sends about it —
        // including vocabulary this pin has never seen.
        for kind in [
            "idle_prompt",
            "auth_success",
            "agent_completed",
            "unspecified",
            "elicitation_prompt_from_the_future",
        ] {
            supervisor
                .note_bridge_attention(&observer.session_id, kind)
                .unwrap();
            assert_eq!(turn(&supervisor), completed, "{kind}");
        }

        // The two kinds that name a person being needed still latch.
        for (index, kind) in ["permission_prompt", "agent_needs_input"]
            .iter()
            .enumerate()
        {
            supervisor
                .note_bridge_attention(&observer.session_id, kind)
                .unwrap();
            assert!(
                matches!(turn(&supervisor), TurnState::AwaitingInteraction { .. }),
                "{kind}"
            );
            supervisor
                .upsert_bridge_entry(
                    &observer.session_id,
                    entry("source-unlatch", index as u64 + 2, "answered"),
                )
                .unwrap();
            supervisor
                .note_bridge_turn(&observer.session_id, completed.clone())
                .unwrap();
        }
    }

    /// The vendor's idle reminder is an adapter-reported edge: it may correct a stranded
    /// `Running` claim — a lost `Stop`, an interrupt no hook announces — and nothing else.
    /// Measured before being trusted: across two days of the owner's log, 14 reminders arrived
    /// during claimed turns and not one of those turns ever completed. The correction also
    /// forgets the open run, so a later un-latch cannot resurrect the claim the vendor closed.
    #[tokio::test]
    async fn an_idle_report_closes_a_stranded_running_claim_and_forgets_the_run() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let observer = supervisor
            .register_observer(observer_registration("nonce-idle-report"))
            .await
            .unwrap();
        let turn = |supervisor: &AgentSessionSupervisor| {
            supervisor.snapshot(&observer.session_id).unwrap().turn
        };
        supervisor
            .note_bridge_turn(
                &observer.session_id,
                TurnState::Running {
                    run_id: "fixture.turn.stranded".into(),
                    activity: "responding".into(),
                },
            )
            .unwrap();

        supervisor
            .note_bridge_attention(&observer.session_id, "idle_prompt")
            .unwrap();
        assert_eq!(turn(&supervisor), TurnState::Idle);

        // The run is forgotten: a latch answered by progress falls back to unknown rather than
        // restoring the claim the vendor said was over.
        supervisor
            .note_bridge_attention(&observer.session_id, "permission_prompt")
            .unwrap();
        supervisor
            .upsert_bridge_entry(&observer.session_id, entry("source-progress", 2, "back"))
            .unwrap();
        assert_eq!(
            turn(&supervisor),
            TurnState::Unknown {
                reason_code: "awaiting_agent_state".into()
            }
        );

        // On anything but `Running` the report is a no-op, revision included: a clean close
        // stays "done" — this is a correction, not a second lifecycle.
        let completed = TurnState::Completed {
            run_id: Some("fixture.turn.closed".into()),
        };
        supervisor
            .note_bridge_turn(&observer.session_id, completed.clone())
            .unwrap();
        let revision = supervisor.snapshot(&observer.session_id).unwrap().revision;
        supervisor
            .note_bridge_attention(&observer.session_id, "idle_prompt")
            .unwrap();
        assert_eq!(turn(&supervisor), completed);
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().revision,
            revision
        );
    }

    /// A permission prompt left unanswered draws the same idle reminder after sixty seconds —
    /// seven such sequences in the owner's log — and "needs input" is the truth there. The
    /// reminder never outranks the latch, and the eventual answer still restores the run.
    #[tokio::test]
    async fn an_idle_report_never_overrides_a_permission_latch() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let observer = supervisor
            .register_observer(observer_registration("nonce-idle-latch"))
            .await
            .unwrap();
        let running = TurnState::Running {
            run_id: "fixture.turn.blocked".into(),
            activity: "responding".into(),
        };
        supervisor
            .note_bridge_turn(&observer.session_id, running.clone())
            .unwrap();
        supervisor
            .note_bridge_attention(&observer.session_id, "permission_prompt")
            .unwrap();
        supervisor
            .note_bridge_attention(&observer.session_id, "idle_prompt")
            .unwrap();
        assert!(matches!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            TurnState::AwaitingInteraction { .. }
        ));

        // Progress answers the prompt and hands back the run the latch borrowed (Spec 019 §6.2).
        supervisor
            .upsert_bridge_entry(&observer.session_id, entry("source-answer", 2, "approved"))
            .unwrap();
        assert_eq!(
            supervisor.snapshot(&observer.session_id).unwrap().turn,
            running
        );
    }

    /// The daemon watched this session die, so a Live Activity row may say `stopped` instead of
    /// "Watching" forever. Absence alone still proves nothing — a restarted daemon holds no
    /// verdicts — and any registration for the ID revokes one, because a resumed session is
    /// alive whatever was observed before. A vendor-announced end is a verdict too, even while
    /// the downgraded row remains listed: `/clear` keeps the process alive, so the pid sweep
    /// alone would never catch it.
    #[tokio::test]
    async fn a_watched_death_leaves_a_stopped_verdict_until_the_id_returns() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let mut dead = observer_registration("nonce-dead");
        dead.upstream_identity = "fixture-upstream-dead".into();
        // A pid above macOS's PID_MAX: guaranteed to fail the existence probe, never to signal
        // a real process.
        dead.process_id = 999_999;
        let observer = supervisor.register_observer(dead).await.unwrap();
        assert!(supervisor.ended_session_ids().is_empty());

        supervisor.sweep_dead_sessions();
        assert!(
            !supervisor
                .list()
                .sessions
                .iter()
                .any(|session| session.session_id == observer.session_id)
        );
        assert!(
            supervisor
                .ended_session_ids()
                .contains(&observer.session_id)
        );

        // The same conversation comes back under a live process: the verdict is revoked and the
        // identity mapping hands it the same session ID.
        let mut revived = observer_registration("nonce-dead-revived");
        revived.upstream_identity = "fixture-upstream-dead".into();
        let returned = supervisor.register_observer(revived).await.unwrap();
        assert_eq!(returned.session_id, observer.session_id);
        assert!(supervisor.ended_session_ids().is_empty());

        // The vendor announcing the end is a verdict as well, while the row stays listed.
        supervisor.end_observed_session(&returned.session_id, returned.process_generation);
        assert!(
            supervisor
                .ended_session_ids()
                .contains(&returned.session_id)
        );
        assert!(
            supervisor
                .list()
                .sessions
                .iter()
                .any(|session| session.session_id == returned.session_id)
        );
    }

    /// Verdicts are bounded and the oldest is the casualty, so the fresh one — the one most
    /// likely to be on someone's Lock Screen — survives the cap.
    #[test]
    fn ended_verdicts_evict_the_oldest_at_the_cap() {
        let mut ended = HashMap::new();
        for index in 0..MAX_ENDED_VERDICTS {
            ended.insert(format!("session-{index}"), index as u64);
        }
        record_ended_verdict(&mut ended, "session-fresh");
        assert_eq!(ended.len(), MAX_ENDED_VERDICTS);
        assert!(!ended.contains_key("session-0"));
        assert!(ended.contains_key("session-fresh"));
        assert!(ended.contains_key(&format!("session-{}", MAX_ENDED_VERDICTS - 1)));
    }

    /// Answering a worker's question hands the turn back to the run it interrupted, exactly as
    /// the hook-side latch already does. Dropping to `Unknown` here made every answered managed
    /// permission read "Watching" until the worker's next delta. A second still-pending card
    /// keeps the latch, and with no open run the unknown answer remains the honest one.
    #[tokio::test]
    async fn resolving_the_last_interaction_restores_the_open_run() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-resolve-restore"), sender)
            .await
            .unwrap();
        let turn = |supervisor: &AgentSessionSupervisor| {
            supervisor.snapshot(&registered.session_id).unwrap().turn
        };
        let interaction = |id: &str| PendingInteraction {
            interaction_id: id.into(),
            interaction_revision: 1,
            kind: "permission".into(),
            blocking: true,
            created_at: 1,
            expires_at: None,
            title: None,
            body: "Allow writing to the file?".into(),
            response_schema: ResponseSchema::FreeText {
                maximum_bytes: 1024,
            },
            terminal_fallback: TerminalFallback {
                continuity: "unavailable".into(),
                route_id: None,
                availability_reason: Some("managed_headless".into()),
                handback_session: None,
                resume_command: None,
            },
            state: "pending".into(),
        };
        let running = TurnState::Running {
            run_id: "run-1".into(),
            activity: "working".into(),
        };
        supervisor
            .note_bridge_turn(&registered.session_id, running.clone())
            .unwrap();
        supervisor
            .upsert_bridge_interaction(&registered.session_id, interaction("interaction-0001"))
            .unwrap();
        supervisor
            .upsert_bridge_interaction(&registered.session_id, interaction("interaction-0002"))
            .unwrap();

        // One card answered, one still up: the session is still waiting on a person.
        supervisor
            .resolve_bridge_interaction(&registered.session_id, "interaction-0001", "allow")
            .unwrap();
        assert!(matches!(
            turn(&supervisor),
            TurnState::AwaitingInteraction { .. }
        ));

        // The last answer returns the turn to the run the cards interrupted.
        supervisor
            .resolve_bridge_interaction(&registered.session_id, "interaction-0002", "allow")
            .unwrap();
        assert_eq!(turn(&supervisor), running);

        // With no open run there is nothing to hand back, and unknown stays the honest answer.
        supervisor
            .note_bridge_turn(
                &registered.session_id,
                TurnState::Completed {
                    run_id: Some("run-1".into()),
                },
            )
            .unwrap();
        supervisor
            .upsert_bridge_interaction(&registered.session_id, interaction("interaction-0003"))
            .unwrap();
        supervisor
            .resolve_bridge_interaction(&registered.session_id, "interaction-0003", "allow")
            .unwrap();
        assert_eq!(
            turn(&supervisor),
            TurnState::Unknown {
                reason_code: "awaiting_worker_state".into()
            }
        );
    }

    /// Hook delivery is best-effort: a single IPC step blowing its deadline drops the frame, and
    /// a dropped `UserPromptSubmit` never returns. Refusing promotion on observed history alone
    /// therefore cost the whole takeover, permanently, for a conversation Claude still held on
    /// disk — so an unobserved prompt must fall through to the transcript, and only a session
    /// neither source knows may refuse.
    #[test]
    fn a_conversation_is_resumable_when_either_source_knows_a_prompt() {
        assert!(
            has_resumable_conversation(true, || panic!(
                "the transcript must not be read when \
                Ciao already observed the prompt — that read walks Claude's project directories"
            )),
            "an observed prompt is enough on its own"
        );
        assert!(
            has_resumable_conversation(false, || Some("bonjour".into())),
            "a prompt Ciao missed but Claude still holds is still resumable"
        );
        assert!(
            !has_resumable_conversation(false, || None),
            "a session neither source knows has nothing to resume"
        );
    }

    #[tokio::test]
    async fn promotion_target_names_claudes_session_and_refuses_a_live_terminal() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let mut facts = registration("nonce-promote");
        facts.adapter_family = "Claude".into();
        facts.upstream_identity = "claude-vendor-session-0001".into();
        facts.workspace_path = Some(temp.path().to_string_lossy().into_owned());
        // A live process is the current one, so the terminal still owns the session.
        facts.process_id = std::process::id();
        let registered = supervisor.register(facts, sender).await.unwrap();

        // Nothing has been prompted, so there is no conversation in Claude's store to resume.
        // That is no longer a refusal: the takeover proceeds and starts a fresh managed session
        // in the same workspace, which is the identical outcome to refusing and making the
        // person open the New agent sheet themselves.
        let empty = supervisor
            .promotion_target(&registered.session_id)
            .expect("an empty conversation is started, not refused");
        assert_eq!(empty.vendor_session_id, None);
        assert_eq!(empty.workspace_path, temp.path().to_string_lossy());
        supervisor
            .replace_bridge_snapshot(
                &registered.session_id,
                vec![prompt_entry("source-a", 1, "Fix the login bug")],
            )
            .unwrap();

        // Now it has one. A live terminal no longer refuses: taking over means Ciao ends it,
        // so this reports the process to end rather than declining because it is running.
        let target = supervisor
            .promotion_target(&registered.session_id)
            .expect("a live terminal is a takeover, not a refusal");
        assert_eq!(
            target.vendor_session_id.as_deref(),
            Some("claude-vendor-session-0001")
        );
        assert_eq!(
            target.process_id,
            std::process::id(),
            "the caller ends this process before a worker resumes the conversation"
        );
        assert_eq!(
            supervisor.promotion_target("no-such-session"),
            Err("unknown_session")
        );
    }

    #[tokio::test]
    async fn registration_uses_adapter_facts_instead_of_pi_shaped_defaults() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let mut facts = registration("nonce-a");
        facts.observation = Observation {
            coverage: "authoritative".into(),
            reason_code: "fixture_authoritative".into(),
            last_authoritative_at: Some(1),
        };
        facts.turn = TurnState::Idle;
        facts.capabilities.history = "live_tail".into();
        facts.capabilities.commands = CommandCapabilities::none();
        facts.capabilities.pending_rehydration = "none".into();
        facts.control_owner = "terminal".into();
        let (sender, _) = mpsc::channel(4);
        let registered = supervisor.register(facts, sender).await.unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.observation.coverage, "authoritative");
        assert!(matches!(snapshot.turn, TurnState::Idle));
        assert_eq!(snapshot.capabilities.history, "live_tail");
        assert_eq!(snapshot.capabilities.pending_rehydration, "none");
        assert_eq!(snapshot.control_owner, "terminal");

        let mut invalid = registration("nonce-b");
        invalid.turn = TurnState::Running {
            run_id: "fixture-run".into(),
            activity: "generation".into(),
        };
        assert!(invalid.validate().is_err());
    }

    #[tokio::test]
    async fn transient_observer_registration_retains_history_and_generation() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let first = supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();
        supervisor
            .append_bridge_text(
                &first.session_id,
                text_delta("message-a", 1, "Synthetic ", false),
            )
            .unwrap();
        let before = supervisor.snapshot(&first.session_id).unwrap();

        let second = supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();
        let after = supervisor.snapshot(&second.session_id).unwrap();
        assert_eq!(first.session_id, second.session_id);
        assert_eq!(first.process_generation, second.process_generation);
        assert_eq!(first.snapshot_epoch, second.snapshot_epoch);
        assert_eq!(before.revision, after.revision);
        assert_eq!(after.timeline_window.entries.len(), 1);
        assert_eq!(supervisor.active_count(), 1);

        supervisor.end_observed_session(&second.session_id, second.process_generation);
        assert_eq!(supervisor.active_count(), 0);
        let ended = supervisor.snapshot(&second.session_id).unwrap();
        assert_eq!(ended.observation.coverage, "stale");
        assert_eq!(ended.observation.reason_code, "session_ended");
    }

    #[tokio::test]
    async fn concurrent_observer_registrations_share_one_live_session() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let first_supervisor = supervisor.clone();
        let second_supervisor = supervisor.clone();
        let (first, second) = tokio::join!(
            first_supervisor.register_observer(observer_registration("nonce-a")),
            second_supervisor.register_observer(observer_registration("nonce-a")),
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.session_id, second.session_id);
        assert_eq!(first.process_generation, second.process_generation);
        assert_eq!(first.snapshot_epoch, second.snapshot_epoch);
        assert_eq!(supervisor.active_count(), 1);
    }

    /// Spec 017 §4.5: an `ahead` registration labels its descriptor with the drift note —
    /// state, both versions, and the ledger's live gap count — while a grounded registration
    /// carries nothing, so an old app sees a plain compatible row either way.
    #[tokio::test]
    async fn an_ahead_registration_carries_a_drift_note_and_a_grounded_one_does_not() {
        let temp = tempdir().unwrap();
        let grounded = supervisor(&temp.path().join("grounded.json"));
        let registered = grounded
            .register_observer(observer_registration("nonce-grounded"))
            .await
            .unwrap();
        let list = grounded.list();
        let row = list
            .sessions
            .iter()
            .find(|row| row.session_id == registered.session_id)
            .unwrap();
        assert!(row.drift.is_none(), "grounded has nothing to say");

        crate::drift::note(
            "fixture",
            "hook_event",
            "unknown_event",
            "AgentSessionTestShape",
            None,
        );
        let ahead_supervisor = supervisor(&temp.path().join("ahead.json"));
        let mut ahead = observer_registration("nonce-ahead");
        ahead.version_state = "ahead".into();
        ahead.adapter_version = "1.1.0".into();
        ahead.tested_version = "1.0.0".into();
        let registered = ahead_supervisor.register_observer(ahead).await.unwrap();
        let list = ahead_supervisor.list();
        let row = list
            .sessions
            .iter()
            .find(|row| row.session_id == registered.session_id)
            .unwrap();
        let note = row.drift.as_ref().expect("ahead is labeled");
        assert_eq!(note.state, "ahead");
        assert_eq!(note.vendor_version, "1.1.0");
        assert_eq!(note.tested, "1.0.0");
        assert!(
            note.gaps >= 1,
            "the gap count is the ledger's live tally for family `Fixture` -> vendor `fixture`"
        );
        assert_eq!(note.fix, None, "no release can be promised until Phase 4");
        row.validate().expect("a labeled descriptor is still valid");
    }

    /// Spec 017 §4.4: once a release meta names a covering version, the note carries the fix —
    /// for an ahead row, and for a refused-but-newer row that otherwise says only the legacy
    /// banner. The line the phone renders from this is already pinned in the iOS suite.
    #[tokio::test]
    // Held across awaits deliberately: each #[tokio::test] runs its own current-thread
    // runtime on its own test thread, and blocking sibling tests is what the lock is for.
    #[allow(clippy::await_holding_lock)]
    async fn a_known_fix_rides_the_note_for_ahead_and_refused_rows_alike() {
        let _held = crate::release_meta::test_lock();
        let temp = tempdir().unwrap();
        crate::release_meta::apply_meta(
            crate::release_meta::parse_meta(
                serde_json::json!({
                    "v": 1,
                    "host": "0.1.44",
                    "vendors": {
                        "fixturefix": { "rule": "minor_floor", "pinned": "1.1.0" },
                    },
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap(),
        );

        let ahead_supervisor = supervisor(&temp.path().join("ahead.json"));
        let mut ahead = observer_registration("nonce-fix-ahead");
        ahead.adapter_family = "FixtureFix".into();
        ahead.version_state = "ahead".into();
        ahead.adapter_version = "1.1.2".into();
        ahead.tested_version = "1.0.0".into();
        let registered = ahead_supervisor.register_observer(ahead).await.unwrap();
        let list = ahead_supervisor.list();
        let note = list
            .sessions
            .iter()
            .find(|row| row.session_id == registered.session_id)
            .unwrap()
            .drift
            .as_ref()
            .expect("ahead is labeled");
        assert_eq!(
            note.fix.as_deref(),
            Some("0.1.44"),
            "the promise names its release"
        );

        // A refused-but-newer row would normally carry no note; a known fix earns it one.
        let refused_supervisor = supervisor(&temp.path().join("refused.json"));
        let mut refused = observer_registration("nonce-fix-refused");
        refused.adapter_family = "FixtureFix".into();
        refused.version_state = "unsupported".into();
        refused.compatible = false;
        refused.capabilities.commands = CommandCapabilities::none();
        refused.adapter_version = "1.1.0".into();
        refused.tested_version = "1.0.0".into();
        let registered = refused_supervisor.register_observer(refused).await.unwrap();
        let list = refused_supervisor.list();
        let row = list
            .sessions
            .iter()
            .find(|row| row.session_id == registered.session_id)
            .unwrap();
        let note = row
            .drift
            .as_ref()
            .expect("a fix earns the refused row a note");
        assert_eq!(note.state, "unsupported");
        assert_eq!(note.fix.as_deref(), Some("0.1.44"));
        row.validate()
            .expect("the labeled refused row is still valid");
    }

    #[tokio::test]
    async fn transient_observer_rejects_native_commands() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        assert!(
            supervisor
                .register_observer(registration("nonce-a"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn text_deltas_append_idempotently_and_mark_gaps() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();
        supervisor
            .append_bridge_text(
                &registered.session_id,
                text_delta("message-a", 1, "Synthetic ", false),
            )
            .unwrap();
        supervisor
            .append_bridge_text(
                &registered.session_id,
                text_delta("message-a", 2, "message.", true),
            )
            .unwrap();
        supervisor
            .append_bridge_text(
                &registered.session_id,
                text_delta("message-a", 2, "duplicate", true),
            )
            .unwrap();
        supervisor
            .append_bridge_text(
                &registered.session_id,
                text_delta("message-b", 3, "late batch", true),
            )
            .unwrap();

        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.timeline_window.entries.len(), 2);
        assert_eq!(
            snapshot.timeline_window.entries[0].body,
            TimelineBody::Text {
                text: "Synthetic message.".into()
            }
        );
        assert_eq!(snapshot.timeline_window.entries[0].entry_revision, 2);
        assert_eq!(
            snapshot.timeline_window.entries[1]
                .truncation
                .reason_code
                .as_deref(),
            Some("adapter_delta_gap")
        );
    }

    /// The latent frame defect: 48 KiB of text was legal on the wire, but a control character
    /// encodes to six bytes and nothing measured the frame, so `write_agent_frame` failed and
    /// ended the subscription carrying it. Every frame the host builds for an entry — the live
    /// delta from an upsert or an append, the snapshot, a page — must encode within the phone's
    /// bound, and the entry must still be there rather than silently dropped.
    #[tokio::test]
    async fn an_escape_heavy_entry_still_encodes_into_every_frame_that_carries_it() {
        use crate::agent_protocol::encode_agent_frame;
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-escape"), sender)
            .await
            .unwrap();
        let (_, mut updates) = supervisor
            .subscribe_from_snapshot(&registered.session_id)
            .unwrap();
        let hostile = "\u{1}".repeat(MAX_TIMELINE_TEXT_BYTES);
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("escape", 2, &hostile))
            .unwrap();
        let upserted = updates.try_recv().unwrap();
        encode_agent_frame(&upserted).expect("an upsert delta fits the phone's frame");

        for (revision, chunk) in hostile
            .as_bytes()
            .chunks(MAX_LIVE_TEXT_DELTA_BYTES)
            .enumerate()
        {
            let chunk = std::str::from_utf8(chunk).unwrap();
            supervisor
                .append_bridge_text(
                    &registered.session_id,
                    text_delta("escape-stream", revision as u64 + 1, chunk, false),
                )
                .unwrap();
            let appended = updates.try_recv().unwrap();
            encode_agent_frame(&appended).expect("an append delta fits the phone's frame");
        }

        // Each head is sized to fill a frame of its own, so the snapshot keeps the newest and
        // says older ones are a page away; the page then carries both.
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        let newest = snapshot
            .timeline_window
            .entries
            .last()
            .expect("the newest entry is cut to a head, never dropped from the window");
        assert_eq!(newest.sequence, 2);
        assert!(snapshot.timeline_window.has_older);
        encode_agent_frame(&AgentServerFrame::SessionSnapshot {
            v: AGENT_PROTOCOL_VERSION,
            snapshot: Box::new(snapshot),
        })
        .expect("the snapshot fits the phone's frame");
        let page = supervisor
            .page(&registered.session_id, u64::MAX, MAX_TIMELINE_PAGE_ENTRIES)
            .unwrap();
        assert_eq!(page.entries.len(), 2);
        for entry in page.entries {
            encode_agent_frame(&AgentServerFrame::TimelinePageEntry {
                v: AGENT_PROTOCOL_VERSION,
                page_id: "0".repeat(32),
                entry,
            })
            .expect("a page entry fits the phone's frame");
        }
    }

    /// Reassembles `agent.timeline.entry` frames the way a phone must: contiguous UTF-8 byte
    /// offsets, every frame within the phone's bound, and exactly the advertised total.
    fn reassemble(frames: &[AgentServerFrame]) -> (Truncation, String) {
        use crate::agent_protocol::{MAX_ENTRY_BODY_CHUNK_BYTES, encode_agent_frame};
        let mut total = None;
        let mut retained = None;
        let mut body = String::new();
        for frame in frames {
            encode_agent_frame(frame).expect("every body frame fits the phone's frame");
            match frame {
                AgentServerFrame::TimelineEntryStart {
                    total_bytes,
                    truncation,
                    ..
                } => {
                    total = Some(*total_bytes as usize);
                    retained = Some(truncation.clone());
                }
                AgentServerFrame::TimelineEntryChunk { offset, text, .. } => {
                    assert_eq!(*offset as usize, body.len());
                    assert!(!text.is_empty() && text.len() <= MAX_ENTRY_BODY_CHUNK_BYTES);
                    body.push_str(text);
                }
                AgentServerFrame::TimelineEntryEnd { .. } => {}
                other => panic!("unexpected body frame {other:?}"),
            }
        }
        assert_eq!(Some(body.len()), total);
        (retained.unwrap(), body)
    }

    /// The owner's complaint: a long reply read "Content truncated at a safety bound". The host
    /// now keeps the whole reply, the phone gets a head that says so, and the fetch hands back
    /// every byte — including across the multibyte characters a byte split would cut.
    #[tokio::test]
    async fn a_reply_past_the_head_keeps_its_whole_body_and_serves_it_byte_for_byte() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-long"))
            .await
            .unwrap();
        let (_, mut updates) = supervisor
            .subscribe_from_snapshot(&registered.session_id)
            .unwrap();
        let reply =
            "Synthetic reply with caf\u{e9}, \u{1f980} and na\u{ef}ve words. ".repeat(4_000);
        assert!(reply.len() > 3 * MAX_TIMELINE_TEXT_BYTES);
        let mut sent = 0;
        let mut revision = 0;
        while sent < reply.len() {
            let mut end = (sent + MAX_LIVE_TEXT_DELTA_BYTES).min(reply.len());
            while !reply.is_char_boundary(end) {
                end -= 1;
            }
            revision += 1;
            supervisor
                .append_bridge_text(
                    &registered.session_id,
                    text_delta("long", revision, &reply[sent..end], end == reply.len()),
                )
                .unwrap();
            sent = end;
        }
        let mut last = None;
        while let Ok(frame) = updates.try_recv() {
            last = Some(frame);
        }
        let Some(AgentServerFrame::SessionDelta { delta, .. }) = last else {
            panic!("the last append published a delta");
        };
        let AgentDeltaChange::UpsertEntry { entry: wire } = &delta.changes[0] else {
            panic!("an append publishes its entry");
        };
        let TimelineBody::Text { text: head } = &wire.body else {
            panic!("the reply stays text");
        };
        assert!(head.len() <= MAX_TIMELINE_TEXT_BYTES);
        assert!(reply.starts_with(head.as_str()));
        assert_eq!(
            wire.truncation.reason_code.as_deref(),
            Some(TRUNCATION_BODY_AVAILABLE)
        );
        assert_eq!(wire.truncation.original_bytes, Some(reply.len() as u64));
        wire.validate().unwrap();

        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        snapshot.validate().unwrap();
        assert_eq!(snapshot.timeline_window.entries[0], *wire);

        let frames = supervisor
            .entry_body_frames(&registered.session_id, &wire.entry_id)
            .unwrap();
        assert!(frames.len() > 4, "a long body travels in several chunks");
        let (retained, body) = reassemble(&frames);
        assert_eq!(body, reply);
        assert!(!retained.truncated, "nothing of this reply was lost");
        assert!(
            supervisor
                .entry_body_frames(&registered.session_id, "entry-never-held")
                .is_none()
        );
    }

    /// The fetch is not only for long text: an escape-heavy head was cut for the frame's sake,
    /// and its body comes back in chunks sized by their encoding.
    #[tokio::test]
    async fn an_escape_heavy_body_is_served_in_chunks_sized_by_their_encoding() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-escape-body"), sender)
            .await
            .unwrap();
        let hostile = "\u{1}".repeat(MAX_TIMELINE_TEXT_BYTES);
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("escape", 2, &hostile))
            .unwrap();
        let wire = supervisor
            .snapshot(&registered.session_id)
            .unwrap()
            .timeline_window
            .entries
            .pop()
            .unwrap();
        assert_eq!(
            wire.truncation.reason_code.as_deref(),
            Some(TRUNCATION_BODY_AVAILABLE)
        );
        let (_, body) = reassemble(
            &supervisor
                .entry_body_frames(&registered.session_id, &wire.entry_id)
                .unwrap(),
        );
        assert_eq!(body, hostile);
    }

    /// Past the retained bound the text is really gone, and the phone is told so twice over:
    /// the head still offers the body the host kept, and that body carries the loss.
    #[tokio::test]
    async fn past_the_retained_bound_the_loss_is_named_where_the_body_is() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-huge"))
            .await
            .unwrap();
        let chunk = "y".repeat(MAX_LIVE_TEXT_DELTA_BYTES);
        let deltas = MAX_RETAINED_TEXT_BYTES / chunk.len() + 2;
        for revision in 1..=deltas as u64 {
            supervisor
                .append_bridge_text(
                    &registered.session_id,
                    text_delta("huge", revision, &chunk, false),
                )
                .unwrap();
        }
        let wire = supervisor
            .snapshot(&registered.session_id)
            .unwrap()
            .timeline_window
            .entries
            .pop()
            .unwrap();
        assert_eq!(
            wire.truncation.original_bytes,
            Some(MAX_RETAINED_TEXT_BYTES as u64)
        );
        let (retained, body) = reassemble(
            &supervisor
                .entry_body_frames(&registered.session_id, &wire.entry_id)
                .unwrap(),
        );
        assert_eq!(body.len(), MAX_RETAINED_TEXT_BYTES);
        assert_eq!(retained.reason_code.as_deref(), Some("adapter_bound"));
        assert_eq!(retained.original_bytes, Some((deltas * chunk.len()) as u64));
    }

    /// `body_available` is the host's word about what it holds. An adapter saying it would make
    /// the host promise a body it never received.
    #[test]
    fn an_adapter_cannot_claim_a_body_is_available() {
        let mut claimed = entry("claimed", 1, "Synthetic head.");
        claimed.truncation = Truncation {
            truncated: true,
            reason_code: Some(TRUNCATION_BODY_AVAILABLE.into()),
            original_bytes: Some(99),
        };
        assert!(claimed.validate().is_err());
        let mut delta = text_delta("claimed", 1, "Synthetic head.", false);
        delta.truncation = claimed.truncation.clone();
        assert!(delta.validate().is_err());
        // A whole retained body is legal from an adapter; one byte more is not.
        let whole = entry("whole", 1, &"z".repeat(MAX_RETAINED_TEXT_BYTES));
        whole.validate().unwrap();
        let over = entry("over", 1, &"z".repeat(MAX_RETAINED_TEXT_BYTES + 1));
        assert!(over.validate().is_err());
    }

    #[tokio::test]
    async fn fake_adapter_registers_reconciles_and_replaces_one_streaming_entry() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        supervisor
            .replace_bridge_snapshot(
                &registered.session_id,
                vec![entry("source-a", 1, "Synthetic fragment.")],
            )
            .unwrap();
        supervisor
            .upsert_bridge_entry(
                &registered.session_id,
                entry("source-a", 2, "Synthetic replacement."),
            )
            .unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.timeline_window.entries.len(), 1);
        assert_eq!(snapshot.timeline_window.entries[0].entry_revision, 2);
        assert_eq!(snapshot.timeline_window.entries[0].state, "complete");
    }

    #[tokio::test]
    async fn a_backfilled_history_pages_from_the_snapshot_to_its_oldest_entry() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(
                managed_registration("nonce-history", "managed-history"),
                sender,
            )
            .await
            .unwrap();
        let history: Vec<_> = (0..130)
            .map(|index| {
                entry(
                    &format!("history-{index}"),
                    1,
                    &format!("Synthetic history entry {index}."),
                )
            })
            .collect();
        supervisor
            .replace_bridge_snapshot(&registered.session_id, history)
            .unwrap();

        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.timeline_window.entries.len(), 64);
        assert!(snapshot.timeline_window.has_older);
        assert_eq!(snapshot.timeline_window.oldest_sequence, Some(67));
        assert_eq!(snapshot.timeline_window.newest_sequence, Some(130));

        let middle = supervisor
            .page(&registered.session_id, 67, MAX_TIMELINE_PAGE_ENTRIES)
            .unwrap();
        assert_eq!(middle.entries.len(), 64);
        assert_eq!(middle.entries.first().map(|entry| entry.sequence), Some(3));
        assert_eq!(middle.entries.last().map(|entry| entry.sequence), Some(66));
        assert!(middle.has_older);
        assert_eq!(middle.next_before_sequence, Some(3));

        let oldest = supervisor
            .page(&registered.session_id, 3, MAX_TIMELINE_PAGE_ENTRIES)
            .unwrap();
        assert_eq!(oldest.entries.len(), 2);
        assert_eq!(oldest.entries.first().map(|entry| entry.sequence), Some(1));
        assert_eq!(oldest.entries.last().map(|entry| entry.sequence), Some(2));
        assert!(!oldest.has_older);
        assert_eq!(oldest.next_before_sequence, None);
    }

    #[tokio::test]
    async fn directory_advertises_the_newest_prompt_bounded_to_its_first_line() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();

        // Nothing has been asked yet, so there is nothing truthful to label the row with.
        assert_eq!(supervisor.list().sessions[0].recent_prompt, None);

        supervisor
            .replace_bridge_snapshot(
                &registered.session_id,
                vec![
                    prompt_entry("source-a", 1, "Fix the login bug"),
                    entry("source-b", 1, "Looking into it."),
                    prompt_entry(
                        "source-c",
                        1,
                        "Do the signup flow first\nand keep tests green",
                    ),
                ],
            )
            .unwrap();

        let listed = supervisor.list();
        let descriptor = &listed.sessions[0];
        assert_eq!(
            descriptor.recent_prompt.as_deref(),
            Some("Do the signup flow first"),
            "the newest prompt names the conversation; later lines are not the subject"
        );
        descriptor.validate().unwrap();
    }

    /// The alert's body is the agent's answer, not the question that provoked it: by the time a
    /// phone buzzes, the person already knows what they asked.
    #[tokio::test]
    async fn a_notification_carries_the_agent_s_answer_and_the_prompt_behind_it() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();

        // Nothing said yet: the alert falls back to the prompt rather than inventing a line.
        supervisor
            .replace_bridge_snapshot(
                &registered.session_id,
                vec![prompt_entry("source-a", 1, "Fix the login bug")],
            )
            .unwrap();
        let facts = supervisor
            .notification_facts(&registered.session_id)
            .await
            .unwrap();
        assert_eq!(facts.workspace, "Fixture workspace");
        assert_eq!(facts.subject.as_deref(), Some("Fix the login bug"));
        assert_eq!(facts.reply, None);
        // No live route in this fixture, so nothing may claim to name a tab.
        assert_eq!(facts.tab, None);

        supervisor
            .replace_bridge_snapshot(
                &registered.session_id,
                vec![
                    prompt_entry("source-a", 1, "Fix the login bug"),
                    entry(
                        "source-b",
                        1,
                        "Reproduced it.\n\nThe session cookie expires early.",
                    ),
                    prompt_entry("source-c", 1, "Ship it"),
                ],
            )
            .unwrap();
        let facts = supervisor
            .notification_facts(&registered.session_id)
            .await
            .unwrap();
        assert_eq!(
            facts.reply.as_deref(),
            Some("Reproduced it. The session cookie expires early."),
            "the whole answer runs on one line; its first line alone is usually the least of it"
        );
        assert_eq!(facts.subject.as_deref(), Some("Ship it"));
    }

    #[test]
    fn a_prompt_over_the_bound_is_cut_on_a_character_boundary() {
        // Two bytes per scalar, so a byte-indexed cut lands mid-character and would panic.
        let text = "é".repeat(MAX_RECENT_PROMPT_BYTES);
        let cut = truncate_on_char_boundary(&text, MAX_RECENT_PROMPT_BYTES);

        assert!(cut.len() <= MAX_RECENT_PROMPT_BYTES);
        assert_eq!(cut.chars().count(), MAX_RECENT_PROMPT_BYTES / 2);
        assert!(cut.chars().all(|scalar| scalar == 'é'));
    }

    #[tokio::test]
    async fn opaque_identity_generation_epoch_and_permissions_are_metadata_only() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let first_supervisor = supervisor(&path);
        let (sender, _) = mpsc::channel(4);
        let first = first_supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        drop(first_supervisor);
        let restarted = supervisor(&path);
        let (sender, _) = mpsc::channel(4);
        let same_process = restarted
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        assert_eq!(same_process.session_id, first.session_id);
        assert_eq!(same_process.process_generation, first.process_generation);
        assert_ne!(same_process.snapshot_epoch, first.snapshot_epoch);
        let (sender, _) = mpsc::channel(4);
        let new_process = restarted
            .register(registration("nonce-b"), sender)
            .await
            .unwrap();
        assert_eq!(new_process.session_id, first.session_id);
        assert_eq!(new_process.process_generation, first.process_generation + 1);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let persisted = fs::read_to_string(path).unwrap();
        assert!(!persisted.contains("fixture-upstream-a"));
        assert!(!persisted.contains("Fixture workspace"));
    }

    /// Takeover mints a new session for a conversation Ciao was already observing. When the
    /// worker cannot read that conversation, its first snapshot still has to inherit the carried
    /// transcript and put it before the boundary — the history happened before the worker did.
    #[tokio::test]
    async fn a_promoted_live_tail_session_inherits_the_transcript_it_was_observed_with() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);

        // The attached session the owner was reading.
        let (sender, _) = mpsc::channel(4);
        let observed = supervisor
            .register(registration("nonce-observed"), sender)
            .await
            .unwrap();
        supervisor
            .replace_bridge_snapshot(
                &observed.session_id,
                vec![
                    entry("source-a", 1, "What did I say last?"),
                    entry("source-b", 1, "You asked about the terminal."),
                ],
            )
            .unwrap();
        let inherited = supervisor.timeline_for_handover(&observed.session_id);
        assert_eq!(inherited.len(), 2);

        // Promotion: the transcript is stashed against the ID the launcher minted, before the
        // worker exists. Only a managed registration keeps that ID, which is exactly what the
        // daemon's pre-spawn hook depends on.
        let promoted_id = "0123456789abcdef0123456789abcdef";
        supervisor.carry_history_into(promoted_id, inherited);
        let (sender, _) = mpsc::channel(4);
        let promoted = supervisor
            .register(managed_registration("nonce-promoted", promoted_id), sender)
            .await
            .unwrap();
        assert_eq!(promoted.session_id, promoted_id);
        supervisor
            .replace_bridge_snapshot(
                &promoted.session_id,
                vec![entry(
                    "history-boundary",
                    1,
                    "Earlier turns are in Claude history.",
                )],
            )
            .unwrap();

        let snapshot = supervisor.snapshot(&promoted.session_id).unwrap();
        let bodies: Vec<String> = snapshot
            .timeline_window
            .entries
            .iter()
            .map(|entry| format!("{:?}", entry.body))
            .collect();
        assert_eq!(
            bodies.len(),
            3,
            "carried transcript plus the worker boundary"
        );
        assert!(bodies[0].contains("What did I say last?"));
        assert!(bodies[1].contains("You asked about the terminal."));
        // The boundary reads as the join between what was observed and what the worker will say.
        assert!(bodies[2].contains("Earlier turns"));

        // The property a client actually enforces, and the one that matters more than the order
        // of the bodies: one strictly increasing sequence across both halves. Each side was
        // numbered from its own session's counter, so both arrive starting at 1 — a window that
        // merely reads correctly while repeating a sequence is rejected outright, which is what
        // being stuck on "could not be opened" looks like from the phone.
        let sequences: Vec<u64> = snapshot
            .timeline_window
            .entries
            .iter()
            .map(|entry| entry.sequence)
            .collect();
        assert!(
            sequences.windows(2).all(|pair| pair[0] < pair[1]),
            "timeline sequences must strictly increase, got {sequences:?}"
        );
        assert_eq!(
            snapshot.timeline_window.oldest_sequence,
            sequences.first().copied()
        );
        assert_eq!(
            snapshot.timeline_window.newest_sequence,
            sequences.last().copied()
        );

        // The counter moved with them, so the first live turn after the takeover extends the
        // order instead of colliding with a sequence the inherited transcript already used.
        supervisor
            .upsert_bridge_entry(
                &promoted.session_id,
                entry("source-live", 1, "First live turn after the takeover."),
            )
            .unwrap();
        let after = supervisor.snapshot(&promoted.session_id).unwrap();
        let tail: Vec<u64> = after
            .timeline_window
            .entries
            .iter()
            .map(|entry| entry.sequence)
            .collect();
        assert!(
            tail.windows(2).all(|pair| pair[0] < pair[1]),
            "a live entry must extend the order, got {tail:?}"
        );

        // Consumed once: a later reconciliation must not duplicate the history.
        supervisor
            .replace_bridge_snapshot(
                &promoted.session_id,
                vec![entry(
                    "history-boundary",
                    2,
                    "Earlier turns are in Claude history.",
                )],
            )
            .unwrap();
        let again = supervisor.snapshot(&promoted.session_id).unwrap();
        assert_eq!(again.timeline_window.entries.len(), 1);
    }

    /// The current managed worker reads the same persisted conversation the attached adapter was
    /// observing. Its complete snapshot must replace, not follow, that carried adapter-specific
    /// copy: their source IDs are intentionally unrelated, so combining them duplicates turns.
    #[tokio::test]
    async fn a_promoted_full_snapshot_supersedes_the_carried_attached_copy() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _) = mpsc::channel(4);
        let attached = supervisor
            .register(registration("nonce-attached-copy"), sender)
            .await
            .unwrap();
        supervisor
            .replace_bridge_snapshot(
                &attached.session_id,
                vec![
                    prompt_entry("attached-a", 1, "Carried attached question."),
                    entry("attached-b", 1, "Carried attached answer."),
                ],
            )
            .unwrap();
        let promoted_id = "0123456789abcdef0123456789abcdef";
        supervisor.carry_history_into(
            promoted_id,
            supervisor.timeline_for_handover(&attached.session_id),
        );
        let mut registration = managed_registration("nonce-promoted-full", promoted_id);
        registration.capabilities.history = "full".into();
        let (sender, _) = mpsc::channel(4);
        let promoted = supervisor.register(registration, sender).await.unwrap();

        supervisor
            .replace_bridge_snapshot(
                &promoted.session_id,
                vec![
                    entry("managed-user", 1, "Stored managed question."),
                    entry("managed-assistant", 1, "Stored managed answer."),
                ],
            )
            .unwrap();

        let snapshot = supervisor.snapshot(&promoted.session_id).unwrap();
        let bodies: Vec<_> = snapshot
            .timeline_window
            .entries
            .iter()
            .map(|entry| format!("{:?}", entry.body))
            .collect();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0].contains("Stored managed question"));
        assert!(bodies[1].contains("Stored managed answer"));
        assert!(bodies.iter().all(|body| !body.contains("Carried attached")));
        assert_eq!(snapshot.timeline_window.oldest_sequence, Some(1));
        assert_eq!(snapshot.timeline_window.newest_sequence, Some(2));
    }

    #[tokio::test]
    async fn same_process_reconnect_is_monotonic_and_old_disconnect_is_fenced() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);
        let (sender, _) = mpsc::channel(4);
        let first = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        supervisor
            .replace_bridge_snapshot(
                &first.session_id,
                vec![entry("source-a", 5, "Synthetic first snapshot.")],
            )
            .unwrap();
        let before = supervisor.snapshot(&first.session_id).unwrap();

        let (sender, _) = mpsc::channel(4);
        let second = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        let reconnected = supervisor.snapshot(&second.session_id).unwrap();
        assert_eq!(second.process_generation, first.process_generation);
        assert_eq!(second.snapshot_epoch, first.snapshot_epoch);
        assert!(reconnected.revision > before.revision);

        supervisor
            .replace_bridge_snapshot(
                &second.session_id,
                vec![entry("source-a", 1, "Synthetic reconciled snapshot.")],
            )
            .unwrap();
        let reconciled = supervisor.snapshot(&second.session_id).unwrap();
        assert!(reconciled.timeline_window.entries[0].entry_revision > 5);

        supervisor.bridge_disconnected(&first.session_id, &first.disconnect_token, false);
        let after_old_disconnect = supervisor.snapshot(&second.session_id).unwrap();
        assert_eq!(after_old_disconnect.observation.coverage, "partial");
        assert_eq!(supervisor.active_count(), 1);
    }

    #[tokio::test]
    async fn privacy_canary_and_command_text_never_enter_metadata() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);
        let (sender, mut receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        let canary = format!(
            "CIAO_PRIVATE_CANARY_{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        supervisor
            .replace_bridge_snapshot(&registered.session_id, vec![entry("source-a", 1, &canary)])
            .unwrap();
        let command = AgentCommand {
            v: 1,
            command_id: "command-a".into(),
            session_id: registered.session_id,
            snapshot_epoch: registered.snapshot_epoch,
            expected_generation: registered.process_generation,
            expected_revision: None,
            kind: AgentCommandKind::Prompt {
                text: canary.clone(),
            },
        };
        // Commands are bridge-gated: no exact route exists in this isolated test, yet the
        // prompt forwards over the bridge. The persisted receipt stays metadata-only.
        let receipt = supervisor.submit_command(command).await;
        assert_eq!(receipt.state, "sending");
        let persisted = fs::read_to_string(path).unwrap();
        assert!(!persisted.contains(&canary));
        assert!(!persisted.contains("source-a"));
        assert!(receiver.try_recv().is_ok());
    }

    /// Answering a permission card is gated by *interaction* capabilities, not command ones.
    ///
    /// The distinction was already asserted on `AgentCapabilities` in `agent_protocol`, and it
    /// held there the whole time: `submit_command` reached past the wrapper to
    /// `capabilities.commands`, which answers `false` for an interaction response by
    /// construction. Every Allow and every Deny came back `unavailable`/`command_not_advertised`
    /// and the phone said the message could not be delivered. This test drives the command path
    /// rather than the type, because the type was never the thing that was wrong.
    #[tokio::test]
    async fn answering_a_permission_is_gated_by_interaction_capabilities_not_command_ones() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _receiver) = mpsc::channel(4);
        let mut facts = registration("nonce-permission");
        // Exactly the managed-Claude shape: no command is advertised, one interaction is.
        facts.capabilities.commands = CommandCapabilities::none();
        facts.capabilities.interactions = InteractionCapabilities {
            permission: crate::agent_protocol::InteractionCapability {
                enabled: true,
                max_questions: 1,
                max_options_per_question: 4,
                allows_free_text: false,
            },
            ..InteractionCapabilities::none()
        };
        let registered = supervisor.register(facts, sender).await.unwrap();
        let command = AgentCommand {
            v: 1,
            command_id: "command-permission".into(),
            session_id: registered.session_id.clone(),
            snapshot_epoch: registered.snapshot_epoch,
            expected_generation: registered.process_generation,
            expected_revision: None,
            kind: AgentCommandKind::InteractionResponse {
                interaction_id: "interaction-a".into(),
                interaction_revision: 1,
                answer: crate::agent_protocol::InteractionAnswer::Choices {
                    choice_ids: vec!["allow-once".into()],
                },
            },
        };
        let receipt = supervisor.submit_command(command).await;
        assert_ne!(
            receipt.reason_code.as_deref(),
            Some("command_not_advertised"),
            "an advertised permission interaction must not be refused as an unadvertised command"
        );
        assert_eq!(receipt.state, "sending");

        // And the gate still bites where it should: a prompt really is unadvertised here.
        let prompt = AgentCommand {
            v: 1,
            command_id: "command-prompt".into(),
            session_id: registered.session_id,
            snapshot_epoch: registered.snapshot_epoch,
            expected_generation: registered.process_generation,
            expected_revision: None,
            kind: AgentCommandKind::Prompt {
                text: "should be refused".into(),
            },
        };
        let refused = supervisor.submit_command(prompt).await;
        assert_eq!(
            refused.reason_code.as_deref(),
            Some("command_not_advertised")
        );
    }

    #[tokio::test]
    async fn deterministic_large_live_workload_evicts_within_host_memory_bounds() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, _) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        for index in 0..(MAX_HOST_TIMELINE_ENTRIES + 32) {
            supervisor
                .upsert_bridge_entry(
                    &registered.session_id,
                    entry(
                        &format!("source-{index}"),
                        1,
                        &format!("Synthetic bounded entry {index}."),
                    ),
                )
                .unwrap();
        }
        let inner = supervisor.inner.lock();
        let session = inner.sessions.get(&registered.session_id).unwrap();
        assert_eq!(session.history.len(), MAX_HOST_TIMELINE_ENTRIES);
        assert!(
            session
                .history
                .iter()
                .map(TimelineEntry::decoded_bytes)
                .sum::<usize>()
                <= MAX_HOST_TIMELINE_BYTES
        );
        assert!(session.history.first().unwrap().sequence > 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconnect_recovers_the_applied_command_once_when_the_reply_is_lost() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let (sender, mut provider) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        let session = &registered.session_id;

        for sequence in 0..12 {
            let (initial, unread) = supervisor.subscribe_from_snapshot(session).unwrap();
            let command = AgentCommand {
                v: 1,
                command_id: format!("lost-receipt-{sequence}"),
                session_id: session.clone(),
                snapshot_epoch: initial.snapshot_epoch,
                expected_generation: initial.process_generation,
                expected_revision: (sequence % 2 == 1).then_some(initial.revision),
                kind: AgentCommandKind::Prompt {
                    text: "Fixture prompt".into(),
                },
            };
            // Real concurrent admissions of the same ID must return the same receipt,
            // even when an intervening admission has advanced the session revision.
            let gate = Arc::new(std::sync::Barrier::new(2));
            let admit = || {
                let supervisor = supervisor.clone();
                let command = command.clone();
                let gate = gate.clone();
                tokio::task::spawn_blocking(move || {
                    gate.wait();
                    tokio::runtime::Handle::current().block_on(supervisor.submit_command(command))
                })
            };
            let (first, duplicate) = tokio::join!(admit(), admit());
            let first = first.unwrap();
            assert_eq!(first, duplicate.unwrap());
            assert_eq!(first.state, "sending");

            let delivered = provider
                .try_recv()
                .expect("provider received the admitted command");
            assert_eq!(delivered.command.command_id, command.command_id);
            assert_eq!(delivered.command.kind, command.kind);
            supervisor
                .record_bridge_receipt(
                    session,
                    &command.command_id,
                    "applied",
                    Some("fixture_input"),
                    None,
                )
                .unwrap();
            drop(unread); // the phone reads neither the command receipt nor the corresponding delta
            let (fresh, _subscription) = supervisor.subscribe_from_snapshot(session).unwrap();
            let receipt = fresh
                .latest_command_receipts
                .iter()
                .find(|r| r.command_id == command.command_id)
                .unwrap();
            assert_eq!(receipt.state, "applied");
            assert_eq!(
                receipt.application_evidence.as_deref(),
                Some("fixture_input")
            );
            assert_eq!(receipt.snapshot_epoch, initial.snapshot_epoch);
            assert_eq!(receipt.process_generation, initial.process_generation);
            assert_eq!(supervisor.submit_command(command).await, *receipt);
            assert!(matches!(
                provider.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test]
    async fn disconnect_marks_in_flight_ambiguous_and_duplicate_ids_never_forward_twice() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);
        let (sender, mut receiver) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        let command = AgentCommand {
            v: 1,
            command_id: "command-duplicate".into(),
            session_id: registered.session_id.clone(),
            snapshot_epoch: registered.snapshot_epoch,
            expected_generation: registered.process_generation,
            expected_revision: None,
            kind: AgentCommandKind::Prompt {
                text: "Synthetic bounded command.".into(),
            },
        };
        let first = supervisor.submit_command(command.clone()).await;
        let duplicate = supervisor.submit_command(command).await;
        assert_eq!(first, duplicate);
        assert_eq!(first.state, "sending");
        assert!(receiver.try_recv().is_ok(), "the first submission forwards");
        assert!(
            receiver.try_recv().is_err(),
            "a duplicate command id never forwards twice"
        );

        {
            let mut inner = supervisor.inner.lock();
            inner
                .sessions
                .get_mut(&registered.session_id)
                .unwrap()
                .in_flight_commands
                .insert("command-ambiguous".into());
        }
        supervisor.bridge_disconnected(&registered.session_id, &registered.disconnect_token, false);
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        let receipt = snapshot
            .latest_command_receipts
            .iter()
            .find(|receipt| receipt.command_id == "command-ambiguous")
            .unwrap();
        assert_eq!(receipt.state, "outcome_unknown");
        assert_eq!(receipt.reason_code.as_deref(), Some("bridge_disconnected"));
    }

    /// An observer re-registers on every event it delivers. Until 2026-08-01 that registration
    /// also carried a turn, which meant each new event reset the turn the previous one had
    /// established — and a registration reporting `running` from a partially-observed session is
    /// refused outright, so the connection closed and the event was lost with it. That is what
    /// dropped every Codex prompt while its answers still arrived.
    #[tokio::test]
    async fn an_observer_refresh_leaves_the_turn_its_events_established() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();

        let working = TurnState::Running {
            run_id: "codex.turn.abc".into(),
            activity: "responding".into(),
        };
        supervisor
            .note_bridge_turn(&registered.session_id, working.clone())
            .unwrap();
        assert_eq!(
            supervisor.snapshot(&registered.session_id).unwrap().turn,
            working
        );

        // The next hook re-registers, exactly as the live tail does between events.
        supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();
        assert_eq!(
            supervisor.snapshot(&registered.session_id).unwrap().turn,
            working,
            "a registration describes the process, not what it is doing"
        );
    }

    /// The invariant the above exists to respect: Spec 005 §1's turn provenance is structural,
    /// so no registration path may produce a working turn from a partially-observed session.
    #[tokio::test]
    async fn a_registration_reporting_work_it_cannot_observe_is_refused() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let mut registration = observer_registration("nonce-a");
        registration.turn = TurnState::Running {
            run_id: "codex.turn.abc".into(),
            activity: "responding".into(),
        };
        assert!(!registration.observation.is_authoritative());
        assert!(supervisor.register_observer(registration).await.is_err());
    }

    /// Spec 012 §6. The Codex history read races the live hook tail, so what already arrived
    /// has to survive and end up *after* the history it belongs to — the failure this replaces
    /// is a snapshot replace that silently drops the first prompt of the session.
    #[tokio::test]
    async fn read_history_lands_beneath_the_live_tail_without_losing_it() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-a"))
            .await
            .unwrap();
        // The live tail arrives first, because it does.
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("live-prompt", 1, "live"))
            .unwrap();
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                None,
                vec![
                    entry("history-a", 1, "first"),
                    entry("history-b", 1, "second"),
                ],
                true,
                None,
            )
            .unwrap();

        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        let texts: Vec<_> = snapshot
            .timeline_window
            .entries
            .iter()
            .map(|entry| match &entry.body {
                TimelineBody::Text { text } => text.clone(),
                other => panic!("unexpected body {other:?}"),
            })
            .collect();
        assert_eq!(texts, vec!["first", "second", "live"]);
        let sequences: Vec<_> = snapshot
            .timeline_window
            .entries
            .iter()
            .map(|entry| entry.sequence)
            .collect();
        assert!(
            sequences.windows(2).all(|pair| pair[0] < pair[1]),
            "a client needs one strictly increasing order: {sequences:?}"
        );

        // The live entry's source mapping moved with it, so its completion still updates the
        // same card rather than creating a second one below the history.
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("live-prompt", 2, "live done"))
            .unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.timeline_window.entries.len(), 3);

        // Reading twice must not duplicate what is already there.
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                None,
                vec![entry("history-a", 1, "first")],
                true,
                None,
            )
            .unwrap();
        assert_eq!(
            supervisor
                .snapshot(&registered.session_id)
                .unwrap()
                .timeline_window
                .entries
                .len(),
            3
        );
    }

    /// A client keeps the entries older than a fresh window across a resync in the same epoch,
    /// so an entry whose sequence moved underneath it is drawn twice — once where it was, once
    /// where it went — and the slot it left reads as a hole. Renumbering therefore has to mint
    /// a new epoch, and the metadata that re-registration compares against has to move with it
    /// or the next hook event would mistake the session for a new incarnation and drop it.
    #[tokio::test]
    async fn renumbering_entries_a_client_may_hold_mints_a_new_epoch() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-renumber"))
            .await
            .unwrap();

        // Nothing held yet: history lands beneath an empty timeline without moving anything.
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                None,
                vec![entry("history-early", 1, "early")],
                true,
                None,
            )
            .unwrap();
        let untouched = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(untouched.snapshot_epoch, registered.snapshot_epoch);

        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("live-prompt", 1, "live"))
            .unwrap();
        let before = supervisor.snapshot(&registered.session_id).unwrap();
        let held: HashMap<_, _> = before
            .timeline_window
            .entries
            .iter()
            .map(|entry| (entry.entry_id.clone(), entry.sequence))
            .collect();
        let (_, mut updates) = supervisor
            .subscribe_from_snapshot(&registered.session_id)
            .unwrap();

        // Older history arrives after the live tail: everything already numbered shifts up.
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                None,
                vec![entry("history-older", 1, "older")],
                true,
                None,
            )
            .unwrap();
        let after = supervisor.snapshot(&registered.session_id).unwrap();
        assert!(
            after.timeline_window.entries.iter().any(|entry| held
                .get(&entry.entry_id)
                .is_some_and(|sequence| *sequence != entry.sequence)),
            "precondition: the prepend renumbered an entry the client held"
        );
        assert_ne!(
            after.snapshot_epoch, before.snapshot_epoch,
            "renumbered entries must not be mistaken for the ones a client kept"
        );
        after.validate().unwrap();
        assert!(matches!(
            updates.try_recv(),
            Ok(AgentServerFrame::ResyncRequired { .. })
        ));

        // The next hook event is the same live process: it must find the same session, with
        // its history, under the epoch it now has.
        let again = supervisor
            .register_observer(observer_registration("nonce-renumber"))
            .await
            .unwrap();
        assert_eq!(again.session_id, registered.session_id);
        assert_eq!(again.snapshot_epoch, after.snapshot_epoch);
        assert_eq!(
            supervisor
                .snapshot(&registered.session_id)
                .unwrap()
                .timeline_window
                .entries
                .len(),
            3
        );
    }

    /// The subscription a phone opens must continue exactly where its snapshot ends: the
    /// first delta it hears is based on the snapshot's revision, never one it cannot place.
    #[tokio::test]
    async fn a_subscription_continues_exactly_where_its_snapshot_ends() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-subscribe"))
            .await
            .unwrap();
        let (snapshot, mut updates) = supervisor
            .subscribe_from_snapshot(&registered.session_id)
            .unwrap();
        supervisor
            .upsert_bridge_entry(&registered.session_id, entry("live", 1, "after"))
            .unwrap();
        let Ok(AgentServerFrame::SessionDelta { delta, .. }) = updates.try_recv() else {
            panic!("the change after the snapshot reaches the subscriber");
        };
        assert_eq!(delta.base_revision, snapshot.revision);
        assert!(
            supervisor
                .subscribe_from_snapshot("no-such-session")
                .is_none()
        );
    }

    fn claude_display(
        source: &str,
        revision: u64,
        text: &str,
        final_chunk: bool,
    ) -> NormalizedTextDelta {
        text_delta(source, revision, text, final_chunk)
    }

    fn authority_reply(source: &str, text: &str) -> NormalizedTimelineEntry {
        NormalizedTimelineEntry {
            state: "complete".into(),
            ..entry(source, 1, text)
        }
    }

    fn tool_entry(
        source: &str,
        revision: u64,
        state: &str,
        status: &str,
    ) -> NormalizedTimelineEntry {
        NormalizedTimelineEntry {
            source_id: source.into(),
            source_revision: revision,
            timestamp: 1,
            state: state.into(),
            kind: "tool".into(),
            body: TimelineBody::Tool {
                tool: crate::agent_protocol::ToolTimelineBody {
                    name: "Bash".into(),
                    status: status.into(),
                    input_preview: Some("{}".into()),
                    result_preview: None,
                },
            },
            truncation: Truncation {
                truncated: false,
                reason_code: None,
                original_bytes: None,
            },
        }
    }

    fn timeline(supervisor: &AgentSessionSupervisor, session_id: &str) -> Vec<TimelineEntry> {
        supervisor
            .snapshot(session_id)
            .unwrap()
            .timeline_window
            .entries
    }

    fn texts(entries: &[TimelineEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| match &entry.body {
                TimelineBody::Text { text } => text.clone(),
                TimelineBody::Tool { tool } => format!("tool:{}", tool.status),
                other => format!("{other:?}"),
            })
            .collect()
    }

    /// A backfill is what establishes how much of the conversation a session shows, and every
    /// hook event re-registers an observer. The registration's own claim must not overwrite the
    /// reader's: it did, and each event reset `full` to `live_tail` and forced a resync.
    #[tokio::test]
    async fn an_observer_keeps_the_history_coverage_its_backfill_established() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-coverage"))
            .await
            .unwrap();
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.capabilities.history, "live_tail");
        assert_eq!(snapshot.timeline_window.history_boundary, None);

        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                Some(registered.process_generation),
                vec![prompt_entry("history-prompt", 1, "earlier")],
                true,
                None,
            )
            .unwrap();
        let (backfilled, mut updates) = supervisor
            .subscribe_from_snapshot(&registered.session_id)
            .unwrap();
        assert_eq!(backfilled.capabilities.history, "full");
        assert_eq!(backfilled.timeline_window.history_boundary, None);

        supervisor
            .register_observer(observer_registration("nonce-coverage"))
            .await
            .unwrap();
        let after = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(after.capabilities.history, "full");
        assert_eq!(
            after.revision, backfilled.revision,
            "nothing changed, nothing resyncs"
        );
        assert!(updates.try_recv().is_err());

        // A read that could not reach the start says so, and that claim survives too.
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                Some(registered.process_generation),
                vec![prompt_entry("history-older", 1, "older")],
                false,
                None,
            )
            .unwrap();
        supervisor
            .register_observer(observer_registration("nonce-coverage"))
            .await
            .unwrap();
        let partial = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(partial.capabilities.history, "live_tail");
        assert_eq!(
            partial.timeline_window.history_boundary.as_deref(),
            Some("resume")
        );

        // A read that finished after its process was replaced is not this incarnation's.
        supervisor
            .backfill_bridge_history(
                &registered.session_id,
                Some(registered.process_generation + 1),
                vec![prompt_entry("stale-read", 1, "stale")],
                true,
                None,
            )
            .unwrap();
        assert!(
            !texts(&timeline(&supervisor, &registered.session_id)).contains(&"stale".to_owned())
        );
    }

    /// The common turn end: every hook arrived except one display chunk, so the reply carries
    /// `adapter_delta_gap`. The record repairs it in place — same row, same place, same epoch —
    /// and a second reconcile of the same turn changes nothing.
    #[tokio::test]
    async fn a_finished_turn_repairs_a_gapped_reply_in_place() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-turn"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "question"))
            .unwrap();
        for (revision, chunk, last) in [(1, "Let me ", false), (3, "look.", true)] {
            supervisor
                .append_bridge_text(
                    &session_id,
                    claude_display("claude.message.d1", revision, chunk, last),
                )
                .unwrap();
        }
        supervisor
            .upsert_bridge_entry(
                &session_id,
                tool_entry("claude.tool.t1", 1, "streaming", "running"),
            )
            .unwrap();
        supervisor
            .upsert_bridge_entry(
                &session_id,
                tool_entry("claude.tool.t1", 2, "complete", "completed"),
            )
            .unwrap();
        supervisor
            .append_bridge_text(
                &session_id,
                claude_display("claude.message.d2", 1, "Done.", true),
            )
            .unwrap();
        let before = supervisor.snapshot(&session_id).unwrap();
        let gapped = &before.timeline_window.entries[1];
        assert_eq!(
            gapped.truncation.reason_code.as_deref(),
            Some("adapter_delta_gap"),
            "precondition: the lost chunk left a gap"
        );

        let record = vec![
            prompt_entry("claude.prompt.p1", 1, "question"),
            authority_reply("claude.reply.m1", "Let me take a look."),
            tool_entry("claude.tool.t1", 2, "complete", "complete"),
            authority_reply("claude.reply.m2", "Done."),
        ];
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                Some(registered.process_generation),
                record.clone(),
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(after.snapshot_epoch, before.snapshot_epoch, "nothing moved");
        assert_eq!(
            texts(&after.timeline_window.entries),
            vec!["question", "Let me take a look.", "tool:completed", "Done."]
        );
        let repaired = &after.timeline_window.entries[1];
        assert_eq!(repaired.entry_id, gapped.entry_id, "the same row, repaired");
        assert_eq!(repaired.sequence, gapped.sequence);
        assert!(repaired.entry_revision > gapped.entry_revision);
        assert!(!repaired.truncation.truncated);
        // The live completion of a tool is kept; the record's copy only fills a lost one.
        assert_eq!(
            after.timeline_window.entries[2],
            before.timeline_window.entries[2]
        );

        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                record,
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        assert_eq!(
            supervisor.snapshot(&session_id).unwrap().revision,
            after.revision
        );
    }

    /// The rarer turn end: both hooks for a tool were lost, and its completion for another.
    /// The missing row has to go where it happened, which renumbers what follows — so the
    /// epoch moves — and the stranded tool stops claiming to run.
    #[tokio::test]
    async fn a_finished_turn_restores_lost_rows_where_they_happened() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-lost"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "question"))
            .unwrap();
        supervisor
            .upsert_bridge_entry(
                &session_id,
                tool_entry("claude.tool.t2", 1, "streaming", "running"),
            )
            .unwrap();
        supervisor
            .append_bridge_text(
                &session_id,
                claude_display("claude.message.d1", 1, "Done.", true),
            )
            .unwrap();
        let before = supervisor.snapshot(&session_id).unwrap();

        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    prompt_entry("claude.prompt.p1", 1, "question"),
                    tool_entry("claude.tool.t1", 2, "complete", "complete"),
                    tool_entry("claude.tool.t2", 2, "complete", "failed"),
                    authority_reply("claude.reply.m1", "Done."),
                ],
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(
            texts(&after.timeline_window.entries),
            vec!["question", "tool:complete", "tool:failed", "Done."]
        );
        assert_ne!(after.snapshot_epoch, before.snapshot_epoch);
        after.validate().unwrap();
        let sequences: Vec<_> = after
            .timeline_window
            .entries
            .iter()
            .map(|entry| entry.sequence)
            .collect();
        assert!(
            sequences.windows(2).all(|pair| pair[1] == pair[0] + 1),
            "{sequences:?}"
        );
    }

    /// A reply whose display never arrived at all is appended where the record puts it — the
    /// end — without renumbering anything a client holds.
    #[tokio::test]
    async fn a_reply_the_live_tail_never_showed_is_appended_without_a_new_epoch() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-append"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "question"))
            .unwrap();
        let before = supervisor.snapshot(&session_id).unwrap();
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    authority_reply("claude.reply.m0", "an older reply this read also holds"),
                    prompt_entry("claude.prompt.p1", 1, "question"),
                    authority_reply("claude.reply.m1", "answer"),
                ],
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(
            texts(&after.timeline_window.entries),
            vec!["question", "answer"]
        );
        assert_eq!(after.snapshot_epoch, before.snapshot_epoch);
        assert_eq!(
            after.timeline_window.entries[0].sequence,
            before.timeline_window.entries[0].sequence
        );
    }

    /// A daemon that restarts mid-reply reads a transcript that already holds the reply the
    /// live tail is still displaying. At turn end the display row is the same reply twice and
    /// goes; a display the record does not hold is someone's text and stays.
    #[tokio::test]
    async fn a_display_the_record_already_holds_is_not_drawn_twice() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-race"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .append_bridge_text(
                &session_id,
                claude_display("claude.message.d1", 1, "answer", true),
            )
            .unwrap();
        let record = vec![
            prompt_entry("claude.prompt.p1", 1, "question"),
            authority_reply("claude.reply.m1", "answer"),
        ];
        supervisor
            .backfill_bridge_history(
                &session_id,
                None,
                record.clone(),
                true,
                Some("claude.message."),
            )
            .unwrap();
        assert_eq!(
            texts(&timeline(&supervisor, &session_id)),
            vec!["question", "answer", "answer"],
            "registration leaves the live row alone: it may still be streaming"
        );
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                record.clone(),
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        assert_eq!(
            texts(&timeline(&supervisor, &session_id)),
            vec!["question", "answer"]
        );

        supervisor
            .append_bridge_text(
                &session_id,
                claude_display("claude.message.d2", 1, "interrupted half", true),
            )
            .unwrap();
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                record,
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        assert_eq!(
            texts(&timeline(&supervisor, &session_id)),
            vec!["question", "answer", "interrupted half"]
        );
    }

    /// Nothing both sides share means nothing to align by; and a record that orders shared
    /// rows differently from the live tail is not forced onto it.
    #[tokio::test]
    async fn an_unalignable_record_leaves_the_live_tail_as_delivered() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-unaligned"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "one"))
            .unwrap();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p2", 1, "two"))
            .unwrap();
        let before = supervisor.snapshot(&session_id).unwrap();
        for record in [
            vec![authority_reply("claude.reply.x", "unrelated")],
            vec![
                prompt_entry("claude.prompt.p2", 1, "two"),
                prompt_entry("claude.prompt.p1", 1, "one"),
            ],
        ] {
            supervisor
                .reconcile_bridge_turn(
                    &session_id,
                    None,
                    record,
                    Some("claude.message."),
                    TurnScope::default(),
                )
                .unwrap();
            assert_eq!(supervisor.snapshot(&session_id).unwrap(), before);
        }
    }

    fn text_bytes(text: &str, bytes: usize) -> String {
        text.repeat(bytes / text.len())
    }

    /// Review #2. Parallel tools whose PreToolUse hooks arrived reversed — or a lost PreToolUse,
    /// so the row was created at PostToolUse after its sibling — put two anchors out of the
    /// record's order. That refused the whole reconcile, and every later Stop re-read the same
    /// pair: turn repair was off for as long as it stayed in the read window. The longest chain
    /// of anchors that agrees is used instead, and the rows off it stay where they are.
    #[tokio::test]
    async fn anchors_out_of_order_do_not_switch_turn_repair_off() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-reversed"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "question"))
            .unwrap();
        // The second tool's hook landed first.
        for source in ["claude.tool.t2", "claude.tool.t1"] {
            supervisor
                .upsert_bridge_entry(&session_id, tool_entry(source, 2, "complete", "completed"))
                .unwrap();
        }
        for (revision, chunk, last) in [(1, "All ", false), (3, "done.", true)] {
            supervisor
                .append_bridge_text(
                    &session_id,
                    claude_display("claude.message.d1", revision, chunk, last),
                )
                .unwrap();
        }
        let before = supervisor.snapshot(&session_id).unwrap();
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    prompt_entry("claude.prompt.p1", 1, "question"),
                    tool_entry("claude.tool.t1", 2, "complete", "complete"),
                    tool_entry("claude.tool.t2", 2, "complete", "complete"),
                    authority_reply("claude.reply.m1", "All three are done."),
                ],
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(
            texts(&after.timeline_window.entries),
            vec![
                "question",
                "tool:completed",
                "tool:completed",
                "All three are done."
            ],
            "the gapped reply is repaired, and neither tool is drawn a second time"
        );
        assert_eq!(after.snapshot_epoch, before.snapshot_epoch);
    }

    /// Review #3. The final reply's display was lost, and the next prompt landed before the
    /// reconcile the Stop spawned. The restored reply belongs to the turn that ended, so it goes
    /// before the prompt that followed it, not after.
    #[tokio::test]
    async fn a_restored_reply_goes_before_what_arrived_after_its_turn_ended() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-late-prompt"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "first"))
            .unwrap();
        let before = supervisor.snapshot(&session_id).unwrap();
        // The Stop: taken before the next prompt arrives.
        let mark = supervisor.turn_mark(&session_id);
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p2", 1, "second"))
            .unwrap();
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    prompt_entry("claude.prompt.p1", 1, "first"),
                    authority_reply("claude.reply.m1", "first answer"),
                ],
                Some("claude.message."),
                TurnScope {
                    from_turn_start: true,
                    mark,
                },
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(
            texts(&after.timeline_window.entries),
            vec!["first", "first answer", "second"]
        );
        // Moving the next prompt down renumbers it, which the phone must hear about.
        assert_ne!(after.snapshot_epoch, before.snapshot_epoch);
        after.validate().unwrap();
    }

    /// Review #4. Live appends and upserts evict the oldest entries at the host bound without a
    /// word about coverage, so a session kept claiming `full` after its start was gone. With
    /// whole bodies retained, a handful of long replies is enough.
    #[tokio::test]
    async fn evicting_the_start_withdraws_full_coverage() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-evict"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .backfill_bridge_history(
                &session_id,
                None,
                vec![prompt_entry("history-first", 1, "the first message")],
                true,
                None,
            )
            .unwrap();
        assert_eq!(
            supervisor
                .snapshot(&session_id)
                .unwrap()
                .capabilities
                .history,
            "full"
        );
        let mut updates = supervisor.subscribe_from_snapshot(&session_id).unwrap().1;
        for index in 0..5 {
            supervisor
                .upsert_bridge_entry(
                    &session_id,
                    NormalizedTimelineEntry {
                        state: "complete".into(),
                        ..entry(
                            &format!("claude.reply.long-{index}"),
                            1,
                            &text_bytes("x", 1024 * 1024 - 64),
                        )
                    },
                )
                .unwrap();
        }
        let after = supervisor.snapshot(&session_id).unwrap();
        assert!(
            !texts(&after.timeline_window.entries).contains(&"the first message".to_owned()),
            "precondition: the start was evicted"
        );
        assert_eq!(after.capabilities.history, "live_tail");
        assert_eq!(
            after.timeline_window.history_boundary.as_deref(),
            Some("resume")
        );
        let mut resynced = false;
        while let Ok(frame) = updates.try_recv() {
            resynced |= matches!(frame, AgentServerFrame::ResyncRequired { .. });
        }
        assert!(resynced, "the phone is told the boundary moved");
    }

    /// Review #6. Eviction skips a stuck `streaming` oldest row, which leaves a hole in the
    /// numbering; a later reconcile that changes nothing read that hole as a renumbering and
    /// minted an epoch at every Stop — a full phone reload every turn.
    #[tokio::test]
    async fn a_reconcile_that_changes_nothing_keeps_the_epoch_across_a_numbering_hole() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-hole"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .append_bridge_text(
                &session_id,
                claude_display("claude.message.stuck", 1, "never finished", false),
            )
            .unwrap();
        let large = text_bytes("p", 1024 * 1024 - 64);
        for index in 0..5 {
            supervisor
                .upsert_bridge_entry(
                    &session_id,
                    NormalizedTimelineEntry {
                        state: "complete".into(),
                        ..prompt_entry(&format!("claude.prompt.p{index}"), 1, &large)
                    },
                )
                .unwrap();
        }
        let before = supervisor.snapshot(&session_id).unwrap();
        // The host's own history: the window a snapshot carries holds only what fits a frame.
        let sequences: Vec<_> = supervisor.inner.lock().sessions[&session_id]
            .history
            .iter()
            .map(|entry| entry.sequence)
            .collect();
        assert!(
            sequences.windows(2).any(|pair| pair[1] > pair[0] + 1),
            "precondition: eviction left a hole behind the stuck row: {sequences:?}"
        );
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                (1..5)
                    .map(|index| NormalizedTimelineEntry {
                        state: "complete".into(),
                        ..prompt_entry(&format!("claude.prompt.p{index}"), 1, "p")
                    })
                    .collect(),
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let after = supervisor.snapshot(&session_id).unwrap();
        assert_eq!(after.snapshot_epoch, before.snapshot_epoch);
        assert_eq!(
            after.revision, before.revision,
            "nothing changed, nothing resyncs"
        );
    }

    /// Review #8, first half. A display chunk that arrives after the Stop reconcile re-keyed its
    /// row belongs to that row. It used to find no mapping and start a second, fragmentary copy
    /// of the reply that nothing would ever remove.
    #[tokio::test]
    async fn a_late_display_chunk_after_repair_draws_nothing_new() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-late-chunk"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        supervisor
            .upsert_bridge_entry(&session_id, prompt_entry("claude.prompt.p1", 1, "question"))
            .unwrap();
        for (revision, chunk, last) in [(1, "Let me ", false), (3, "look.", true)] {
            supervisor
                .append_bridge_text(
                    &session_id,
                    claude_display("claude.message.d1", revision, chunk, last),
                )
                .unwrap();
        }
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    prompt_entry("claude.prompt.p1", 1, "question"),
                    authority_reply("claude.reply.m1", "Let me take a look."),
                ],
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        let repaired = supervisor.snapshot(&session_id).unwrap();
        for revision in [2, 4] {
            supervisor
                .append_bridge_text(
                    &session_id,
                    claude_display("claude.message.d1", revision, "late", false),
                )
                .unwrap();
        }
        assert_eq!(
            texts(&timeline(&supervisor, &session_id)),
            vec!["question", "Let me take a look."]
        );
        assert_eq!(supervisor.snapshot(&session_id).unwrap(), repaired);
    }

    /// Review #8, second half. An unpaired display row is dropped only when the record holds the
    /// same reply in its own stretch of the conversation. An earlier reply with the same words
    /// ("Done.") is a different message, and dropping the new one lost it.
    #[tokio::test]
    async fn an_unpaired_reply_is_not_dropped_for_matching_an_earlier_one() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let registered = supervisor
            .register_observer(observer_registration("nonce-same-words"))
            .await
            .unwrap();
        let session_id = registered.session_id.clone();
        for (prompt, display) in [
            ("claude.prompt.p1", "claude.message.d1"),
            ("claude.prompt.p2", "claude.message.d2"),
        ] {
            supervisor
                .upsert_bridge_entry(&session_id, prompt_entry(prompt, 1, prompt))
                .unwrap();
            supervisor
                .append_bridge_text(&session_id, claude_display(display, 1, "Done.", true))
                .unwrap();
        }
        supervisor
            .reconcile_bridge_turn(
                &session_id,
                None,
                vec![
                    prompt_entry("claude.prompt.p1", 1, "claude.prompt.p1"),
                    authority_reply("claude.reply.m1", "Done."),
                    prompt_entry("claude.prompt.p2", 1, "claude.prompt.p2"),
                    tool_entry("claude.tool.t2", 2, "complete", "complete"),
                ],
                Some("claude.message."),
                TurnScope::default(),
            )
            .unwrap();
        assert_eq!(
            texts(&timeline(&supervisor, &session_id)),
            vec![
                "claude.prompt.p1",
                "Done.",
                "claude.prompt.p2",
                "tool:complete",
                "Done."
            ]
        );
    }

    #[tokio::test]
    async fn bridge_disconnect_removes_mutation_before_next_snapshot() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("agent-metadata.json");
        let supervisor = supervisor(&path);
        let (sender, _) = mpsc::channel(4);
        let registered = supervisor
            .register(registration("nonce-a"), sender)
            .await
            .unwrap();
        supervisor.bridge_disconnected(&registered.session_id, &registered.disconnect_token, false);
        let snapshot = supervisor.snapshot(&registered.session_id).unwrap();
        assert_eq!(snapshot.capabilities.commands, CommandCapabilities::none());
        assert_eq!(snapshot.terminal_fallback.continuity, "unavailable");
        assert_eq!(snapshot.observation.coverage, "stale");
    }

    #[test]
    fn metadata_rejects_symlinks_and_malformed_or_overbound_files() {
        let temp = tempdir().unwrap();
        let target = temp.path().join("target");
        atomic_write_private(&target, b"{}").unwrap();
        let link = temp.path().join("agent-metadata.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(AgentMetadataStore::load(&link).is_err());

        fs::remove_file(&link).unwrap();
        atomic_write_private(&link, b"not-json").unwrap();
        assert!(AgentMetadataStore::load(&link).is_err());

        fs::remove_file(&link).unwrap();
        let oversized = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&link)
            .unwrap();
        oversized
            .set_len(MAX_AGENT_METADATA_FILE_BYTES + 1)
            .unwrap();
        drop(oversized);
        assert!(AgentMetadataStore::load(&link).is_err());
    }

    #[test]
    fn carried_history_is_bounded_and_discardable_on_failed_promotion() {
        let temp = tempdir().unwrap();
        let supervisor = supervisor(&temp.path().join("agent-metadata.json"));
        let sample_entry = TimelineEntry {
            entry_id: "entry-1".into(),
            sequence: 1,
            entry_revision: 1,
            timestamp: 1,
            state: "complete".into(),
            kind: "user_message".into(),
            body: TimelineBody::Text {
                text: "hello".into(),
            },
            truncation: Truncation {
                truncated: false,
                reason_code: None,
                original_bytes: None,
            },
        };

        for idx in 0..(MAX_CARRIED_HISTORY_ENTRIES + 4) {
            supervisor.carry_history_into(&format!("session-{idx}"), vec![sample_entry.clone()]);
        }
        {
            let inner = supervisor.inner.lock();
            assert_eq!(inner.carried_history.len(), MAX_CARRIED_HISTORY_ENTRIES);
            assert_eq!(
                inner.carried_history_order.len(),
                MAX_CARRIED_HISTORY_ENTRIES
            );
            assert!(!inner.carried_history.contains_key("session-0"));
            assert!(!inner.carried_history.contains_key("session-3"));
            assert!(inner.carried_history.contains_key("session-4"));
            assert!(
                inner
                    .carried_history
                    .contains_key(&format!("session-{}", MAX_CARRIED_HISTORY_ENTRIES + 3))
            );
        }

        supervisor.discard_carried_history("session-4");
        {
            let inner = supervisor.inner.lock();
            assert!(!inner.carried_history.contains_key("session-4"));
            assert!(
                !inner
                    .carried_history_order
                    .iter()
                    .any(|id| id == "session-4")
            );
            assert_eq!(inner.carried_history.len(), MAX_CARRIED_HISTORY_ENTRIES - 1);
        }
    }
}
