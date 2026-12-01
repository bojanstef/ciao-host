//! Same-user attached-agent bridge transport and adapter dispatch.
//!
//! The daemon owns only the Unix listener. This module authenticates each accepted peer, selects
//! one registered adapter codec, and drives the adapter-neutral session supervisor. Vendor frame
//! types never enter the daemon or the canonical host/iPhone protocol.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{
    net::UnixStream,
    sync::{mpsc, watch},
    time::timeout,
};

use crate::{
    agent_adapter::{
        ADAPTER_COMMAND_CHANNEL_CAPACITY, AdapterConnectionKind, AttachedAgentAdapter,
        NormalizedAdapterEvent, RestartRecovery, WhereaboutsDelivery,
    },
    agent_attention::{attention_kind_for_turn, push_attention},
    agent_protocol::{
        AgentCommandKind, AgentProtocolError, MAX_BRIDGE_FRAME_BYTES, TimelineBody, Truncation,
        TurnState, decode_bridge_body, read_agent_frame_within, valid_token, write_agent_frame,
    },
    agent_route::{AgentSighting, process_start_fingerprint},
    agent_session::{
        AgentSessionSupervisor, AttentionKind, NormalizedTimelineEntry, RegisteredAgentSession,
        unix_now,
    },
    agy_adapter::AgyAttachedAdapter,
    claude_adapter::ClaudeAttachedAdapter,
    claude_managed_adapter::ClaudeManagedAdapter,
    codex_adapter::CodexAttachedAdapter,
    host_protocol::HOST_OPERATION_TIMEOUT,
    managed_session::ManagedSessionDirectory,
    managed_worker::SharedWorkerTable,
    notify::Notifier,
    opencode_adapter::OpencodeAttachedAdapter,
    pi_adapter::PiAttachedAdapter,
    process::descends_from as process_descends_from,
};

const MAX_ADAPTER_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ADAPTER_SNAPSHOT_ENTRIES: usize = 4096;

static PI_ADAPTER: PiAttachedAdapter = PiAttachedAdapter;
static CLAUDE_ADAPTER: ClaudeAttachedAdapter = ClaudeAttachedAdapter;
static CLAUDE_MANAGED_ADAPTER: ClaudeManagedAdapter = ClaudeManagedAdapter;
static CODEX_ADAPTER: CodexAttachedAdapter = CodexAttachedAdapter;
static AGY_ADAPTER: AgyAttachedAdapter = AgyAttachedAdapter;
static OPENCODE_ADAPTER: OpencodeAttachedAdapter = OpencodeAttachedAdapter;
pub(crate) static PRODUCTION_ADAPTERS: [&'static dyn AttachedAgentAdapter; 6] = [
    &PI_ADAPTER,
    &CLAUDE_ADAPTER,
    &CLAUDE_MANAGED_ADAPTER,
    &CODEX_ADAPTER,
    &AGY_ADAPTER,
    &OPENCODE_ADAPTER,
];

#[derive(Clone, Copy)]
pub(crate) struct AgentAdapterRegistry<'a> {
    adapters: &'a [&'a dyn AttachedAgentAdapter],
}

impl AgentAdapterRegistry<'static> {
    pub(crate) const fn production() -> Self {
        Self {
            adapters: &PRODUCTION_ADAPTERS,
        }
    }
}

impl<'a> AgentAdapterRegistry<'a> {
    pub(crate) fn select(
        self,
        body: &[u8],
        peer_process_id: Option<u32>,
    ) -> Result<SelectedAdapter<'a>, AgentProtocolError> {
        let value: Value = decode_bridge_body(body)?;
        let object = value.as_object().ok_or(AgentProtocolError::MalformedJson)?;
        if object.get("type").and_then(Value::as_str) != Some("register") {
            return Err(AgentProtocolError::UnexpectedMessage);
        }

        let adapter = match object.get("adapter") {
            Some(Value::String(id)) => {
                valid_token(id)?;
                self.adapters
                    .iter()
                    .copied()
                    .find(|adapter| adapter.id() == id)
                    .ok_or(AgentProtocolError::InvalidValue)?
            }
            Some(_) => return Err(AgentProtocolError::InvalidValue),
            None => {
                let mut legacy = self
                    .adapters
                    .iter()
                    .copied()
                    .filter(|adapter| adapter.accepts_legacy_registration());
                let selected = legacy.next().ok_or(AgentProtocolError::InvalidValue)?;
                if legacy.next().is_some() {
                    return Err(AgentProtocolError::InvalidValue);
                }
                selected
            }
        };
        let registration = adapter.decode_registration(body, peer_process_id)?;
        Ok(SelectedAdapter {
            codec: adapter,
            registration,
        })
    }
}

pub(crate) struct SelectedAdapter<'a> {
    pub(crate) codec: &'a dyn AttachedAgentAdapter,
    pub(crate) registration: crate::agent_session::NormalizedRegistration,
}

/// Everything applying one normalized adapter event needs, whichever connection topology
/// delivered it.
///
/// There used to be two hand-maintained event matches — one per topology — each treating the
/// other's vocabulary as a fatal protocol error. That split is how notifications became a
/// transient-only capability: the arm existed in one match and nobody noticed the other lacked
/// it. One dispatcher means an event kind gains handling for every dialect at once; which
/// dialects can actually *produce* an event stays governed by their decoders, and the
/// conformance ledger holds that vocabulary in both directions.
struct AdapterEventContext<'a> {
    sessions: &'a AgentSessionSupervisor,
    adoptions: &'a std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    notifier: &'a Notifier,
    managed: &'a ManagedSessionDirectory,
    codec: &'a dyn AttachedAgentAdapter,
    registered: &'a RegisteredAgentSession,
    /// Vendor-side process identity, present only for transient hook connections. The Codex
    /// history read is the one consumer.
    agent: Option<&'a AgentProcessIdentity>,
    /// The Ciao session ID the managed directory keys on — the registration's upstream
    /// identity.
    managed_session_id: &'a str,
    snapshot_entries: Vec<NormalizedTimelineEntry>,
    snapshot_bytes: usize,
    snapshot_open: bool,
    unknown_sequence: u64,
    /// Text for the hook to hand its agent with the event it just delivered (Spec 025).
    additional_context: Option<String>,
    /// A frame owed straight back to a persistent peer — the answer to its `WhereaboutsQuery`.
    reply: Option<Value>,
}

enum EventOutcome {
    Continue,
    End { process_exited: bool },
}

async fn apply_turn(
    ctx: &AdapterEventContext<'_>,
    turn: TurnState,
    background: Option<crate::child_activity::ChildReport>,
) -> Result<()> {
    let session_id = &ctx.registered.session_id;
    // Categorical and adapter-neutral: the session, and the turn edge it
    // reported. No prompt, output, or vendor identifier. This is the only
    // place that answers "is this integration reporting turns at all",
    // which is otherwise indistinguishable from a quiet agent.
    tracing::info!(
        session = %session_id,
        turn = ?turn,
        "agent turn changed"
    );
    // Spec 012 §6. Codex's `sessionStart` does not fire until a session's first prompt,
    // so hooks alone show a resumed conversation as empty. The read is triggered here
    // rather than at registration because a turn is what names the part of the thread
    // the live tail already owns — without it, history and the live tail both deliver
    // the message the person just typed.
    if ctx.codec.id() == "codex"
        && let Some(agent) = ctx.agent
        && let Some(run_id) = named_run(&turn)
    {
        crate::codex_history::spawn_history_read(
            ctx.sessions.clone(),
            ctx.adoptions.clone(),
            session_id.clone(),
            agent.thread_id.clone(),
            run_id.clone(),
            crate::codex_history::HistorySource {
                process_id: agent.process_id,
                codex_home: agent.codex_home.clone(),
            },
            ctx.registered.process_generation,
        );
    }
    if let Some(agent) = ctx.agent {
        ctx.codec.on_turn_event(
            ctx.sessions,
            session_id,
            &agent.thread_id,
            ctx.registered.process_generation,
            &turn,
        );
    }
    // The turn edge is the alert, for every adapter alike. Only on an actual edge: an
    // adapter re-reporting the state it is already in has not done anything.
    let edge = match background {
        Some(report) => ctx
            .sessions
            .note_family_state(ctx.registered, [report], Some(turn))?,
        None => ctx.sessions.note_bridge_turn(session_id, turn)?,
    };
    if let Some(effective) = edge
        && let Some(kind) = attention_kind_for_turn(&effective)
    {
        push_attention(ctx.sessions, ctx.notifier, session_id, kind).await;
    }
    Ok(())
}

async fn apply_adapter_event(
    event: NormalizedAdapterEvent,
    ctx: &mut AdapterEventContext<'_>,
) -> Result<EventOutcome> {
    let session_id = &ctx.registered.session_id;
    match event {
        NormalizedAdapterEvent::Registration => bail!("agent bridge registered twice"),
        NormalizedAdapterEvent::SnapshotStart => {
            ctx.snapshot_entries.clear();
            ctx.snapshot_bytes = 0;
            ctx.snapshot_open = true;
        }
        NormalizedAdapterEvent::SnapshotEntry(entry) if ctx.snapshot_open => {
            ctx.snapshot_bytes = ctx
                .snapshot_bytes
                .saturating_add(entry.body.decoded_bytes());
            if ctx.snapshot_bytes > MAX_ADAPTER_SNAPSHOT_BYTES
                || ctx.snapshot_entries.len() >= MAX_ADAPTER_SNAPSHOT_ENTRIES
            {
                bail!("agent bridge snapshot exceeded its bound");
            }
            ctx.snapshot_entries.push(entry);
        }
        NormalizedAdapterEvent::SnapshotEnd { history_complete } if ctx.snapshot_open => {
            ctx.snapshot_open = false;
            ctx.sessions.replace_bridge_snapshot_covering(
                session_id,
                std::mem::take(&mut ctx.snapshot_entries),
                history_complete,
            )?;
            // A resumed worker refuses a transcript past its SDK reader's bound and opens on
            // the boundary alone. The host reads the newest part itself, under the worker's
            // own source IDs, so the live stream continues the same rows.
            if ctx.codec.id() == "claude-managed"
                && ctx.sessions.awaits_history(session_id)
                && let Some(vendor_session_id) = ctx.managed.vendor_session(ctx.managed_session_id)
            {
                crate::claude_history::spawn_backfill(
                    ctx.sessions.clone(),
                    session_id.clone(),
                    vendor_session_id,
                    ctx.registered.process_generation,
                    crate::claude_history::SourceScheme::Managed,
                );
            }
        }
        NormalizedAdapterEvent::UpsertEntry(entry) if !ctx.snapshot_open => {
            // A hook delivering a person's prompt is the one moment its agent can be told where
            // that person is (Spec 025): the hook is still running, and can hand it over before
            // the agent reads the prompt. The other deliveries meet the prompt elsewhere — a
            // query before the run, the command that starts it — and a second note here would
            // be one too many.
            let prompted = ctx.codec.whereabouts_delivery()
                == WhereaboutsDelivery::HookAcknowledgement
                && entry.kind == "user_message";
            ctx.sessions.upsert_bridge_entry(session_id, entry)?;
            if prompted {
                ctx.additional_context = ctx.sessions.whereabouts_context(session_id).await;
            }
        }
        NormalizedAdapterEvent::AppendText(delta) if !ctx.snapshot_open => {
            ctx.sessions.append_bridge_text(session_id, delta)?;
        }
        NormalizedAdapterEvent::Heartbeat if !ctx.snapshot_open => {}
        NormalizedAdapterEvent::ContextReset if !ctx.snapshot_open => {
            ctx.sessions.reset_whereabouts(session_id);
        }
        // Session-level and answered at once: the peer's run is waiting on it.
        NormalizedAdapterEvent::WhereaboutsQuery { query_id } => {
            if ctx.codec.whereabouts_delivery() != WhereaboutsDelivery::BridgeQuery {
                bail!("agent bridge asked for whereabouts it does not query for");
            }
            let note = ctx.sessions.whereabouts_context(session_id).await;
            ctx.reply = Some(ctx.codec.whereabouts_frame(&query_id, note)?);
        }
        // Capability, turn, and receipt events are session-level and may interleave
        // with a paged snapshot burst; they are not ordered timeline content.
        NormalizedAdapterEvent::Turn(turn) => apply_turn(ctx, turn, None).await?,
        NormalizedAdapterEvent::ParentStop { run_id, background } => {
            apply_turn(ctx, TurnState::Completed { run_id }, Some(background)).await?;
        }
        NormalizedAdapterEvent::ChildActivity(report) => {
            if let Some(effective) = ctx.sessions.note_child_activity(ctx.registered, report)?
                && let Some(kind) = attention_kind_for_turn(&effective)
            {
                push_attention(ctx.sessions, ctx.notifier, session_id, kind).await;
            }
        }
        NormalizedAdapterEvent::CommandCapabilities(commands) => {
            ctx.sessions.update_bridge_commands(session_id, commands);
        }
        NormalizedAdapterEvent::PermissionMode(mode) => {
            ctx.sessions.update_bridge_permission_mode(session_id, mode);
        }
        NormalizedAdapterEvent::Model(model) => {
            ctx.sessions.update_bridge_model(session_id, model);
        }
        NormalizedAdapterEvent::Effort(effort) => {
            ctx.sessions.update_bridge_effort(session_id, effort);
        }
        NormalizedAdapterEvent::ModelCatalogue(models) => {
            ctx.sessions
                .update_bridge_model_catalogue(session_id, models);
        }
        NormalizedAdapterEvent::CommandReceipt {
            command_id,
            state,
            evidence,
            reason_code,
        } => {
            let _ = ctx.sessions.record_bridge_receipt(
                session_id,
                &command_id,
                &state,
                evidence.as_deref(),
                reason_code.as_deref(),
            );
        }
        // Interactions are session-level like receipts: a worker may raise
        // or resolve one while a snapshot burst is in flight.
        NormalizedAdapterEvent::VendorSession(vendor_session_id) => {
            ctx.managed
                .record_vendor_session(ctx.managed_session_id, &vendor_session_id);
        }
        NormalizedAdapterEvent::UpsertInteraction(interaction) => {
            ctx.sessions
                .upsert_bridge_interaction(session_id, *interaction)?;
        }
        NormalizedAdapterEvent::ResolveInteraction {
            interaction_id,
            resolution,
        } => {
            ctx.sessions
                .resolve_bridge_interaction(session_id, &interaction_id, &resolution)?;
        }
        NormalizedAdapterEvent::SessionEnded => {
            return Ok(EventOutcome::End {
                process_exited: false,
            });
        }
        NormalizedAdapterEvent::Shutdown { process_exited } => {
            return Ok(EventOutcome::End { process_exited });
        }
        // ADR 005. The machine, the project, the conversation, and the reason all go out sealed
        // under the pairing key, so the relay and Apple forward a body only the paired phone can
        // read. A device with no key still gets the relay's generic alert, which names nothing.
        //
        // The turn moves too. This hook is the only signal an attached agent gives that it is
        // blocked on the person, and without it the alert and the session row disagreed about
        // the same moment: the phone buzzed while the row still read `Unknown`.
        NormalizedAdapterEvent::Notification(kind) => {
            // The kind decides what the turn may claim, and whether this is worth an alert at
            // all. Latching every kind made Claude's idle reminder the top-priority "needs
            // input" on the Lock Screen — see classify_attention_kind for the measured split.
            let classification = AgentSessionSupervisor::classify_attention_kind(&kind);
            match classification {
                // `push_attention` logs the alert itself; this says only what the kind let the
                // turn claim, which is the part that is otherwise unobservable.
                AttentionKind::Latches => tracing::debug!(
                    session = %session_id,
                    kind = %kind,
                    "agent notification latched a turn claim"
                ),
                AttentionKind::ReportsIdle | AttentionKind::Informational => tracing::debug!(
                    session = %session_id,
                    kind = %kind,
                    "agent notification forwarded without a turn claim"
                ),
                AttentionKind::Unrecognized => {
                    // Spec 017: tolerated vendor vocabulary is tallied, never just skipped. The
                    // kind is a validated token the vendor named, not content.
                    crate::drift::note(ctx.codec.id(), "notification", "unknown_kind", &kind, None);
                    tracing::debug!(
                        session = %session_id,
                        kind = %kind,
                        "agent notification kind is outside the pinned vocabulary"
                    );
                }
            }
            if let Err(error) = ctx.sessions.note_bridge_attention(session_id, &kind) {
                tracing::debug!(error = %error, "recording an attention turn failed");
            }
            // `ReportsIdle` says "this conversation went quiet", which is what the turn edge now
            // says — earlier, and for every adapter rather than only the two with a hook for it.
            // Two alerts for one silence is one alert too many, and the vendor's arrives second.
            // Its bookkeeping above still runs: the row still goes idle, it just stops buzzing.
            //
            // `Latches` keeps its own alert and must: `note_bridge_attention` writes
            // `AwaitingInteraction` straight onto the snapshot rather than through
            // `note_bridge_turn`, so no turn edge is ever observed for a permission prompt.
            if !matches!(classification, AttentionKind::ReportsIdle) {
                push_attention(ctx.sessions, ctx.notifier, session_id, &kind).await;
            }
        }
        NormalizedAdapterEvent::Unknown if !ctx.snapshot_open => {
            // Spec 017 §4.2: the visible unsupported card is also tallied, so drift is a list
            // a release can be cut against, not only a moment in one session's timeline.
            crate::drift::note(ctx.codec.id(), "bridge_frame", "unknown_frame", "", None);
            ctx.unknown_sequence = ctx.unknown_sequence.saturating_add(1).max(1);
            ctx.sessions
                .upsert_bridge_entry(session_id, unsupported_entry(ctx.unknown_sequence))?;
        }
        _ => bail!("agent bridge frame order was invalid"),
    }
    Ok(EventOutcome::Continue)
}

/// Both hook registration and rediscovery consult the registered adapter's own process policy.
async fn process_looks_like_tui(pid: u32, adapter: &str) -> bool {
    let Some(codec) = PRODUCTION_ADAPTERS
        .iter()
        .copied()
        .find(|candidate| candidate.id() == adapter)
    else {
        return false;
    };
    codec.is_interactive_process(pid).await
}

pub(crate) async fn handle_agent_bridge(
    mut stream: UnixStream,
    sessions: AgentSessionSupervisor,
    workers: SharedWorkerTable,
    managed: ManagedSessionDirectory,
    adoptions: std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    notifier: Notifier,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let credentials = stream.peer_cred().context("inspect agent bridge peer")?;
    if credentials.uid() != nix::unistd::Uid::effective().as_raw() {
        bail!("agent bridge peer has the wrong account");
    }
    let peer_pid = credentials.pid().and_then(|pid| u32::try_from(pid).ok());
    let first = timeout(
        HOST_OPERATION_TIMEOUT,
        read_agent_frame_within(&mut stream, MAX_BRIDGE_FRAME_BYTES),
    )
    .await
    .map_err(|_| anyhow!("agent bridge registration timed out"))??;
    let mut selected = AgentAdapterRegistry::production()
        .select(&first, peer_pid)
        .map_err(|_| anyhow!("agent bridge registration was invalid"))?;
    let peer_pid = peer_pid.ok_or_else(|| anyhow!("agent bridge peer process is unavailable"))?;
    // Authentication always concerns the actual event producer. A separately proven terminal
    // may own the route, but the hook is not its descendant in shared-server mode.
    let producer_process_id = selected.registration.process_id;
    let peer_identity = if selected.codec.id() == "codex" {
        crate::process::terminal_identity(peer_pid).await
    } else {
        None
    };
    let producer_identity = if selected.codec.id() == "codex" {
        Some(
            crate::process::terminal_identity(producer_process_id)
                .await
                .ok_or_else(|| anyhow!("Codex producer incarnation is unavailable"))?,
        )
    } else {
        None
    };
    if !process_descends_from(peer_pid, selected.registration.process_id).await {
        bail!("agent bridge peer is not descended from its claimed process");
    }
    let interactive = !selected.codec.requires_tui_process()
        || process_looks_like_tui(producer_process_id, selected.codec.id()).await;
    if !interactive {
        // The refusal is still the foreign-hook watch's signal (Spec 013 §5): this event is
        // same-uid and descent-proven, and a non-TUI Codex process — an app-server, ours or
        // anyone's — writing an adopted thread is exactly the writer the descriptor check
        // cannot see. Ciao's own adopted child matches its recorded pid and does not yield.
        if selected.codec.id() == "codex" {
            adoptions.note_hook_event(
                &selected.registration.upstream_identity,
                selected.registration.process_id,
            );
        }
        if selected.codec.id() != "codex" {
            bail!("agent bridge process is not an attached interactive TUI");
        }
        if !crate::codex_adapter::process_is_local_app_server(producer_process_id).await
            || !selected.registration.compatible
        {
            bail!("Codex event producer is not a supported local app-server");
        }
        let directory = codex_terminal_status_directory(&first)?;
        let binding = crate::codex_terminal_status::resolve_shared(
            &directory,
            producer_process_id,
            &selected.registration.upstream_identity,
        )
        .await?
        .ok_or_else(|| anyhow!("Codex shared terminal binding is unavailable or ambiguous"))?;
        if producer_identity.as_ref() != Some(&binding.server_identity)
            || crate::process::terminal_identity(producer_process_id).await != producer_identity
            || !process_descends_from(peer_pid, producer_process_id).await
            || peer_identity.is_none()
            || crate::process::terminal_identity(peer_pid).await != peer_identity
        {
            bail!("Codex event producer changed during terminal authentication");
        }
        tracing::debug!(
            producer_pid = producer_process_id,
            terminal_pid = binding.tui_pid,
            selection_generation = binding.generation,
            "shared Codex terminal authenticated"
        );
        bind_shared_codex_registration(&mut selected.registration, binding)?;
    }
    // A managed worker proves it is the process this daemon spawned by
    // presenting its one-time registration token; the token is consumed here so
    // a replayed or foreign registration cannot bind to a live worker.
    if let Some(token) = managed_spawn_token(&first)
        && !workers.consume_token(&selected.registration.upstream_identity, &token)
    {
        bail!("managed worker registration token was not accepted");
    }
    let process_start = if let Some(binding) = &selected.registration.terminal_binding {
        binding.tui_identity.clone()
    } else {
        process_start_fingerprint(selected.registration.process_id)
            .await
            .ok_or_else(|| anyhow!("agent bridge process identity is unavailable"))?
    };
    selected.registration.process_nonce = authenticated_process_nonce(
        &selected.registration.process_nonce,
        selected.registration.process_id,
        &process_start,
    );

    let adapter_family = selected.registration.adapter_family.clone();
    let adapter_version = selected.registration.adapter_version.clone();

    if selected.codec.connection_kind() == AdapterConnectionKind::TransientEvent {
        let thread_id = selected.registration.upstream_identity.clone();
        let agent_process_id = producer_process_id;
        // The foreign-hook watch (Spec 013 §5): every Codex hook event names its thread and
        // its process, and an adopted thread hearing from a process that is not Ciao's own
        // child has a foreign writer — the registry yields the adoption. Our own child's
        // events match its pid and pass through.
        if selected.codec.id() == "codex" {
            adoptions.note_hook_event(&thread_id, agent_process_id);
        }
        let compatible = selected.registration.compatible;
        let terminal_binding = selected.registration.terminal_binding.clone();
        let codex_home = if selected.codec.id() == "codex" {
            codex_terminal_status_directory(&first)?
                .parent()
                .map(std::path::Path::to_owned)
        } else {
            None
        };
        let shared_hook = match &terminal_binding {
            Some(binding) => Some(crate::codex_terminal_status::HookAssociation {
                binding: binding.clone(),
                peer_pid,
                peer_identity: peer_identity
                    .ok_or_else(|| anyhow!("Codex hook peer incarnation is unavailable"))?,
            }),
            None => None,
        };
        let (registered, pending_hook_guard) = if shared_hook.is_some() {
            let (registered, guard) = sessions
                .register_shared_observer(selected.registration)
                .await?;
            (registered, Some(guard))
        } else {
            (
                sessions.register_observer(selected.registration).await?,
                None,
            )
        };
        if let Some(binding) = terminal_binding
            && crate::codex_terminal_status::remember_verified_directory(&binding).is_err()
        {
            tracing::debug!("Codex terminal recovery directory could not be retained");
        }
        log_registration("observer", &adapter_family, &adapter_version, &registered);
        // Adapters whose transcript is the conversation of record (Claude, Antigravity) backfill
        // once per process incarnation via their trait hook.
        selected.codec.on_observer_registered(
            &sessions,
            &registered.session_id,
            &thread_id,
            registered.process_generation,
            compatible,
        );
        let registered_frame = granting_frame_bound(
            selected.codec.registered_frame(&registered)?,
            selected.codec.frame_grant(&first),
        );
        write_agent_frame(&mut stream, &registered_frame).await?;
        return handle_transient_agent_event(
            stream,
            sessions,
            adoptions,
            notifier,
            &managed,
            shutdown,
            selected.codec,
            registered,
            pending_hook_guard,
            AgentProcessIdentity {
                thread_id,
                process_id: agent_process_id,
                codex_home,
                shared_hook,
            },
        )
        .await;
    }

    let (command_sender, mut command_receiver) = mpsc::channel(ADAPTER_COMMAND_CHANNEL_CAPACITY);
    // The managed directory keys its records on the Ciao session ID the
    // launcher assigned, which is the registration's upstream identity.
    let managed_session_id = selected.registration.upstream_identity.clone();
    let registered = sessions
        .register(selected.registration, command_sender)
        .await?;
    log_registration("stream", &adapter_family, &adapter_version, &registered);
    let registered_frame = registered_reply(selected.codec, &registered, &first)?;
    write_agent_frame(&mut stream, &registered_frame).await?;

    let mut context = AdapterEventContext {
        sessions: &sessions,
        adoptions: &adoptions,
        notifier: &notifier,
        managed: &managed,
        codec: selected.codec,
        registered: &registered,
        agent: None,
        managed_session_id: &managed_session_id,
        snapshot_entries: Vec::new(),
        snapshot_bytes: 0,
        snapshot_open: false,
        unknown_sequence: 0,
        additional_context: None,
        reply: None,
    };
    let mut process_exited = false;
    // Not `read_agent_frame`: a command or shutdown winning this select! drops the read future,
    // and that function loses consumed bytes on drop — a partial frame (big snapshots
    // especially) would desync the adapter stream.
    let mut frames = crate::agent_protocol::AgentFrameReader::within(MAX_BRIDGE_FRAME_BYTES);
    let result = loop {
        tokio::select! {
            incoming = frames.next(&mut stream) => {
                let body = match incoming {
                    Ok(body) => body,
                    Err(error) => break Err(anyhow!(error)),
                };
                let event = match selected.codec.decode_event(&body) {
                    Ok(event) => event,
                    Err(error) => break Err(anyhow!(error)),
                };
                match apply_adapter_event(event, &mut context).await {
                    Ok(EventOutcome::Continue) => {}
                    Ok(EventOutcome::End { process_exited: exited }) => {
                        process_exited = exited;
                        break Ok(());
                    }
                    Err(error) => break Err(error),
                }
                if let Some(reply) = context.reply.take()
                    && let Err(error) = write_agent_frame(&mut stream, &reply).await
                {
                    break Err(anyhow!(error));
                }
            }
            command = command_receiver.recv() => {
                let Some(command) = command else { break Ok(()); };
                // Spec 025: a `PromptCommand` dialect hears where its person is with the words
                // that start or feed its run — and only then, so a mode switch says nothing.
                let whereabouts = if selected.codec.whereabouts_delivery()
                    == WhereaboutsDelivery::PromptCommand
                    && matches!(
                        command.command.kind,
                        AgentCommandKind::Prompt { .. }
                            | AgentCommandKind::Steer { .. }
                            | AgentCommandKind::FollowUp { .. }
                    ) {
                    sessions.whereabouts_context(&registered.session_id).await
                } else {
                    None
                };
                let command_id = command.command.command_id.clone();
                let outbound = match selected.codec.command_frame(command.command, whereabouts) {
                    Ok(frame) => frame,
                    Err(_) => {
                        // Reject the single unmappable command cleanly rather than returning `?`
                        // out of the loop and bypassing `bridge_disconnected` cleanup.
                        sessions.record_bridge_receipt(
                            &registered.session_id,
                            &command_id,
                            "rejected",
                            None,
                            Some("unsupported_command"),
                        );
                        continue;
                    }
                };
                if let Err(error) = write_agent_frame(&mut stream, &outbound).await {
                    break Err(anyhow!(error));
                }
            }
            changed = shutdown.changed() => {
                let _ = changed;
                if let Ok(frame) = selected.codec.shutdown_frame("daemon_shutdown") {
                    let _ = write_agent_frame(&mut stream, &frame).await;
                }
                break Ok(());
            }
        }
    };
    sessions.bridge_disconnected(
        &registered.session_id,
        &registered.disconnect_token,
        process_exited,
    );
    result
}

/// The `registered` reply exactly as the peer receives it: the dialect's own frame plus what the
/// transport grants and confirms to a peer that asked. One function, so a test can hold a strict
/// peer (OpenCode's plugin refuses any key it does not know) to the frame production sends.
fn registered_reply(
    codec: &dyn AttachedAgentAdapter,
    registered: &RegisteredAgentSession,
    first: &[u8],
) -> Result<Value, AgentProtocolError> {
    let mut frame = confirming_whereabouts(
        granting_frame_bound(
            codec.registered_frame(registered)?,
            codec.frame_grant(first),
        ),
        codec.whereabouts_asked(first),
    );
    if codec.turn_states_asked(first)
        && let Some(object) = frame.as_object_mut()
    {
        object.insert("turn_states".into(), true.into());
    }
    Ok(frame)
}

/// Tells a peer the bridge's frame bound, when its dialect says the peer can be told. The bound
/// is the transport's to state, which is why it is added here rather than by each dialect.
fn granting_frame_bound(mut registered: Value, grant: Option<usize>) -> Value {
    if let (Some(bytes), Some(frame)) = (grant, registered.as_object_mut()) {
        frame.insert("frame_bytes".into(), bytes.into());
    }
    registered
}

/// Confirms Spec 025 queries to a peer that asked for them, the same way a frame grant is only
/// ever told to a peer that asked: a peer that did not ask refuses any key it does not know.
fn confirming_whereabouts(mut registered: Value, asked: bool) -> Value {
    if let (true, Some(frame)) = (asked, registered.as_object_mut()) {
        frame.insert("whereabouts".into(), true.into());
    }
    registered
}

/// Extracts a managed worker's one-time spawn token without giving the daemon
/// any other view of an adapter's registration payload.
fn managed_spawn_token(body: &[u8]) -> Option<String> {
    let value: Value = decode_bridge_body(body).ok()?;
    let object = value.as_object()?;
    if object.get("adapter").and_then(Value::as_str)? != "claude-managed" {
        return None;
    }
    object
        .get("spawn_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn codex_terminal_status_directory(first: &[u8]) -> Result<std::path::PathBuf> {
    let value: Value = decode_bridge_body(first)?;
    if let Some(directory) = value
        .get("terminal_status_directory")
        .and_then(Value::as_str)
    {
        // The codec has already validated the optional field. The endpoint independently
        // proves its owner and PID; this path only selects the vendor home's rendezvous.
        return Ok(std::path::PathBuf::from(directory));
    }
    let paths = crate::storage::CiaoPaths::discover()?;
    Ok(crate::codex_integration::codex_home(&paths).join("tui-status"))
}

fn bind_shared_codex_registration(
    registration: &mut crate::agent_session::NormalizedRegistration,
    binding: crate::codex_terminal_status::TerminalBinding,
) -> Result<()> {
    if registration.adapter_family != "Codex"
        || registration.topology != "attached"
        || binding.server_pid != registration.process_id
        || binding.tui_pid == binding.server_pid
        || binding.thread_id != registration.upstream_identity
    {
        bail!("Codex shared terminal binding does not match its authenticated producer");
    }
    registration.process_id = binding.tui_pid;
    registration.process_nonce = crate::codex_hook::process_nonce(binding.tui_pid);
    registration.terminal_binding = Some(binding);
    Ok(())
}

fn authenticated_process_nonce(nonce: &str, process_id: u32, process_start: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ciao-agent-process-v1\0");
    hasher.update((nonce.len() as u64).to_be_bytes());
    hasher.update(nonce.as_bytes());
    hasher.update(process_id.to_be_bytes());
    hasher.update((process_start.len() as u64).to_be_bytes());
    hasher.update(process_start.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Re-adopts the attached sessions a daemon restart forgot, for every adapter that declared
/// `RestartRecovery::Rediscovered`. An attached agent registers only on a hook event, so after a
/// restart every idle one was invisible — no conversation, no tab link, no flip — until it next
/// spoke (2026-09-23: every host update did this to every agent on the machine). Each adapter's
/// vendor record says which of its processes are running and under which session ID, in
/// whatever terminal; herdr's own detection is a second source for a build whose record is
/// missing. Each sighting is re-registered exactly as its hook would have, and only where the
/// persisted metadata already binds that session ID to this very process (pid and start), so a
/// restart restores what a live hook once proved and nothing else. The turn stays unknown until
/// the agent's next event, as after any re-registration (ARCHITECTURE §11.5); the history comes
/// back the way each dialect's hook path reads it.
pub(crate) async fn readopt_attached(
    sessions: &AgentSessionSupervisor,
    adoptions: &std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
) -> Vec<RegisteredAgentSession> {
    let mut readopted = Vec::new();
    for adapter in PRODUCTION_ADAPTERS.iter().copied() {
        let RestartRecovery::Rediscovered(_) = adapter.restart_recovery() else {
            continue;
        };
        let mut sightings = adapter.discover_live_sightings().await;
        // Shared observations recover independently on the one-second status cadence.
        sightings.extend(sessions.herdr_agent_sightings(adapter.id()).await);
        let mut seen = std::collections::HashSet::new();
        for sighting in sightings {
            if !seen.insert(sighting.process_id) {
                continue;
            }
            // The same gate a hook connection passes: a batch process is never an attached TUI.
            if !process_looks_like_tui(sighting.process_id, adapter.id()).await {
                continue;
            }
            let Some(process_start) = process_start_fingerprint(sighting.process_id).await else {
                continue;
            };
            if let Some(registered) = readopt_one(
                sessions,
                adoptions,
                adapter,
                &sighting,
                &process_start,
                None,
            )
            .await
            {
                readopted.push(registered);
            }
        }
    }
    tracing::info!(
        readopted = readopted.len(),
        "re-adopted attached agent sessions after startup"
    );
    readopted
}

/// Bounded source-specific poll; all receipts precede status/native awaits. Native facts
/// cannot discover unknown conversations or manufacture prior hook ancestry.
pub(crate) async fn recover_shared_status(
    sessions: &AgentSessionSupervisor,
    adoptions: &std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    paths: &crate::storage::CiaoPaths,
) {
    let receipts = sessions.shared_recovery_receipts();
    if receipts.is_empty() {
        return;
    }
    let mut directories =
        crate::codex_terminal_status::known_status_directories().unwrap_or_default();
    for receipt in &receipts {
        if let Some(directory) = receipt.directory()
            && !directories.iter().any(|known| known == directory)
        {
            directories.push(directory.to_owned());
        }
    }
    for directory in directories {
        let Ok(bindings) = crate::codex_terminal_status::live_bindings(&directory).await else {
            continue;
        };
        for binding in bindings {
            let Some(receipt) = receipts
                .iter()
                .find(|receipt| sessions.recovery_matches_thread(receipt, &binding))
            else {
                continue;
            };
            if receipt.unchanged(&binding) {
                continue;
            }
            let Some(cwd) = crate::process::cwd(binding.tui_pid).await else {
                continue;
            };
            let Some(cwd) = cwd.to_str() else { continue };
            let sighting = AgentSighting {
                vendor_session_id: binding.thread_id.clone(),
                process_id: binding.tui_pid,
                cwd: cwd.into(),
            };
            let Some(mut registration) = shared_recovery_registration(
                &sighting,
                &binding,
                &receipt.lineage().adapter_version,
            ) else {
                continue;
            };
            let derived: Option<std::sync::Arc<dyn crate::agent_protocol::DerivedAdmissionProof>> =
                if sessions.recovery_needs_native(receipt, &registration) {
                    let proof: Option<
                        std::sync::Arc<dyn crate::agent_protocol::DerivedAdmissionProof>,
                    > = match receipt
                        .derived()
                        .filter(|proof| proof.covers(receipt.lineage(), &binding))
                    {
                        Some(proof) => Some(proof.clone()),
                        None => crate::codex_terminal_status::DerivedAdmission::observe(
                            paths,
                            receipt.lineage(),
                            &binding,
                        )
                        .await
                        .map(|proof| {
                            std::sync::Arc::new(proof)
                                as std::sync::Arc<dyn crate::agent_protocol::DerivedAdmissionProof>
                        }),
                    };
                    let Some(proof) = proof else { continue };
                    let Some(measured) = shared_recovery_registration(
                        &sighting,
                        &binding,
                        crate::codex_adapter::PINNED_CODEX_VERSION,
                    ) else {
                        continue;
                    };
                    registration = measured;
                    Some(proof)
                } else {
                    None
                };
            if !crate::codex_terminal_status::revalidate(&binding).await {
                continue;
            }
            if let Some(proof) = &derived
                && !proof.revalidate(paths, &binding).await
            {
                continue;
            }
            if derived.is_some() && !crate::codex_terminal_status::revalidate(&binding).await {
                continue;
            }
            let measured = derived.as_ref().map(|proof| {
                let (backend, tui) = proof.versions();
                (backend.to_owned(), tui.to_owned())
            });
            let read_history = registration.compatible;
            let Some(row) = sessions.commit_shared_recovery(receipt, registration, derived) else {
                continue;
            };
            if let Some((backend_version, tui_version)) = measured {
                tracing::info!(session = %row.registered.session_id, backend_pid = binding.server_pid,
                    tui_pid = binding.tui_pid, generation = row.registered.process_generation,
                    backend_version, tui_version, "Codex native image derived admission");
            }
            tracing::info!(session = %row.registered.session_id, generation = row.registered.process_generation,
                shared_recovered = 1, "Codex shared observation recovered");
            // History first, then resolve against its exact successor receipt. Never race a
            // history epoch advance against provider minting, nor borrow a newer hook's fence.
            let row = if read_history {
                backfill_recovered_shared(sessions, adoptions, row).await
            } else {
                row
            };
            sessions.resolve_recovered_route(&row).await;
        }
    }
}

fn shared_recovery_registration(
    sighting: &AgentSighting,
    binding: &crate::codex_terminal_status::TerminalBinding,
    version: &str,
) -> Option<crate::agent_session::NormalizedRegistration> {
    let hook_nonce = CODEX_ADAPTER.hook_process_nonce(binding.tui_pid)?;
    let mut registration = CODEX_ADAPTER
        .readopted_registration(sighting, hook_nonce.clone(), version.into())?
        .ok()?;
    registration.process_nonce =
        authenticated_process_nonce(&hook_nonce, binding.tui_pid, &binding.tui_identity);
    registration.terminal_binding = Some(binding.clone());
    Some(registration)
}

async fn backfill_recovered_shared(
    sessions: &AgentSessionSupervisor,
    adoptions: &std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    row: crate::agent_session::RecoveredSharedRow,
) -> crate::agent_session::RecoveredSharedRow {
    let Some(home) = row.binding.status_directory.parent() else {
        return row;
    };
    let Some((binary, history)) = crate::codex_history::read_observed_history(
        row.binding.server_pid,
        home,
        &row.binding.thread_id,
        crate::codex_history::NO_LIVE_RUN,
    )
    .await
    else {
        return row;
    };
    let count = history.entries.len();
    let complete = history.complete;
    match sessions.backfill_recovered_shared(&row, history.entries, complete) {
        Ok(current) => {
            adoptions.record_binary_evidence(binary);
            tracing::info!(session = %row.registered.session_id, count, complete, "Codex history reconciled");
            current
        }
        // A failed/superseded read retains the old fence. Route resolution will refuse it.
        Err(_) => row,
    }
}

/// One sighting, with the process start already read — the part a test can drive without a
/// live vendor, herdr, or process.
async fn readopt_one(
    sessions: &AgentSessionSupervisor,
    adoptions: &std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    adapter: &dyn AttachedAgentAdapter,
    sighting: &AgentSighting,
    process_start: &str,
    terminal_binding: Option<crate::codex_terminal_status::TerminalBinding>,
) -> Option<RegisteredAgentSession> {
    let hook_nonce = adapter.hook_process_nonce(sighting.process_id)?;
    let nonce = authenticated_process_nonce(
        &hook_nonce,
        sighting.process_id,
        terminal_binding
            .as_ref()
            .map_or(process_start, |binding| binding.tui_identity.as_str()),
    );
    let (family, adapter_version) =
        sessions.registered_process(&sighting.vendor_session_id, &nonce)?;
    let mut registration = adapter
        .readopted_registration(sighting, hook_nonce, adapter_version)?
        .ok()?;
    // The mapping is this adapter's only if this adapter's hook made it.
    if registration.adapter_family != family {
        return None;
    }
    if let Some(binding) = &terminal_binding {
        let lineage = sessions.registered_backend_lineage(&sighting.vendor_session_id, &nonce)?;
        if !lineage.matches(binding, &registration.adapter_version) {
            return None;
        }
    }
    registration.process_nonce = nonce;
    let history_process_id = terminal_binding
        .as_ref()
        .map_or(sighting.process_id, |binding| binding.server_pid);
    let codex_home = if adapter.id() != "codex" {
        None
    } else if let Some(binding) = &terminal_binding {
        binding
            .status_directory
            .parent()
            .map(std::path::Path::to_owned)
    } else {
        crate::codex_history::home_for_live_rollout(
            sighting.process_id,
            &sighting.vendor_session_id,
        )
        .await
    };
    registration.terminal_binding = terminal_binding;
    // The hook path's own rule: an unestablished build's record is no better established than
    // its hooks, so only a compatible one is read.
    let read_history = registration.compatible;
    let registered = sessions.rediscover_observer(registration).await.ok()?;
    if read_history {
        if adapter.id() == "codex" {
            crate::codex_history::spawn_history_read(
                sessions.clone(),
                adoptions.clone(),
                registered.session_id.clone(),
                sighting.vendor_session_id.clone(),
                crate::codex_history::NO_LIVE_RUN.into(),
                crate::codex_history::HistorySource {
                    process_id: history_process_id,
                    codex_home,
                },
                registered.process_generation,
            );
        } else {
            adapter.on_readopted(
                sessions,
                &registered.session_id,
                &sighting.vendor_session_id,
                registered.process_generation,
            );
        }
    }
    Some(registered)
}

/// The vendor-side identity of an observed process, kept together so the transient handler can
/// reach the agent itself rather than only the session Ciao gave it.
struct AgentProcessIdentity {
    thread_id: String,
    process_id: u32,
    codex_home: Option<std::path::PathBuf>,
    shared_hook: Option<crate::codex_terminal_status::HookAssociation>,
}

#[allow(clippy::too_many_arguments)] // one call site; a params struct would be ceremony
async fn handle_transient_agent_event(
    mut stream: UnixStream,
    sessions: AgentSessionSupervisor,
    adoptions: std::sync::Arc<crate::codex_adopted::AdoptionRegistry>,
    notifier: Notifier,
    managed: &ManagedSessionDirectory,
    mut shutdown: watch::Receiver<bool>,
    codec: &dyn AttachedAgentAdapter,
    registered: RegisteredAgentSession,
    pending_hook_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    agent: AgentProcessIdentity,
) -> Result<()> {
    let body = tokio::select! {
        incoming = timeout(
            HOST_OPERATION_TIMEOUT,
            read_agent_frame_within(&mut stream, MAX_BRIDGE_FRAME_BYTES),
        ) => {
            incoming
                .map_err(|_| anyhow!("agent event timed out"))??
        }
        changed = shutdown.changed() => {
            let _ = changed;
            return Ok(());
        }
    };
    let event = codec
        .decode_event(&body)
        .map_err(|_| anyhow!("agent event was invalid"))?;
    // Fresh read-only association is explicitly distinct from route continuity. Never
    // replay this event against another thread/TUI or borrow a later hook's registration.
    let _shared_hook_guard = pending_hook_guard;
    let registered = if let Some(association) = &agent.shared_hook {
        let fresh = association.resolve().await;
        sessions
            .finish_readonly_hook_association(&registered, &association.binding, fresh)
            .ok_or_else(|| anyhow!("agent terminal binding changed before event delivery"))?
    } else {
        if !sessions
            .revalidate_terminal_binding(&registered.session_id)
            .await
        {
            bail!("agent terminal binding changed before event delivery");
        }
        registered
    };
    let mut context = AdapterEventContext {
        sessions: &sessions,
        adoptions: &adoptions,
        notifier: &notifier,
        managed,
        codec,
        registered: &registered,
        agent: Some(&agent),
        managed_session_id: &agent.thread_id,
        snapshot_entries: Vec::new(),
        snapshot_bytes: 0,
        snapshot_open: false,
        unknown_sequence: 0,
        additional_context: None,
        reply: None,
    };
    match apply_adapter_event(event, &mut context).await? {
        EventOutcome::Continue => {}
        // An observed session has no bridge lifecycle to unwind; its end is recorded directly.
        EventOutcome::End { .. } => {
            sessions.end_observed_session(&registered.session_id, registered.process_generation);
        }
    }
    let acknowledgement = codec
        .event_applied_frame(context.additional_context.take())
        .map_err(|_| anyhow!("agent event acknowledgement mapping failed"))?
        .ok_or_else(|| anyhow!("transient adapter has no event acknowledgement"))?;
    write_agent_frame(&mut stream, &acknowledgement).await?;
    Ok(())
}

/// The run a turn event names, when it names one. Codex's history read excludes that turn: the
/// live tail owns it, whether it is starting, blocked on a person, or just finished.
fn named_run(turn: &TurnState) -> Option<&String> {
    match turn {
        TurnState::Running { run_id, .. } => Some(run_id),
        TurnState::AwaitingInteraction { run_id } | TurnState::Completed { run_id } => {
            run_id.as_ref()
        }
        _ => None,
    }
}

/// Unknown structured adapter events become categorical canonical content. Adapter objects are
/// never stringified or forwarded to the phone.
fn unsupported_entry(sequence: u64) -> NormalizedTimelineEntry {
    NormalizedTimelineEntry {
        source_id: format!("unsupported:{sequence}"),
        source_revision: 1,
        timestamp: unix_now(),
        state: "complete".into(),
        kind: "unsupported".into(),
        body: TimelineBody::Unsupported {
            reason_code: "unknown_adapter_event".into(),
        },
        truncation: Truncation {
            truncated: false,
            reason_code: None,
            original_bytes: None,
        },
    }
}

/// The one line that says an agent reached the host. Nothing recorded an accepted registration
/// before, so a session that never appeared on the phone and a session that appeared and was
/// immediately superseded looked identical from the host: silence either way. Diagnosing it
/// meant reading the metadata store by hand over SSH.
///
/// Session and process identifiers only — never a prompt, a path, or timeline content. The
/// session ID is what a client names when it opens, so it is the field that makes "the phone is
/// asking for a session this host already replaced" visible at a glance.
fn log_registration(kind: &str, family: &str, version: &str, registered: &RegisteredAgentSession) {
    tracing::info!(
        kind,
        family,
        version,
        session = %registered.session_id,
        generation = registered.process_generation,
        "agent session registered"
    );
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use tokio::net::UnixStream;

    use crate::{
        agent_protocol::{TimelineBody, decode_agent_body, read_agent_frame},
        claude_adapter::PINNED_CLAUDE_VERSION,
        workspace::WorkspaceConfig,
    };

    use super::*;

    /// The `_` arm used to hand any future dialect Claude's argument heuristic, so a fifth
    /// adapter would have inherited a TUI test written for someone else's flags. Refusal is
    /// the conservative answer: a wrong "yes" registers a batch process as an attached TUI.
    #[tokio::test]
    async fn an_unknown_dialect_is_refused_rather_than_given_claudes_heuristic() {
        // This test's own process is real and carries no Claude headless flags, so the old
        // fallback would have said yes to it.
        assert!(!process_looks_like_tui(std::process::id(), "fixture").await);
    }

    #[tokio::test]
    async fn codex_route_guard_uses_the_native_argument_policy() {
        // A native test process has neither a Codex executable name nor a Codex TUI role.
        // The old first-argument-only heuristic incorrectly admitted this process.
        assert!(!process_looks_like_tui(std::process::id(), "codex").await);
    }

    // Ported independent review reproductions: discovery is not a hook and a backend
    // incarnation cannot borrow the preceding producer's version.
    #[tokio::test]
    async fn recovery_preserves_hook_token_and_requires_backend_lineage() {
        for change in 0..5 {
            let tmp = tempdir().unwrap();
            let sessions = AgentSessionSupervisor::load(
                &tmp.path().join("metadata.json"),
                WorkspaceConfig::with_binary_dirs(Vec::new()),
            )
            .unwrap();
            let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());
            let mut sighting = AgentSighting {
                vendor_session_id: "22222222-2222-4222-8222-222222222222".into(),
                process_id: 2147483600,
                cwd: "/tmp".into(),
            };
            let mut binding = crate::codex_terminal_status::TerminalBinding {
                tui_pid: sighting.process_id,
                tui_identity: "known-tui".into(),
                server_pid: 2147483601,
                server_identity: "known-backend".into(),
                generation: 1,
                thread_id: sighting.vendor_session_id.clone(),
                status_directory: tmp.path().join("missing"),
            };
            let nonce = CODEX_ADAPTER
                .hook_process_nonce(sighting.process_id)
                .unwrap();
            let mut registration = CODEX_ADAPTER
                .readopted_registration(
                    &sighting,
                    nonce.clone(),
                    crate::codex_adapter::PINNED_CODEX_VERSION.into(),
                )
                .unwrap()
                .unwrap();
            registration.process_nonce =
                authenticated_process_nonce(&nonce, sighting.process_id, &binding.tui_identity);
            registration.terminal_binding = Some(binding.clone());
            let original = sessions.register_observer(registration).await.unwrap();
            match change {
                1 => binding.server_pid += 1,
                2 => binding.server_identity.push_str("-replacement"),
                3 => binding.tui_identity.push_str("-replacement"),
                4 => {
                    sighting.vendor_session_id = "33333333-3333-4333-8333-333333333333".into();
                    binding.thread_id.clone_from(&sighting.vendor_session_id);
                }
                _ => {}
            }
            let recovered = readopt_one(
                &sessions,
                &adoptions,
                &CODEX_ADAPTER,
                &sighting,
                "unused",
                Some(binding),
            )
            .await;
            if change != 0 {
                assert!(
                    recovered.is_none(),
                    "changed backend/TUI or unknown thread borrowed old lineage: {change}"
                );
            } else {
                assert_eq!(
                    recovered.unwrap(),
                    original,
                    "discovery changed the hook receipt"
                );
            }
        }
    }

    fn pi_registration(adapter: Option<&str>) -> Vec<u8> {
        let mut value = serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter_version": crate::pi_adapter::PINNED_PI_VERSION,
            "mode": "tui",
            "session_id": "fixture-upstream-session",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Fixture workspace",
            "commands": {
                "prompt": true,
                "steer": true,
                "follow_up": true,
                "interrupt": true
            }
        });
        if let Some(adapter) = adapter {
            value["adapter"] = adapter.into();
        }
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn shared_codex_maps_only_a_matching_producer_and_keeps_the_terminal_as_owner() {
        let body = serde_json::to_vec(&serde_json::json!({
            "v": 1, "type": "register", "adapter": "codex",
            "adapter_version": crate::codex_adapter::PINNED_CODEX_VERSION,
            "mode": "tui_hook", "session_id": "019fbfaf-d4fc-7452-99b7-53b47c5e7e8f",
            "process_nonce": "producer-nonce", "process_id": 42,
            "workspace_display": "Fixture", "workspace_path": "/synthetic/Fixture"
        }))
        .unwrap();
        let registration = AgentAdapterRegistry::production()
            .select(&body, Some(43))
            .unwrap()
            .registration;
        assert_eq!(registration.process_id, 42);
        assert!(registration.terminal_binding.is_none());
        let binding = crate::codex_terminal_status::TerminalBinding {
            tui_pid: 84,
            tui_identity: "fixture-tui".into(),
            server_pid: 42,
            server_identity: "fixture-server".into(),
            generation: 1,
            thread_id: registration.upstream_identity.clone(),
            status_directory: "/synthetic/tui-status".into(),
        };
        for invalid in [
            crate::codex_terminal_status::TerminalBinding {
                server_pid: 41,
                ..binding.clone()
            },
            crate::codex_terminal_status::TerminalBinding {
                tui_pid: 42,
                ..binding.clone()
            },
            crate::codex_terminal_status::TerminalBinding {
                thread_id: "another-thread".into(),
                ..binding.clone()
            },
        ] {
            let mut unchanged = registration.clone();
            assert!(bind_shared_codex_registration(&mut unchanged, invalid).is_err());
            assert_eq!(unchanged, registration);
        }
        let mut mapped = registration;
        bind_shared_codex_registration(&mut mapped, binding.clone()).unwrap();
        assert_eq!(mapped.process_id, binding.tui_pid);
        assert_ne!(mapped.process_id, binding.server_pid);
        assert_eq!(
            mapped.process_nonce,
            crate::codex_hook::process_nonce(binding.tui_pid)
        );
        assert_eq!(mapped.terminal_binding, Some(binding));
        assert_eq!(
            mapped.capabilities.commands,
            crate::agent_protocol::CommandCapabilities::none()
        );
        mapped.validate().unwrap();
    }

    #[test]
    fn registry_selects_explicit_pi_and_bounded_legacy_registration() {
        let registry = AgentAdapterRegistry::production();
        for body in [pi_registration(Some("pi")), pi_registration(None)] {
            let selected = registry.select(&body, Some(std::process::id())).unwrap();
            assert_eq!(selected.codec.id(), "pi");
            assert_eq!(selected.registration.adapter_family, "Pi");
            assert!(selected.registration.compatible);
            assert!(selected.registration.capabilities.commands.prompt);
            assert_eq!(selected.registration.observation.coverage, "partial");
            assert_eq!(selected.registration.capabilities.history, "full");
        }
    }

    #[test]
    fn registry_selects_transient_claude_hook_adapter() {
        let body = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": "claude",
            "adapter_version": PINNED_CLAUDE_VERSION,
            "mode": "tui_hook",
            "session_id": "fixture-claude-session",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Fixture workspace",
            "workspace_path": "/private/synthetic/Fixture workspace"
        }))
        .unwrap();
        let selected = AgentAdapterRegistry::production()
            .select(&body, Some(std::process::id()))
            .unwrap();
        assert_eq!(selected.codec.id(), "claude");
        assert_eq!(
            selected.codec.connection_kind(),
            AdapterConnectionKind::TransientEvent
        );
        assert_eq!(selected.registration.capabilities.history, "live_tail");
    }

    /// A restart forgets an attached agent until its next hook; re-adoption brings it back from a
    /// sighting, but only where the metadata already binds that session ID to this very process.
    /// Same Ciao session, same generation, a fresh epoch and an unknown turn — exactly what the
    /// agent's next hook would have produced — and nothing at all for a reused pid, for an ID this
    /// daemon never mapped, or for another adapter claiming the same process. Run for every
    /// adapter that declares rediscovery, so a dialect cannot join the rule without passing it.
    #[tokio::test]
    async fn a_restart_readopts_only_the_process_its_metadata_already_knows() {
        let rediscovered: Vec<&dyn AttachedAgentAdapter> = PRODUCTION_ADAPTERS
            .iter()
            .copied()
            .filter(|adapter| {
                matches!(adapter.restart_recovery(), RestartRecovery::Rediscovered(_))
            })
            .collect();
        assert_eq!(rediscovered.len(), 3, "claude, codex, and agy rediscover");
        for adapter in rediscovered {
            let id = adapter.id();
            let temporary = tempdir().unwrap();
            let path = temporary.path().join("agent-metadata.json");
            let load = || {
                AgentSessionSupervisor::load(&path, WorkspaceConfig::with_binary_dirs(Vec::new()))
                    .unwrap()
            };
            let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());
            let version = match id {
                "claude" => crate::claude_adapter::PINNED_CLAUDE_VERSION,
                "agy" => crate::agy_adapter::PINNED_AGY_VERSION,
                _ => crate::codex_adapter::PINNED_CODEX_VERSION,
            };
            let pid = 4242;
            let sighting = AgentSighting {
                vendor_session_id: "0f8fad5b-d9cb-469f-a165-70867728950e".into(),
                process_id: pid,
                cwd: "/Users/u/project".into(),
            };

            // Before the restart: the hook's registration, bound to the process start the way
            // the bridge binds every hook's nonce.
            let before = load();
            let hook_nonce = adapter.hook_process_nonce(pid).unwrap();
            let mut hooked = adapter
                .readopted_registration(&sighting, hook_nonce.clone(), version.into())
                .unwrap()
                .unwrap();
            hooked.process_nonce = authenticated_process_nonce(&hook_nonce, pid, "start-a");
            let first = before.register_observer(hooked).await.unwrap();
            let first_epoch = before.snapshot(&first.session_id).unwrap().snapshot_epoch;
            drop(before);

            let after = load();
            assert_eq!(after.active_count(), 0, "{id}: a restart starts empty");
            assert!(
                readopt_one(&after, &adoptions, adapter, &sighting, "start-b", None)
                    .await
                    .is_none(),
                "{id}: the same pid started again is a different process"
            );
            let stranger = AgentSighting {
                vendor_session_id: "11111111-2222-4333-8444-555555555555".into(),
                ..sighting.clone()
            };
            assert!(
                readopt_one(&after, &adoptions, adapter, &stranger, "start-a", None)
                    .await
                    .is_none(),
                "{id}: an ID this daemon never mapped"
            );
            let other: &dyn AttachedAgentAdapter = if id == "claude" {
                &CODEX_ADAPTER
            } else {
                &CLAUDE_ADAPTER
            };
            assert!(
                readopt_one(&after, &adoptions, other, &sighting, "start-a", None)
                    .await
                    .is_none(),
                "{id}: another dialect cannot claim this process"
            );
            assert_eq!(after.active_count(), 0);

            let readopted = readopt_one(&after, &adoptions, adapter, &sighting, "start-a", None)
                .await
                .unwrap_or_else(|| panic!("{id}: the process the metadata knows comes back"));
            assert_eq!(readopted.session_id, first.session_id, "{id}");
            assert_eq!(
                readopted.process_generation, first.process_generation,
                "{id}"
            );
            let snapshot = after.snapshot(&readopted.session_id).unwrap();
            assert_ne!(
                snapshot.snapshot_epoch, first_epoch,
                "{id}: old cursors are fenced"
            );
            assert_eq!(snapshot.presence, "live", "{id}");
            assert!(
                matches!(snapshot.turn, TurnState::Unknown { .. }),
                "{id}: a re-adoption never infers a working turn"
            );
            assert_eq!(after.active_count(), 1, "{id}");
        }
    }

    /// Live probe, opt-in: what a restart would re-adopt on this machine, against the real vendor
    /// records, herdr, processes and a real metadata file. `CIAO_TEST_LIVE_READOPT` names a
    /// **copy** of the daemon's `agent-metadata.json` — loading rewrites the file, so never the
    /// live one — and the probe prints counts only, per source. Run with the `HERDR_*` variables
    /// unset, or the shell's own session silently overrides `--session`.
    #[tokio::test]
    async fn grounded_system_readopts_this_machines_agents_when_explicitly_enabled() {
        let Some(copy) = std::env::var_os("CIAO_TEST_LIVE_READOPT") else {
            return;
        };
        let directories = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect();
        let sessions = AgentSessionSupervisor::load(
            std::path::Path::new(&copy),
            WorkspaceConfig::with_binary_dirs(directories),
        )
        .unwrap();
        let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());
        let claude_files = crate::claude_transcript::live_session_sightings().len();
        let codex_rollouts = crate::codex_history::live_rollout_sightings().await.len();
        let herdr_claude = sessions.herdr_agent_sightings("claude").await.len();
        let herdr_codex = sessions.herdr_agent_sightings("codex").await.len();
        let readopted = readopt_attached(&sessions, &adoptions).await;
        // History reads run in the background, as they do for a hook's registration.
        tokio::time::sleep(std::time::Duration::from_secs(8)).await;
        let with_history = readopted
            .iter()
            .filter(|registered| {
                sessions
                    .snapshot(&registered.session_id)
                    .is_some_and(|snapshot| !snapshot.timeline_window.entries.is_empty())
            })
            .count();
        println!(
            "live readopt: claude_files={claude_files} codex_rollouts={codex_rollouts} \
             herdr_claude={herdr_claude} herdr_codex={herdr_codex} readopted={} \
             with_history={with_history}",
            readopted.len()
        );
        assert!(
            claude_files + codex_rollouts + herdr_claude + herdr_codex > 0,
            "nothing running to probe"
        );
    }

    #[tokio::test]
    async fn transient_claude_connection_registers_applies_and_acknowledges_one_event() {
        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (_shutdown_sender, shutdown) = watch::channel(false);
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let task = tokio::spawn(handle_agent_bridge(
            server,
            sessions.clone(),
            std::sync::Arc::new(crate::managed_worker::WorkerTable::default()),
            managed,
            std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default()),
            Notifier::new(
                std::sync::Arc::new(parking_lot::Mutex::new(
                    crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                        .unwrap(),
                )),
                "fixture-host".into(),
            ),
            shutdown,
        ));

        write_agent_frame(
            &mut client,
            &serde_json::json!({
                "v": 1,
                "type": "register",
                "adapter": "claude",
                "adapter_version": PINNED_CLAUDE_VERSION,
                "mode": "tui_hook",
                "session_id": "fixture-claude-session",
                "process_nonce": "0123456789abcdef0123456789abcdef",
                "process_id": std::process::id(),
                "workspace_display": "Fixture workspace",
                "workspace_path": "/private/synthetic/Fixture workspace"
            }),
        )
        .await
        .unwrap();
        let registered_body = read_agent_frame(&mut client).await.unwrap();
        let registered: Value = decode_agent_body(&registered_body).unwrap();
        let session_id = registered["session_id"].as_str().unwrap().to_owned();
        assert_eq!(registered["type"], "registered");
        // A hook reads `registered` leniently, so it is always told the bridge's bound.
        assert_eq!(registered["frame_bytes"], MAX_BRIDGE_FRAME_BYTES);

        write_agent_frame(
            &mut client,
            &serde_json::json!({
                "v": 1,
                "type": "append_text",
                "delta": {
                    "source_id": "claude.message.fixture",
                    "source_revision": 1,
                    "timestamp": 1,
                    "kind": "assistant_message",
                    "delta": "Synthetic response.",
                    "final_chunk": true,
                    "truncation": {
                        "truncated": false,
                        "reason_code": null,
                        "original_bytes": null
                    }
                }
            }),
        )
        .await
        .unwrap();
        let applied_body = read_agent_frame(&mut client).await.unwrap();
        let applied: Value = decode_agent_body(&applied_body).unwrap();
        assert_eq!(
            applied,
            serde_json::json!({"type": "event_applied", "v": 1})
        );
        task.await.unwrap().unwrap();

        let snapshot = sessions.snapshot(&session_id).unwrap();
        assert_eq!(snapshot.adapter.family, "Claude");
        assert_eq!(snapshot.capabilities.history, "live_tail");
        assert_eq!(snapshot.timeline_window.entries.len(), 1);
        assert_eq!(
            snapshot.timeline_window.entries[0].body,
            TimelineBody::Text {
                text: "Synthetic response.".into()
            }
        );
    }

    /// A hook that was told the bridge's bound hands over a prompt larger than a phone frame in
    /// one event, and the host keeps all of it: the phone sees a head that says so, and the
    /// fetch returns every byte.
    #[tokio::test]
    async fn a_granted_hook_hands_over_a_body_larger_than_a_phone_frame() {
        use crate::agent_protocol::{
            MAX_AGENT_FRAME_BYTES, TRUNCATION_BODY_AVAILABLE, write_agent_frame_within,
        };
        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (_shutdown_sender, shutdown) = watch::channel(false);
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let task = tokio::spawn(handle_agent_bridge(
            server,
            sessions.clone(),
            std::sync::Arc::new(crate::managed_worker::WorkerTable::default()),
            managed,
            std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default()),
            Notifier::new(
                std::sync::Arc::new(parking_lot::Mutex::new(
                    crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                        .unwrap(),
                )),
                "fixture-host".into(),
            ),
            shutdown,
        ));
        write_agent_frame(
            &mut client,
            &serde_json::json!({
                "v": 1,
                "type": "register",
                "adapter": "claude",
                "adapter_version": PINNED_CLAUDE_VERSION,
                "mode": "tui_hook",
                "session_id": "fixture-claude-session",
                "process_nonce": "0123456789abcdef0123456789abcdef",
                "process_id": std::process::id(),
                "workspace_display": "Fixture workspace",
                "workspace_path": "/private/synthetic/Fixture workspace"
            }),
        )
        .await
        .unwrap();
        let registered: Value =
            decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
        let session_id = registered["session_id"].as_str().unwrap().to_owned();
        let prompt = "Synthetic long prompt \u{1f980}. ".repeat(12_000);
        let event = serde_json::json!({
            "v": 1,
            "type": "upsert_entry",
            "entry": {
                "source_id": "claude.prompt.fixture",
                "source_revision": 1,
                "timestamp": 1,
                "state": "complete",
                "kind": "user_message",
                "body": { "type": "text", "text": prompt },
                "truncation": { "truncated": false }
            }
        });
        assert!(serde_json::to_vec(&event).unwrap().len() > MAX_AGENT_FRAME_BYTES);
        write_agent_frame_within(&mut client, &event, MAX_BRIDGE_FRAME_BYTES)
            .await
            .unwrap();
        let applied: Value =
            decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
        assert_eq!(applied["type"], "event_applied");
        task.await.unwrap().unwrap();

        let head = sessions
            .snapshot(&session_id)
            .unwrap()
            .timeline_window
            .entries
            .pop()
            .unwrap();
        assert_eq!(
            head.truncation.reason_code.as_deref(),
            Some(TRUNCATION_BODY_AVAILABLE)
        );
        let body: String = sessions
            .entry_body_frames(&session_id, &head.entry_id)
            .unwrap()
            .into_iter()
            .filter_map(|frame| match frame {
                crate::agent_protocol::AgentServerFrame::TimelineEntryChunk { text, .. } => {
                    Some(text)
                }
                _ => None,
            })
            .collect();
        assert_eq!(body, prompt);
    }

    /// Pi trims its snapshot to a bound and the host used to advertise `full` history regardless,
    /// which with megabyte bodies is wrong after about four long messages. A granted extension
    /// says on `snapshot_end` whether the branch arrived whole, and the session's coverage
    /// follows the one rule: `full` from the first message, else `live_tail` with `resume`.
    #[tokio::test]
    async fn a_pi_snapshot_that_says_it_was_trimmed_is_not_advertised_as_full_history() {
        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        let (_shutdown_sender, shutdown) = watch::channel(false);
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let task = tokio::spawn(handle_agent_bridge(
            server,
            sessions.clone(),
            std::sync::Arc::new(crate::managed_worker::WorkerTable::default()),
            managed,
            std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default()),
            Notifier::new(
                std::sync::Arc::new(parking_lot::Mutex::new(
                    crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                        .unwrap(),
                )),
                "fixture-host".into(),
            ),
            shutdown,
        ));
        let mut register: Value = serde_json::from_slice(&pi_registration(Some("pi"))).unwrap();
        register["frame_bytes"] = MAX_BRIDGE_FRAME_BYTES.into();
        write_agent_frame(&mut client, &register).await.unwrap();
        let registered: Value =
            decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
        let session_id = registered["session_id"].as_str().unwrap().to_owned();

        for (revision, complete) in [(1_u64, false), (2, true), (3, false)] {
            write_agent_frame(
                &mut client,
                &serde_json::json!({"v": 1, "type": "snapshot_start"}),
            )
            .await
            .unwrap();
            write_agent_frame(
                &mut client,
                &serde_json::json!({
                    "v": 1,
                    "type": "snapshot_entry",
                    "entry": {
                        "source_id": "pi.message.newest",
                        "source_revision": revision,
                        "timestamp": 1,
                        "state": "complete",
                        "kind": "user_message",
                        "body": { "type": "text", "text": "Synthetic newest message." },
                        "truncation": { "truncated": false }
                    }
                }),
            )
            .await
            .unwrap();
            write_agent_frame(
                &mut client,
                &serde_json::json!({"v": 1, "type": "snapshot_end", "history_complete": complete}),
            )
            .await
            .unwrap();
            let expected = if complete {
                ("full", None)
            } else {
                ("live_tail", Some("resume"))
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    if let Some(snapshot) = sessions.snapshot(&session_id)
                        && snapshot
                            .timeline_window
                            .entries
                            .first()
                            .is_some_and(|entry| entry.entry_revision == revision)
                    {
                        assert_eq!(
                            (
                                snapshot.capabilities.history.as_str(),
                                snapshot.timeline_window.history_boundary.as_deref()
                            ),
                            expected,
                            "snapshot {revision}"
                        );
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the snapshot lands");
        }
        drop(client);
        let _ = task.await.unwrap();
    }

    /// Pi's extension refused unknown keys in `registered` until it learned this one, so only an
    /// extension that asked in its own `register` is told — and never less than the old bound
    /// nor more than the bridge reads. Every other dialect reads `registered` leniently.
    #[test]
    fn only_a_pi_that_asked_is_told_the_frame_bound() {
        use crate::agent_protocol::MAX_AGENT_FRAME_BYTES;
        let registry = AgentAdapterRegistry::production();
        let legacy = pi_registration(Some("pi"));
        let selected = registry.select(&legacy, Some(std::process::id())).unwrap();
        assert_eq!(selected.codec.frame_grant(&legacy), None);
        for (asked, granted) in [
            (MAX_BRIDGE_FRAME_BYTES as u64, MAX_BRIDGE_FRAME_BYTES),
            (1_u64 << 40, MAX_BRIDGE_FRAME_BYTES),
            (10, MAX_AGENT_FRAME_BYTES),
        ] {
            let mut value: Value = serde_json::from_slice(&legacy).unwrap();
            value["frame_bytes"] = asked.into();
            let asking = serde_json::to_vec(&value).unwrap();
            // The new field is accepted by registration itself, not only by the grant.
            let selected = registry.select(&asking, Some(std::process::id())).unwrap();
            assert_eq!(selected.codec.frame_grant(&asking), Some(granted));
        }
        for adapter in PRODUCTION_ADAPTERS
            .iter()
            .filter(|adapter| adapter.id() != "pi")
        {
            assert_eq!(
                adapter.frame_grant(b"{}"),
                Some(MAX_BRIDGE_FRAME_BYTES),
                "{}",
                adapter.id()
            );
        }
    }

    // Exercise the real process reader -> authenticated nonce -> supervisor chain. A fixed
    // fixture nonce alone cannot catch a clock-derived identity clearing a live timeline.
    async fn process_identity_retention_journey(duration: std::time::Duration) {
        use crate::agent_protocol::{CommandCapabilities, ToolTimelineBody};
        use std::process::{Command, Stdio};

        struct Sleeper(std::process::Child);
        impl Sleeper {
            fn spawn() -> Self {
                Self(
                    Command::new("/bin/sleep")
                        .arg("120")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap(),
                )
            }
        }
        impl Drop for Sleeper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                self.0.wait().unwrap();
            }
        }
        async fn register(sessions: &AgentSessionSupervisor, pid: u32) -> RegisteredAgentSession {
            let mut facts = AgentAdapterRegistry::production()
                .select(&pi_registration(Some("pi")), Some(std::process::id()))
                .unwrap()
                .registration;
            facts.process_id = pid;
            facts.process_nonce = authenticated_process_nonce(
                "fixture-nonce",
                pid,
                &process_start_fingerprint(pid).await.unwrap(),
            );
            facts.capabilities.commands = CommandCapabilities::none();
            facts.capabilities.pending_rehydration = "none".into();
            facts.control_owner = "terminal".into();
            sessions.register_observer(facts).await.unwrap()
        }
        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let child = Sleeper::spawn();
        let first = register(&sessions, child.0.id()).await;
        for (source, kind, body) in [
            (
                "prompt",
                "user_message",
                TimelineBody::Text {
                    text: "Synthetic prompt".into(),
                },
            ),
            (
                "tool",
                "tool",
                TimelineBody::Tool {
                    tool: ToolTimelineBody {
                        name: "fixture".into(),
                        status: "completed".into(),
                        input_preview: Some("{}".into()),
                        result_preview: Some("\"café\\nsecond line\"".into()),
                    },
                },
            ),
        ] {
            sessions
                .upsert_bridge_entry(
                    &first.session_id,
                    NormalizedTimelineEntry {
                        source_id: source.into(),
                        source_revision: 1,
                        timestamp: 1,
                        state: "complete".into(),
                        kind: kind.into(),
                        body,
                        truncation: Truncation {
                            truncated: false,
                            reason_code: None,
                            original_bytes: None,
                        },
                    },
                )
                .unwrap();
        }
        let before = sessions.snapshot(&first.session_id).unwrap();
        assert_eq!(before.timeline_window.entries.len(), 2);
        let deadline = tokio::time::Instant::now() + duration;
        let mut readings = 0;
        loop {
            let next = register(&sessions, child.0.id()).await;
            let after = sessions.snapshot(&next.session_id).unwrap();
            assert_eq!(next.session_id, first.session_id);
            assert_eq!(
                next.process_generation, first.process_generation,
                "same live process lost its generation"
            );
            assert_eq!(next.snapshot_epoch, first.snapshot_epoch);
            assert_eq!(
                after.timeline_window.entries, before.timeline_window.entries,
                "prompt/tool history must survive re-registration"
            );
            readings += 1;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let old_pid = child.0.id();
        drop(child);
        let replacement = Sleeper::spawn();
        assert_ne!(replacement.0.id(), old_pid);
        let next = register(&sessions, replacement.0.id()).await;
        assert_eq!(next.session_id, first.session_id);
        assert_eq!(next.process_generation, first.process_generation + 1);
        assert_ne!(next.snapshot_epoch, first.snapshot_epoch);
        assert!(
            sessions
                .snapshot(&next.session_id)
                .unwrap()
                .timeline_window
                .entries
                .is_empty(),
            "a genuine replacement must not inherit the old process's live tail"
        );
        eprintln!(
            "process identity journey: {readings} same-process registrations retained prompt/tool; replacement fenced"
        );
    }

    #[tokio::test]
    async fn process_identity_retains_history_and_fences_replacement() {
        process_identity_retention_journey(std::time::Duration::ZERO).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "grounded Linux clock-drift soak; run explicitly on a disposable Linux host"]
    async fn grounded_linux_process_identity_retains_history_across_clock_drift() {
        process_identity_retention_journey(std::time::Duration::from_secs(65)).await;
    }

    #[test]
    fn registry_rejects_unknown_or_ambiguous_adapter_dispatch() {
        let registry = AgentAdapterRegistry::production();
        let unknown = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": "unknown"
        }))
        .unwrap();
        assert!(registry.select(&unknown, None).is_err());

        let malformed = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": 7
        }))
        .unwrap();
        assert!(registry.select(&malformed, None).is_err());
    }

    /// Codex's history read excludes the turn the live tail owns, so any event that names that
    /// turn can start it — a daemon restarted mid-turn first hears the `Stop` or the permission
    /// request, and used to wait for the next prompt. An event that names no run cannot say
    /// what to exclude, so it does not start one.
    #[test]
    fn codex_history_starts_on_any_turn_event_that_names_its_run() {
        let run = || "codex.turn.fixture".to_owned();
        for named in [
            TurnState::Running {
                run_id: run(),
                activity: "responding".into(),
            },
            TurnState::AwaitingInteraction {
                run_id: Some(run()),
            },
            TurnState::Completed {
                run_id: Some(run()),
            },
        ] {
            assert_eq!(named_run(&named), Some(&run()), "{named:?}");
        }
        for unnamed in [
            TurnState::Idle,
            TurnState::AwaitingInteraction { run_id: None },
            TurnState::Completed { run_id: None },
            TurnState::Unknown {
                reason_code: "partial_observation".into(),
            },
        ] {
            assert_eq!(named_run(&unnamed), None, "{unnamed:?}");
        }
    }

    /// The alert is owed to the turn, not to a vendor hook — so this table is the whole of which
    /// moments reach a pocket, for every adapter alike.
    #[test]
    fn every_adapter_s_alerts_are_owed_to_the_turn_edge_and_nothing_else() {
        assert_eq!(
            attention_kind_for_turn(&TurnState::Completed {
                run_id: Some("run-1".into())
            }),
            Some("idle_prompt"),
            "a run that ended is a person being waited on"
        );
        assert_eq!(
            attention_kind_for_turn(&TurnState::AwaitingInteraction {
                run_id: Some("run-1".into())
            }),
            Some("agent_needs_input")
        );

        // The one that would have buzzed a phone for nothing. A session registers *into*
        // `Completed { run_id: None }` — the owner's Pi session reported it 5 seconds before its
        // first run on 2026-09-22 — and every reconnect would have been an alert.
        assert_eq!(
            attention_kind_for_turn(&TurnState::Completed { run_id: None }),
            None
        );

        // Working, winding down, or a state this build cannot name: none of them is a person's
        // business, and an unnameable one is never guessed at (Spec 017).
        for quiet in [
            TurnState::Idle,
            TurnState::Running {
                run_id: "run-1".into(),
                activity: "thinking".into(),
            },
            TurnState::Stopping {
                run_id: "run-1".into(),
            },
            TurnState::Interrupted { run_id: None },
            TurnState::Failed {
                run_id: None,
                category: "vendor_error".into(),
            },
            TurnState::Unknown {
                reason_code: "future_state".into(),
            },
            TurnState::Unsupported,
        ] {
            assert_eq!(attention_kind_for_turn(&quiet), None, "{quiet:?}");
        }
    }

    /// One disposable hook connection, the way `ciao __claude-hook` makes it: register, one event,
    /// and the acknowledgement that answers it.
    async fn claude_hook_round_trip(
        sessions: &AgentSessionSupervisor,
        managed: &crate::managed_session::ManagedSessionDirectory,
        notifier: &Notifier,
        event: Value,
    ) -> Value {
        let (server, mut client) = UnixStream::pair().unwrap();
        let (_shutdown_sender, shutdown) = watch::channel(false);
        let task = tokio::spawn(handle_agent_bridge(
            server,
            sessions.clone(),
            std::sync::Arc::new(crate::managed_worker::WorkerTable::default()),
            managed.clone(),
            std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default()),
            notifier.clone(),
            shutdown,
        ));
        write_agent_frame(
            &mut client,
            &serde_json::json!({
                "v": 1,
                "type": "register",
                "adapter": "claude",
                "adapter_version": PINNED_CLAUDE_VERSION,
                "mode": "tui_hook",
                "session_id": "fixture-claude-session",
                "process_nonce": "0123456789abcdef0123456789abcdef",
                "process_id": std::process::id(),
                "workspace_display": "Fixture workspace",
                "workspace_path": "/private/synthetic/Fixture workspace"
            }),
        )
        .await
        .unwrap();
        let registered: Value =
            decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
        assert_eq!(registered["type"], "registered");
        write_agent_frame(&mut client, &event).await.unwrap();
        let applied: Value =
            decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(applied["type"], "event_applied");
        applied
    }

    fn prompt_event(source: &str) -> Value {
        serde_json::json!({
            "v": 1,
            "type": "upsert_entry",
            "entry": {
                "source_id": format!("claude.prompt.{source}"),
                "source_revision": 1,
                "timestamp": 1,
                "state": "complete",
                "kind": "user_message",
                "body": { "type": "text", "text": "Synthetic prompt." },
                "truncation": { "truncated": false }
            }
        })
    }

    /// Spec 025 end to end at the bridge: the acknowledgement of a prompt carries the note exactly
    /// when where the person is changed, a context reset makes the next prompt say it again, and
    /// nothing but a prompt ever carries one.
    #[tokio::test]
    async fn a_prompt_hears_where_its_person_is_only_when_that_changes() {
        use crate::whereabouts::HostInput;
        use std::time::Duration;

        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let notifier = Notifier::new(
            std::sync::Arc::new(parking_lot::Mutex::new(
                crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                    .unwrap(),
            )),
            "fixture-host".into(),
        );
        let round_trip = |event| claude_hook_round_trip(&sessions, &managed, &notifier, event);
        let note = |applied: &Value| applied["additional_context"].as_str().map(str::to_owned);

        // Typed at the Mac: what every agent assumes already, so the acknowledgement is unchanged.
        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(Duration::ZERO));
        let applied = round_trip(prompt_event("one")).await;
        assert_eq!(
            applied,
            serde_json::json!({"type": "event_applied", "v": 1})
        );

        // The Mac went idle and a device typed: the agent hears it once.
        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(Duration::from_secs(600)));
        sessions.whereabouts().note_device_input();
        let away = note(&round_trip(prompt_event("two")).await).expect("the switch is announced");
        assert!(away.contains("away from this Mac"), "{away}");
        assert_eq!(note(&round_trip(prompt_event("three")).await), None);

        // Nothing but a prompt carries a note, even while one would be owed.
        let reset = serde_json::json!({"v": 1, "type": "heartbeat", "context_reset": true});
        assert_eq!(note(&round_trip(reset).await), None);
        let away_again = note(&round_trip(prompt_event("four")).await)
            .expect("a reset context hears where its person is again");
        assert_eq!(away_again, away);

        // Back at the Mac.
        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(Duration::ZERO));
        let back = note(&round_trip(prompt_event("five")).await).expect("the return is announced");
        assert!(back.contains("at this Mac"), "{back}");
    }

    /// Spec 025 over Pi's persistent bridge: confirmed in `registered` only to an extension that
    /// asked, every query answered under its own ID, the note only on a change, and a reset
    /// that makes the next query say it again.
    #[tokio::test]
    async fn a_pi_that_asked_is_answered_where_its_person_is_before_each_run() {
        use crate::whereabouts::HostInput;
        use std::time::Duration;

        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let notifier = Notifier::new(
            std::sync::Arc::new(parking_lot::Mutex::new(
                crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                    .unwrap(),
            )),
            "fixture-host".into(),
        );
        let connect = |asked: bool| {
            let sessions = sessions.clone();
            let managed = managed.clone();
            let notifier = notifier.clone();
            async move {
                let (server, mut client) = UnixStream::pair().unwrap();
                let (shutdown_sender, shutdown) = watch::channel(false);
                let task = tokio::spawn(handle_agent_bridge(
                    server,
                    sessions,
                    std::sync::Arc::new(crate::managed_worker::WorkerTable::default()),
                    managed,
                    std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default()),
                    notifier,
                    shutdown,
                ));
                let mut register: Value =
                    serde_json::from_slice(&pi_registration(Some("pi"))).unwrap();
                if asked {
                    register["whereabouts"] = true.into();
                    register["turn_states"] = true.into();
                }
                write_agent_frame(&mut client, &register).await.unwrap();
                let registered: Value =
                    decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
                (client, registered, shutdown_sender, task)
            }
        };

        // An extension that did not ask is never told: it would refuse the unknown key.
        let (_client, registered, shutdown_sender, task) = connect(false).await;
        assert_eq!(registered["type"], "registered");
        assert!(registered.get("whereabouts").is_none());
        assert!(registered.get("turn_states").is_none());
        shutdown_sender.send(true).unwrap();
        task.await.unwrap().unwrap();

        let (mut client, registered, _shutdown_sender, _task) = connect(true).await;
        assert_eq!(registered["whereabouts"], true);
        assert_eq!(registered["turn_states"], true);
        async fn ask(client: &mut UnixStream, query_id: &str) -> Value {
            write_agent_frame(
                client,
                &serde_json::json!({"v": 1, "type": "whereabouts_query", "query_id": query_id}),
            )
            .await
            .unwrap();
            decode_agent_body(&read_agent_frame(client).await.unwrap()).unwrap()
        }

        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(Duration::ZERO));
        let at_mac = ask(&mut client, "query-one").await;
        assert_eq!(
            at_mac,
            serde_json::json!({"v": 1, "type": "whereabouts", "query_id": "query-one"})
        );

        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(Duration::from_secs(600)));
        sessions.whereabouts().note_device_input();
        let away = ask(&mut client, "query-two").await;
        assert_eq!(away["query_id"], "query-two");
        assert!(
            away["note"]
                .as_str()
                .is_some_and(|note| note.contains("away from this Mac")),
            "{away}"
        );
        assert!(ask(&mut client, "query-three").await.get("note").is_none());

        write_agent_frame(
            &mut client,
            &serde_json::json!({"v": 1, "type": "context_reset"}),
        )
        .await
        .unwrap();
        assert_eq!(ask(&mut client, "query-four").await["note"], away["note"]);
    }

    /// Spec 025: a command from the phone is evidence the person is on it, whether or not the
    /// session it names can take it.
    #[tokio::test]
    async fn a_phone_command_counts_as_device_input() {
        use crate::whereabouts::HostInput;
        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(std::time::Duration::from_secs(600)));
        assert_eq!(sessions.whereabouts().observe().await.location(), None);
        let receipt = sessions
            .submit_command(crate::agent_protocol::AgentCommand {
                v: 1,
                command_id: "command-a".into(),
                session_id: "session-a".into(),
                snapshot_epoch: 1,
                expected_generation: 1,
                expected_revision: None,
                kind: crate::agent_protocol::AgentCommandKind::Prompt {
                    text: "Synthetic.".into(),
                },
            })
            .await;
        assert_eq!(receipt.state, "unavailable");
        assert_eq!(
            sessions.whereabouts().observe().await.location(),
            Some(crate::whereabouts::Location::Away)
        );
    }

    #[tokio::test]
    async fn transient_agy_connection_registers_applies_whereabouts_and_completes_turn() {
        use crate::agy_adapter::PINNED_AGY_VERSION;
        use crate::whereabouts::HostInput;

        // A native test runner is not an interactive `agy` binary, so the TUI route guard
        // refuses it (matching Codex's fail-closed native argument policy).
        assert!(!process_looks_like_tui(std::process::id(), "agy").await);

        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        sessions
            .whereabouts()
            .set_host_input(HostInput::IdleFor(std::time::Duration::from_secs(600)));
        sessions.whereabouts().note_device_input();
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let notifier = Notifier::new(
            std::sync::Arc::new(parking_lot::Mutex::new(
                crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                    .unwrap(),
            )),
            "fixture-host".into(),
        );
        let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());

        let register_body = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": "agy",
            "adapter_version": PINNED_AGY_VERSION,
            "mode": "tui_hook",
            "session_id": "11111111-2222-4333-8444-555555555555",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Fixture workspace",
            "workspace_path": "/private/synthetic/Fixture workspace"
        }))
        .unwrap();
        let selected = AgentAdapterRegistry::production()
            .select(&register_body, Some(std::process::id()))
            .unwrap();
        assert_eq!(selected.codec.id(), "agy");
        assert_eq!(
            selected.codec.connection_kind(),
            AdapterConnectionKind::TransientEvent
        );

        let registered = sessions
            .register_observer(selected.registration)
            .await
            .unwrap();
        let session_id = registered.session_id.clone();

        let send_event = |event: Value| {
            let sessions = sessions.clone();
            let managed = managed.clone();
            let notifier = notifier.clone();
            let adoptions = adoptions.clone();
            let registered = registered.clone();
            async move {
                let (server, mut client) = UnixStream::pair().unwrap();
                let (_shutdown_sender, shutdown) = watch::channel(false);
                let agent = AgentProcessIdentity {
                    thread_id: "11111111-2222-4333-8444-555555555555".into(),
                    process_id: std::process::id(),
                    codex_home: None,
                    shared_hook: None,
                };
                let task = tokio::spawn(async move {
                    handle_transient_agent_event(
                        server,
                        sessions,
                        adoptions,
                        notifier,
                        &managed,
                        shutdown,
                        selected.codec,
                        registered,
                        None,
                        agent,
                    )
                    .await
                });
                write_agent_frame(&mut client, &event).await.unwrap();
                let applied: Value =
                    decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
                assert_eq!(applied["type"], "event_applied");
                task.await.unwrap().unwrap();
                applied
            }
        };

        let prompt_ack = send_event(serde_json::json!({
            "v": 1,
            "type": "upsert_entry",
            "entry": {
                "source_id": "agy.step.0",
                "source_revision": 1,
                "timestamp": 1,
                "state": "complete",
                "kind": "user_message",
                "body": { "type": "text", "text": "Inspect the repo" },
                "truncation": { "truncated": false, "reason_code": null, "original_bytes": null }
            }
        }))
        .await;
        assert!(
            prompt_ack["additional_context"]
                .as_str()
                .is_some_and(|note| note.contains("away from this Mac")),
            "expected Spec 025 whereabouts note on agy user prompt: {prompt_ack:?}"
        );

        let running_ack = send_event(serde_json::json!({
            "v": 1,
            "type": "turn",
            "turn": { "state": "running", "run_id": "agy-run-1", "activity": "responding" }
        }))
        .await;
        assert!(running_ack.get("additional_context").is_none());

        let _ = send_event(serde_json::json!({
            "v": 1,
            "type": "turn",
            "turn": { "state": "completed", "run_id": "agy-run-1" }
        }))
        .await;

        let snapshot = sessions.snapshot(&session_id).unwrap();
        assert_eq!(snapshot.adapter.family, "Agy");
        assert_eq!(snapshot.capabilities.history, "live_tail");
        assert_eq!(snapshot.timeline_window.entries.len(), 1);
        assert_eq!(
            snapshot.timeline_window.entries[0].body,
            TimelineBody::Text {
                text: "Inspect the repo".into()
            }
        );
        assert_eq!(
            snapshot.turn,
            TurnState::Completed {
                run_id: Some("agy-run-1".into())
            }
        );
    }

    #[tokio::test]
    async fn agy_subagent_child_activity_projects_onto_parent_without_clobbering_binding() {
        use crate::agy_adapter::PINNED_AGY_VERSION;

        let temporary = tempdir().unwrap();
        let sessions = AgentSessionSupervisor::load(
            &temporary.path().join("agent-metadata.json"),
            WorkspaceConfig::with_binary_dirs(Vec::new()),
        )
        .unwrap();
        let managed = crate::managed_session::ManagedSessionDirectory::load(
            &temporary.path().join("agent-managed.json"),
            temporary.path(),
            crate::managed_session::ManagedLauncher::Fake(Default::default()),
        )
        .unwrap();
        let notifier = Notifier::new(
            std::sync::Arc::new(parking_lot::Mutex::new(
                crate::storage::PairedDeviceStore::load(temporary.path().join("paired.json"))
                    .unwrap(),
            )),
            "fixture-host".into(),
        );
        let adoptions = std::sync::Arc::new(crate::codex_adopted::AdoptionRegistry::default());

        let parent_id = "11111111-2222-4333-8444-555555555555";
        let parent_register = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": "agy",
            "adapter_version": PINNED_AGY_VERSION,
            "mode": "tui_hook",
            "session_id": parent_id,
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Parent workspace",
            "workspace_path": "/private/synthetic/Parent workspace"
        }))
        .unwrap();
        let selected = AgentAdapterRegistry::production()
            .select(&parent_register, Some(std::process::id()))
            .unwrap();
        let registered = sessions
            .register_observer(selected.registration)
            .await
            .unwrap();
        let session_id = registered.session_id.clone();

        let send = |reg_body: Vec<u8>, event: Value| {
            let sessions = sessions.clone();
            let managed = managed.clone();
            let notifier = notifier.clone();
            let adoptions = adoptions.clone();
            async move {
                let selected = AgentAdapterRegistry::production()
                    .select(&reg_body, Some(std::process::id()))
                    .unwrap();
                let registered = sessions
                    .register_observer(selected.registration)
                    .await
                    .unwrap();
                let (server, mut client) = UnixStream::pair().unwrap();
                let (_shutdown_sender, shutdown) = watch::channel(false);
                let agent = AgentProcessIdentity {
                    thread_id: parent_id.into(),
                    process_id: std::process::id(),
                    codex_home: None,
                    shared_hook: None,
                };
                let task = tokio::spawn(async move {
                    handle_transient_agent_event(
                        server,
                        sessions,
                        adoptions,
                        notifier,
                        &managed,
                        shutdown,
                        selected.codec,
                        registered,
                        None,
                        agent,
                    )
                    .await
                });
                write_agent_frame(&mut client, &event).await.unwrap();
                let applied: Value =
                    decode_agent_body(&read_agent_frame(&mut client).await.unwrap()).unwrap();
                assert_eq!(applied["type"], "event_applied");
                task.await.unwrap().unwrap();
            }
        };

        // Parent turn starts.
        send(
            parent_register.clone(),
            serde_json::json!({
                "v": 1,
                "type": "turn",
                "turn": { "state": "running", "run_id": "agy-parent-run", "activity": "responding" }
            }),
        )
        .await;

        // Subagent projects ChildActivity onto the parent root session with omitted workspace.
        let child_register = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "type": "register",
            "adapter": "agy",
            "adapter_version": PINNED_AGY_VERSION,
            "mode": "tui_hook",
            "session_id": parent_id,
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Workspace",
            "workspace_path": ""
        }))
        .unwrap();
        send(
            child_register.clone(),
            serde_json::json!({
                "v": 1,
                "type": "child_activity",
                "report": { "ids": ["child-sub-1"], "state": "started", "observed_us": 100 }
            }),
        )
        .await;
        send(
            child_register.clone(),
            serde_json::json!({
                "v": 1,
                "type": "child_activity",
                "report": { "ids": ["child-sub-1"], "state": "observed", "observed_us": 200 }
            }),
        )
        .await;
        send(
            child_register.clone(),
            serde_json::json!({
                "v": 1,
                "type": "child_activity",
                "report": { "ids": ["child-sub-1"], "state": "progress", "observed_us": 300 }
            }),
        )
        .await;

        // Zero competing root registrations, and parent workspace is preserved.
        assert_eq!(sessions.active_count(), 1);
        assert_eq!(
            sessions.workspace_path(&session_id).as_deref(),
            Some("/private/synthetic/Parent workspace")
        );
        assert_eq!(
            sessions.list().sessions[0].workspace_display,
            "Parent workspace"
        );

        // Parent stops while child is still active -> stays Running { activity: "subagents" }.
        send(
            parent_register.clone(),
            serde_json::json!({
                "v": 1,
                "type": "turn",
                "turn": { "state": "completed", "run_id": "agy-parent-run" }
            }),
        )
        .await;
        let while_child_active = sessions.snapshot(&session_id).unwrap();
        assert_eq!(
            while_child_active.turn,
            TurnState::Running {
                run_id: "agy-parent-run".into(),
                activity: "subagents".into(),
            }
        );

        // Subagent finishes -> parent turn settles to Completed.
        send(
            child_register,
            serde_json::json!({
                "v": 1,
                "type": "child_activity",
                "report": { "ids": ["child-sub-1"], "state": "finished", "observed_us": 400 }
            }),
        )
        .await;
        let after_child_done = sessions.snapshot(&session_id).unwrap();
        assert_eq!(
            after_child_done.turn,
            TurnState::Completed {
                run_id: Some("agy-parent-run".into())
            }
        );
        assert_eq!(sessions.active_count(), 1);
    }

    /// OpenCode's plugin refuses a `registered` carrying any key it does not know, and its Bun test
    /// proves it accepts the shared fixture's `registered`. Production must send exactly that.
    #[test]
    fn the_opencode_registered_reply_is_the_one_the_plugin_accepts() {
        let fixture: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase9/opencode-bridge-v1.json"
        )))
        .unwrap();
        let expected = &fixture["registered"];
        let first = serde_json::to_vec(&fixture["register"]).unwrap();
        let session = RegisteredAgentSession {
            session_id: expected["session_id"].as_str().unwrap().into(),
            process_generation: expected["process_generation"].as_u64().unwrap(),
            snapshot_epoch: expected["snapshot_epoch"].as_u64().unwrap(),
            disconnect_token: "never-sent".into(),
        };
        let reply = registered_reply(
            &crate::opencode_adapter::OpencodeAttachedAdapter,
            &session,
            &first,
        )
        .unwrap();
        assert_eq!(&reply, expected);
    }
}
