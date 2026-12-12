//! Native Codex peer delegation worker (Spec 026 / Spec 013 §5–§6).
//!
//! One supervised `codex app-server` child serves one delegated thread created for a linked peer.
//! Two watches keep answering the ownership question while the hold lasts: the descriptor watch
//! (a sustained rollout holder outside our child's tree is a human terminal), and the foreign-hook
//! watch (an external app-server writer betrays itself through the hooks it fires). On either
//! signal — or on explicit peer stop — Ciao yields cleanly.

use std::{
    collections::{HashMap, VecDeque},
    ffi::OsStr,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::{sync::mpsc, time};

use crate::{
    agent_protocol::{
        AgentCapabilities, AgentCommandKind, AgentModelOption, CommandCapabilities,
        InteractionAnswer, InteractionCapabilities, InteractionCapability,
        MAX_MODEL_CATALOGUE_ENTRIES, MAX_RETAINED_TEXT_BYTES, MAX_TOOL_INPUT_PREVIEW_BYTES,
        MAX_TOOL_RESULT_PREVIEW_BYTES, Observation, PendingInteraction, ResponseChoice,
        ResponseSchema, TerminalFallback, TimelineBody, ToolTimelineBody, TurnState,
        VendorVersionState,
    },
    agent_session::{
        AgentSessionSupervisor, BridgeCommandEnvelope, NormalizedRegistration, NormalizedTextDelta,
        NormalizedTimelineEntry, RegisteredAgentSession,
    },
    codex_adapter::codex_run_id,
    codex_app_server::{AppServerConnection, AppServerEvent},
    codex_history,
    hook_common::{bounded_preview, bounded_text, keyed_digest, no_truncation, unix_now},
};

const CODEX_ADOPTED_DOMAIN: &[u8] = b"ciao-codex-adopted-v1\0";
/// How often the descriptor watch re-asks the kernel while a thread is held.
const DESCRIPTOR_WATCH_INTERVAL: Duration = Duration::from_secs(5);
/// The three decisions Ciao understands, in the order a card offers them.
const KNOWN_DECISIONS: [&str; 3] = ["accept", "acceptForSession", "decline"];

/// Why a delegated Codex worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseReason {
    ForeignTerminal,
    ForeignWriter,
    ConnectionLost,
    PeerStop,
}

impl ReleaseReason {
    fn token(self) -> &'static str {
        match self {
            Self::ForeignTerminal => "foreign_terminal",
            Self::ForeignWriter => "foreign_writer",
            Self::PeerStop => "stopped",
            Self::ConnectionLost => "connection_lost",
        }
    }
}

/// A sustained rollout holder outside our own child's process tree — the foreign-terminal signal.
async fn foreign_rollout_holder(rollout: &Path, own_child: Option<u32>) -> bool {
    let Ok(first) = rollout_holders(rollout).await else {
        return false;
    };
    let mut suspects = Vec::new();
    for pid in first {
        if !is_own_process(pid, own_child).await {
            suspects.push(pid);
        }
    }
    if suspects.is_empty() {
        return false;
    }
    time::sleep(Duration::from_millis(750)).await;
    let Ok(second) = rollout_holders(rollout).await else {
        return false;
    };
    for pid in second {
        if suspects.contains(&pid) && !is_own_process(pid, own_child).await {
            return true;
        }
    }
    false
}

async fn is_own_process(pid: u32, own_child: Option<u32>) -> bool {
    match own_child {
        Some(child) => pid == child || crate::process::descends_from(pid, child).await,
        None => false,
    }
}

const ROLLOUT_LSOF_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LSOF_STDOUT_BYTES: usize = 64 * 1024;
const MAX_RUNTIME_EVIDENCE_BYTES: u64 = 16 * 1024;
const MAX_TRACKED_REVISIONS: usize = 4096;
const MAX_CODEX_THREAD_ID_BYTES: usize = 240;

/// PIDs of live processes holding `rollout` open, from the kernel via lsof.
pub(crate) async fn rollout_holders(rollout: &Path) -> Result<Vec<u32>> {
    let lsof = crate::process::lsof_binary()
        .ok_or_else(|| anyhow!("ask the kernel who holds the rollout (lsof unavailable)"))?;
    let output = crate::process::run_bounded_inheriting(
        lsof,
        &[OsStr::new("-t"), OsStr::new("--"), rollout.as_os_str()],
        ROLLOUT_LSOF_TIMEOUT,
        MAX_LSOF_STDOUT_BYTES,
    )
    .await
    .context("ask the kernel who holds the rollout (lsof)")?;
    if output.stdout_truncated {
        bail!("lsof output exceeded bound while inspecting rollout holders");
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect())
}

/// Where the binary evidence lives: `codex-runtime.json` beside the agent metadata.
pub(crate) fn runtime_file(paths: &crate::storage::CiaoPaths) -> PathBuf {
    paths
        .agent_metadata_file
        .with_file_name("codex-runtime.json")
}

/// The binary a previous registration proved, read off disk.
pub(crate) fn recorded_binary_evidence(runtime_file: &std::path::Path) -> Option<PathBuf> {
    crate::storage::validate_private_file(runtime_file).ok()?;
    let file = std::fs::File::open(runtime_file).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_RUNTIME_EVIDENCE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_RUNTIME_EVIDENCE_BYTES {
        return None;
    }
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value["binary"].as_str().map(PathBuf::from))
        .filter(|path| path.is_absolute())
}

/// Tracks active peer Codex workers and the last Codex binary proven by an authenticated hook
/// registration (`codex-runtime.json`).
#[derive(Default, Debug)]
pub(crate) struct AdoptionRegistry {
    inner: Mutex<HashMap<String, AdoptionHandle>>,
    runtime_file: Option<PathBuf>,
    binary: Mutex<Option<PathBuf>>,
}

pub(crate) fn codex_conversation_session_id(thread_id: &str) -> String {
    format!(
        "codex-adopted-{}",
        keyed_digest(CODEX_ADOPTED_DOMAIN, "conversation", thread_id)
    )
}

fn valid_codex_thread_id(thread_id: &str) -> bool {
    !thread_id.is_empty()
        && thread_id.len() <= MAX_CODEX_THREAD_ID_BYTES
        && thread_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

struct HeldThread {
    registry: std::sync::Arc<AdoptionRegistry>,
    thread_id: String,
}

impl Drop for HeldThread {
    fn drop(&mut self) {
        self.registry.remove(&self.thread_id);
    }
}

#[derive(Debug)]
struct AdoptionHandle {
    session_id: String,
    child_pid: Option<u32>,
    release: mpsc::Sender<ReleaseReason>,
}

impl AdoptionRegistry {
    #[cfg(test)]
    pub(crate) fn watch_foreign_test_writer(
        &self,
        thread_id: &str,
    ) -> mpsc::Receiver<ReleaseReason> {
        let (tx, rx) = mpsc::channel(1);
        self.claim(thread_id, "held", None, tx).unwrap();
        rx
    }

    fn claim(
        &self,
        thread_id: &str,
        session_id: &str,
        child_pid: Option<u32>,
        release: mpsc::Sender<ReleaseReason>,
    ) -> Result<()> {
        let mut inner = self.inner.lock().expect("adoption registry lock");
        if inner.contains_key(thread_id) {
            bail!("this conversation is already active");
        }
        inner.insert(
            thread_id.to_owned(),
            AdoptionHandle {
                session_id: session_id.to_owned(),
                child_pid,
                release,
            },
        );
        Ok(())
    }

    fn remove(&self, thread_id: &str) {
        self.inner
            .lock()
            .expect("adoption registry lock")
            .remove(thread_id);
    }

    #[cfg(test)]
    pub(crate) fn session_for(&self, thread_id: &str) -> Option<String> {
        self.inner
            .lock()
            .expect("adoption registry lock")
            .get(thread_id)
            .map(|handle| handle.session_id.clone())
    }

    pub(crate) fn request_release(&self, thread_id: &str, reason: ReleaseReason) {
        let sender = self
            .inner
            .lock()
            .expect("adoption registry lock")
            .get(thread_id)
            .map(|handle| handle.release.clone());
        if let Some(sender) = sender {
            let _ = sender.try_send(reason);
        }
    }

    pub(crate) fn peer_sessions(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("adoption registry lock")
            .values()
            .map(|handle| handle.session_id.clone())
            .collect()
    }

    pub(crate) fn peer_worker(&self, session: &str) -> Option<mpsc::Sender<ReleaseReason>> {
        self.inner
            .lock()
            .expect("adoption registry lock")
            .values()
            .find(|handle| handle.session_id == session)
            .map(|handle| handle.release.clone())
    }

    pub(crate) fn load(runtime_file: PathBuf) -> Self {
        let binary = recorded_binary_evidence(&runtime_file);
        Self {
            inner: Mutex::new(HashMap::new()),
            runtime_file: Some(runtime_file),
            binary: Mutex::new(binary),
        }
    }

    pub(crate) fn record_binary_evidence(&self, binary: PathBuf) {
        if !binary.is_absolute() {
            return;
        }
        {
            let mut recorded = self.binary.lock().expect("binary evidence lock");
            if recorded.as_ref() == Some(&binary) {
                return;
            }
            *recorded = Some(binary.clone());
        }
        if let Some(file) = &self.runtime_file {
            if let Some(parent) = file.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let payload = serde_json::json!({"binary": binary}).to_string();
            if let Err(error) = crate::storage::atomic_write_private(file, payload.as_bytes()) {
                tracing::debug!(target: "codex_adopted", %error, "persisting binary evidence failed");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn recorded_binary(&self) -> Option<PathBuf> {
        self.binary
            .lock()
            .expect("binary evidence lock")
            .clone()
            .filter(|path| path.exists())
    }

    pub(crate) fn note_hook_event(&self, thread_id: &str, process_id: u32) {
        let sender = {
            let inner = self.inner.lock().expect("adoption registry lock");
            match inner.get(thread_id) {
                Some(handle) if handle.child_pid != Some(process_id) => {
                    Some(handle.release.clone())
                }
                _ => None,
            }
        };
        if let Some(sender) = sender {
            let _ = sender.try_send(ReleaseReason::ForeignWriter);
        }
    }
}

pub(crate) struct ModelSurface {
    pub(crate) current: Option<String>,
    pub(crate) effort: Option<String>,
    pub(crate) catalogue: Vec<AgentModelOption>,
}

impl ModelSurface {
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            current: None,
            effort: None,
            catalogue: Vec::new(),
        }
    }
}

fn catalogue_from_model_list(response: &Value) -> Vec<AgentModelOption> {
    let Some(data) = response["data"].as_array() else {
        return Vec::new();
    };
    data.iter()
        .filter(|row| !row["hidden"].as_bool().unwrap_or(false))
        .filter_map(|row| {
            let value = row["id"].as_str()?.to_owned();
            let display_name = row["displayName"].as_str().unwrap_or(&value).to_owned();
            let supported_effort_levels: Vec<String> = row["supportedReasoningEfforts"]
                .as_array()
                .map(|efforts| {
                    efforts
                        .iter()
                        .filter_map(|effort| effort["reasoningEffort"].as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let option = AgentModelOption {
                value,
                display_name,
                supports_effort: !supported_effort_levels.is_empty(),
                supported_effort_levels,
            };
            option.validate().ok().map(|()| option)
        })
        .take(MAX_MODEL_CATALOGUE_ENTRIES)
        .collect()
}

async fn model_surface(connection: &AppServerConnection, resumed: &Value) -> ModelSurface {
    let current = resumed["model"]
        .as_str()
        .filter(|model| crate::agent_protocol::valid_model_id(model).is_ok())
        .map(str::to_owned);
    let effort = resumed["reasoningEffort"]
        .as_str()
        .filter(|effort| crate::agent_protocol::valid_token(effort).is_ok())
        .map(str::to_owned);
    let catalogue = match connection.request("model/list", json!({})).await {
        Ok(response) => catalogue_from_model_list(&response),
        Err(error) => {
            tracing::debug!(target: "codex_adopted", %error, "model/list failed; no catalogue");
            Vec::new()
        }
    };
    ModelSurface {
        current,
        effort,
        catalogue,
    }
}

pub(crate) struct AdoptParams {
    pub(crate) thread_id: String,
    pub(crate) rollout: Option<PathBuf>,
    pub(crate) workspace_display: String,
    pub(crate) workspace_path: Option<String>,
    pub(crate) adapter_version: String,
}

#[derive(Debug, Clone, Copy)]
enum StartFailure {
    AlreadyActive,
    NoContent,
    Vendor,
}

impl StartFailure {
    fn reason_code(self) -> &'static str {
        match self {
            Self::AlreadyActive => "already_live",
            Self::NoContent => "no_content",
            Self::Vendor => "adoption_failed",
        }
    }
}

/// Creates a fresh Codex thread for a linked peer and keeps its app-server connection as writer.
pub(crate) async fn start_peer(
    supervisor: AgentSessionSupervisor,
    registry: std::sync::Arc<AdoptionRegistry>,
    notifier: crate::notify::Notifier,
    paths: &crate::storage::CiaoPaths,
    workspace: &Path,
    workspace_display: String,
) -> std::result::Result<RegisteredAgentSession, &'static str> {
    let binary = crate::codex_integration::codex_binary(paths)
        .and_then(|path| path.canonicalize().ok())
        .ok_or("codex_unavailable")?;
    let version = crate::codex_hook::probe_binary_version(binary.clone(), Duration::from_secs(5))
        .await
        .map_err(|_| "codex_unavailable")?;
    let version_state = if crate::codex_integration::codex_version_supported(&version) {
        VendorVersionState::Grounded
    } else if crate::codex_carry::admit_binary(paths, &version, &binary)
        .await
        .unwrap_or(false)
    {
        VendorVersionState::Carried
    } else {
        return Err("unsupported_version");
    };
    let (connection, events) = AppServerConnection::connect_in_workspace(&binary, Some(workspace))
        .await
        .map_err(|_| "codex_unavailable")?;
    let started = connection
        .request("thread/start", json!({"cwd": workspace}))
        .await
        .map_err(|_| "codex_start_failed")?;
    let thread = &started["thread"];
    let thread_id = thread["id"]
        .as_str()
        .filter(|id| valid_codex_thread_id(id))
        .ok_or("invalid_codex_thread")?;
    let rollout = thread["path"]
        .as_str()
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or("invalid_codex_thread")?;
    let params = AdoptParams {
        thread_id: thread_id.into(),
        rollout: Some(rollout),
        workspace_display,
        workspace_path: Some(workspace.to_str().ok_or("unknown_workspace")?.into()),
        adapter_version: version,
    };
    hold_thread(
        supervisor,
        registry,
        notifier,
        params,
        (connection, events),
        started,
        version_state,
    )
    .await
    .map_err(StartFailure::reason_code)
}

async fn hold_thread(
    supervisor: AgentSessionSupervisor,
    registry: std::sync::Arc<AdoptionRegistry>,
    notifier: crate::notify::Notifier,
    params: AdoptParams,
    (mut connection, events): (AppServerConnection, mpsc::Receiver<AppServerEvent>),
    resumed: Value,
    version_state: VendorVersionState,
) -> std::result::Result<RegisteredAgentSession, StartFailure> {
    let rollout = params.rollout.clone().ok_or(StartFailure::NoContent)?;
    let history = codex_history::map_thread_history(&resumed, "");
    let models = model_surface(&connection, &resumed).await;

    let (command_sender, command_receiver) = mpsc::channel::<BridgeCommandEnvelope>(16);
    let mut registration = adopted_registration(&params, &models);
    registration.version_state = version_state.token().into();
    registration.process_nonce =
        keyed_digest(CODEX_ADOPTED_DOMAIN, "peer-launch", &params.thread_id);

    let (release_sender, release_receiver) = mpsc::channel(4);
    registry
        .claim(
            &params.thread_id,
            &registration.upstream_identity,
            connection.pid(),
            release_sender,
        )
        .map_err(|_| StartFailure::AlreadyActive)?;
    let hold = HeldThread {
        registry,
        thread_id: params.thread_id.clone(),
    };
    let registered = match supervisor.register(registration, command_sender).await {
        Ok(registered) => registered,
        Err(_) => {
            connection.shutdown().await;
            return Err(StartFailure::Vendor);
        }
    };
    if supervisor
        .backfill_bridge_history(
            &registered.session_id,
            Some(registered.process_generation),
            history.entries,
            history.complete,
            None,
        )
        .is_err()
    {
        supervisor.end_adopted_session(
            &registered.session_id,
            registered.process_generation,
            "registration_failed",
        );
        connection.shutdown().await;
        return Err(StartFailure::Vendor);
    }
    if let Some(model) = models.current.clone() {
        supervisor.update_bridge_model(&registered.session_id, model);
    }
    if let Some(effort) = models.effort.clone() {
        supervisor.update_bridge_effort(&registered.session_id, effort);
    }
    if !models.catalogue.is_empty() {
        supervisor.update_bridge_model_catalogue(&registered.session_id, models.catalogue.clone());
    }

    let result = registered.clone();
    tokio::spawn(run_adopted(AdoptedRuntime {
        supervisor,
        hold,
        notifier,
        connection,
        events,
        commands: command_receiver,
        release: release_receiver,
        registered,
        rollout,
        models,
        carries_whereabouts: carries_whereabouts(&params.adapter_version),
    }));
    Ok(result)
}

const FIRST_CODEX_WITH_TURN_CONTEXT: (u32, u32, u32) = (0, 163, 0);
const WHEREABOUTS_CONTEXT_SOURCE: &str = "ciao.whereabouts";

fn carries_whereabouts(version: &str) -> bool {
    crate::agent_protocol::parse_version(version)
        .is_some_and(|version| version >= FIRST_CODEX_WITH_TURN_CONTEXT)
}

fn turn_params(mut params: Value, note: Option<&str>) -> Value {
    if let (Some(note), Some(object)) = (note, params.as_object_mut()) {
        object.insert(
            "additionalContext".into(),
            json!({ WHEREABOUTS_CONTEXT_SOURCE: { "kind": "application", "value": note } }),
        );
    }
    params
}

fn adopted_compatible(version: &str) -> bool {
    crate::agent_protocol::version_major_matches(
        version,
        crate::codex_adapter::PINNED_CODEX_VERSION,
    ) || crate::agent_protocol::parse_version(version).is_none()
}

pub(crate) fn adopted_registration(
    params: &AdoptParams,
    models: &ModelSurface,
) -> NormalizedRegistration {
    let compatible = adopted_compatible(&params.adapter_version);
    NormalizedRegistration {
        route_source: crate::agent_protocol::RouteSource::DirectProcess,
        history_boundary: None,
        upstream_identity: codex_conversation_session_id(&params.thread_id),
        process_nonce: keyed_digest(CODEX_ADOPTED_DOMAIN, "nonce", &params.thread_id),
        process_id: std::process::id(),
        adapter_family: "Codex".into(),
        adapter_version: params.adapter_version.clone(),
        topology: "adopted".into(),
        compatible,
        version_state: if compatible {
            "grounded"
        } else {
            "unsupported"
        }
        .into(),
        tested_version: crate::codex_adapter::PINNED_CODEX_VERSION.into(),
        workspace_display: params.workspace_display.clone(),
        workspace_path: params.workspace_path.clone(),
        observation: Observation {
            coverage: "authoritative".into(),
            reason_code: if compatible {
                "adopted_stream"
            } else {
                "adapter_version_unsupported"
            }
            .into(),
            last_authoritative_at: Some(unix_now()),
        },
        turn: TurnState::Idle,
        capabilities: AgentCapabilities {
            history: "live_tail".into(),
            commands: if compatible {
                CommandCapabilities {
                    prompt: true,
                    steer: true,
                    follow_up: false,
                    interrupt: true,
                    permission_mode: false,
                    model: !models.catalogue.is_empty(),
                    effort: models.catalogue.iter().any(|option| option.supports_effort),
                }
            } else {
                CommandCapabilities::none()
            },
            interactions: if compatible {
                InteractionCapabilities {
                    permission: InteractionCapability {
                        enabled: true,
                        max_questions: 1,
                        max_options_per_question: 4,
                        allows_free_text: false,
                    },
                    ..InteractionCapabilities::none()
                }
            } else {
                InteractionCapabilities::none()
            },
            pending_rehydration: if compatible {
                "current_process"
            } else {
                "none"
            }
            .into(),
            terminal_continuity: "unavailable".into(),
        },
        control_owner: "none".into(),
    }
}

struct AdoptedRuntime {
    supervisor: AgentSessionSupervisor,
    hold: HeldThread,
    notifier: crate::notify::Notifier,
    connection: AppServerConnection,
    events: mpsc::Receiver<AppServerEvent>,
    commands: mpsc::Receiver<BridgeCommandEnvelope>,
    release: mpsc::Receiver<ReleaseReason>,
    registered: RegisteredAgentSession,
    rollout: PathBuf,
    models: ModelSurface,
    carries_whereabouts: bool,
}

#[derive(Default)]
struct TurnTracking {
    vendor_turn_id: Option<String>,
    revisions: HashMap<String, u64>,
    revision_order: VecDeque<String>,
    approvals: HashMap<String, (Value, Vec<String>)>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn run_adopted(mut runtime: AdoptedRuntime) {
    let session = runtime.registered.session_id.clone();
    let mut tracking = TurnTracking::default();
    let (foreign_tx, mut foreign_rx) = mpsc::channel::<()>(1);
    let watcher_rollout = runtime.rollout.clone();
    let watcher_pid = runtime.connection.pid();
    let _foreign_watcher = AbortOnDrop(tokio::spawn(async move {
        let mut watch = time::interval(DESCRIPTOR_WATCH_INTERVAL);
        watch.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        watch.tick().await;
        loop {
            watch.tick().await;
            if foreign_rollout_holder(&watcher_rollout, watcher_pid).await {
                let _ = foreign_tx.send(()).await;
                break;
            }
        }
    }));
    let mut watch_open = true;

    let reason = loop {
        tokio::select! {
            event = runtime.events.recv() => match event {
                Some(AppServerEvent::Notification { method, params }) => {
                    on_notification(&runtime, &mut tracking, &method, &params).await;
                }
                Some(AppServerEvent::ServerRequest { id, method, params }) => {
                    on_server_request(&runtime, &session, &mut tracking, id, &method, &params).await;
                }
                Some(AppServerEvent::Closed { reason }) => {
                    tracing::warn!(target: "codex_adopted", %reason, "adopted app-server closed");
                    break ReleaseReason::ConnectionLost;
                }
                None => break ReleaseReason::ConnectionLost,
            },
            envelope = runtime.commands.recv() => match envelope {
                Some(envelope) => {
                    on_command(&mut runtime, &session, &mut tracking, envelope).await;
                }
                None => break ReleaseReason::ConnectionLost,
            },
            requested = runtime.release.recv() => {
                break requested.unwrap_or(ReleaseReason::PeerStop);
            },
            foreign = foreign_rx.recv(), if watch_open => match foreign {
                Some(()) => break ReleaseReason::ForeignTerminal,
                None => watch_open = false,
            },
        }
    };
    release(runtime, tracking, reason).await;
}

async fn release(mut runtime: AdoptedRuntime, tracking: TurnTracking, reason: ReleaseReason) {
    let session = runtime.registered.session_id.clone();
    if matches!(
        reason,
        ReleaseReason::ForeignTerminal | ReleaseReason::ForeignWriter | ReleaseReason::PeerStop
    ) && let Some(turn) = tracking.vendor_turn_id.clone()
    {
        let _ = runtime
            .connection
            .request(
                "turn/interrupt",
                json!({"threadId": runtime.hold.thread_id, "turnId": turn}),
            )
            .await;
    }

    runtime.connection.shutdown().await;
    tracing::info!(
        target: "codex_adopted",
        reason = reason.token(),
        dropped_deltas = runtime.connection.dropped_deltas(),
        "delegated Codex session released"
    );
    runtime.supervisor.end_adopted_session(
        &session,
        runtime.registered.process_generation,
        reason.token(),
    );
}

fn child_key(thread_id: &str) -> String {
    keyed_digest(CODEX_ADOPTED_DOMAIN, "child", thread_id)
}

fn child_thread_status(status: &Value) -> Option<crate::child_activity::ChildState> {
    use crate::child_activity::ChildState::*;
    match status["type"].as_str()? {
        "active"
            if status["activeFlags"].as_array()?.iter().any(|f| {
                matches!(f.as_str(), Some("waitingOnApproval" | "waitingOnUserInput"))
            }) =>
        {
            Some(Waiting)
        }
        "active" => Some(Started),
        "idle" | "systemError" => Some(Finished),
        _ => None,
    }
}

fn adopted_child_items<'a>(
    item: &'a Value,
    out: &mut Vec<(&'a str, crate::child_activity::ChildState)>,
) {
    use crate::child_activity::ChildState::*;
    match item["type"].as_str() {
        Some("subAgentActivity") => {
            if let Some(id) = item["agentThreadId"].as_str() {
                match item["kind"].as_str() {
                    Some("started") => out.push((id, Started)),
                    Some("completed") => out.push((id, Finished)),
                    _ => {}
                }
            }
        }
        Some("collabAgentToolCall") => {
            if let Some(states) = item["agentsStates"].as_object() {
                for (id, value) in states {
                    match value["status"].as_str() {
                        Some("pendingInit" | "running") => out.push((id, Observed)),
                        Some("completed" | "interrupted" | "errored" | "shutdown") => {
                            out.push((id, Finished))
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

async fn on_notification(
    runtime: &AdoptedRuntime,
    tracking: &mut TurnTracking,
    method: &str,
    params: &Value,
) {
    let supervisor = &runtime.supervisor;
    let session = &runtime.registered.session_id;
    tracing::debug!(%method, "app-server notification");
    let root = &runtime.hold.thread_id;
    let mut observations = Vec::new();
    if method == "thread/started" {
        let thread = &params["thread"];
        if let (Some(id), Some(parent)) = (thread["id"].as_str(), thread["parentThreadId"].as_str())
            && (parent == root || supervisor.knows_child(&runtime.registered, &child_key(parent)))
        {
            observations.push((
                id,
                child_thread_status(&thread["status"])
                    .unwrap_or(crate::child_activity::ChildState::Unobserved),
            ));
        }
    }
    let thread = params["threadId"].as_str();
    let own = thread == Some(root.as_str());
    let child =
        thread.filter(|id| !own && supervisor.knows_child(&runtime.registered, &child_key(id)));
    if let Some(id) = child {
        use crate::child_activity::ChildState;
        let state = match method {
            "thread/status/changed" => child_thread_status(&params["status"]),
            "turn/started" => Some(ChildState::Started),
            "turn/completed" | "turn/failed" => Some(ChildState::Finished),
            _ => None,
        };
        if let Some(state) = state {
            observations.push((id, state));
        }
    }
    if (own || child.is_some()) && method == "item/completed" {
        adopted_child_items(&params["item"], &mut observations);
    }
    if !observations.is_empty() {
        let stamp = crate::child_activity::observation_time();
        let reports = observations
            .into_iter()
            .filter(|(id, _)| *id != root && crate::agent_protocol::valid_opaque_id(id).is_ok())
            .map(|(id, state)| {
                crate::child_activity::ChildReport::one(child_key(id), state, stamp)
            });
        if let Ok(Some(turn)) = supervisor.note_family_state(&runtime.registered, reports, None)
            && let Some(kind) = crate::agent_attention::attention_kind_for_turn(&turn)
        {
            crate::agent_attention::push_attention(supervisor, &runtime.notifier, session, kind)
                .await;
        }
    }
    if !own {
        return;
    }
    match method {
        "turn/started" => {
            let turn_id = params["turn"]["id"].as_str().unwrap_or_default().to_owned();
            let run_id = codex_run_id(&turn_id);
            tracking.vendor_turn_id = Some(turn_id);
            let _ = supervisor.note_bridge_turn(
                session,
                TurnState::Running {
                    run_id,
                    activity: "responding".into(),
                },
            );
        }
        "turn/completed" | "turn/failed" => {
            let turn = &params["turn"];
            let run_id = turn["id"].as_str().map(codex_run_id);
            let status = turn["status"].as_str().unwrap_or("completed");
            tracking.vendor_turn_id = None;
            let orphaned: Vec<String> = tracking.approvals.drain().map(|(id, _)| id).collect();
            for interaction_id in orphaned {
                let _ =
                    supervisor.resolve_bridge_interaction(session, &interaction_id, "cancelled");
            }
            let state = match status {
                "interrupted" => TurnState::Interrupted { run_id },
                "failed" => TurnState::Failed {
                    run_id,
                    category: "vendor_reported".into(),
                },
                _ => TurnState::Completed { run_id },
            };
            if let Ok(Some(turn)) = supervisor.note_bridge_turn(session, state)
                && let Some(kind) = crate::agent_attention::attention_kind_for_turn(&turn)
            {
                crate::agent_attention::push_attention(
                    supervisor,
                    &runtime.notifier,
                    session,
                    kind,
                )
                .await;
            }
        }
        "item/started" | "item/completed" => {
            let item = &params["item"];
            let complete = method == "item/completed";
            if let Some(entry) = live_item_entry(tracking, item, complete) {
                let _ = supervisor.upsert_bridge_entry(session, entry);
            }
        }
        "item/agentMessage/delta" => {
            let source_id = entry_source_id(params["itemId"].as_str().unwrap_or_default());
            let delta = params["delta"].as_str().unwrap_or_default();
            if delta.is_empty() {
                return;
            }
            let revision = tracking.next_revision(&source_id);
            let (text, truncation) = bounded_text(delta, MAX_RETAINED_TEXT_BYTES);
            let _ = supervisor.append_bridge_text(
                session,
                NormalizedTextDelta {
                    source_id,
                    source_revision: revision,
                    timestamp: unix_now(),
                    kind: "assistant_message".into(),
                    delta: text,
                    final_chunk: false,
                    truncation,
                },
            );
        }
        _ => {}
    }
}

impl TurnTracking {
    fn next_revision(&mut self, source_id: &str) -> u64 {
        if let Some(revision) = self.revisions.get_mut(source_id) {
            *revision = revision.saturating_add(1);
            return *revision;
        }
        while self.revisions.len() >= MAX_TRACKED_REVISIONS {
            let Some(evicted) = self.revision_order.pop_front() else {
                break;
            };
            self.revisions.remove(&evicted);
        }
        let key = source_id.to_owned();
        self.revision_order.push_back(key.clone());
        self.revisions.insert(key, 1);
        1
    }
}

fn entry_source_id(item_id: &str) -> String {
    format!(
        "codex.item.{}",
        keyed_digest(CODEX_ADOPTED_DOMAIN, "item", item_id)
    )
}

fn live_item_entry(
    tracking: &mut TurnTracking,
    item: &Value,
    complete: bool,
) -> Option<NormalizedTimelineEntry> {
    if item["type"] == "subAgentActivity" {
        return None;
    }
    let item_id = item["id"].as_str()?;
    let source_id = entry_source_id(item_id);
    let revision = tracking.next_revision(&source_id);
    let item_kind = item["type"].as_str()?;
    if !crate::codex_adapter::known_thread_item(item_kind) {
        crate::drift::note("codex", "adopted_item", "unknown_item", item_kind, None);
    }
    let projection = (item_kind == "functionCallOutput")
        .then(|| crate::codex_history::function_output(item, complete))
        .flatten();
    let (kind, body, truncation) = match item_kind {
        "functionCallOutput" if projection.is_some() => {
            let (tool, truncation) = projection.unwrap();
            ("tool", TimelineBody::Tool { tool }, truncation)
        }
        "userMessage" => {
            let mut text = crate::codex_history::content_text(item);
            if text.is_empty() {
                text = item["text"].as_str().unwrap_or_default().to_owned();
            }
            let (text, truncation) = bounded_text(&text, MAX_RETAINED_TEXT_BYTES);
            ("user_message", TimelineBody::Text { text }, truncation)
        }
        "agentMessage" => {
            if !complete {
                return None;
            }
            let (text, truncation) = bounded_text(
                item["text"].as_str().unwrap_or_default(),
                MAX_RETAINED_TEXT_BYTES,
            );
            ("assistant_message", TimelineBody::Text { text }, truncation)
        }
        "commandExecution"
        | "fileChange"
        | "mcpToolCall"
        | "dynamicToolCall"
        | "collabAgentToolCall"
        | "webSearch" => {
            let name = match item_kind {
                "commandExecution" => "shell",
                "fileChange" => "apply_patch",
                "webSearch" => "web_search",
                other => other,
            };
            let (input_preview, input_truncated) = bounded_preview(
                item.get("command").or_else(|| item.get("query")),
                MAX_TOOL_INPUT_PREVIEW_BYTES,
            );
            let (result_preview, result_truncated) = if complete {
                bounded_preview(item.get("aggregatedOutput"), MAX_TOOL_RESULT_PREVIEW_BYTES)
            } else {
                (None, false)
            };
            let truncation = crate::hook_common::preview_truncation(
                input_truncated || result_truncated,
                &[
                    item.get("command").or_else(|| item.get("query")),
                    complete.then(|| item.get("aggregatedOutput")).flatten(),
                ],
            );
            (
                "tool",
                TimelineBody::Tool {
                    tool: ToolTimelineBody {
                        name: name.into(),
                        status: if complete {
                            match item["status"].as_str() {
                                Some("failed") => "failed".into(),
                                _ => "completed".into(),
                            }
                        } else {
                            "running".into()
                        },
                        input_preview,
                        result_preview,
                    },
                },
                truncation,
            )
        }
        _ => (
            "unsupported",
            TimelineBody::Unsupported {
                reason_code: "codex_item_unsupported".into(),
            },
            no_truncation(),
        ),
    };
    Some(NormalizedTimelineEntry {
        source_id,
        source_revision: revision,
        timestamp: unix_now(),
        state: if complete { "complete" } else { "streaming" }.into(),
        kind: kind.into(),
        body,
        truncation,
    })
}

async fn on_server_request(
    runtime: &AdoptedRuntime,
    session: &str,
    tracking: &mut TurnTracking,
    id: Value,
    method: &str,
    params: &Value,
) {
    if let Some(thread) = params["threadId"].as_str()
        && thread != runtime.hold.thread_id
        && !runtime
            .supervisor
            .knows_child(&runtime.registered, &child_key(thread))
    {
        let _ = runtime
            .connection
            .refuse(id, "request belongs to a different thread")
            .await;
        return;
    }
    match method {
        "item/commandExecution/requestApproval" | "item/fileChange/requestApproval" => {
            let offered: Vec<String> = match params["availableDecisions"].as_array() {
                Some(available) => KNOWN_DECISIONS
                    .iter()
                    .filter(|known| available.iter().any(|value| value.as_str() == Some(known)))
                    .map(|known| (*known).to_owned())
                    .collect(),
                None => KNOWN_DECISIONS
                    .iter()
                    .map(|known| (*known).to_owned())
                    .collect(),
            };
            if offered.is_empty() {
                let _ = runtime
                    .connection
                    .refuse(id, "no decision Ciao understands is available")
                    .await;
                return;
            }
            let item_id = params["itemId"].as_str().unwrap_or_default();
            let approval_seed = format!("{item_id}:{id}");
            let interaction_id = format!(
                "codex.approval.{}",
                keyed_digest(CODEX_ADOPTED_DOMAIN, "approval", &approval_seed)
            );
            let body = if method.starts_with("item/commandExecution") {
                bounded_preview(params.get("command"), MAX_TOOL_INPUT_PREVIEW_BYTES)
                    .0
                    .unwrap_or_else(|| "Run a command".into())
            } else {
                "Apply the proposed file changes".to_owned()
            };
            let interaction = PendingInteraction {
                interaction_id: interaction_id.clone(),
                interaction_revision: 1,
                kind: "permission".into(),
                blocking: true,
                created_at: unix_now(),
                expires_at: None,
                title: Some(
                    if method.starts_with("item/commandExecution") {
                        "Run command"
                    } else {
                        "Apply file changes"
                    }
                    .into(),
                ),
                body,
                response_schema: ResponseSchema::Choices {
                    minimum: 1,
                    maximum: 1,
                    choices: offered
                        .iter()
                        .map(|decision| ResponseChoice {
                            choice_id: decision.clone(),
                            label: decision_label(decision).into(),
                            description: None,
                            scope: None,
                        })
                        .collect(),
                },
                terminal_fallback: TerminalFallback {
                    continuity: "unavailable".into(),
                    route_id: None,
                    availability_reason: Some("adopted_session".into()),
                },
                state: "pending".into(),
            };
            if runtime
                .supervisor
                .upsert_bridge_interaction(session, interaction)
                .is_ok()
            {
                tracking.approvals.insert(interaction_id, (id, offered));
                crate::agent_attention::push_attention(
                    &runtime.supervisor,
                    &runtime.notifier,
                    session,
                    "permission_prompt",
                )
                .await;
            } else {
                let _ = runtime
                    .connection
                    .refuse(id, "the approval could not be surfaced")
                    .await;
            }
        }
        _ => {
            let _ = runtime
                .connection
                .refuse(id, "this request is not supported natively by Ciao yet")
                .await;
        }
    }
}

fn decision_label(decision: &str) -> &'static str {
    match decision {
        "accept" => "Allow once",
        "acceptForSession" => "Allow for this session",
        "decline" => "Deny",
        _ => "Answer",
    }
}

async fn on_command(
    runtime: &mut AdoptedRuntime,
    session: &str,
    tracking: &mut TurnTracking,
    envelope: BridgeCommandEnvelope,
) {
    let command = envelope.command;
    let command_id = command.command_id.clone();
    if matches!(
        command.kind,
        AgentCommandKind::Prompt { .. } | AgentCommandKind::Steer { .. }
    ) && foreign_rollout_holder(&runtime.rollout, runtime.connection.pid()).await
    {
        let _ = runtime.supervisor.record_bridge_receipt(
            session,
            &command_id,
            "rejected",
            None,
            Some("foreign_terminal"),
        );
        runtime
            .hold
            .registry
            .request_release(&runtime.hold.thread_id, ReleaseReason::ForeignTerminal);
        return;
    }
    let outcome = match &command.kind {
        AgentCommandKind::Prompt { text } | AgentCommandKind::Steer { text } => {
            let note = if runtime.carries_whereabouts {
                runtime.supervisor.whereabouts_context(session).await
            } else {
                None
            };
            send_text(runtime, tracking, text, note.as_deref()).await
        }
        AgentCommandKind::Interrupt => match tracking.vendor_turn_id.clone() {
            Some(turn) => runtime
                .connection
                .request(
                    "turn/interrupt",
                    json!({"threadId": runtime.hold.thread_id, "turnId": turn}),
                )
                .await
                .map(|_| ()),
            None => Err(anyhow!("no turn is running")),
        },
        AgentCommandKind::InteractionResponse {
            interaction_id,
            answer,
            ..
        } => answer_approval(runtime, session, tracking, interaction_id, answer).await,
        AgentCommandKind::SetModel { model } => set_model(runtime, session, model.clone()).await,
        AgentCommandKind::SetEffort { effort } => {
            set_effort(runtime, session, effort.clone()).await
        }
        _ => Err(anyhow!(
            "this command is not supported for an adopted session"
        )),
    };
    match outcome {
        Ok(()) => {
            let _ = runtime.supervisor.record_bridge_receipt(
                session,
                &command_id,
                "applied",
                Some("vendor_rpc_answer"),
                None,
            );
        }
        Err(error) => {
            tracing::debug!(target: "codex_adopted", %error, "adopted command failed");
            let _ = runtime.supervisor.record_bridge_receipt(
                session,
                &command_id,
                "rejected",
                None,
                Some("vendor_refused"),
            );
        }
    }
}

async fn send_text(
    runtime: &AdoptedRuntime,
    tracking: &mut TurnTracking,
    text: &str,
    note: Option<&str>,
) -> Result<()> {
    let input = json!([{"type": "text", "text": text}]);
    if let Some(turn) = tracking.vendor_turn_id.clone() {
        let steered = runtime
            .connection
            .request(
                "turn/steer",
                turn_params(
                    json!({
                        "threadId": runtime.hold.thread_id,
                        "expectedTurnId": turn,
                        "input": input,
                    }),
                    note,
                ),
            )
            .await;
        if steered.is_ok() {
            return Ok(());
        }
    }
    runtime
        .connection
        .request(
            "turn/start",
            turn_params(
                json!({"threadId": runtime.hold.thread_id, "input": input}),
                note,
            ),
        )
        .await
        .map(|_| ())
}

fn validate_model_choice(models: &ModelSurface, model: &str) -> Result<()> {
    if !models.catalogue.iter().any(|option| option.value == model) {
        bail!("that model is not in this session's catalogue");
    }
    Ok(())
}

fn validate_effort_choice(models: &ModelSurface, effort: &str) -> Result<()> {
    let active = models
        .current
        .as_deref()
        .and_then(|current| {
            models
                .catalogue
                .iter()
                .find(|option| option.value == current)
        })
        .ok_or_else(|| anyhow!("the active model offers no effort choice"))?;
    if !active
        .supported_effort_levels
        .iter()
        .any(|level| level == effort)
    {
        bail!("the active model does not offer that effort level");
    }
    Ok(())
}

async fn set_model(runtime: &mut AdoptedRuntime, session: &str, model: String) -> Result<()> {
    validate_model_choice(&runtime.models, &model)?;
    runtime
        .connection
        .request(
            "thread/settings/update",
            json!({"threadId": runtime.hold.thread_id, "model": model}),
        )
        .await?;
    runtime.models.current = Some(model.clone());
    runtime.supervisor.update_bridge_model(session, model);
    Ok(())
}

async fn set_effort(runtime: &mut AdoptedRuntime, session: &str, effort: String) -> Result<()> {
    validate_effort_choice(&runtime.models, &effort)?;
    runtime
        .connection
        .request(
            "thread/settings/update",
            json!({"threadId": runtime.hold.thread_id, "effort": effort}),
        )
        .await?;
    runtime.models.effort = Some(effort.clone());
    runtime.supervisor.update_bridge_effort(session, effort);
    Ok(())
}

async fn answer_approval(
    runtime: &AdoptedRuntime,
    session: &str,
    tracking: &mut TurnTracking,
    interaction_id: &str,
    answer: &InteractionAnswer,
) -> Result<()> {
    let (vendor_id, offered) = tracking
        .approvals
        .remove(interaction_id)
        .ok_or_else(|| anyhow!("this approval is no longer pending"))?;
    let InteractionAnswer::Choices { choice_ids } = answer else {
        tracking
            .approvals
            .insert(interaction_id.to_owned(), (vendor_id, offered));
        bail!("an approval answer must be a choice");
    };
    let decision = choice_ids.first().cloned().unwrap_or_default();
    if !offered.contains(&decision) {
        tracking
            .approvals
            .insert(interaction_id.to_owned(), (vendor_id, offered));
        bail!("that decision was not offered");
    }
    runtime
        .connection
        .answer(vendor_id, json!({"decision": decision}))
        .await?;
    let _ = runtime
        .supervisor
        .resolve_bridge_interaction(session, interaction_id, "answered");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_status_uses_reported_state_and_an_interrupt_request_does_not_close_a_child() {
        use crate::child_activity::ChildState::*;
        assert_eq!(
            child_thread_status(&json!({"type":"active","activeFlags":["waitingOnUserInput"]})),
            Some(Waiting)
        );
        assert_eq!(
            child_thread_status(&json!({"type":"active","activeFlags":[]})),
            Some(Started)
        );
        assert_eq!(child_thread_status(&json!({"type":"idle"})), Some(Finished));
        let item = json!({"type":"collabAgentToolCall","agentsStates":{"a":{"status":"completed"},"b":{"status":"running"}}});
        let mut out = Vec::new();
        adopted_child_items(&item, &mut out);
        assert!(out.contains(&("a", Finished)) && out.contains(&("b", Observed)));
        let interrupt = json!({"type":"subAgentActivity","agentThreadId":"b","kind":"interrupted"});
        out.clear();
        adopted_child_items(&interrupt, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn function_output_live_history_parity() {
        let item = json!({"type":"functionCallOutput","id":"scope-live",
            "name":"CANARY invalid token", "status":"failed", "output":"line one\nline two"});
        let mut tracking = TurnTracking::default();
        let started = live_item_entry(&mut tracking, &item, false).unwrap();
        let completed = live_item_entry(&mut tracking, &item, true).unwrap();
        started.validate().unwrap();
        completed.validate().unwrap();
        assert_eq!(started.source_id, completed.source_id);
        assert_eq!(completed.source_revision, started.source_revision + 1);
        assert_eq!(started.state, "streaming");
        let TimelineBody::Tool { tool } = started.body else {
            panic!("tool")
        };
        assert_eq!(tool.status, "running");
        assert!(tool.result_preview.is_none());
        let history = crate::codex_history::map_thread(
            &json!({"thread":{
            "turns":[{"id":"turn","items":[item]}]}}),
            "",
        );
        assert_eq!(completed.body, history[0].body);
        assert_eq!(completed.truncation, history[0].truncation);
        assert_eq!(completed.state, "complete");
    }

    #[test]
    fn model_list_maps_to_the_neutral_catalogue() {
        let response = serde_json::json!({"data": [
            {"id": "gpt-5.6-sol", "displayName": "GPT-5.6-Sol", "hidden": false,
             "isDefault": true, "defaultReasoningEffort": "low",
             "supportedReasoningEfforts": [
                {"reasoningEffort": "low", "description": "Fast"},
                {"reasoningEffort": "high", "description": "Deep"},
                {"reasoningEffort": "ultra", "description": "Delegating"}]},
            {"id": "gpt-5.6-internal", "displayName": "Internal", "hidden": true,
             "supportedReasoningEfforts": []},
            {"id": "bad id with spaces", "displayName": "Broken",
             "supportedReasoningEfforts": []},
            {"id": "gpt-5.6-luna", "displayName": "GPT-5.6-Luna",
             "supportedReasoningEfforts": []},
        ]});
        let catalogue = super::catalogue_from_model_list(&response);
        assert_eq!(
            catalogue
                .iter()
                .map(|option| option.value.as_str())
                .collect::<Vec<_>>(),
            vec!["gpt-5.6-sol", "gpt-5.6-luna"]
        );
        assert!(catalogue[0].supports_effort);
        assert_eq!(
            catalogue[0].supported_effort_levels,
            ["low", "high", "ultra"]
        );
        assert!(!catalogue[1].supports_effort);
        assert!(catalogue[1].supported_effort_levels.is_empty());
    }

    #[test]
    fn model_list_answering_nothing_is_an_empty_catalogue() {
        assert!(super::catalogue_from_model_list(&serde_json::json!({})).is_empty());
        assert!(super::catalogue_from_model_list(&serde_json::json!({"data": []})).is_empty());
    }

    #[test]
    fn choices_outside_the_surface_are_refused() {
        let surface = super::ModelSurface {
            current: Some("gpt-5.6-sol".into()),
            effort: Some("high".into()),
            catalogue: vec![
                crate::agent_protocol::AgentModelOption {
                    value: "gpt-5.6-sol".into(),
                    display_name: "GPT-5.6-Sol".into(),
                    supports_effort: true,
                    supported_effort_levels: vec!["low".into(), "high".into()],
                },
                crate::agent_protocol::AgentModelOption {
                    value: "gpt-5.6-luna".into(),
                    display_name: "GPT-5.6-Luna".into(),
                    supports_effort: false,
                    supported_effort_levels: Vec::new(),
                },
            ],
        };
        assert!(super::validate_model_choice(&surface, "gpt-5.6-luna").is_ok());
        assert!(super::validate_model_choice(&surface, "gpt-6-imagined").is_err());
        assert!(super::validate_effort_choice(&surface, "low").is_ok());
        assert!(super::validate_effort_choice(&surface, "ultra").is_err());

        let unknown_active = super::ModelSurface {
            current: Some("gpt-something-new".into()),
            ..surface
        };
        assert!(super::validate_effort_choice(&unknown_active, "low").is_err());
    }

    #[test]
    fn live_user_message_reads_its_content_blocks() {
        let mut tracking = super::TurnTracking::default();
        let item = serde_json::json!({
            "id": "item-1",
            "type": "userMessage",
            "content": [{"type": "text", "text": "say exactly: pong"}],
        });
        let entry = super::live_item_entry(&mut tracking, &item, true).expect("entry");
        assert_eq!(entry.kind, "user_message");
        match &entry.body {
            crate::agent_protocol::TimelineBody::Text { text } => {
                assert_eq!(text, "say exactly: pong");
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[test]
    fn a_completed_tool_result_is_bounded_by_the_result_envelope_not_the_input_one() {
        let mut tracking = super::TurnTracking::default();
        let output_lines: Vec<String> = (0..96)
            .map(|line| format!("line {line:03} {}", "x".repeat(240)))
            .collect();
        let item = serde_json::json!({
            "id": "item-2",
            "type": "commandExecution",
            "status": "completed",
            "command": "cargo test",
            "aggregatedOutput": output_lines,
        });
        let encoded = serde_json::to_string(&item["aggregatedOutput"])
            .unwrap()
            .len();
        assert!(
            encoded > crate::agent_protocol::MAX_TOOL_INPUT_PREVIEW_BYTES
                && encoded <= crate::agent_protocol::MAX_TOOL_RESULT_PREVIEW_BYTES,
            "fixture must sit between the two envelopes, got {encoded}"
        );
        let entry = super::live_item_entry(&mut tracking, &item, true).expect("entry");
        match &entry.body {
            crate::agent_protocol::TimelineBody::Tool { tool } => {
                let preview = tool
                    .result_preview
                    .as_deref()
                    .expect("a result within the protocol's result envelope is kept");
                assert!(preview.contains("line 095"));
                assert!(!entry.truncation.truncated);
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_kernel_names_this_process_while_it_holds_a_file() {
        if !std::process::Command::new("sh")
            .args(["-c", "command -v lsof"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rollout-fixture.jsonl");
        std::fs::write(&path, b"{}\n").unwrap();
        assert_eq!(rollout_holders(&path).await.unwrap(), Vec::<u32>::new());
        let held = std::fs::File::open(&path).unwrap();
        let holders = rollout_holders(&path).await.unwrap();
        assert!(
            holders.contains(&std::process::id()),
            "expected {} in {holders:?}",
            std::process::id()
        );
        drop(held);
    }

    #[test]
    fn one_adopter_per_thread_and_release_reaches_it() {
        let registry = AdoptionRegistry::default();
        let (sender, mut receiver) = mpsc::channel(2);
        registry
            .claim("thread-a", "session-a", Some(42), sender)
            .unwrap();
        assert_eq!(
            registry.session_for("thread-a").as_deref(),
            Some("session-a")
        );
        let (second, _second_receiver) = mpsc::channel(2);
        assert!(
            registry
                .claim("thread-a", "session-b", None, second)
                .is_err()
        );

        registry.request_release("thread-a", ReleaseReason::PeerStop);
        assert_eq!(receiver.try_recv().ok(), Some(ReleaseReason::PeerStop));
        registry.remove("thread-a");
        assert!(registry.session_for("thread-a").is_none());
    }

    #[test]
    fn the_whereabouts_note_rides_turn_params_only_where_codex_takes_it() {
        assert!(!carries_whereabouts("0.157.0"));
        assert!(!carries_whereabouts("0.162.9"));
        assert!(carries_whereabouts("0.163.0"));
        assert!(carries_whereabouts("0.170.1"));
        assert!(
            !carries_whereabouts("0.163.0-alpha.1"),
            "a prerelease promises nothing"
        );

        let base = json!({"threadId": "thread-a", "input": [{"type": "text", "text": "Hi."}]});
        assert_eq!(turn_params(base.clone(), None), base);
        let noted = turn_params(base.clone(), Some("Where the user is: away."));
        assert_eq!(
            noted["additionalContext"],
            json!({"ciao.whereabouts": {"kind": "application", "value": "Where the user is: away."}})
        );
        assert_eq!(noted["input"], base["input"]);
    }

    #[test]
    fn a_foreign_hook_process_triggers_the_yield_and_our_own_child_does_not() {
        let registry = AdoptionRegistry::default();
        let (sender, mut receiver) = mpsc::channel(2);
        registry
            .claim("thread-a", "session-a", Some(42), sender)
            .unwrap();
        registry.note_hook_event("thread-a", 42);
        assert!(receiver.try_recv().is_err());
        registry.note_hook_event("thread-a", 43);
        assert_eq!(receiver.try_recv().ok(), Some(ReleaseReason::ForeignWriter));
    }

    #[test]
    fn binary_evidence_survives_a_registry_reload() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("codex-runtime.json");
        let binary = directory.path().join("codex");
        std::fs::write(&binary, b"#!/bin/sh\n").unwrap();

        let registry = AdoptionRegistry::load(file.clone());
        assert!(registry.recorded_binary().is_none());
        registry.record_binary_evidence(binary.clone());
        assert_eq!(registry.recorded_binary(), Some(binary.clone()));

        let reloaded = AdoptionRegistry::load(file);
        assert_eq!(reloaded.recorded_binary(), Some(binary.clone()));

        std::fs::remove_file(&binary).unwrap();
        assert!(reloaded.recorded_binary().is_none());
    }

    #[test]
    fn approval_decisions_intersect_with_the_vendor_and_keep_canonical_order() {
        let available = json!(["decline", "somethingNew", "accept"]);
        let offered: Vec<String> = KNOWN_DECISIONS
            .iter()
            .filter(|known| {
                available
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|value| value.as_str() == Some(known))
            })
            .map(|known| (*known).to_owned())
            .collect();
        assert_eq!(offered, vec!["accept".to_owned(), "decline".to_owned()]);
    }

    #[test]
    fn live_items_map_to_the_history_vocabulary() {
        let mut tracking = TurnTracking::default();
        let user = live_item_entry(
            &mut tracking,
            &json!({"id": "item-1", "type": "userMessage", "text": "hello"}),
            true,
        )
        .unwrap();
        assert_eq!(user.kind, "user_message");
        assert_eq!(user.state, "complete");

        assert!(
            live_item_entry(
                &mut tracking,
                &json!({"id": "item-2", "type": "agentMessage"}),
                false,
            )
            .is_none()
        );

        let command = live_item_entry(
            &mut tracking,
            &json!({
                "id": "item-3",
                "type": "commandExecution",
                "command": "echo hi",
                "status": "completed",
                "aggregatedOutput": "hi\n",
            }),
            true,
        )
        .unwrap();
        assert_eq!(command.kind, "tool");
        assert_eq!(command.state, "complete");

        let exotic = live_item_entry(
            &mut tracking,
            &json!({"id": "item-4", "type": "imageGeneration"}),
            true,
        )
        .unwrap();
        assert_eq!(exotic.kind, "unsupported");

        let started = live_item_entry(
            &mut tracking,
            &json!({"id": "item-5", "type": "commandExecution", "command": "ls"}),
            false,
        )
        .unwrap();
        let completed = live_item_entry(
            &mut tracking,
            &json!({"id": "item-5", "type": "commandExecution", "command": "ls", "status": "completed"}),
            true,
        )
        .unwrap();
        assert_eq!(started.source_id, completed.source_id);
        assert!(completed.source_revision > started.source_revision);
    }

    #[test]
    fn turn_tracking_revisions_are_bounded() {
        let mut tracking = TurnTracking::default();
        for i in 0..(MAX_TRACKED_REVISIONS + 32) {
            assert_eq!(tracking.next_revision(&format!("item-{i}")), 1);
        }
        assert_eq!(tracking.revisions.len(), MAX_TRACKED_REVISIONS);
        assert_eq!(tracking.revision_order.len(), MAX_TRACKED_REVISIONS);
        assert!(!tracking.revisions.contains_key("item-0"));
        assert!(
            tracking
                .revisions
                .contains_key(&format!("item-{}", MAX_TRACKED_REVISIONS + 31))
        );
        assert_eq!(
            tracking.next_revision(&format!("item-{}", MAX_TRACKED_REVISIONS + 31)),
            2
        );
    }

    #[test]
    fn recorded_binary_evidence_requires_private_bounded_regular_file() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("codex-runtime.json");
        let binary = temp.path().join("codex");
        std::fs::write(&binary, b"").unwrap();

        let registry = AdoptionRegistry::load(file.clone());
        registry.record_binary_evidence(binary.clone());
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(recorded_binary_evidence(&file), Some(binary.clone()));

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(recorded_binary_evidence(&file), None);

        let target = temp.path().join("real-runtime.json");
        crate::storage::atomic_write_private(
            &target,
            json!({"binary": binary}).to_string().as_bytes(),
        )
        .unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        assert_eq!(recorded_binary_evidence(&file), None);

        std::fs::remove_file(&file).unwrap();
        let oversized = vec![b' '; (MAX_RUNTIME_EVIDENCE_BYTES + 16) as usize];
        crate::storage::atomic_write_private(&file, &oversized).unwrap();
        assert_eq!(recorded_binary_evidence(&file), None);
    }
}
