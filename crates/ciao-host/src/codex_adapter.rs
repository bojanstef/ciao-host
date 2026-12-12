//! Codex CLI attached-hook adapter wire (Spec 012), grounded at `PINNED_CODEX_VERSION`.
//!
//! A Ciao-owned hook command converts Codex hook payloads into this bounded local protocol.
//! Raw transcript paths and vendor objects never enter the daemon or the canonical phone wire.
//! Each hook connection carries exactly one event and authenticates its actual producer by
//! process ancestry. Hooks from stock Codex's shared `codex app-server` register directly and
//! resolve passive terminal routes via the unique live interactive Codex TUI matching the
//! session's canonical working directory (ADR 006 amendment 2026-12-06).
//!
//! Read-only by construction: no command frame decodes, and the registration advertises no
//! command or interaction capability. Writing to a live Codex thread is refused upstream of
//! this file (Spec 012 §3), not merely unimplemented here.
//!
//! The registration, entry payloads, and service frames are the shared attached-hook shell in
//! `agent_adapter`; what stays here is this dialect's vocabulary — the frames it decodes — and
//! its reason codes. The conformance ledger holds that vocabulary to what this file says.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    agent_adapter::{
        AdapterConnectionKind, AttachedAgentAdapter, AttachedHookDialect, AttachedHookOutbound,
        AttachedHookRegister, HarnessFuture, NormalizedAdapterEvent, RestartRecovery, VendorRecord,
        WhereaboutsDelivery, WireTimelineEntry, decode_entry_frame, decode_notification_frame,
        decode_turn_frame, decode_unit_frame, frame_type, readopted_hook_registration,
        validate_frame_header,
    },
    agent_protocol::{AgentCommand, AgentProtocolError, TurnState},
    agent_route::AgentSighting,
    agent_session::{NormalizedRegistration, RegisteredAgentSession},
};

pub(crate) const PINNED_CODEX_VERSION: &str = "0.174.0";
pub(crate) const CODEX_HOOK_PROTOCOL_VERSION: u8 = 1;

/// The distilled schema extract this pin was grounded against, embedded so the daemon can tell
/// vendor *novelty* from vendor vocabulary it deliberately ignores (Spec 017 §4.2). Generated
/// by `integrations/codex/generate-conformance.mjs`; regenerated at every pin bump.
pub(crate) const PROTOCOL_PINS: &str =
    include_str!("../../../integrations/codex/conformance/protocol-pins.json");

/// Whether the pin already knew this thread-item type. `false` means the running Codex is
/// producing an item shape newer than this build's grounding — that is drift, where a known
/// type rendered as an unsupported card is a decision.
///
/// Fails safe in the quiet direction: if the embedded extract cannot be read, everything counts
/// as known and nothing is tallied — a broken diagnostic must not invent drift.
pub(crate) fn known_thread_item(item_type: &str) -> bool {
    static KNOWN: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| {
            #[derive(Deserialize)]
            struct Pins {
                #[serde(rename = "threadItemTypes", default)]
                thread_item_types: Vec<String>,
            }
            serde_json::from_str::<Pins>(PROTOCOL_PINS)
                .map(|pins| pins.thread_item_types.into_iter().collect())
                .unwrap_or_default()
        });
    KNOWN.is_empty() || KNOWN.contains(item_type)
}
/// Hook payloads use PascalCase; the grounded schema uses camelCase. Known but
/// deliberately ignored hooks are not novelty. An unreadable/missing extract stays quiet.
pub(crate) fn known_hook_event(event_name: &str) -> bool {
    known_hook_event_in_extract(event_name, PROTOCOL_PINS)
}

fn known_hook_event_in_extract(event_name: &str, extract: &str) -> bool {
    #[derive(Deserialize)]
    struct Pins {
        #[serde(rename = "hookEventNames", default)]
        hook_event_names: Vec<String>,
    }
    let Ok(pins) = serde_json::from_str::<Pins>(extract) else {
        return true;
    };
    let mut normalized = event_name.to_owned();
    if let Some(first) = normalized.get_mut(..1) {
        first.make_ascii_lowercase();
    }
    pins.hook_event_names.is_empty() || pins.hook_event_names.contains(&normalized)
}

/// Separates this vendor's digests from every other adapter's. Frozen: changing it renumbers
/// every live Codex entry.
pub(crate) const CODEX_DIGEST_DOMAIN: &[u8] = b"ciao-codex-hook-v1\0";

const DIALECT: AttachedHookDialect = AttachedHookDialect {
    adapter: "codex",
    family: "Codex",
    pinned_version: PINNED_CODEX_VERSION,
    // The schema-extract verdict (Spec 017 §4.3): a 0.x minor the classifier refuses is
    // admitted as `carried` once this machine has proven its read-set unchanged.
    carry: Some(crate::codex_carry::is_carried),
    protocol_version: CODEX_HOOK_PROTOCOL_VERSION,
    partial_reason: "codex_hooks_partial",
    // Codex does name its own turn boundaries, and they arrive as `Turn` events on their own
    // connection (`codex_hook`) — a registration only says none has been reported yet.
    turn_reason_supported: "codex_turn_unreported",
    turn_reason_unsupported: "adapter_version_unsupported",
};

/// The Ciao run ID for a Codex turn.
///
/// Shared, because two sides have to agree on it: the hook reports turn edges under it, and the
/// history read excludes the turn the live tail owns by comparing it. A vendor turn ID never
/// leaves the host in either direction.
pub(crate) fn codex_run_id(turn_id: &str) -> String {
    format!(
        "codex.turn.{}",
        crate::hook_common::keyed_digest(CODEX_DIGEST_DOMAIN, "turn", turn_id)
    )
}

pub(crate) struct CodexAttachedAdapter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodexProcessRole {
    Tui,
    StdioAppServer,
    LocalAppServer,
    Other,
    Unknown,
}

pub(crate) fn executable_is_codex(argument_zero: &str) -> bool {
    std::path::Path::new(argument_zero)
        .file_name()
        .is_some_and(|name| name == "codex")
}

/// Grounded against 0.166's tui/cli.rs, utils/cli/shared_options.rs and cli/main.rs.
/// Consume kernel argv: a config value or prompt may name a command without selecting it.
/// Unknown option arity is refused instead of guessing which following argument is the verb.
pub(crate) fn process_role(arguments: &[String]) -> CodexProcessRole {
    use CodexProcessRole::*;
    if !arguments
        .first()
        .is_some_and(|binary| executable_is_codex(binary))
    {
        return Unknown;
    }
    let mut arguments = arguments.iter().skip(1);
    let mut interactive_subcommand = false;
    let mut prompt_seen = false;
    while let Some(argument) = arguments.next() {
        let (option, inline_value) = argument
            .split_once('=')
            .map_or((argument.as_str(), false), |(name, _)| (name, true));
        if argument == "--" {
            return Tui;
        }
        if matches!(option, "--help" | "-h" | "--version" | "-V") {
            return Other;
        }
        if matches!(
            option,
            "--config"
                | "-c"
                | "--model"
                | "-m"
                | "--profile"
                | "-p"
                | "--sandbox"
                | "-s"
                | "--ask-for-approval"
                | "-a"
                | "--cd"
                | "-C"
                | "--add-dir"
                | "--local-provider"
                | "--enable"
                | "--disable"
                | "--remote"
                | "--remote-auth-token-env"
                | "--env"
        ) {
            if !inline_value && arguments.next().is_none() {
                return Unknown;
            }
            continue;
        }
        if argument.starts_with('-')
            && !argument.starts_with("--")
            && argument.len() > 2
            && matches!(
                argument.as_bytes()[1],
                b'c' | b'm' | b'p' | b's' | b'a' | b'C'
            )
        {
            continue;
        }
        if matches!(
            option,
            "--no-daemon"
                | "--no-alt-screen"
                | "--strict-config"
                | "--oss"
                | "--search"
                | "--worktree"
                | "--approve-for-me"
                | "--not-so-yolo"
                | "--dangerously-bypass-approvals-and-sandbox"
                | "--yolo"
                | "--dangerously-bypass-hook-trust"
                | "--cloud"
        ) && !inline_value
        {
            continue;
        }
        if interactive_subcommand
            && matches!(option, "--last" | "--all" | "--include-non-interactive")
            && !inline_value
        {
            continue;
        }
        // Image takes 1.. values. Its command boundary is unqualified here, rather than
        // treating the second image as a prompt or app-server command.
        if matches!(option, "--image" | "-i")
            || (argument.starts_with("-i") && !argument.starts_with("--"))
        {
            return Unknown;
        }
        if argument.starts_with('-') {
            // Unknown short options may carry private attached values. Only their first
            // option letter is vocabulary; never send the remaining token to the drift sink.
            let short_name;
            let name = if option.starts_with("--") {
                option
            } else {
                short_name = option.chars().take(2).collect::<String>();
                &short_name
            };
            crate::drift::note("codex", "process_arguments", "unknown_option", name, None);
            return Unknown;
        }
        if interactive_subcommand {
            continue;
        }
        if prompt_seen {
            return Unknown;
        }
        match argument.as_str() {
            // Only positively identified stdio launches belong to a single
            // launcher. A listener (or unfamiliar syntax) can serve other apps.
            "app-server" => {
                return match (arguments.next(), arguments.next(), arguments.next()) {
                    (None, None, None) => StdioAppServer,
                    (Some(flag), None, None)
                        if matches!(flag.as_str(), "--stdio" | "--listen=stdio://") =>
                    {
                        StdioAppServer
                    }
                    (Some(flag), Some(url), None) if flag == "--listen" && url == "stdio://" => {
                        StdioAppServer
                    }
                    _ => LocalAppServer,
                };
            }
            "resume" | "fork" | "agents" => interactive_subcommand = true,
            "exec" | "e" | "review" | "login" | "logout" | "mcp" | "plugin" | "remote-control"
            | "app" | "completion" | "update" | "doctor" | "sandbox" | "debug" | "apply" | "a"
            | "queue" | "archive" | "delete" | "migrate-rollouts" | "migrate-nfs-db"
            | "unarchive" | "cloud" | "cloud-tasks" | "exec-server" | "features" | "help"
            | "mcp-server" => return Other,
            _ => prompt_seen = true,
        }
    }
    Tui
}

pub(crate) async fn inspect_role(pid: u32) -> CodexProcessRole {
    crate::process::arguments(pid)
        .await
        .as_deref()
        .map_or(CodexProcessRole::Unknown, process_role)
}

/// Bounded ceiling on same-user `codex` processes scanned when resolving a shared-daemon session's
/// unique live interactive TUI by workspace directory.
const MAX_SHARED_CODEX_TUI_SCAN: usize = 64;

#[derive(Debug)]
pub(crate) struct CodexSharedTuiProbe;

impl crate::agent_protocol::SharedCodexTuiProbe for CodexSharedTuiProbe {
    fn unique_tui_for_workspace<'a>(
        &'a self,
        workspace: &'a std::path::Path,
    ) -> crate::agent_protocol::ContractFuture<'a, crate::agent_protocol::SharedTuiLookup> {
        Box::pin(unique_live_tui_for_workspace(workspace))
    }

    fn reported_thread<'a>(
        &'a self,
        pid: u32,
        command: &'a [serde_json::Value],
    ) -> crate::agent_protocol::ContractFuture<'a, Option<crate::agent_protocol::CodexResume>> {
        Box::pin(async move {
            let binary = crate::codex_history::codex_binary_of(pid).await?;
            let args = crate::process::arguments(pid).await?;
            if process_role(&args) != CodexProcessRole::Tui {
                return None;
            }
            reported_thread(binary.to_str()?, &args, command)
        })
    }
}

/// OSC 7577 is untrusted terminal output. Compare the executable byte-for-byte with the
/// kernel's path. Never resolve a reported path, run the command, or send values to drift.
fn reported_thread(
    executable: &str,
    arguments: &[String],
    command: &[serde_json::Value],
) -> Option<crate::agent_protocol::CodexResume> {
    use crate::agent_protocol::{CodexResume, CodexThreadKey};
    let [program, verb, id, rest @ ..] = command else {
        return None;
    };
    if program.as_str()? != executable || verb.as_str()? != "resume" {
        return None;
    }
    let key = CodexThreadKey::parse(id.as_str()?)?;
    match rest {
        [] if !arguments.iter().any(|arg| arg == "--no-daemon") => Some(CodexResume::Shared(key)),
        [] => Some(CodexResume::Standalone(key)),
        [flag] if flag.as_str()? == "--no-daemon" => Some(CodexResume::Standalone(key)),
        _ => None,
    }
}

#[derive(Debug)]
enum SharedTuiCandidate {
    /// Confirmed interactive Codex TUI with its working directory.
    Interactive { pid: u32, cwd: std::path::PathBuf },
    /// Live `codex` process whose argv or cwd could not be inspected before the deadline.
    Incomplete,
}

fn canonical_workspace(path: &std::path::Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn resolve_unique_tui_from_candidates(
    target_workspace: &std::path::Path,
    candidates: impl IntoIterator<Item = SharedTuiCandidate>,
) -> crate::agent_protocol::SharedTuiLookup {
    use crate::agent_protocol::SharedTuiLookup;
    if !target_workspace.is_absolute() {
        return SharedTuiLookup::None;
    }
    let target = canonical_workspace(target_workspace);
    let mut matched: Option<u32> = None;
    let mut incomplete = false;
    for candidate in candidates {
        match candidate {
            SharedTuiCandidate::Incomplete => incomplete = true,
            SharedTuiCandidate::Interactive { pid, cwd } => {
                if canonical_workspace(&cwd) == target {
                    if matched.is_some() {
                        return SharedTuiLookup::Ambiguous;
                    }
                    matched = Some(pid);
                }
            }
        }
    }
    if incomplete {
        return SharedTuiLookup::Unanswered;
    }
    match matched {
        Some(pid) => SharedTuiLookup::Unique(pid),
        None => SharedTuiLookup::None,
    }
}

/// Resolves the unique live interactive Codex TUI whose canonical working directory matches
/// `workspace`. Refuses ambiguity when two or more Codex TUIs share the workspace, and fails
/// closed as `Unanswered` if any live `codex` process could not be inspected cleanly.
pub(crate) async fn unique_live_tui_for_workspace(
    workspace: &std::path::Path,
) -> crate::agent_protocol::SharedTuiLookup {
    use crate::agent_protocol::SharedTuiLookup;
    if !workspace.is_absolute() {
        return SharedTuiLookup::None;
    }
    let pids = crate::process::named("codex").await;
    if pids.len() >= MAX_SHARED_CODEX_TUI_SCAN {
        return SharedTuiLookup::Ambiguous;
    }
    let mut candidates = Vec::with_capacity(pids.len());
    for pid in pids {
        let Some(args) = crate::process::arguments(pid).await else {
            if crate::process::exists(pid) {
                candidates.push(SharedTuiCandidate::Incomplete);
            }
            continue;
        };
        if process_role(&args) != CodexProcessRole::Tui {
            continue;
        }
        let Some(cwd) = crate::process::cwd(pid).await else {
            if crate::process::exists(pid) {
                candidates.push(SharedTuiCandidate::Incomplete);
            }
            continue;
        };
        candidates.push(SharedTuiCandidate::Interactive { pid, cwd });
    }
    resolve_unique_tui_from_candidates(workspace, candidates)
}

/// Frames the Codex hook process serializes. This enum is the encode side of the dialect's
/// vocabulary; the decode side is `decode_frame` below, and the two must name the same set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum CodexHookEventFrame {
    Heartbeat {
        v: u8,
        /// The vendor's name for an unrecognized Codex hook event (Spec 017 §4.2), forwarded from
        /// the short-lived hook subprocess so the daemon records it in the durable drift ledger.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unrecognized_event: Option<String>,
        /// Unrecognized `SessionStart` source token forwarded for daemon drift accounting.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unrecognized_source: Option<String>,
        /// `SessionStart` from anything but a fresh start (Spec 025). Absent when false, so every
        /// other heartbeat keeps its canonical unit bytes.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        context_reset: bool,
    },
    UpsertEntry {
        v: u8,
        // Boxed to keep this enum small: an entry carries a bounded tool preview, and every
        // heartbeat would otherwise pay for the largest variant.
        entry: Box<WireTimelineEntry>,
    },
    /// Codex is blocked on its human and said so. Not timeline content — it never reaches iOS.
    Notification {
        v: u8,
        kind: String,
    },
    /// A turn boundary Codex named itself. Its own frame, because one hook connection carries
    /// exactly one event and a registration is not allowed to state a turn.
    Turn {
        v: u8,
        turn: TurnState,
    },
    ChildActivity {
        v: u8,
        report: crate::child_activity::ChildReport,
    },
    SessionEnd {
        v: u8,
    },
}

struct DecodedHeartbeat {
    unrecognized_event: Option<String>,
    unrecognized_source: Option<String>,
    context_reset: bool,
}

/// The heartbeat with its optional drift names and context-reset flag (Spec 017 §4.2, Spec 025).
/// Strict like every hook frame: unknown fields are still rejected.
fn decode_heartbeat_frame(value: &Value) -> Result<DecodedHeartbeat, AgentProtocolError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        v: u8,
        #[serde(rename = "type")]
        message_type: String,
        #[serde(default)]
        unrecognized_event: Option<String>,
        #[serde(default)]
        unrecognized_source: Option<String>,
        #[serde(default)]
        context_reset: bool,
    }
    let frame: Frame =
        serde_json::from_value(value.clone()).map_err(|_| AgentProtocolError::MalformedJson)?;
    validate_frame_header(
        frame.v,
        CODEX_HOOK_PROTOCOL_VERSION,
        &frame.message_type,
        "heartbeat",
    )?;
    Ok(DecodedHeartbeat {
        unrecognized_event: frame.unrecognized_event,
        unrecognized_source: frame.unrecognized_source,
        context_reset: frame.context_reset,
    })
}

impl AttachedAgentAdapter for CodexAttachedAdapter {
    #[cfg(test)]
    fn configuration_source(&self) -> crate::agent_adapter::ConfigurationSource {
        crate::agent_adapter::ConfigurationSource::ExistingProcess
    }

    fn id(&self) -> &'static str {
        "codex"
    }

    fn connection_kind(&self) -> AdapterConnectionKind {
        AdapterConnectionKind::TransientEvent
    }

    fn requires_tui_process(&self) -> bool {
        true
    }

    fn is_interactive_process(&self, pid: u32) -> HarnessFuture<'_, bool> {
        Box::pin(async move { inspect_role(pid).await == CodexProcessRole::Tui })
    }

    fn discover_live_sightings(&self) -> HarnessFuture<'_, Vec<AgentSighting>> {
        Box::pin(crate::codex_history::live_rollout_sightings())
    }

    /// Hooks, like Claude's, fire only on events. Codex keeps no per-process record, but a
    /// running Codex holds its thread's rollout open and the file name ends in the thread ID
    /// (observed on 0.156.1); a Codex never messaged has no thread and nothing to restore.
    fn restart_recovery(&self) -> RestartRecovery {
        RestartRecovery::Rediscovered(VendorRecord::CodexOpenRollout)
    }

    fn hook_process_nonce(&self, process_id: u32) -> Option<String> {
        Some(crate::codex_hook::process_nonce(process_id))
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

    /// This dialect's whole inbound vocabulary. An arm added here without a conformance ledger
    /// update fails the suite.
    fn decode_event(&self, body: &[u8]) -> Result<NormalizedAdapterEvent, AgentProtocolError> {
        let (message_type, value) = frame_type(body)?;
        Ok(match message_type.as_str() {
            "register" => {
                let _: AttachedHookRegister =
                    serde_json::from_value(value).map_err(|_| AgentProtocolError::MalformedJson)?;
                NormalizedAdapterEvent::Registration
            }
            "heartbeat" => {
                let heartbeat = decode_heartbeat_frame(&value)?;
                if let Some(name) = heartbeat.unrecognized_event {
                    crate::drift::note("codex", "hook_event", "unknown_event", &name, None);
                }
                if let Some(source) = heartbeat.unrecognized_source {
                    crate::drift::note("codex", "session_start", "unknown_source", &source, None);
                }
                if heartbeat.context_reset {
                    NormalizedAdapterEvent::ContextReset
                } else {
                    NormalizedAdapterEvent::Heartbeat
                }
            }
            "upsert_entry" => NormalizedAdapterEvent::UpsertEntry(
                decode_entry_frame(value, CODEX_HOOK_PROTOCOL_VERSION, "upsert_entry")?
                    .normalize()?,
            ),
            "notification" => NormalizedAdapterEvent::Notification(decode_notification_frame(
                value,
                CODEX_HOOK_PROTOCOL_VERSION,
            )?),
            "turn" => {
                NormalizedAdapterEvent::Turn(decode_turn_frame(value, CODEX_HOOK_PROTOCOL_VERSION)?)
            }
            "child_activity" => NormalizedAdapterEvent::ChildActivity(
                crate::child_activity::decode(value, CODEX_HOOK_PROTOCOL_VERSION)?,
            ),
            "session_end" => {
                decode_unit_frame(&value, CODEX_HOOK_PROTOCOL_VERSION, "session_end")?;
                NormalizedAdapterEvent::SessionEnded
            }
            _ => NormalizedAdapterEvent::Unknown,
        })
    }

    fn event_ready_frame(&self) -> Option<Value> {
        // The Ciao hook checks v/type and reads only the optional frame grant.
        Some(serde_json::json!({"v": CODEX_HOOK_PROTOCOL_VERSION, "type": "registered"}))
    }

    fn registered_frame(
        &self,
        session: &RegisteredAgentSession,
    ) -> Result<Value, AgentProtocolError> {
        AttachedHookOutbound::registered_frame(session, CODEX_HOOK_PROTOCOL_VERSION)
    }

    /// Read-only: there is no command this adapter can carry, and there is no version of it
    /// that quietly grows one. A composer for Codex needs ADR 006 §3–§5 accepted first.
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
        AttachedHookOutbound::event_applied_frame(CODEX_HOOK_PROTOCOL_VERSION, additional_context)
    }

    fn shutdown_frame(&self, reason_code: &str) -> Result<Value, AgentProtocolError> {
        AttachedHookOutbound::shutdown_frame(reason_code, CODEX_HOOK_PROTOCOL_VERSION)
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
            "adapter": "codex",
            "adapter_version": version,
            "mode": "tui_hook",
            "session_id": "019fbfaf-d4fc-7452-99b7-53b47c5e7e8f",
            "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": std::process::id(),
            "workspace_display": "Fixture workspace",
            "workspace_path": "/private/synthetic/Fixture workspace"
        }))
        .unwrap()
    }

    #[test]
    fn resume_report_accepts_only_the_exact_executable_verb_uuid_and_optional_flag() {
        use crate::agent_protocol::{CodexResume, CodexThreadKey};
        let id = "019fbfaf-d4fc-7452-99b7-53b47c5e7e8f";
        let binary = "/fixture/bin/codex";
        let key = CodexThreadKey::parse(id).unwrap();
        let parse =
            |args: serde_json::Value| reported_thread(binary, &[], args.as_array().unwrap());
        assert!(
            matches!(parse(json!([binary, "resume", id])), Some(CodexResume::Shared(k)) if k == key)
        );
        assert!(
            matches!(parse(json!([binary, "resume", id, "--no-daemon"])), Some(CodexResume::Standalone(k)) if k == key)
        );
        for malformed in [
            json!([]),
            json!(["codex", "resume", id]),
            json!(["/other/codex", "resume", id]),
            json!([binary, "exec", id]),
            json!([binary, "resume", "latest"]),
            json!([binary, "resume", &id[..35]]),
            json!([binary, "resume", id.to_uppercase()]),
            json!([binary, "resume", id.replace('-', "")]),
            json!([binary, "resume", 7]),
            json!([binary, "resume", id, "--last"]),
            json!([binary, "resume", id, "--no-daemon", "x"]),
            json!([binary, "resume", id, {"extra": true}]),
        ] {
            assert!(parse(malformed).is_none());
        }
    }

    #[test]
    fn shared_backend_requires_the_native_codex_app_server_command() {
        use CodexProcessRole::*;
        for (arguments, expected) in [
            (
                vec!["/vendor/codex", "app-server", "--listen", "unix://"],
                LocalAppServer,
            ),
            (
                vec!["codex", "app-server", "--listen=unix://"],
                LocalAppServer,
            ),
            (
                vec!["codex", "app-server", "--new-transport"],
                LocalAppServer,
            ),
            (
                vec!["codex", "app-server", "--listen", "stdio://"],
                StdioAppServer,
            ),
            (vec!["codex", "app-server", "--stdio"], StdioAppServer),
            (
                vec![
                    "codex",
                    "-c",
                    "developer_instructions=review app-server",
                    "app-server",
                ],
                StdioAppServer,
            ),
            (
                vec!["codex", "--config=model=app-server", "app-server"],
                StdioAppServer,
            ),
            (
                vec!["codex", "-cmodel=app-server", "app-server"],
                StdioAppServer,
            ),
            (vec!["codex"], Tui),
            (
                vec![
                    "codex",
                    "--no-daemon",
                    "-c",
                    "tui.pet=disabled",
                    "Explain app-server safely",
                ],
                Tui,
            ),
            (vec!["codex", "--", "app-server"], Tui),
            (vec!["codex", "resume", "--last", "app-server"], Tui),
            (vec!["codex", "fork", "--no-daemon", "--all"], Tui),
            (vec!["codex", "--yolo"], Tui),
            (vec!["codex", "--config", "model=app-server", "exec"], Other),
            (vec!["codex", "--config"], Unknown),
            (vec!["codex", "--image", "one.png", "app-server"], Unknown),
            (vec!["python", "app-server"], Unknown),
            (vec!["codex-helper", "app-server"], Unknown),
        ] {
            let arguments: Vec<_> = arguments.into_iter().map(str::to_owned).collect();
            assert_eq!(process_role(&arguments), expected, "{arguments:?}");
        }
    }

    #[test]
    fn future_shaped_input_process_option_never_selects_a_following_server_verb() {
        let arguments = [
            "codex",
            "--ScopeNativeFutureOption",
            "private-value",
            "app-server",
        ]
        .map(str::to_owned);
        assert_eq!(process_role(&arguments), CodexProcessRole::Unknown);
        let ledger = crate::drift::snapshot();
        let encoded = serde_json::to_string(&ledger).unwrap();
        assert!(encoded.contains("ScopeNativeFutureOption"));
        assert!(!encoded.contains("private-value"));
        let arguments = ["codex", "-kScopeNativePrivateArgument", "app-server"].map(str::to_owned);
        assert_eq!(process_role(&arguments), CodexProcessRole::Unknown);
        let encoded = serde_json::to_string(&crate::drift::snapshot()).unwrap();
        assert!(encoded.contains("\"name\":\"-k\""));
        assert!(!encoded.contains("ScopeNativePrivateArgument"));
    }

    #[test]
    fn codex_home_is_local_bounded_codex_registration_data() {
        let mut value: Value = serde_json::from_slice(&registration(PINNED_CODEX_VERSION)).unwrap();
        value["codex_home"] = "/synthetic/custom-codex".into();
        let adapter = CodexAttachedAdapter;
        let normalized = adapter
            .decode_registration(&serde_json::to_vec(&value).unwrap(), Some(42))
            .unwrap();
        assert_eq!(
            normalized.route_source,
            crate::agent_protocol::RouteSource::DirectProcess
        );
        for directory in [
            "relative/codex-home".to_owned(),
            "/synthetic/with\0nul".to_owned(),
            "x".repeat(4097),
        ] {
            value["codex_home"] = directory.into();
            assert!(
                adapter
                    .decode_registration(&serde_json::to_vec(&value).unwrap(), Some(42))
                    .is_err()
            );
        }
    }

    #[test]
    fn shared_tui_lookup_resolves_unique_and_refuses_ambiguous_or_incomplete() {
        use crate::agent_protocol::SharedTuiLookup;
        let target = std::path::Path::new("/synthetic/repo-a");
        let other = std::path::Path::new("/synthetic/repo-b");

        assert_eq!(
            resolve_unique_tui_from_candidates(target, std::iter::empty()),
            SharedTuiLookup::None
        );
        assert_eq!(
            resolve_unique_tui_from_candidates(
                std::path::Path::new("relative/repo-a"),
                [SharedTuiCandidate::Interactive {
                    pid: 101,
                    cwd: target.to_path_buf(),
                }],
            ),
            SharedTuiLookup::None
        );
        assert_eq!(
            resolve_unique_tui_from_candidates(
                target,
                [
                    SharedTuiCandidate::Interactive {
                        pid: 101,
                        cwd: target.to_path_buf(),
                    },
                    SharedTuiCandidate::Interactive {
                        pid: 102,
                        cwd: other.to_path_buf(),
                    },
                ],
            ),
            SharedTuiLookup::Unique(101)
        );
        assert_eq!(
            resolve_unique_tui_from_candidates(
                target,
                [
                    SharedTuiCandidate::Interactive {
                        pid: 101,
                        cwd: target.to_path_buf(),
                    },
                    SharedTuiCandidate::Interactive {
                        pid: 102,
                        cwd: target.to_path_buf(),
                    },
                ],
            ),
            SharedTuiLookup::Ambiguous
        );
        assert_eq!(
            resolve_unique_tui_from_candidates(
                target,
                [
                    SharedTuiCandidate::Interactive {
                        pid: 101,
                        cwd: target.to_path_buf(),
                    },
                    SharedTuiCandidate::Incomplete,
                ],
            ),
            SharedTuiLookup::Unanswered
        );
        assert_eq!(
            resolve_unique_tui_from_candidates(
                target,
                [
                    SharedTuiCandidate::Interactive {
                        pid: 101,
                        cwd: target.to_path_buf(),
                    },
                    SharedTuiCandidate::Incomplete,
                    SharedTuiCandidate::Interactive {
                        pid: 102,
                        cwd: target.to_path_buf(),
                    },
                ],
            ),
            SharedTuiLookup::Ambiguous
        );
    }

    #[test]
    fn hook_membership_normalizes_payload_names_and_fails_quiet() {
        assert!(known_hook_event("PreCompact"));
        assert!(known_hook_event("UserPromptSubmit"));
        // Grounded since the 0.154.0 re-grounding; novel names are synthetic on purpose.
        assert!(known_hook_event("Interrupt"));
        // Grounded at 0.166.0 and deliberately ignored, not novel or turn boundaries.
        assert!(known_hook_event("PreModelRequest"));
        assert!(known_hook_event("PostModelRequest"));
        assert!(!known_hook_event("ScopeConformanceFutureHook"));
        for extract in [
            "",
            "not json",
            "{}",
            r#"{"hookEventNames":null}"#,
            r#"{"hookEventNames":[]}"#,
            r#"{"hookEventNames":[42]}"#,
        ] {
            assert!(known_hook_event_in_extract(
                "ScopeConformanceFutureHook",
                extract
            ));
        }
        // An explicit future extract is evidence of membership, not permission to dispatch.
        assert!(known_hook_event_in_extract(
            "ScopeConformanceFutureHook",
            r#"{"hookEventNames":["scopeConformanceFutureHook"]}"#,
        ));
    }

    #[test]
    fn pinned_registration_is_read_only_and_attached() {
        let normalized = CodexAttachedAdapter
            .decode_registration(&registration(PINNED_CODEX_VERSION), Some(7))
            .unwrap();
        assert!(normalized.compatible);
        assert_eq!(normalized.adapter_family, "Codex");
        assert_eq!(normalized.topology, "attached");
        assert_eq!(normalized.observation.coverage, "partial");
        assert_eq!(normalized.observation.reason_code, "codex_hooks_partial");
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
    }

    /// A registration that reported `running` was refused by the supervisor and the connection
    /// closed mid-handshake, so every `UserPromptSubmit` was dropped while `Stop` survived — the
    /// timeline showed the answer and not the question. Spec 005 §1 makes "no registration path
    /// produces a running turn" structural; turns travel as their own event.
    #[test]
    fn a_registration_never_states_a_working_turn() {
        let normalized = CodexAttachedAdapter
            .decode_registration(&registration(PINNED_CODEX_VERSION), Some(7))
            .unwrap();
        assert!(!normalized.turn.is_authoritative_working());
        assert_eq!(
            normalized.turn,
            TurnState::Unknown {
                reason_code: "codex_turn_unreported".into()
            }
        );
        // The invariant the daemon actually enforces: partial observation plus a working turn
        // is refused outright.
        assert!(!normalized.observation.is_authoritative());

        // One minor past the pin, computed instead of spelled: the literal form silently
        // flipped meaning when the pin caught up to it (vendor-version-policy trap #3, retired
        // by Spec 017 §4.6). For a 0.x pin a later minor stays refused until proven; the day
        // Codex crosses 1.0 this case flips to `ahead` by classifier design and fails loudly
        // here, which is the moment to rewrite it deliberately.
        let normalized = CodexAttachedAdapter
            .decode_registration(
                &registration(&one_minor_past(PINNED_CODEX_VERSION)),
                Some(7),
            )
            .unwrap();
        assert!(!normalized.compatible);
        assert_eq!(
            normalized.observation.reason_code,
            "adapter_version_unsupported"
        );
    }

    #[test]
    fn a_turn_arrives_as_its_own_event() {
        let frame = |turn: Value| {
            serde_json::to_vec(&json!({"v": 1, "type": "turn", "turn": turn})).unwrap()
        };
        let running =
            json!({"state": "running", "run_id": "codex.turn.abc", "activity": "responding"});
        assert!(matches!(
            CodexAttachedAdapter.decode_event(&frame(running)).unwrap(),
            NormalizedAdapterEvent::Turn(turn) if turn.is_authoritative_working()
        ));
        assert_eq!(
            CodexAttachedAdapter
                .decode_event(&frame(json!({"state": "completed"})))
                .unwrap(),
            NormalizedAdapterEvent::Turn(TurnState::Completed { run_id: None })
        );
        // A malformed turn is refused rather than decoded to something harmless.
        assert!(
            CodexAttachedAdapter
                .decode_event(&frame(json!({"state": "running"})))
                .is_err()
        );
    }

    #[test]
    fn registration_requires_an_authenticated_peer_and_a_real_process() {
        assert!(
            CodexAttachedAdapter
                .decode_registration(&registration(PINNED_CODEX_VERSION), None)
                .is_err()
        );
        let no_process = serde_json::to_vec(&json!({
            "v": 1, "type": "register", "adapter": "codex",
            "adapter_version": PINNED_CODEX_VERSION, "mode": "tui_hook",
            "session_id": "fixture", "process_nonce": "0123456789abcdef0123456789abcdef",
            "process_id": 0, "workspace_display": "w", "workspace_path": "/tmp"
        }))
        .unwrap();
        assert!(
            CodexAttachedAdapter
                .decode_registration(&no_process, Some(7))
                .is_err()
        );
    }

    #[test]
    fn transient_events_are_strict_and_bounded() {
        let upsert = serde_json::to_vec(&json!({
            "v": 1,
            "type": "upsert_entry",
            "entry": {
                "source_id": "codex.prompt.abc",
                "source_revision": 1,
                "timestamp": 1,
                "state": "complete",
                "kind": "user_message",
                "body": {"type": "text", "text": "Synthetic prompt."},
                "truncation": {"truncated": false, "reason_code": null, "original_bytes": null}
            }
        }))
        .unwrap();
        assert!(matches!(
            CodexAttachedAdapter.decode_event(&upsert).unwrap(),
            NormalizedAdapterEvent::UpsertEntry(_)
        ));

        let malformed = serde_json::to_vec(&json!({
            "v": 1, "type": "heartbeat", "unexpected": true
        }))
        .unwrap();
        assert!(CodexAttachedAdapter.decode_event(&malformed).is_err());

        let wrong_version = serde_json::to_vec(&json!({"v": 2, "type": "heartbeat"})).unwrap();
        assert!(CodexAttachedAdapter.decode_event(&wrong_version).is_err());
    }

    #[test]
    fn a_notification_decodes_to_its_own_event_rather_than_timeline_content() {
        let frame = |kind: Value| {
            serde_json::to_vec(&json!({"v": 1, "type": "notification", "kind": kind})).unwrap()
        };
        assert_eq!(
            CodexAttachedAdapter
                .decode_event(&frame(json!("permission_prompt")))
                .unwrap(),
            NormalizedAdapterEvent::Notification("permission_prompt".into())
        );
        for hostile in [json!("has spaces"), json!(""), json!(7), json!(null)] {
            assert!(CodexAttachedAdapter.decode_event(&frame(hostile)).is_err());
        }
    }

    #[test]
    fn the_adapter_has_no_command_surface_at_all() {
        assert_eq!(
            CodexAttachedAdapter.connection_kind(),
            AdapterConnectionKind::TransientEvent
        );
        assert!(CodexAttachedAdapter.requires_tui_process());
        assert!(
            CodexAttachedAdapter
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
            CodexAttachedAdapter.event_applied_frame(None).unwrap(),
            Some(json!({"type": "event_applied", "v": 1}))
        );
    }

    /// The shared registration shell honors a dialect's prover (Spec 017 §4.3): a version the
    /// classifier refuses registers `carried` and compatible when the prover vouches for it.
    /// Proven with a synthetic dialect so no global verdict state leaks between tests; the
    /// real prover's mechanics are `codex_carry`'s own tests.
    #[test]
    fn a_proven_version_registers_carried_through_the_shared_shell() {
        const PROVEN: AttachedHookDialect = AttachedHookDialect {
            carry: Some(|_version, pid| pid == std::process::id()),
            ..DIALECT
        };
        let register: AttachedHookRegister =
            serde_json::from_slice(&registration(&one_minor_past(PINNED_CODEX_VERSION))).unwrap();
        let normalized = register.normalize(Some(7), &PROVEN).unwrap();
        assert!(normalized.compatible);
        assert_eq!(normalized.version_state, "carried");
        assert_eq!(
            normalized.observation.reason_code, "codex_hooks_partial",
            "carried observes exactly as grounded does"
        );

        let mut register: AttachedHookRegister =
            serde_json::from_slice(&registration(&one_minor_past(PINNED_CODEX_VERSION))).unwrap();
        register.process_id += 1;
        let normalized = register.normalize(Some(7), &PROVEN).unwrap();
        assert!(!normalized.compatible);
        assert_eq!(normalized.version_state, "unsupported");

        const MAJOR_PROOF_IS_IGNORED: AttachedHookDialect = AttachedHookDialect {
            carry: Some(|_version, _pid| true),
            ..DIALECT
        };
        let register: AttachedHookRegister =
            serde_json::from_slice(&registration("1.147.0")).unwrap();
        let normalized = register
            .normalize(Some(7), &MAJOR_PROOF_IS_IGNORED)
            .unwrap();
        assert!(
            !normalized.compatible,
            "a prover can vouch for a minor; a major announces changed meanings and stays refused"
        );
    }

    /// The embedded extract must stay readable, or drift tallying silently disarms — this is
    /// the lock that fails if `protocol-pins.json` moves or changes shape.
    #[test]
    fn the_embedded_pin_extract_separates_known_items_from_novel_ones() {
        assert!(
            known_thread_item("agentMessage"),
            "a type the pin lists is vendor vocabulary, not drift"
        );
        assert!(
            known_thread_item("reasoning"),
            "deliberately-unsupported types at the pin are still known"
        );
        assert!(
            !known_thread_item("itemTypeFromAFutureCodex"),
            "an unlisted type is drift; if this fails, the embedded extract did not parse"
        );
    }
}
