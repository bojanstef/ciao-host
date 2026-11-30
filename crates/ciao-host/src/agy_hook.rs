//! Ciao-owned Antigravity CLI (`agy`) command-hook entry point.
//!
//! Fail-open and safe for Antigravity's stdout contract: every event always prints the neutral
//! JSON response Antigravity expects (`{}` for `SessionStart`/`PreInvocation`/`PostInvocation`/
//! `PostToolUse`, `{"decision":""}` for `Stop`, and empty output for `PreToolUse` — or on early
//! stdin failure before `hookEventName` is known — so tool approval policy is never altered). On
//! `PreInvocation` for a new user turn (`invocationNum == 0`), when the daemon returns a Spec 025
//! whereabouts note, the hook emits it in `injectSteps` as a `systemMessage`.
//!
//! Subagents execute inside the parent `agy` process and fire hooks with their own
//! `conversationId`. Subagent hooks are projected onto the root interactive conversation via
//! `ChildActivity` (Spec 019) and never register a competing root session on the parent PID.
//!
//! `agy 1.5.20` does not emit a `SessionEnd` hook; this binary still maps `SessionEnd` if a
//! future Antigravity release forwards one.
//!
//! Raw `transcriptPath`, `artifactDirectoryPath`, and vendor objects never cross the local bridge.

use std::{env, io::Write, os::unix::fs::MetadataExt, path::PathBuf, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};
use tokio::time::timeout;

use crate::{
    agent_adapter::{AttachedHookRegister, WireTimelineEntry, workspace_display},
    agent_protocol::{
        MAX_RETAINED_TEXT_BYTES, MAX_TOOL_INPUT_PREVIEW_BYTES, MAX_TOOL_RESULT_PREVIEW_BYTES,
        TimelineBody, ToolTimelineBody, TurnState, classify_vendor_version, valid_opaque_id,
        valid_token,
    },
    agy_adapter::{
        AGY_DIGEST_DOMAIN, AGY_HOOK_PROTOCOL_VERSION, AgyHookEventFrame, PINNED_AGY_VERSION,
        executable_is_agy,
    },
    agy_integration::parse_agy_version_str,
    hook_common::{
        HOOK_DELIVERY_TIMEOUT, bounded_preview, bounded_text, deliver, keyed_digest, object,
        preview_truncation, read_bounded_stdin, required_string, trace_outcome, unix_now,
    },
    process::{arguments as process_arguments, parent as process_parent},
    storage::CiaoPaths,
};

const MAX_AGY_HOOK_INPUT_BYTES: usize = 1024 * 1024;
const HOOK_VERSION_TIMEOUT: Duration = Duration::from_millis(400);
/// `agy` spawns hooks directly or via `/bin/sh -c`; 4 hops covers both with margin.
const MAX_AGY_ANCESTRY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct HookRuntimeFacts {
    observed_us: u64,
    process_id: u32,
    process_nonce: String,
    adapter_version: String,
    environment_conversation_id: Option<String>,
    /// Root interactive conversation ID when this hook belongs to a subagent running inside the
    /// parent `agy` process; `None` for root interactive conversations.
    root_conversation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HookDispatch {
    registration: AttachedHookRegister,
    event: AgyHookEventFrame,
    turn: Option<TurnState>,
}

/// Runs one Antigravity hook invocation. Always emits the neutral stdout response Antigravity
/// expects for the observed event so a local Ciao outage never breaks or warns in the TUI.
pub(crate) async fn run(paths: &CiaoPaths) -> Result<()> {
    let mut event_name = String::new();
    let mut stdout_written = false;
    let result = observe(paths, &mut event_name, &mut stdout_written).await;
    if !stdout_written {
        let _ = emit_default_response(&event_name);
    }
    trace_outcome(paths, "agy-hook.trace.log", &event_name, &result);
    result
}

async fn observe(
    paths: &CiaoPaths,
    event_name_out: &mut String,
    stdout_written: &mut bool,
) -> Result<()> {
    let observed_us = crate::child_activity::observation_time();
    let body = read_bounded_stdin(MAX_AGY_HOOK_INPUT_BYTES)?;
    let value: Value =
        serde_json::from_slice(&body).map_err(|_| anyhow!("invalid Antigravity hook input"))?;
    let payload = object(&value)?;
    let hook_event_name = required_string(payload, "hookEventName")?;
    event_name_out.clear();
    event_name_out.push_str(hook_event_name);

    let conversation_id = required_string(payload, "conversationId")?;
    valid_opaque_id(conversation_id)
        .map_err(|_| anyhow!("Antigravity conversation ID is invalid"))?;
    let environment_conversation_id = env::var("ANTIGRAVITY_CONVERSATION_ID").ok();
    if let Some(env_id) = environment_conversation_id.as_deref()
        && env_id != conversation_id
    {
        bail!("Antigravity hook environment conversation ID mismatched payload");
    }

    let process_id = agy_process_id().await?;
    let root_conversation_id =
        resolve_root_conversation(paths, payload, conversation_id, process_id).await;
    let adapter_version = resolve_adapter_version(paths).await?;
    let facts = HookRuntimeFacts {
        observed_us,
        process_id,
        process_nonce: process_nonce(process_id),
        adapter_version,
        environment_conversation_id,
        root_conversation_id,
    };
    let is_subagent = facts.root_conversation_id.is_some();
    let Some(dispatch) = map_hook_input(&value, &facts)? else {
        return Ok(());
    };
    let registration = serde_json::to_value(dispatch.registration)?;
    let event = serde_json::to_value(dispatch.event)?;
    let turn = dispatch
        .turn
        .map(|turn| {
            serde_json::to_value(AgyHookEventFrame::Turn {
                v: AGY_HOOK_PROTOCOL_VERSION,
                turn,
                unrecognized_reason: None,
            })
        })
        .transpose()?;
    let mut context = None;
    let delivered = timeout(HOOK_DELIVERY_TIMEOUT, async {
        context = deliver(paths, AGY_HOOK_PROTOCOL_VERSION, &registration, &event)
            .await
            .context("Antigravity event delivery")?;
        if let Some(turn) = turn {
            deliver(paths, AGY_HOOK_PROTOCOL_VERSION, &registration, &turn)
                .await
                .context("Antigravity turn delivery")?;
        }
        Ok(())
    })
    .await;

    // Spec 025: only the opening `PreInvocation` of a root turn delivers the whereabouts note.
    if !is_subagent
        && hook_event_name == "PreInvocation"
        && let Some(context) = context
    {
        emit_pre_invocation_context(&context)?;
        *stdout_written = true;
    } else {
        emit_default_response(hook_event_name)?;
        *stdout_written = true;
    }
    delivered.map_err(|_| anyhow!("Ciao hook delivery timed out"))?
}

/// Neutral per-event stdout response matching Antigravity's hook contract.
///
/// An empty `event_name` means stdin failed before `hookEventName` was parsed; emit nothing so a
/// malformed `PreToolUse` invocation is never handed `{}` (which violates `PreToolUse`'s schema).
fn default_response_bytes(event_name: &str) -> Option<&'static [u8]> {
    match event_name {
        "" | "PreToolUse" => None,
        "Stop" => Some(b"{\"decision\":\"\"}\n"),
        _ => Some(b"{}\n"),
    }
}

fn emit_default_response(event_name: &str) -> Result<()> {
    let Some(bytes) = default_response_bytes(event_name) else {
        return Ok(());
    };
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(bytes)?;
    stdout.flush()?;
    Ok(())
}

/// Hands Spec 025 whereabouts context to Antigravity via `PreInvocation`'s documented `injectSteps`
/// contract (`systemMessage` object).
fn pre_invocation_context_json(context: &str) -> Value {
    json!({
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": context
                }
            }
        ]
    })
}

fn emit_pre_invocation_context(context: &str) -> Result<()> {
    let output = pre_invocation_context_json(context);
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

/// Walks up the process tree to find the `agy` CLI process that invoked this hook.
async fn agy_process_id() -> Result<u32> {
    let mut pid = std::os::unix::process::parent_id();
    for _ in 0..MAX_AGY_ANCESTRY {
        if pid == 0 {
            break;
        }
        if process_arguments(pid)
            .await
            .and_then(|arguments| arguments.into_iter().next())
            .is_some_and(|binary| executable_is_agy(&binary))
        {
            return Ok(pid);
        }
        let Some(parent) = process_parent(pid).await else {
            break;
        };
        if parent == 0 || parent == pid {
            break;
        }
        pid = parent;
    }
    bail!("the Antigravity CLI process that invoked this hook could not be identified")
}

/// Reads the CLI version from `ANTIGRAVITY_LS_VERSION` (`cli-1.5.20`) without spawning when
/// available, falling back to a bounded `agy --version` probe.
async fn resolve_adapter_version(paths: &CiaoPaths) -> Result<String> {
    if let Ok(raw) = env::var("ANTIGRAVITY_LS_VERSION")
        && let Ok(version) = parse_env_version(&raw)
    {
        return Ok(version);
    }
    let binary = crate::agy_integration::agy_binary(paths).unwrap_or_else(|| PathBuf::from("agy"));
    probe_binary_version(binary, HOOK_VERSION_TIMEOUT).await
}

fn parse_env_version(raw: &str) -> Result<String> {
    let stripped = raw
        .trim()
        .strip_prefix("cli-")
        .ok_or_else(|| anyhow!("ANTIGRAVITY_LS_VERSION is not a CLI build"))?;
    parse_agy_version_str(stripped)
}

pub(crate) async fn probe_binary_version(binary: PathBuf, deadline: Duration) -> Result<String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    timeout(deadline, async {
        let mut child = tokio::process::Command::new(binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| anyhow!("Antigravity version process could not start"))?;
        let mut stdout = Vec::new();
        child
            .stdout
            .take()
            .expect("version stdout is piped")
            .take(257)
            .read_to_end(&mut stdout)
            .await
            .map_err(|_| anyhow!("Antigravity version response could not be read"))?;
        if stdout.len() > 256 {
            bail!("Antigravity version response exceeded its bound");
        }
        let status = child
            .wait()
            .await
            .map_err(|_| anyhow!("Antigravity version process could not be reaped"))?;
        if !status.success() {
            bail!("Antigravity returned a non-zero version status");
        }
        let text = std::str::from_utf8(&stdout)?;
        parse_agy_version_str(text)
    })
    .await
    .map_err(|_| anyhow!("Antigravity version check timed out"))?
}

fn workspace_cwd(object: &Map<String, Value>) -> Result<&str> {
    if let Some(cwd) = object
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|cwd| !cwd.is_empty())
    {
        return Ok(cwd);
    }
    object
        .get("workspacePaths")
        .and_then(Value::as_array)
        .and_then(|paths| paths.first())
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
        .ok_or_else(|| anyhow!("Antigravity hook workspace path is missing"))
}

/// Identifies whether `conversation_id` is a subagent running inside `process_id`, returning the
/// parent root interactive conversation ID when proven.
async fn resolve_root_conversation(
    paths: &CiaoPaths,
    payload: &Map<String, Value>,
    conversation_id: &str,
    process_id: u32,
) -> Option<String> {
    let source_metadata = env::var("ANTIGRAVITY_SOURCE_METADATA").ok();
    let app_data_dir = crate::agy_integration::agy_app_data_dir(paths);
    resolve_root_conversation_with(
        payload,
        conversation_id,
        source_metadata.as_deref(),
        &app_data_dir,
        || crate::process::open_files(process_id),
    )
    .await
}

async fn resolve_root_conversation_with<F, Fut>(
    payload: &Map<String, Value>,
    conversation_id: &str,
    source_metadata: Option<&str>,
    app_data_dir: &std::path::Path,
    open_files: F,
) -> Option<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Vec<PathBuf>>,
{
    if let Some(root) = subagent_root_from_metadata(payload, conversation_id, source_metadata) {
        return Some(root);
    }
    // Root interactive conversations create `<app_data_dir>/presence/<conversationId>.lock`,
    // whereas subagent conversations never do. Checking disk first keeps root hooks free of
    // open-file inspection.
    if presence_lock_exists(app_data_dir, conversation_id) {
        return None;
    }
    let open = open_files().await;
    crate::agy_history::competing_root_conversation_from_open_files(
        &open,
        Some(app_data_dir),
        conversation_id,
    )
}

fn subagent_root_from_metadata(
    payload: &Map<String, Value>,
    conversation_id: &str,
    source_metadata: Option<&str>,
) -> Option<String> {
    for key in ["rootConversationId", "parentConversationId"] {
        if let Some(candidate) = payload
            .get(key)
            .and_then(Value::as_str)
            .filter(|id| *id != conversation_id && valid_opaque_id(id).is_ok())
        {
            return Some(candidate.to_owned());
        }
    }
    if let Some(raw) = source_metadata
        && let Ok(Value::Object(meta)) = serde_json::from_str::<Value>(raw)
    {
        for key in ["rootConversationId", "parentConversationId"] {
            if let Some(candidate) = meta
                .get(key)
                .and_then(Value::as_str)
                .filter(|id| *id != conversation_id && valid_opaque_id(id).is_ok())
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn presence_lock_exists(app_data_dir: &std::path::Path, conversation_id: &str) -> bool {
    let Some(path) = crate::agy_history::presence_lock_path(app_data_dir, conversation_id) else {
        return false;
    };
    std::fs::symlink_metadata(&path).is_ok_and(|meta| {
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.uid() == nix::unistd::Uid::effective().as_raw()
    })
}

fn subagent_child_state(
    event_name: &str,
    payload: &Map<String, Value>,
) -> Option<crate::child_activity::ChildState> {
    use crate::child_activity::ChildState;
    match event_name {
        "PreInvocation" => {
            let invocation_num = payload
                .get("invocationNum")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            (invocation_num == 0).then_some(ChildState::Started)
        }
        "PreToolUse" => Some(ChildState::Observed),
        "PostToolUse" => Some(ChildState::Progress),
        "Stop" => Some(ChildState::Finished),
        _ => None,
    }
}

fn map_hook_input(value: &Value, facts: &HookRuntimeFacts) -> Result<Option<HookDispatch>> {
    let payload = object(value)?;
    let conversation_id = required_string(payload, "conversationId")?;
    valid_opaque_id(conversation_id)
        .map_err(|_| anyhow!("Antigravity conversation ID is invalid"))?;
    if let Some(env_id) = facts.environment_conversation_id.as_deref()
        && env_id != conversation_id
    {
        bail!("Antigravity hook conversation ID mismatched environment");
    }
    let event_name = required_string(payload, "hookEventName")?;
    let timestamp = unix_now();
    let supported = classify_vendor_version(&facts.adapter_version, PINNED_AGY_VERSION).admitted();

    // Subagent hooks project onto the parent root conversation via `ChildActivity` (Spec 019)
    // and never register a competing root session on the parent `agy` PID.
    if let Some(root_id) = facts.root_conversation_id.as_deref() {
        valid_opaque_id(root_id)
            .map_err(|_| anyhow!("Antigravity root conversation ID is invalid"))?;
        if !supported {
            return Ok(None);
        }
        let Some(state) = subagent_child_state(event_name, payload) else {
            return Ok(None);
        };
        return Ok(Some(HookDispatch {
            registration: AttachedHookRegister {
                v: AGY_HOOK_PROTOCOL_VERSION,
                message_type: "register".into(),
                adapter: "agy".into(),
                adapter_version: facts.adapter_version.clone(),
                mode: "tui_hook".into(),
                session_id: root_id.into(),
                process_nonce: facts.process_nonce.clone(),
                process_id: facts.process_id,
                // Omit workspace for child hooks so a subagent in a worktree cannot overwrite
                // the parent's workspace; `register_observer_locked` retains the parent facts.
                workspace_display: workspace_display(""),
                workspace_path: String::new(),
                terminal_status_directory: None,
            },
            event: AgyHookEventFrame::ChildActivity {
                v: AGY_HOOK_PROTOCOL_VERSION,
                report: crate::child_activity::ChildReport::one(
                    opaque_digest("child", conversation_id),
                    state,
                    facts.observed_us,
                ),
            },
            turn: None,
        }));
    }

    let cwd = workspace_cwd(payload)?;

    let (event, turn) = if !supported {
        (
            AgyHookEventFrame::Heartbeat {
                v: AGY_HOOK_PROTOCOL_VERSION,
                unrecognized_event: None,
                context_reset: false,
            },
            None,
        )
    } else {
        match event_name {
            "SessionStart" | "PostInvocation" => (
                AgyHookEventFrame::Heartbeat {
                    v: AGY_HOOK_PROTOCOL_VERSION,
                    unrecognized_event: None,
                    context_reset: false,
                },
                None,
            ),
            "PreInvocation" => map_pre_invocation(payload, conversation_id, timestamp),
            "PreToolUse" => (
                tool_event(payload, timestamp, "streaming", "running", 1, false)?,
                None,
            ),
            "PostToolUse" => {
                let has_error = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .is_some_and(|err| !err.is_empty());
                let (state, status) = if has_error {
                    ("failed", "failed")
                } else {
                    ("complete", "completed")
                };
                (
                    tool_event(payload, timestamp, state, status, 2, has_error)?,
                    None,
                )
            }
            "Stop" => {
                let (turn_state, unrecognized_reason) = stop_turn_state(payload);
                (
                    AgyHookEventFrame::Turn {
                        v: AGY_HOOK_PROTOCOL_VERSION,
                        turn: turn_state,
                        unrecognized_reason,
                    },
                    None,
                )
            }
            // `agy 1.5.20` does not emit `SessionEnd`; still decoded if forwarded by later builds.
            "SessionEnd" => (
                AgyHookEventFrame::SessionEnd {
                    v: AGY_HOOK_PROTOCOL_VERSION,
                },
                None,
            ),
            _ => (
                AgyHookEventFrame::Heartbeat {
                    v: AGY_HOOK_PROTOCOL_VERSION,
                    unrecognized_event: Some(crate::drift::sanitize_name(event_name)),
                    context_reset: false,
                },
                None,
            ),
        }
    };

    Ok(Some(HookDispatch {
        registration: AttachedHookRegister {
            v: AGY_HOOK_PROTOCOL_VERSION,
            message_type: "register".into(),
            adapter: "agy".into(),
            adapter_version: facts.adapter_version.clone(),
            mode: "tui_hook".into(),
            session_id: conversation_id.into(),
            process_nonce: facts.process_nonce.clone(),
            process_id: facts.process_id,
            workspace_display: workspace_display(cwd),
            workspace_path: cwd.to_owned(),
            terminal_status_directory: None,
        },
        event,
        turn,
    }))
}

fn map_pre_invocation(
    payload: &Map<String, Value>,
    conversation_id: &str,
    timestamp: u64,
) -> (AgyHookEventFrame, Option<TurnState>) {
    let invocation_num = payload
        .get("invocationNum")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if invocation_num > 0 {
        return (
            AgyHookEventFrame::Heartbeat {
                v: AGY_HOOK_PROTOCOL_VERSION,
                unrecognized_event: None,
                context_reset: false,
            },
            None,
        );
    }
    let prompt_step = payload
        .get("initialNumSteps")
        .and_then(Value::as_u64)
        .and_then(|steps| steps.checked_sub(1));
    let prompt = payload
        .get("lastUserInput")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty());
    let run_seed = match prompt_step {
        Some(step) => format!("{conversation_id}:step:{step}"),
        None => format!("{conversation_id}:ts:{timestamp}"),
    };
    let running = TurnState::Running {
        run_id: agy_run_id(&run_seed),
        activity: "responding".into(),
    };
    match prompt {
        Some(prompt) => {
            let source_id = match prompt_step {
                Some(step) => prompt_source_id(step),
                None => opaque_digest("prompt_fallback", &format!("{conversation_id}:{timestamp}")),
            };
            let (text, truncation) = bounded_text(prompt, MAX_RETAINED_TEXT_BYTES);
            (
                AgyHookEventFrame::UpsertEntry {
                    v: AGY_HOOK_PROTOCOL_VERSION,
                    entry: Box::new(WireTimelineEntry {
                        source_id,
                        source_revision: 1,
                        timestamp,
                        state: "complete".into(),
                        kind: "user_message".into(),
                        body: TimelineBody::Text { text },
                        truncation,
                    }),
                },
                Some(running),
            )
        }
        None => (
            AgyHookEventFrame::Heartbeat {
                v: AGY_HOOK_PROTOCOL_VERSION,
                unrecognized_event: None,
                context_reset: false,
            },
            Some(running),
        ),
    }
}

fn stop_turn_state(payload: &Map<String, Value>) -> (TurnState, Option<String>) {
    let reason = payload
        .get("terminationReason")
        .and_then(Value::as_str)
        .unwrap_or("");
    match reason {
        "" | "NO_TOOL_CALL" | "model_stop" | "TERMINAL_STEP_TYPE" | "INJECTED_RESPONSE" => {
            (TurnState::Completed { run_id: None }, None)
        }
        "USER_CANCELED" | "user_canceled" => (TurnState::Interrupted { run_id: None }, None),
        "ERROR" | "error" => (
            TurnState::Failed {
                run_id: None,
                category: "agent_error".into(),
            },
            None,
        ),
        "MAX_INVOCATIONS" | "MAX_FORCED_INVOCATIONS" | "max_steps_exceeded" => (
            TurnState::Failed {
                run_id: None,
                category: "max_invocations".into(),
            },
            None,
        ),
        "MAX_TOKEN_BUDGET_EXCEEDED" => (
            TurnState::Failed {
                run_id: None,
                category: "token_budget_exceeded".into(),
            },
            None,
        ),
        "TERMINAL_CUSTOM_HOOK" => (
            TurnState::Failed {
                run_id: None,
                category: "hook_terminated".into(),
            },
            None,
        ),
        other => (
            TurnState::Completed { run_id: None },
            Some(crate::drift::sanitize_name(other)),
        ),
    }
}

fn tool_event(
    payload: &Map<String, Value>,
    timestamp: u64,
    state: &str,
    status: &str,
    source_revision: u64,
    include_error: bool,
) -> Result<AgyHookEventFrame> {
    let tool_call = payload
        .get("toolCall")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("Antigravity toolCall object is missing"))?;
    let tool_name = required_string(tool_call, "name")?;
    let safe_name = if valid_token(tool_name).is_ok() {
        tool_name.into()
    } else {
        "unknown_tool".into()
    };
    let source_id = if let Some(step_idx) = payload.get("stepIdx").and_then(Value::as_u64) {
        tool_source_id(step_idx)
    } else if let Some(id) = tool_call
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    {
        opaque_digest("tool_id", id)
    } else {
        bail!("Antigravity tool event has neither stepIdx nor toolCall.id");
    };
    let args = tool_call.get("args");
    let (input_preview, input_clipped) = bounded_preview(args, MAX_TOOL_INPUT_PREVIEW_BYTES);
    let error_value = include_error
        .then(|| {
            payload
                .get("error")
                .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        })
        .flatten();
    let (result_preview, result_clipped) =
        bounded_preview(error_value, MAX_TOOL_RESULT_PREVIEW_BYTES);
    let truncation = preview_truncation(input_clipped || result_clipped, &[args, error_value]);
    Ok(AgyHookEventFrame::UpsertEntry {
        v: AGY_HOOK_PROTOCOL_VERSION,
        entry: Box::new(WireTimelineEntry {
            source_id,
            source_revision,
            timestamp,
            state: state.into(),
            kind: "tool".into(),
            body: TimelineBody::Tool {
                tool: ToolTimelineBody {
                    name: safe_name,
                    status: status.into(),
                    input_preview,
                    result_preview,
                },
            },
            truncation,
        }),
    })
}

/// Deterministic `source_id` shared between live hooks and `agy_history` transcript backfill.
pub(crate) fn prompt_source_id(step_index: u64) -> String {
    opaque_digest("prompt", &step_index.to_string())
}

pub(crate) fn assistant_source_id(step_index: u64) -> String {
    opaque_digest("assistant", &step_index.to_string())
}

pub(crate) fn tool_source_id(step_index: u64) -> String {
    opaque_digest("tool", &step_index.to_string())
}

pub(crate) fn agy_run_id(seed: &str) -> String {
    opaque_digest("turn", seed)
}

pub(crate) fn opaque_digest(namespace: &str, value: &str) -> String {
    format!(
        "agy.{namespace}.{}",
        keyed_digest(AGY_DIGEST_DOMAIN, namespace, value)
    )
}

/// The nonce an `agy` process's hooks present before `agent_bridge` binds it to the process start.
pub(crate) fn process_nonce(process_id: u32) -> String {
    opaque_digest("process", &process_id.to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn facts(version: &str) -> HookRuntimeFacts {
        HookRuntimeFacts {
            observed_us: 123,
            process_id: 42,
            process_nonce: process_nonce(42),
            adapter_version: version.into(),
            environment_conversation_id: Some("7bd1c69b-664b-42fb-b1f6-014e716d10f1".into()),
            root_conversation_id: None,
        }
    }

    fn base_payload(event: &str) -> Value {
        json!({
            "conversationId": "7bd1c69b-664b-42fb-b1f6-014e716d10f1",
            "workspacePaths": ["/private/synthetic/ciao"],
            "transcriptPath": "/Users/u/.gemini/antigravity-cli/brain/11111111/transcript.jsonl",
            "artifactDirectoryPath": "/Users/u/.gemini/antigravity-cli/brain/11111111",
            "modelName": "gemini-4-neon-xhigh",
            "lastUserInput": "Integrate agy harness",
            "hookEventName": event,
            "cwd": "/private/synthetic/ciao"
        })
    }

    #[test]
    fn opening_pre_invocation_emits_prompt_and_running_turn_and_continuation_emits_heartbeat() {
        let mut first = base_payload("PreInvocation");
        first["invocationNum"] = json!(0);
        first["initialNumSteps"] = json!(1);
        let dispatch = map_hook_input(&first, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert_eq!(dispatch.registration.adapter, "agy");
        assert_eq!(dispatch.registration.workspace_display, "ciao");
        assert!(matches!(
            dispatch.event,
            AgyHookEventFrame::UpsertEntry { ref entry, .. }
                if entry.kind == "user_message" && entry.source_id == prompt_source_id(0)
        ));
        assert!(matches!(
            dispatch.turn,
            Some(TurnState::Running { ref activity, .. }) if activity == "responding"
        ));

        let mut continuation = base_payload("PreInvocation");
        continuation["invocationNum"] = json!(2);
        continuation["initialNumSteps"] = json!(6);
        let dispatch = map_hook_input(&continuation, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert!(matches!(
            dispatch.event,
            AgyHookEventFrame::Heartbeat {
                unrecognized_event: None,
                context_reset: false,
                ..
            }
        ));
        assert!(dispatch.turn.is_none());
    }

    #[test]
    fn tool_hooks_share_step_index_source_id_and_capture_errors() {
        let mut pre = base_payload("PreToolUse");
        pre["stepIdx"] = json!(2);
        pre["toolCall"] = json!({
            "id": "toolu_01",
            "name": "run_command",
            "args": {"CommandLine": "cargo test"}
        });
        let pre_dispatch = map_hook_input(&pre, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert!(matches!(
            pre_dispatch.event,
            AgyHookEventFrame::UpsertEntry { ref entry, .. }
                if entry.source_id == tool_source_id(2)
                    && entry.source_revision == 1
                    && entry.state == "streaming"
        ));

        let mut post = base_payload("PostToolUse");
        post["stepIdx"] = json!(2);
        post["toolCall"] = pre["toolCall"].clone();
        post["error"] = json!("exit status 1");
        let post_dispatch = map_hook_input(&post, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert!(matches!(
            post_dispatch.event,
            AgyHookEventFrame::UpsertEntry { ref entry, .. }
                if entry.source_id == tool_source_id(2)
                    && entry.source_revision == 2
                    && entry.state == "failed"
        ));
    }

    #[test]
    fn stop_maps_termination_reasons_honestly() {
        for (reason, check) in [
            (
                "NO_TOOL_CALL",
                Box::new(|t: &TurnState| matches!(t, TurnState::Completed { .. }))
                    as Box<dyn Fn(&TurnState) -> bool>,
            ),
            (
                "USER_CANCELED",
                Box::new(|t: &TurnState| matches!(t, TurnState::Interrupted { .. })),
            ),
            (
                "ERROR",
                Box::new(|t: &TurnState| matches!(t, TurnState::Failed { .. })),
            ),
            (
                "MAX_INVOCATIONS",
                Box::new(|t: &TurnState| matches!(t, TurnState::Failed { .. })),
            ),
        ] {
            let mut stop = base_payload("Stop");
            stop["terminationReason"] = json!(reason);
            stop["fullyIdle"] = json!(true);
            let dispatch = map_hook_input(&stop, &facts(PINNED_AGY_VERSION))
                .unwrap()
                .unwrap();
            match dispatch.event {
                AgyHookEventFrame::Turn { turn, .. } => assert!(check(&turn), "{reason}: {turn:?}"),
                other => panic!("expected Turn frame for {reason}, got {other:?}"),
            }
        }
    }

    #[test]
    fn stdout_contracts_and_env_version_parsing_match_antigravity_cli() {
        assert_eq!(
            default_response_bytes(""),
            None,
            "early parse failure before hookEventName must emit nothing so PreToolUse is safe"
        );
        assert_eq!(default_response_bytes("PreToolUse"), None);
        assert_eq!(
            default_response_bytes("Stop"),
            Some(b"{\"decision\":\"\"}\n".as_slice())
        );
        assert_eq!(
            default_response_bytes("SessionStart"),
            Some(b"{}\n".as_slice())
        );
        assert_eq!(
            pre_invocation_context_json("User is on phone."),
            json!({"injectSteps": [{"systemMessage": {"systemMessage": "User is on phone."}}]})
        );
        assert_eq!(parse_env_version("cli-1.5.20").unwrap(), "1.5.20");
        assert!(parse_env_version("app-1.5.20").is_err());
    }

    #[test]
    fn unknown_stop_reason_forwards_drift_note_to_daemon_adapter() {
        use crate::{
            agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent},
            agy_adapter::AgyAttachedAdapter,
        };
        let mut stop = base_payload("Stop");
        stop["terminationReason"] = json!("AGY_HOOK_UNKNOWN_STOP_REASON");
        let dispatch = map_hook_input(&stop, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert_eq!(
            dispatch.event,
            AgyHookEventFrame::Turn {
                v: AGY_HOOK_PROTOCOL_VERSION,
                turn: TurnState::Completed { run_id: None },
                unrecognized_reason: Some("AGY_HOOK_UNKNOWN_STOP_REASON".into()),
            }
        );
        let wire = serde_json::to_vec(&dispatch.event).unwrap();
        assert_eq!(
            AgyAttachedAdapter.decode_event(&wire).unwrap(),
            NormalizedAdapterEvent::Turn(TurnState::Completed { run_id: None })
        );
        let ledger = crate::drift::snapshot();
        assert!(ledger.vendors["agy"].signatures.iter().any(|sig| {
            sig.surface == "stop"
                && sig.kind == "unknown_reason"
                && sig.name == "AGY_HOOK_UNKNOWN_STOP_REASON"
        }));

        // Hostile terminationReason values are sanitized before crossing the wire.
        let mut hostile = base_payload("Stop");
        hostile["terminationReason"] = json!("user secret\nwith spaces");
        let dispatch = map_hook_input(&hostile, &facts(PINNED_AGY_VERSION))
            .unwrap()
            .unwrap();
        assert_eq!(
            dispatch.event,
            AgyHookEventFrame::Turn {
                v: AGY_HOOK_PROTOCOL_VERSION,
                turn: TurnState::Completed { run_id: None },
                unrecognized_reason: Some("invalid".into()),
            }
        );
    }

    #[tokio::test]
    async fn root_and_subagent_detection_uses_metadata_presence_locks_and_open_files() {
        let temp = tempfile::tempdir().unwrap();
        let app_data_dir = temp.path().join(".gemini/antigravity-cli");
        let presence_dir = app_data_dir.join("presence");
        std::fs::create_dir_all(&presence_dir).unwrap();
        let root_id = "11111111-1111-4111-8111-111111111111";
        let sub_id = "22222222-2222-4222-8222-222222222222";
        let root_lock = presence_dir.join(format!("{root_id}.lock"));
        std::fs::write(&root_lock, b"").unwrap();

        // 1. Payload parentConversationId / rootConversationId wins immediately.
        let mut with_parent = base_payload("PreInvocation");
        with_parent["conversationId"] = json!(sub_id);
        with_parent["parentConversationId"] = json!(root_id);
        assert_eq!(
            resolve_root_conversation_with(
                with_parent.as_object().unwrap(),
                sub_id,
                None,
                &app_data_dir,
                || async { panic!("payload parentConversationId must not probe open files") },
            )
            .await
            .as_deref(),
            Some(root_id)
        );

        // 2. ANTIGRAVITY_SOURCE_METADATA rootConversationId differing from conversationId wins.
        let plain_sub = base_payload("PreToolUse");
        let source_meta = json!({
            "conversationId": sub_id,
            "rootConversationId": root_id,
        })
        .to_string();
        assert_eq!(
            resolve_root_conversation_with(
                plain_sub.as_object().unwrap(),
                sub_id,
                Some(&source_meta),
                &app_data_dir,
                || async { panic!("ANTIGRAVITY_SOURCE_METADATA must not probe open files") },
            )
            .await
            .as_deref(),
            Some(root_id)
        );

        // 3. Root conversation holding its own presence lock stays root without probing open files.
        let plain_root = base_payload("PreInvocation");
        assert_eq!(
            resolve_root_conversation_with(
                plain_root.as_object().unwrap(),
                root_id,
                None,
                &app_data_dir,
                || async { panic!("existing root presence lock must short-circuit") },
            )
            .await,
            None
        );

        // 4. Subagent without presence lock + parent PID holding root presence lock (and subagent
        //    conversation DBs) resolves deterministically to root_id.
        let open_files = vec![
            app_data_dir.join(format!("conversations/{sub_id}.db")),
            root_lock.clone(),
        ];
        assert_eq!(
            resolve_root_conversation_with(
                plain_sub.as_object().unwrap(),
                sub_id,
                None,
                &app_data_dir,
                || async move { open_files },
            )
            .await
            .as_deref(),
            Some(root_id)
        );

        // 5. A newly starting root session (no presence lock yet, no competing lock open) is NOT
        //    misclassified as a subagent.
        let fresh_root = "11111111-2222-4333-8444-555555555555";
        assert_eq!(
            resolve_root_conversation_with(
                plain_root.as_object().unwrap(),
                fresh_root,
                None,
                &app_data_dir,
                || async { Vec::new() },
            )
            .await,
            None
        );
    }

    #[test]
    fn subagent_hooks_project_child_activity_onto_root_without_competing_registration() {
        use crate::{
            agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent},
            agy_adapter::AgyAttachedAdapter,
            child_activity::ChildState,
        };
        let root_id = "11111111-1111-4111-8111-111111111111";
        let sub_id = "22222222-2222-4222-8222-222222222222";
        let sub_facts = HookRuntimeFacts {
            observed_us: 999,
            process_id: 42,
            process_nonce: process_nonce(42),
            adapter_version: PINNED_AGY_VERSION.into(),
            environment_conversation_id: Some(sub_id.into()),
            root_conversation_id: Some(root_id.into()),
        };

        let run_sub = |mut payload: Value| {
            payload["conversationId"] = json!(sub_id);
            map_hook_input(&payload, &sub_facts).unwrap()
        };

        for (event, extra, expected) in [
            (
                "PreInvocation",
                Some(("invocationNum", json!(0))),
                ChildState::Started,
            ),
            ("PreToolUse", None, ChildState::Observed),
            ("PostToolUse", None, ChildState::Progress),
            (
                "Stop",
                Some(("terminationReason", json!("NO_TOOL_CALL"))),
                ChildState::Finished,
            ),
        ] {
            let mut payload = base_payload(event);
            if let Some((key, val)) = extra {
                payload[key] = val;
            }
            let dispatch = run_sub(payload).expect("lifecycle event projects child activity");
            assert_eq!(dispatch.registration.session_id, root_id);
            assert!(dispatch.registration.workspace_path.is_empty());
            assert_eq!(dispatch.turn, None);
            let wire = serde_json::to_vec(&dispatch.event).unwrap();
            let text = std::str::from_utf8(&wire).unwrap();
            assert!(
                !text.contains(sub_id),
                "raw subagent UUID never crosses wire"
            );
            let NormalizedAdapterEvent::ChildActivity(report) =
                AgyAttachedAdapter.decode_event(&wire).unwrap()
            else {
                panic!("expected ChildActivity for {event}");
            };
            assert_eq!(report.ids, vec![opaque_digest("child", sub_id)]);
            assert_eq!(report.state, expected);
            assert_eq!(report.observed_us, 999);
        }

        // Non-lifecycle subagent hooks suppress dispatch cleanly without registering anything.
        let mut continuation = base_payload("PreInvocation");
        continuation["invocationNum"] = json!(2);
        assert!(run_sub(continuation).is_none());
        assert!(run_sub(base_payload("SessionStart")).is_none());
        assert!(run_sub(base_payload("PostInvocation")).is_none());
        assert!(run_sub(base_payload("SessionEnd")).is_none());

        // Unsupported version subagent hooks never register a competing root session either.
        let mut unsupported_sub = sub_facts.clone();
        unsupported_sub.adapter_version = "2.0.0".into();
        let mut pre = base_payload("PreInvocation");
        pre["conversationId"] = json!(sub_id);
        pre["invocationNum"] = json!(0);
        assert!(map_hook_input(&pre, &unsupported_sub).unwrap().is_none());
    }

    #[test]
    fn unsupported_version_degrades_to_heartbeat_and_env_mismatch_refuses() {
        let mut pre = base_payload("PreInvocation");
        pre["invocationNum"] = json!(0);
        pre["initialNumSteps"] = json!(1);
        let dispatch = map_hook_input(&pre, &facts("2.0.0")).unwrap().unwrap();
        assert!(matches!(
            dispatch.event,
            AgyHookEventFrame::Heartbeat { .. }
        ));
        assert!(dispatch.turn.is_none());

        let mut wrong_env = facts(PINNED_AGY_VERSION);
        wrong_env.environment_conversation_id = Some("other-conversation".into());
        assert!(map_hook_input(&pre, &wrong_env).is_err());
    }
}
