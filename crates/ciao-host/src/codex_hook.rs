//! Ciao-owned Codex command-hook entry point (Spec 012 §5).
//!
//! The command is fail-open and silent but for one thing: the Spec 025 whereabouts note it prints
//! on `UserPromptSubmit` when the daemon returns one. When Ciao is unavailable or rejects an
//! observation, the Codex terminal session continues unchanged. Only whitelisted, bounded fields
//! are converted to the local Codex adapter protocol; `transcript_path` is never forwarded or
//! persisted.
//!
//! Two things differ from the Claude hook, and both come from the vendor rather than from taste:
//!
//! - **Codex exports no session identity in the hook environment.** Claude's hook cross-checks
//!   `CLAUDE_CODE_SESSION_ID`/`CLAUDE_PID` against its payload; there is nothing to check here,
//!   so identity is the process tree, resolved below and re-proved by `agent_bridge`.
//! - **There is no streaming display hook.** `Stop` carries `last_assistant_message` whole, so a
//!   turn's answer appears when the turn ends rather than as it is written.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value};
use tokio::time::timeout;

use crate::{
    agent_adapter::{AttachedHookRegister, WireTimelineEntry, workspace_display},
    agent_protocol::{
        MAX_RETAINED_TEXT_BYTES, MAX_TOOL_INPUT_PREVIEW_BYTES, MAX_TOOL_RESULT_PREVIEW_BYTES,
        TimelineBody, ToolTimelineBody, TurnState, classify_vendor_version, valid_opaque_id,
        valid_token,
    },
    codex_adapter::{
        CODEX_DIGEST_DOMAIN, CODEX_HOOK_PROTOCOL_VERSION, CodexHookEventFrame,
        PINNED_CODEX_VERSION, codex_run_id,
    },
    hook_common::{
        HOOK_DELIVERY_TIMEOUT, bounded_preview, bounded_text, deliver, emit_prompt_context,
        keyed_digest, object, preview_truncation, read_bounded_stdin, required_string,
        session_start_resets_context, trace_outcome, unix_now,
    },
    process::{arguments as process_arguments, parent as process_parent},
    storage::CiaoPaths,
};

const MAX_CODEX_HOOK_INPUT_BYTES: usize = 1024 * 1024;
/// The npm/Node launcher can exceed this budget on a slow host even though the native image
/// answers in ~100ms. Linux probes the running image once and caches that fact instead of
/// increasing the timeout or borrowing a version from some other installation/session.
const HOOK_VERSION_TIMEOUT: Duration = Duration::from_millis(400);
/// How far up the process tree to look for the Codex process. The hook's own parent is Codex on
/// the grounded machine; the allowance covers a vendor that later interposes a shell.
const MAX_CODEX_ANCESTRY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct HookRuntimeFacts {
    observed_us: u64,
    process_id: u32,
    process_nonce: String,
    adapter_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HookDispatch {
    registration: AttachedHookRegister,
    event: CodexHookEventFrame,
    /// The turn this event establishes, delivered on its own connection.
    ///
    /// It cannot ride on the registration: `NormalizedRegistration::validate` refuses a working
    /// turn from a partially-observed session, which is how Spec 005 §1's "no registration path
    /// produces a `running` turn" is enforced. A registration that tried was rejected outright
    /// and the connection closed, so the prompt never reached the timeline while the answer did.
    turn: Option<TurnState>,
}

pub(crate) async fn run(paths: &CiaoPaths) -> Result<()> {
    // Read-only: a hook consults the carry verdict the daemon (or a CLI check) wrote, and
    // never runs the verification itself — a one-shot delivery has no budget for it.
    crate::codex_carry::bind(paths, false);
    let mut event = String::new();
    let result = observe(paths, &mut event).await;
    trace_outcome(paths, "codex-hook.trace.log", &event, &result);
    result
}

async fn observe(paths: &CiaoPaths, event: &mut String) -> Result<()> {
    let observed_us = crate::child_activity::observation_time();
    let body = read_bounded_stdin(MAX_CODEX_HOOK_INPUT_BYTES)?;
    let value: Value =
        serde_json::from_slice(&body).map_err(|_| anyhow!("invalid Codex hook input"))?;
    let session_id = required_string(object(&value)?, "session_id")?;
    valid_opaque_id(session_id).map_err(|_| anyhow!("Codex thread ID is invalid"))?;
    let hook_event_name = required_string(object(&value)?, "hook_event_name")?;
    event.clear();
    event.push_str(hook_event_name);

    let process_id = codex_process_id().await?;
    #[cfg(target_os = "linux")]
    let image = Some(
        crate::process::kernel_executable(process_id)
            .ok_or_else(|| anyhow!("Codex executable reference is unavailable"))?,
    );
    // A stock app-server can update independently of the CLI on PATH. On macOS the
    // kernel gives us its path, but no stable image reference, so always probe afresh.
    #[cfg(not(target_os = "linux"))]
    let image: Option<std::path::PathBuf> = None;
    #[cfg(target_os = "macos")]
    let launcher = crate::codex_history::codex_binary_of(process_id)
        .await
        .ok_or_else(|| anyhow!("Codex executable path is unavailable"))?;
    #[cfg(not(target_os = "macos"))]
    let launcher = std::path::PathBuf::from("codex");
    let adapter_version =
        version_from_sources(paths, image.as_deref(), &launcher, probe_codex_version).await?;
    let facts = HookRuntimeFacts {
        observed_us,
        process_id,
        process_nonce: process_nonce(process_id),
        adapter_version,
    };
    let Some(mut dispatch) = map_hook_input(&value, &facts)? else {
        return Ok(());
    };
    dispatch.registration.codex_home = Some(
        crate::codex_integration::codex_home(paths)
            .to_str()
            .ok_or_else(|| anyhow!("Codex home directory is not UTF-8"))?
            .to_owned(),
    );
    let registration = serde_json::to_value(dispatch.registration)?;
    let event = serde_json::to_value(dispatch.event)?;
    let turn = dispatch
        .turn
        .map(|turn| {
            serde_json::to_value(CodexHookEventFrame::Turn {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                turn,
            })
        })
        .transpose()?;
    let mut context = None;
    let delivered = timeout(HOOK_DELIVERY_TIMEOUT, async {
        context = deliver(paths, CODEX_HOOK_PROTOCOL_VERSION, &registration, &event)
            .await
            .context("Codex event delivery")?;
        // Second connection, after the entry: one connection carries one event. The entry goes
        // first so a turn that says "working" is never on screen before the prompt that caused
        // it, and so losing the second delivery costs a turn state rather than a message.
        if let Some(turn) = turn {
            deliver(paths, CODEX_HOOK_PROTOCOL_VERSION, &registration, &turn)
                .await
                .context("Codex turn delivery")?;
        }
        Ok(())
    })
    .await;
    // Spec 025, as in the Claude hook: only a prompt carries context, even past a lost turn.
    if hook_event_name == "UserPromptSubmit"
        && let Some(context) = context
    {
        emit_prompt_context(&context)?;
    }
    delivered.map_err(|_| anyhow!("Ciao hook delivery timed out"))?
}

/// Walks up from this process until it finds the Codex binary that invoked the hook.
///
/// Codex exports no PID, so this is the only way to name the agent process — and naming it
/// wrongly is not a silent degradation: `agent_bridge` refuses a registration whose claimed
/// process the connection does not descend from, so a wrong answer means no session at all.
async fn codex_process_id() -> Result<u32> {
    let mut pid = std::os::unix::process::parent_id();
    for _ in 0..MAX_CODEX_ANCESTRY {
        if pid == 0 {
            break;
        }
        if process_arguments(pid)
            .await
            .and_then(|arguments| arguments.into_iter().next())
            .is_some_and(|binary| crate::codex_adapter::executable_is_codex(&binary))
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
    bail!("the Codex process that invoked this hook could not be identified")
}

async fn version_from_sources<F, Fut>(
    paths: &CiaoPaths,
    image: Option<&std::path::Path>,
    launcher: &std::path::Path,
    probe: F,
) -> Result<String>
where
    F: FnOnce(std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    if let Some(image) = image {
        let began = std::time::Instant::now();
        let (version, reused) =
            crate::hook_common::cached_native_version(paths, image, probe).await?;
        let category = if reused {
            "version-cache-hit"
        } else {
            "version-image-probe"
        };
        trace_outcome(paths, "codex-hook.trace.log", category, &Ok(()));
        tracing::debug!(
            reused,
            elapsed_ms = began.elapsed().as_millis(),
            "Codex version fact observed"
        );
        Ok(version)
    } else {
        probe(launcher.to_owned()).await
    }
}

async fn probe_codex_version(binary: std::path::PathBuf) -> Result<String> {
    probe_binary_version(binary, HOOK_VERSION_TIMEOUT).await
}

pub(crate) async fn probe_binary_version(
    binary: std::path::PathBuf,
    deadline: Duration,
) -> Result<String> {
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
            .map_err(|_| anyhow!("Codex version process could not start"))?;
        let mut stdout = Vec::new();
        child
            .stdout
            .take()
            .expect("version stdout is piped")
            .take(257)
            .read_to_end(&mut stdout)
            .await
            .map_err(|_| anyhow!("Codex version response could not be read"))?;
        if stdout.len() > 256 {
            bail!("Codex version response exceeded its bound");
        }
        let status = child
            .wait()
            .await
            .map_err(|_| anyhow!("Codex version process could not be reaped"))?;
        parse_codex_version_output(&std::process::Output {
            status,
            stdout,
            stderr: Vec::new(),
        })
    })
    .await
    .map_err(|_| anyhow!("Codex version check timed out"))?
}

/// `codex --version` answers `codex-cli <version>`, for example `codex-cli 0.147.0`.
pub(crate) fn parse_codex_version_output(output: &std::process::Output) -> Result<String> {
    if !output.status.success() || output.stdout.is_empty() || output.stdout.len() > 256 {
        bail!("Codex returned an invalid version response");
    }
    let version = std::str::from_utf8(&output.stdout)?
        .trim()
        .strip_prefix("codex-cli ")
        .ok_or_else(|| anyhow!("Codex version response has an unknown format"))?;
    if version.is_empty()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        bail!("Codex version response is invalid");
    }
    Ok(version.into())
}

/// Grounded hook events this adapter deliberately does not ride, spelled as the payload spells
/// them. Every name the pins file lists must be either dispatched below or named here: the
/// conformance rehearsal `future_shaped_input_codex_grounded_vocabulary_is_accounted` fails a
/// re-grounding that adds a name nobody decided about, which is what keeps regenerating the
/// extract from silently absorbing vendor vocabulary (Spec 017 §4.2).
///
/// `Interrupt` (0.154.0) ends a turn from the person's side. Riding it on a `Turn` frame is a
/// proposal, not a repair: an interrupted turn has no `last_assistant_message`, and Codex's
/// `Stop` still follows and closes the turn, so nothing is lost by observing it silently.
/// The model-request hooks grounded at 0.166.0 describe requests inside a turn; they cannot
/// replace the prompt/stop boundaries without clobbering the turn those events established.
pub(crate) const IGNORED_HOOK_EVENTS: &[&str] = &[
    "PreCompact",
    "PostCompact",
    "Interrupt",
    "PreModelRequest",
    "PostModelRequest",
];

/// Maps one hook payload to a registration plus one event, or to nothing at all.
///
/// Child hooks update only the identified child turn. Other unmapped events have no effect.
fn map_hook_input(value: &Value, facts: &HookRuntimeFacts) -> Result<Option<HookDispatch>> {
    let object = object(value)?;
    let session_id = required_string(object, "session_id")?;
    valid_opaque_id(session_id).map_err(|_| anyhow!("Codex thread ID is invalid"))?;
    let cwd = crate::hook_common::parent_workspace(object)?;
    let event_name = required_string(object, "hook_event_name")?;
    let timestamp = unix_now();
    // The shared classifier (Spec 017 §3), plus the prover: a 0.x minor is a breaking change
    // by convention and stays refused on the version string alone — but a schema-extract
    // verdict this machine already holds is proof, and proof admits (Spec 017 §4.3). Same
    // composed rule as the daemon's registration path.
    let supported = classify_vendor_version(&facts.adapter_version, PINNED_CODEX_VERSION)
        .admitted()
        || crate::codex_carry::is_carried(&facts.adapter_version, facts.process_id);

    let (event, turn) = if !supported {
        // SessionEnd can be the only hook for an empty chat. Until this build
        // is verified, neither end a session nor create one with a heartbeat.
        if event_name == "SessionEnd" {
            return Ok(None);
        }
        // An untested build registers so the person can see why nothing is happening, and says
        // nothing else: a payload whose shape has not been re-established is not evidence.
        (
            CodexHookEventFrame::Heartbeat {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                unrecognized_event: None,
                unrecognized_source: None,
                context_reset: false,
            },
            None,
        )
    } else if object.contains_key("agent_id") {
        // Codex puts the session-tree identity in session_id, and the spawned
        // thread identity in agent_id. Child turns never reach the parent timeline.
        use crate::child_activity::ChildState;
        let child_id = required_string(object, "agent_id")?;
        valid_opaque_id(child_id)?;
        if child_id == session_id {
            return Ok(None);
        }
        let turn_id = required_string(object, "turn_id")?;
        valid_opaque_id(turn_id)?;
        let state = match event_name {
            "SubagentStart" | "UserPromptSubmit" => ChildState::Started,
            "PreToolUse" => ChildState::Observed,
            "PostToolUse" => ChildState::Progress,
            "PermissionRequest" => ChildState::Waiting,
            "SubagentStop" => ChildState::Finished,
            _ => return Ok(None),
        };
        (
            CodexHookEventFrame::ChildActivity {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                report: crate::child_activity::ChildReport::one(
                    opaque_digest("child", &format!("{child_id}/{turn_id}")),
                    state,
                    facts.observed_us,
                ),
            },
            None,
        )
    } else {
        match event_name {
            "SubagentStart" | "SubagentStop" => return Ok(None),
            "SessionStart" => {
                // Spec 025: a resumed, cleared, compacted or forked thread rebuilt its
                // context, so the next prompt says where the person is again.
                let (context_reset, unrecognized_source) = session_start_resets_context(object);
                (
                    CodexHookEventFrame::Heartbeat {
                        v: CODEX_HOOK_PROTOCOL_VERSION,
                        unrecognized_event: None,
                        unrecognized_source,
                        context_reset,
                    },
                    Some(TurnState::Idle),
                )
            }
            "UserPromptSubmit" => {
                let turn_id = required_string(object, "turn_id")?;
                let (text, truncation) =
                    bounded_text(required_string(object, "prompt")?, MAX_RETAINED_TEXT_BYTES);
                (
                    CodexHookEventFrame::UpsertEntry {
                        v: CODEX_HOOK_PROTOCOL_VERSION,
                        entry: Box::new(WireTimelineEntry {
                            source_id: prompt_source_id(turn_id),
                            source_revision: 1,
                            timestamp,
                            state: "complete".into(),
                            kind: "user_message".into(),
                            body: TimelineBody::Text { text },
                            truncation,
                        }),
                    },
                    Some(running(turn_id)),
                )
            }
            "PreToolUse" => (
                tool_event(object, timestamp, "streaming", "running", 1)?,
                Some(running(required_string(object, "turn_id")?)),
            ),
            "PostToolUse" => (
                tool_event(object, timestamp, "complete", "completed", 2)?,
                Some(running(required_string(object, "turn_id")?)),
            ),
            // Codex has no streaming display hook, so this is the whole of the assistant's
            // answer and it arrives once, at the end of the turn it closes. Interrupted and
            // tool-only turns may omit or empty `last_assistant_message`; still deliver the
            // Completed turn transition so the session does not strand in Running for 15 minutes.
            "Stop" => {
                let turn_id = required_string(object, "turn_id")?;
                let completed = TurnState::Completed {
                    run_id: Some(run_id(turn_id)),
                };
                match object
                    .get("last_assistant_message")
                    .and_then(Value::as_str)
                    .filter(|text| !text.is_empty())
                {
                    Some(raw_message) => {
                        let (text, truncation) = bounded_text(raw_message, MAX_RETAINED_TEXT_BYTES);
                        (
                            CodexHookEventFrame::UpsertEntry {
                                v: CODEX_HOOK_PROTOCOL_VERSION,
                                entry: Box::new(WireTimelineEntry {
                                    source_id: opaque_digest("message", turn_id),
                                    source_revision: 1,
                                    timestamp,
                                    state: "complete".into(),
                                    kind: "assistant_message".into(),
                                    body: TimelineBody::Text { text },
                                    truncation,
                                }),
                            },
                            Some(completed),
                        )
                    }
                    None => (
                        CodexHookEventFrame::Turn {
                            v: CODEX_HOOK_PROTOCOL_VERSION,
                            turn: completed,
                        },
                        None,
                    ),
                }
            }
            // The one hook that says "needs you" (ADR 005). Codex names no reason of its own
            // here, so the categorical kind is the reason: it is a permission gate.
            "PermissionRequest" => (
                CodexHookEventFrame::Notification {
                    v: CODEX_HOOK_PROTOCOL_VERSION,
                    kind: "permission_prompt".into(),
                },
                Some(match object.get("turn_id").and_then(Value::as_str) {
                    Some(turn_id) if valid_opaque_id(&run_id(turn_id)).is_ok() => {
                        TurnState::AwaitingInteraction {
                            run_id: Some(run_id(turn_id)),
                        }
                    }
                    _ => TurnState::AwaitingInteraction { run_id: None },
                }),
            ),
            "SessionEnd" => (
                CodexHookEventFrame::SessionEnd {
                    v: CODEX_HOOK_PROTOCOL_VERSION,
                },
                None,
            ),
            name if IGNORED_HOOK_EVENTS.contains(&name) => return Ok(None),
            // Forward unrecognized (ungrounded) hook events as a turn-less heartbeat so the daemon
            // records them in the durable drift ledger (Spec 017 §4.2) without touching the turn.
            _ => {
                if !crate::codex_adapter::known_hook_event(event_name) {
                    (
                        CodexHookEventFrame::Heartbeat {
                            v: CODEX_HOOK_PROTOCOL_VERSION,
                            unrecognized_event: Some(crate::drift::sanitize_name(event_name)),
                            unrecognized_source: None,
                            context_reset: false,
                        },
                        None,
                    )
                } else {
                    return Ok(None);
                }
            }
        }
    };

    Ok(Some(HookDispatch {
        registration: AttachedHookRegister {
            v: CODEX_HOOK_PROTOCOL_VERSION,
            message_type: "register".into(),
            adapter: "codex".into(),
            adapter_version: facts.adapter_version.clone(),
            mode: "tui_hook".into(),
            session_id: session_id.into(),
            process_nonce: facts.process_nonce.clone(),
            process_id: facts.process_id,
            workspace_display: workspace_display(cwd),
            // The working directory, and only that. `transcript_path` stays out: it points at
            // the whole conversation on disk and the host reads history through the vendor's
            // own protocol instead.
            workspace_path: cwd.to_owned(),
            codex_home: None,
        },
        event,
        turn,
    }))
}

fn running(turn_id: &str) -> TurnState {
    TurnState::Running {
        run_id: run_id(turn_id),
        activity: "responding".into(),
    }
}

fn tool_event(
    object: &Map<String, Value>,
    timestamp: u64,
    state: &str,
    status: &str,
    source_revision: u64,
) -> Result<CodexHookEventFrame> {
    let tool_name = required_string(object, "tool_name")?;
    let tool_use_id = required_string(object, "tool_use_id")?;
    let safe_name = if valid_token(tool_name).is_ok() {
        tool_name.into()
    } else {
        "unknown_tool".into()
    };
    let (input_preview, input_clipped) =
        bounded_preview(object.get("tool_input"), MAX_TOOL_INPUT_PREVIEW_BYTES);
    let (result_preview, result_clipped) =
        bounded_preview(object.get("tool_response"), MAX_TOOL_RESULT_PREVIEW_BYTES);
    let truncation = preview_truncation(
        input_clipped || result_clipped,
        &[object.get("tool_input"), object.get("tool_response")],
    );
    Ok(CodexHookEventFrame::UpsertEntry {
        v: CODEX_HOOK_PROTOCOL_VERSION,
        entry: Box::new(WireTimelineEntry {
            source_id: opaque_digest("tool", tool_use_id),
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

/// The source ID a turn's `UserPromptSubmit` entry is delivered under — what the history read
/// asks the live tail about when it leaves that turn out.
pub(crate) fn prompt_source_id(turn_id: &str) -> String {
    opaque_digest("prompt", turn_id)
}

fn opaque_digest(namespace: &str, value: &str) -> String {
    format!(
        "codex.{namespace}.{}",
        keyed_digest(CODEX_DIGEST_DOMAIN, namespace, value)
    )
}

/// The nonce a Codex process's hooks present, before the bridge binds it to the process start.
/// One owner, because a restart's re-adoption has to arrive at exactly the value every hook from
/// that process sent.
pub(crate) fn process_nonce(process_id: u32) -> String {
    opaque_digest("process", &process_id.to_string())
}

fn run_id(turn_id: &str) -> String {
    codex_run_id(turn_id)
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn slow_launcher_cold_and_warm_use_the_running_image_not_another_path_version() {
        use std::{cell::Cell, fs};
        let home = tempfile::tempdir().unwrap();
        let paths = CiaoPaths::for_home(home.path());
        crate::storage::ensure_private_directory(&paths.run_dir).unwrap();
        let image = home.path().join("native-image");
        fs::write(&image, b"\x7fELFsynthetic native image").unwrap();
        let launcher = home.path().join("npm-launcher");
        let probes = Cell::new(0);
        // Deterministic timeout at the old launch boundary, not a wall-clock sleep that can
        // turn green when a loaded test machine schedules differently. The native image has
        // its own answer; PATH could equally have been upgraded to a different version.
        let cold = version_from_sources(&paths, Some(&image), &launcher, |binary| {
            probes.set(probes.get() + 1);
            let result = if binary != launcher {
                Ok(PINNED_CODEX_VERSION.to_owned())
            } else {
                Err(anyhow!("Codex version check timed out"))
            };
            std::future::ready(result)
        })
        .await;
        assert_eq!(cold.unwrap(), PINNED_CODEX_VERSION);
        assert_eq!(probes.get(), 1, "cold must establish a real fact");
        let warm = version_from_sources(&paths, Some(&image), &launcher, |_| {
            probes.set(probes.get() + 1);
            std::future::ready(Err(anyhow!("warm must not spawn")))
        })
        .await;
        assert_eq!(warm.unwrap(), PINNED_CODEX_VERSION);
        assert_eq!(probes.get(), 1, "warm must reuse only that image's fact");
    }

    #[tokio::test]
    async fn version_probe_bounds_output_time_and_errors_without_leaking_response_values() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let home = tempfile::tempdir().unwrap();
        let binary = home.path().join("probe");
        for script in [
            "printf 'PRIVATE-CANARY'; exit 1",
            "printf 'PRIVATE-CANARY'",
            "while :; do printf 'PRIVATE-CANARY'; done",
            "exec /bin/sleep 30",
        ] {
            fs::write(&binary, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
            let began = std::time::Instant::now();
            let error = probe_codex_version(binary.clone()).await.unwrap_err();
            assert!(!format!("{error:#}").contains("PRIVATE-CANARY"));
            assert!(began.elapsed() < std::time::Duration::from_secs(3));
        }
        fs::remove_file(&binary).unwrap();
        assert!(
            probe_codex_version(binary)
                .await
                .unwrap_err()
                .to_string()
                .contains("could not start")
        );
    }

    /// Zero model turns; caller names a live, already-authorized staging TUI. Uses a private
    /// temporary cache so cold/warm measurements neither consume nor erase daemon state.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires an explicitly named live staging Codex TUI"]
    async fn grounded_running_codex_version_cache_cold_warm() {
        let pid: u32 = std::env::var("CIAO_TEST_CODEX_TUI_PID")
            .expect("name the staging TUI")
            .parse()
            .unwrap();
        let launcher = std::path::PathBuf::from(
            std::env::var("CIAO_TEST_CODEX_LAUNCHER").expect("name the normal npm launcher"),
        );
        let home = tempfile::tempdir().unwrap();
        let paths = CiaoPaths::for_home(home.path());
        crate::storage::ensure_private_directory(&paths.run_dir).unwrap();
        let image = crate::process::kernel_executable(pid).unwrap();
        // Establish that the motivating normal launcher still exceeds the unchanged budget.
        let began = std::time::Instant::now();
        let old = probe_codex_version(launcher.clone()).await;
        println!(
            "normal_launcher_budget elapsed_ms={} timed_out={}",
            began.elapsed().as_millis(),
            old.as_ref()
                .is_err_and(|e| e.to_string() == "Codex version check timed out")
        );
        assert!(old.unwrap_err().to_string().contains("timed out"));
        for n in 0..3 {
            let began = std::time::Instant::now();
            let (version, reused) =
                crate::hook_common::cached_native_version(&paths, &image, probe_codex_version)
                    .await
                    .unwrap();
            println!(
                "running_image sample={n} elapsed_ms={} reused={reused} version={version}",
                began.elapsed().as_millis()
            );
            assert_eq!(version, PINNED_CODEX_VERSION);
            assert_eq!(reused, n != 0);
        }
    }

    fn facts() -> HookRuntimeFacts {
        HookRuntimeFacts {
            observed_us: 123,
            process_id: 42,
            process_nonce: "0123456789abcdef0123456789abcdef".into(),
            adapter_version: PINNED_CODEX_VERSION.into(),
        }
    }

    /// Spec 025: a resumed, cleared, compacted or forked thread tells the daemon so; a fresh one
    /// keeps the canonical unit heartbeat.
    #[test]
    fn session_start_carries_a_context_reset_only_when_the_context_was_rebuilt() {
        for (source, reset) in [
            ("startup", false),
            ("resume", true),
            ("clear", true),
            ("compact", true),
            ("fork", true),
        ] {
            let mut start = common("SessionStart");
            start["source"] = json!(source);
            let mapped = map_hook_input(&start, &facts()).unwrap().unwrap();
            assert_eq!(
                mapped.event,
                CodexHookEventFrame::Heartbeat {
                    v: CODEX_HOOK_PROTOCOL_VERSION,
                    unrecognized_event: None,
                    unrecognized_source: None,
                    context_reset: reset,
                },
                "{source}"
            );
            assert_eq!(mapped.turn, Some(TurnState::Idle));
            use crate::agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent};
            let decoded = crate::codex_adapter::CodexAttachedAdapter
                .decode_event(&serde_json::to_vec(&mapped.event).unwrap())
                .unwrap();
            assert_eq!(
                matches!(decoded, NormalizedAdapterEvent::ContextReset),
                reset,
                "{source}"
            );
        }

        // An unknown SessionStart source resets context and forwards its sanitized name to the
        // daemon's drift ledger.
        let mut unknown = common("SessionStart");
        unknown["source"] = json!("CodexHookUnknownSource");
        let mapped = map_hook_input(&unknown, &facts()).unwrap().unwrap();
        assert_eq!(
            mapped.event,
            CodexHookEventFrame::Heartbeat {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                unrecognized_event: None,
                unrecognized_source: Some("CodexHookUnknownSource".into()),
                context_reset: true,
            }
        );
        use crate::agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent};
        assert_eq!(
            crate::codex_adapter::CodexAttachedAdapter
                .decode_event(&serde_json::to_vec(&mapped.event).unwrap())
                .unwrap(),
            NormalizedAdapterEvent::ContextReset
        );
        let ledger = crate::drift::snapshot();
        assert!(ledger.vendors["codex"].signatures.iter().any(|sig| {
            sig.surface == "session_start"
                && sig.kind == "unknown_source"
                && sig.name == "CodexHookUnknownSource"
        }));
    }

    #[test]
    fn nested_turns_are_scoped_to_the_root_and_only_the_matching_child_turn_closes() {
        use crate::agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent};
        use crate::child_activity::ChildState::*;
        let child_report = |event_name: &str, turn_id: &str, expected| {
            let mut payload = common(event_name);
            payload["agent_id"] = json!("child-private");
            payload["turn_id"] = json!(turn_id);
            payload["last_assistant_message"] = json!("private-output");
            let dispatch = map_hook_input(&payload, &facts()).unwrap().unwrap();
            assert!(dispatch.registration.workspace_path.is_empty());
            assert_eq!(dispatch.turn, None);
            assert_eq!(
                dispatch.registration.session_id,
                payload["session_id"].as_str().unwrap()
            );
            let wire = serde_json::to_vec(&dispatch.event).unwrap();
            let text = std::str::from_utf8(&wire).unwrap();
            assert!(!text.contains("private"));
            let NormalizedAdapterEvent::ChildActivity(report) =
                crate::codex_adapter::CodexAttachedAdapter
                    .decode_event(&wire)
                    .unwrap()
            else {
                panic!("expected child activity")
            };
            assert_eq!(report.state, expected);
            report.ids
        };
        let first = child_report("SubagentStart", "first", Started);
        assert_eq!(first, child_report("PermissionRequest", "first", Waiting));
        assert_ne!(first, child_report("UserPromptSubmit", "second", Started));
        assert_eq!(first, child_report("SubagentStop", "first", Finished));
    }

    /// Field-for-field the payloads Codex 0.146.0 wrote to a hook's stdin on 2026-08-01.
    fn common(event: &str) -> Value {
        json!({
            "session_id": "019fbfaf-d4fc-7452-99b7-53b47c5e7e8f",
            "transcript_path": "/private/synthetic/sessions/2026/08/01/rollout-019fbfaf.jsonl",
            "cwd": "/private/synthetic/Fixture workspace",
            "hook_event_name": event,
            "model": "gpt-5.6-sol",
            "permission_mode": "bypassPermissions"
        })
    }

    fn turn(mut value: Value) -> Value {
        value["turn_id"] = json!("019fbfaf-d510-7a53-8f65-908113821582");
        value
    }

    fn hook_notes(names: &[&str]) -> Vec<crate::drift::DriftSignature> {
        crate::drift::snapshot()
            .vendors
            .get("codex")
            .map(|vendor| {
                vendor
                    .signatures
                    .iter()
                    .filter(|note| {
                        note.surface == "hook_event" && names.contains(&note.name.as_str())
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every name the embedded grounding lists is either dispatched or deliberately ignored.
    /// Called by the conformance rehearsal; this is the fence that makes re-grounding safe.
    pub(crate) fn rehearse_grounded_hook_vocabulary() {
        let extract = crate::codex_carry::embedded_extract().expect("embedded pins parse");
        assert!(
            extract.hook_event_names.len() >= 11,
            "the grounding names the hook surface"
        );
        for name in &extract.hook_event_names {
            let mut payload_name = name.clone();
            if let Some(first) = payload_name.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            let mut payload = turn(common(&payload_name));
            payload["prompt"] = json!("Synthetic prompt.");
            if matches!(payload_name.as_str(), "SubagentStart" | "SubagentStop") {
                payload["agent_id"] = json!("child");
            }
            payload["last_assistant_message"] = json!("Done.");
            payload["tool_name"] = json!("Bash");
            payload["tool_use_id"] = json!("synthetic-tool");
            payload["tool_input"] = json!({"command": "echo hello"});
            payload["tool_response"] = json!("hello");
            let dispatched = map_hook_input(&payload, &facts())
                .unwrap_or_else(|error| panic!("grounded hook event {name} must map: {error}"))
                .is_some();
            assert!(
                dispatched || IGNORED_HOOK_EVENTS.contains(&payload_name.as_str()),
                "grounded hook event {name} is neither dispatched nor deliberately ignored"
            );
            assert!(
                crate::codex_adapter::known_hook_event(&payload_name),
                "the payload spelling of {name} must round-trip to the grounding"
            );
        }
        for ignored in IGNORED_HOOK_EVENTS {
            assert!(
                crate::codex_adapter::known_hook_event(ignored),
                "an ignored event must still be grounded vocabulary, not a stale entry: {ignored}"
            );
        }
    }

    // Called once by the conformance rehearsal; fixtures stay at the vendor boundary.
    pub(crate) fn rehearse_hook_novelty() {
        use crate::agent_adapter::{AttachedAgentAdapter, NormalizedAdapterEvent};
        for event in ["ScopeConformanceFutureHook", "not a vocabulary token\n"] {
            let name = crate::drift::sanitize_name(event);
            let count = || {
                hook_notes(&[&name])
                    .iter()
                    .filter(|note| note.kind == "unknown_event" && note.name == name)
                    .map(|note| note.count)
                    .sum::<u64>()
            };
            let before = count();
            let dispatch = map_hook_input(&common(event), &facts()).unwrap().unwrap();
            assert_eq!(dispatch.turn, None);
            assert_eq!(
                dispatch.event,
                CodexHookEventFrame::Heartbeat {
                    v: CODEX_HOOK_PROTOCOL_VERSION,
                    unrecognized_event: Some(name.clone()),
                    unrecognized_source: None,
                    context_reset: false,
                }
            );
            // The hook subprocess does not write to the daemon ledger directly; decoding in the
            // daemon adapter records the sanitized signature.
            assert_eq!(count(), before);
            let decoded = crate::codex_adapter::CodexAttachedAdapter
                .decode_event(&serde_json::to_vec(&dispatch.event).unwrap())
                .unwrap();
            assert_eq!(decoded, NormalizedAdapterEvent::Heartbeat);
            assert_eq!(count(), before + 1, "exactly one sanitized note for {name}");
        }

        // Scope snapshots to these fixtures, not concurrent tests' other novel names.
        let names = [
            "ScopeConformanceFutureHook",
            "Interrupt",
            "invalid",
            "PreCompact",
            "PostCompact",
            "SubagentStart",
            "SubagentStop",
            "PreModelRequest",
            "PostModelRequest",
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "Stop",
            "PermissionRequest",
            "SessionEnd",
        ];
        let before = hook_notes(&names);
        for event in IGNORED_HOOK_EVENTS {
            assert!(map_hook_input(&common(event), &facts()).unwrap().is_none());
        }
        for event in [
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "Stop",
            "PermissionRequest",
            "SessionEnd",
        ] {
            let mut payload = turn(common(event));
            payload["prompt"] = json!("Synthetic prompt.");
            payload["last_assistant_message"] = json!("Done.");
            payload["tool_name"] = json!("Bash");
            payload["tool_use_id"] = json!("synthetic-tool");
            payload["tool_input"] = json!({"command": "echo hello"});
            payload["tool_response"] = json!("hello");
            let turn_id = payload["turn_id"].as_str().unwrap();
            let expected = match event {
                "SessionStart" => Some(TurnState::Idle),
                "SessionEnd" => None,
                "Stop" => Some(TurnState::Completed {
                    run_id: Some(run_id(turn_id)),
                }),
                "PermissionRequest" => Some(TurnState::AwaitingInteraction {
                    run_id: Some(run_id(turn_id)),
                }),
                _ => Some(running(turn_id)),
            };
            let dispatch = map_hook_input(&payload, &facts()).unwrap().unwrap();
            assert_eq!(dispatch.turn, expected, "{event}");
        }
        // An unknown event on an unverified minor can produce only a heartbeat.
        let mut candidate = facts();
        candidate.adapter_version = crate::agent_protocol::one_minor_past(PINNED_CODEX_VERSION);
        let dispatch = map_hook_input(&common("ScopeConformanceFutureHook"), &candidate)
            .unwrap()
            .unwrap();
        assert!(matches!(
            dispatch.event,
            CodexHookEventFrame::Heartbeat { .. }
        ));
        assert_eq!(dispatch.turn, None);
        assert_eq!(hook_notes(&names), before);
    }

    #[test]
    fn a_prompt_becomes_an_entry_and_opens_a_turn_without_leaking_the_transcript() {
        let mut prompt = turn(common("UserPromptSubmit"));
        prompt["prompt"] = json!("Run the shell command: echo hello. Then reply done.");
        let mapped = map_hook_input(&prompt, &facts()).unwrap().unwrap();

        let registration = serde_json::to_string(&mapped.registration).unwrap();
        assert!(!registration.contains("rollout-019fbfaf"));
        assert_eq!(mapped.registration.workspace_display, "Fixture workspace");
        assert_eq!(
            mapped.registration.workspace_path,
            "/private/synthetic/Fixture workspace"
        );
        // The turn rides on its own frame, never on the registration: a registration that
        // reported `running` was refused by the supervisor, which closed the connection and
        // dropped the prompt entirely while `Stop` still landed.
        assert!(mapped.turn.as_ref().unwrap().is_authoritative_working());

        let CodexHookEventFrame::UpsertEntry { entry, .. } = mapped.event else {
            panic!("expected a user entry");
        };
        assert!(entry.source_id.starts_with("codex.prompt."));
        assert!(!entry.source_id.contains("019fbfaf-d510"));
        assert_eq!(
            entry.body,
            TimelineBody::Text {
                text: "Run the shell command: echo hello. Then reply done.".into()
            }
        );
    }

    /// Codex hands over a turn's answer whole in `Stop`, so a long one used to arrive cut at the
    /// phone's head. It is mapped whole now; the daemon keeps it and sends a head that says so.
    #[test]
    fn a_long_prompt_and_a_long_answer_are_mapped_whole() {
        let long = "Synthetic long answer, na\u{ef}ve. ".repeat(4_000);
        assert!(long.len() > 2 * crate::agent_protocol::MAX_TIMELINE_TEXT_BYTES);
        let mut prompt = turn(common("UserPromptSubmit"));
        prompt["prompt"] = json!(long);
        let mut stop = turn(common("Stop"));
        stop["last_assistant_message"] = json!(long);
        for payload in [prompt, stop] {
            let CodexHookEventFrame::UpsertEntry { entry, .. } =
                map_hook_input(&payload, &facts()).unwrap().unwrap().event
            else {
                panic!("expected an entry");
            };
            assert_eq!(entry.body, TimelineBody::Text { text: long.clone() });
            assert!(!entry.truncation.truncated);
        }
    }

    #[test]
    fn a_tool_call_is_one_entry_that_completes_in_place() {
        let mut pre = turn(common("PreToolUse"));
        pre["tool_name"] = json!("Bash");
        pre["tool_use_id"] = json!("exec-3b838622-b8b1-40a5-93cd-3d7cfb7d2845");
        pre["tool_input"] = json!({"command": "echo hello"});
        let mut post = pre.clone();
        post["hook_event_name"] = json!("PostToolUse");
        post["tool_response"] = json!("hello\n");

        let first = map_hook_input(&pre, &facts()).unwrap().unwrap().event;
        let second = map_hook_input(&post, &facts()).unwrap().unwrap().event;
        let (
            CodexHookEventFrame::UpsertEntry { entry: first, .. },
            CodexHookEventFrame::UpsertEntry { entry: second, .. },
        ) = (first, second)
        else {
            panic!("expected two tool entries");
        };
        // One card that completes, not two cards. Same source, rising revision.
        assert_eq!(first.source_id, second.source_id);
        assert!(second.source_revision > first.source_revision);
        assert_eq!(first.state, "streaming");
        assert_eq!(second.state, "complete");
        assert_eq!(first.kind, "tool");
        // The vendor's identifier never leaves; the argument that names the step does.
        assert!(!first.source_id.contains("exec-3b838622"));
        let TimelineBody::Tool { tool } = second.body else {
            panic!("expected a tool body");
        };
        assert_eq!(tool.name, "Bash");
        assert_eq!(tool.status, "completed");
        assert!(tool.input_preview.unwrap().contains("echo hello"));
        assert_eq!(tool.result_preview.as_deref(), Some("\"hello\\n\""));
    }

    #[test]
    fn stop_carries_the_whole_answer_and_closes_the_turn() {
        let mut stop = turn(common("Stop"));
        stop["stop_hook_active"] = json!(false);
        stop["last_assistant_message"] = json!("Done.");
        let mapped = map_hook_input(&stop, &facts()).unwrap().unwrap();
        assert!(matches!(
            mapped.turn,
            Some(TurnState::Completed { run_id: Some(_) })
        ));
        let CodexHookEventFrame::UpsertEntry { entry, .. } = mapped.event else {
            panic!("expected an assistant entry");
        };
        assert_eq!(entry.kind, "assistant_message");
        assert_eq!(
            entry.body,
            TimelineBody::Text {
                text: "Done.".into()
            }
        );
    }

    #[test]
    fn an_event_that_cannot_name_the_turn_never_clobbers_it() {
        // Deliberately ignored grounded events are dropped; unrecognized events ride a turn-less
        // heartbeat so the daemon tallies drift without changing the observed turn.
        for event in ["PreCompact", "PostCompact", "SubagentStart", "SubagentStop"] {
            assert!(
                map_hook_input(&common(event), &facts()).unwrap().is_none(),
                "{event} should not be forwarded"
            );
        }
        let novel = map_hook_input(&common("SomethingCodexAddedLater"), &facts())
            .unwrap()
            .unwrap();
        assert_eq!(novel.turn, None);
        assert_eq!(
            novel.event,
            CodexHookEventFrame::Heartbeat {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                unrecognized_event: Some("SomethingCodexAddedLater".into()),
                unrecognized_source: None,
                context_reset: false,
            }
        );
    }

    #[test]
    fn a_permission_request_is_attention_rather_than_timeline_content() {
        let mapped = map_hook_input(&turn(common("PermissionRequest")), &facts())
            .unwrap()
            .unwrap();
        assert_eq!(
            mapped.event,
            CodexHookEventFrame::Notification {
                v: CODEX_HOOK_PROTOCOL_VERSION,
                kind: "permission_prompt".into()
            }
        );
        assert!(matches!(
            mapped.turn,
            Some(TurnState::AwaitingInteraction { .. })
        ));

        // Codex may raise one before a turn exists; the turn is then unnamed, not invented.
        let mapped = map_hook_input(&common("PermissionRequest"), &facts())
            .unwrap()
            .unwrap();
        assert_eq!(
            mapped.turn,
            Some(TurnState::AwaitingInteraction { run_id: None })
        );
    }

    #[test]
    fn an_unsupported_version_reports_only_its_own_unsupportedness() {
        let mut unsupported = facts();
        unsupported.adapter_version = crate::agent_protocol::one_minor_past(PINNED_CODEX_VERSION);
        let mut prompt = turn(common("UserPromptSubmit"));
        prompt["prompt"] = json!("Synthetic prompt.");
        let mapped = map_hook_input(&prompt, &unsupported).unwrap().unwrap();
        assert_eq!(
            mapped.registration.adapter_version,
            unsupported.adapter_version
        );
        assert!(matches!(
            mapped.event,
            CodexHookEventFrame::Heartbeat { .. }
        ));
        assert_eq!(mapped.turn, None);
        // The prompt text is not forwarded by a build whose payload shape is unestablished.
        assert!(
            !serde_json::to_string(&mapped.event)
                .unwrap()
                .contains("Synthetic prompt.")
        );
    }

    #[test]
    fn an_exit_only_hook_cannot_create_a_new_unsupported_session() {
        let mut unsupported = facts();
        unsupported.adapter_version = crate::agent_protocol::one_minor_past(PINNED_CODEX_VERSION);
        let end = common("SessionEnd");
        assert!(map_hook_input(&end, &unsupported).unwrap().is_none());
        assert!(matches!(
            map_hook_input(&end, &facts()).unwrap().unwrap().event,
            CodexHookEventFrame::SessionEnd { .. }
        ));
    }

    #[test]
    fn a_malformed_payload_is_refused_rather_than_guessed() {
        // Every turn-scoped event needs its turn ID; a missing one is not a turn of `None`.
        assert!(map_hook_input(&common("UserPromptSubmit"), &facts()).is_err());
        assert!(map_hook_input(&common("Stop"), &facts()).is_err());
        // Interrupted and tool-only turns omit `last_assistant_message` and still close via Stop.
        let stop_without_text = map_hook_input(&turn(common("Stop")), &facts())
            .unwrap()
            .unwrap();
        assert!(matches!(
            stop_without_text.event,
            CodexHookEventFrame::Turn {
                turn: TurnState::Completed { .. },
                ..
            }
        ));
        assert_eq!(stop_without_text.turn, None);
        let mut no_workspace = turn(common("Stop"));
        no_workspace["cwd"] = json!("");
        no_workspace["last_assistant_message"] = json!("Done.");
        assert!(map_hook_input(&no_workspace, &facts()).is_err());
    }

    #[test]
    fn the_version_response_is_parsed_strictly() {
        let output = |stdout: &str| std::process::Output {
            status: std::process::Command::new("true").status().unwrap(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(
            parse_codex_version_output(&output("codex-cli 0.147.0\n")).unwrap(),
            "0.147.0"
        );
        for hostile in ["0.147.0", "codex 0.147.0", "codex-cli beta", ""] {
            assert!(parse_codex_version_output(&output(hostile)).is_err());
        }
    }

    #[test]
    fn only_a_binary_named_codex_can_be_the_agent_process() {
        use crate::codex_adapter::executable_is_codex;
        assert!(executable_is_codex(
            "/Users/x/.local/share/mise/installs/node/24.13.0/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex"
        ));
        assert!(executable_is_codex("codex"));
        assert!(executable_is_codex("/owned/path with spaces/codex"));
        // A path or prompt that merely contains the word must not nominate a process.
        assert!(!executable_is_codex("/bin/sh"));
        assert!(!executable_is_codex("node"));
        assert!(!executable_is_codex(""));
    }
}
