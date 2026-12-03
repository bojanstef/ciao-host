//! Spec 006 §8.2/§9.1: spawning and supervising the pinned managed worker.
//!
//! The daemon owns the worker process. It resolves and digest-verifies the
//! pinned SDK pair, spawns the Ciao-owned worker entrypoint with the destination
//! environment and a one-time registration token, waits for the worker to
//! register over the existing agent bridge, and reaps the process afterwards.
//! Credentials, prompts, and vendor payloads never pass through this module.

use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use rand::random;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};

use crate::agent_adapter::AttachedAgentAdapter;
use crate::claude_code_mode::LaunchMode;
use crate::claude_managed_adapter::{PINNED_CLAUDE_SDK_VERSION, PINNED_MANAGED_CLI_VERSION};

/// Spec 006 §12 worker bounds.
#[allow(dead_code)] // enforced with the registration deadline below
pub(crate) const SPAWN_TOKEN_VALIDITY: Duration = Duration::from_secs(30);
#[allow(dead_code)] // enforced when the launcher awaits registration
pub(crate) const REGISTRATION_DEADLINE: Duration = Duration::from_secs(30);
pub(crate) const GRACEFUL_STOP: Duration = Duration::from_secs(10);

/// Everything the launcher resolved and verified before a spawn is permitted.
#[derive(Debug, Clone)]
pub(crate) struct ManagedRuntime {
    pub(crate) sdk_prefix: PathBuf,
    pub(crate) worker_entrypoint: PathBuf,
    pub(crate) cli_path: PathBuf,
    pub(crate) cli_version: String,
    pub(crate) sdk_version: String,
    /// Absolute path to the Node interpreter, recorded at install time. The
    /// daemon's launchd PATH is minimal and will not find a version-manager
    /// install, so resolving `node` at spawn time is not reliable.
    pub(crate) node_path: PathBuf,
    /// The PATH recorded at install time. The daemon's launchd PATH is
    /// `/usr/bin:/bin:/usr/sbin:/sbin`, which would leave Claude's own tools
    /// unable to find anything the user normally has.
    pub(crate) tool_path: String,
}

/// Environment facts captured at install time, when Ciao is running from the
/// user's shell and can see what the daemon later cannot.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RecordedRuntime {
    pub(crate) node: String,
    pub(crate) path: String,
}

const HASH_CHUNK_BYTES: usize = 64 * 1024;
const FOREIGN_OWNER_PS_TIMEOUT: Duration = Duration::from_secs(3);
const FOREIGN_OWNER_PS_CAP: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BinaryIdentity {
    path: PathBuf,
    len: u64,
    mtime_secs: i64,
    mtime_nanos: u32,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedBinaryEntry {
    identity: BinaryIdentity,
    digest: String,
}

/// Digest verification streams a ~257 MB binary in 64 KiB chunks and memoizes the verdict against
/// `(path, len, mtime, dev, ino)` behind a single-flight verification gate so concurrent callers
/// never hash the binary redundantly.
static VERIFIED_BINARIES: Mutex<Option<VerifiedBinaryEntry>> = Mutex::new(None);
static VERIFY_SINGLE_FLIGHT: Mutex<()> = Mutex::new(());

fn binary_identity_from_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Option<BinaryIdentity> {
    let modified = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(BinaryIdentity {
        path: path.to_owned(),
        len: metadata.len(),
        mtime_secs: modified.as_secs() as i64,
        mtime_nanos: modified.subsec_nanos(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn binary_identity(path: &Path) -> Option<BinaryIdentity> {
    let metadata = std::fs::metadata(path).ok()?;
    binary_identity_from_metadata(path, &metadata)
}

fn sha256_file_streaming(path: &Path) -> std::io::Result<(String, Option<BinaryIdentity>)> {
    let mut file = std::fs::File::open(path)?;
    let identity = file
        .metadata()
        .ok()
        .and_then(|meta| binary_identity_from_metadata(path, &meta));
    let mut hasher = Sha256::new();
    let mut chunk = vec![0_u8; HASH_CHUNK_BYTES];
    loop {
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        hasher.update(&chunk[..count]);
    }
    Ok((hex(&hasher.finalize()), identity))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RuntimeIssue {
    #[error("managed worker entrypoint is missing or inaccessible")]
    Worker,
    #[error("cannot read the installed Agent SDK metadata for this platform")]
    Sdk,
    #[error("cannot read the managed Claude executable")]
    Executable,
    #[error("recorded Node.js runtime or its search path is unavailable")]
    Interpreter,
    #[error("managed SDK or executable failed version or checksum verification")]
    UnsupportedVersion,
}

impl RuntimeIssue {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Worker => "managed_worker_unavailable",
            Self::Sdk => "managed_sdk_unavailable",
            Self::Executable => "managed_cli_unavailable",
            Self::Interpreter => "managed_node_unavailable",
            Self::UnsupportedVersion => "unsupported_version",
        }
    }
}

impl ManagedRuntime {
    /// Resolves and verifies the managed runtime on Tokio's blocking pool so a cold ~257 MB
    /// digest check never parks an async runtime worker thread.
    pub(crate) async fn resolve_async(
        sdk_prefix: &Path,
        worker_entrypoint: &Path,
    ) -> Result<Self, RuntimeIssue> {
        let sdk_prefix = sdk_prefix.to_owned();
        let worker_entrypoint = worker_entrypoint.to_owned();
        tokio::task::spawn_blocking(move || Self::resolve(&sdk_prefix, &worker_entrypoint))
            .await
            .map_err(|_| RuntimeIssue::Worker)?
    }

    /// Resolves the Ciao-owned SDK prefix and verifies the pinned pair by
    /// digest. Any mismatch refuses categorically rather than running an
    /// unverified binary.
    pub(crate) fn resolve(
        sdk_prefix: &Path,
        worker_entrypoint: &Path,
    ) -> Result<Self, RuntimeIssue> {
        if !worker_entrypoint.is_file() {
            return Err(RuntimeIssue::Worker);
        }
        let wrapper = sdk_prefix
            .join("node_modules")
            .join("@anthropic-ai/claude-agent-sdk");
        let manifest_path = wrapper.join("manifest.json");
        let package_path = wrapper.join("package.json");
        if !manifest_path.is_file() || !package_path.is_file() {
            return Err(RuntimeIssue::Sdk);
        }

        #[derive(Deserialize)]
        struct Package {
            version: String,
        }
        #[derive(Deserialize)]
        struct Platform {
            checksum: String,
        }
        #[derive(Deserialize)]
        struct Manifest {
            version: String,
            platforms: HashMap<String, Platform>,
        }

        let package: Package = read_json(&package_path).ok_or(RuntimeIssue::Sdk)?;
        let manifest: Manifest = read_json(&manifest_path).ok_or(RuntimeIssue::Sdk)?;
        if package.version != PINNED_CLAUDE_SDK_VERSION
            || manifest.version != PINNED_MANAGED_CLI_VERSION
        {
            return Err(RuntimeIssue::UnsupportedVersion);
        }
        let (platform, cli_path) = native_cli(sdk_prefix).ok_or(RuntimeIssue::Sdk)?;
        let expected = manifest
            .platforms
            .get(platform)
            .map(|entry| entry.checksum.clone())
            .ok_or(RuntimeIssue::Sdk)?;
        let identity = binary_identity(&cli_path).ok_or(RuntimeIssue::Executable)?;
        let is_cached = |identity: &BinaryIdentity| {
            VERIFIED_BINARIES
                .lock()
                .as_ref()
                .is_some_and(|entry| entry.identity == *identity && entry.digest == expected)
        };
        if !is_cached(&identity) {
            let _gate = VERIFY_SINGLE_FLIGHT.lock();
            // Re-check after acquiring the single-flight gate so concurrent cold callers share
            // the first thread's verification instead of hashing ~257 MB redundantly.
            let fresh_identity = binary_identity(&cli_path).ok_or(RuntimeIssue::Executable)?;
            if !is_cached(&fresh_identity) {
                let (actual, opened_identity) =
                    sha256_file_streaming(&cli_path).map_err(|_| RuntimeIssue::Executable)?;
                if actual != expected {
                    return Err(RuntimeIssue::UnsupportedVersion);
                }
                if let Some(opened_identity) = opened_identity {
                    *VERIFIED_BINARIES.lock() = Some(VerifiedBinaryEntry {
                        identity: opened_identity,
                        digest: expected.clone(),
                    });
                }
            }
        }
        // Interpreter and PATH are recorded at install time; without them the
        // runtime is unusable rather than silently falling back to a lookup
        // that works in a shell and fails under launchd.
        let (node_path, tool_path) =
            read_recorded_runtime(sdk_prefix).ok_or(RuntimeIssue::Interpreter)?;
        Ok(Self {
            sdk_prefix: sdk_prefix.to_owned(),
            worker_entrypoint: worker_entrypoint.to_owned(),
            cli_path,
            cli_version: PINNED_MANAGED_CLI_VERSION.into(),
            sdk_version: PINNED_CLAUDE_SDK_VERSION.into(),
            node_path,
            tool_path,
        })
    }
}

/// Where the install step records the environment facts it verified.
pub(crate) fn runtime_record_file(sdk_prefix: &Path) -> PathBuf {
    sdk_prefix.join("ciao-runtime.json")
}

pub(crate) fn read_recorded_runtime(sdk_prefix: &Path) -> Option<(PathBuf, String)> {
    let recorded: RecordedRuntime = read_json(&runtime_record_file(sdk_prefix))?;
    let node = PathBuf::from(recorded.node.trim());
    crate::pty::is_absolute_executable(&node).then_some((node, recorded.path))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// The SDK ships headless Code Mode only in its platform-native CLI package.
pub(crate) fn native_cli(sdk_prefix: &Path) -> Option<(&'static str, PathBuf)> {
    let platform = current_platform_token()?;
    let path = sdk_prefix
        .join("node_modules")
        .join(format!("@anthropic-ai/claude-agent-sdk-{platform}"))
        .join("claude");
    Some((platform, path))
}

fn current_platform_token() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("linux", "x86_64") => Some("linux-x64"),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A spawned worker the daemon supervises. Dropping the handle never orphans a
/// worker: `stop` terminates it and the reaper observes the exit.
#[derive(Debug)]
pub(crate) struct WorkerProcess {
    child: Child,
    pub(crate) spawn_token: String,
}

#[derive(Debug, Default)]
pub(crate) struct WorkerTable {
    workers: Mutex<HashMap<String, WorkerProcess>>,
}

impl WorkerTable {
    /// Spawns with the destination environment and recorded tool PATH. The registration token
    /// travels in the environment rather than argv so it never appears in a
    /// process listing.
    // ponytail: nine spawn parameters, all required by the worker's command line. A parameter
    // struct would move the same fields behind a name that adds nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        &self,
        runtime: &ManagedRuntime,
        session_id: &str,
        workspace_path: &Path,
        workspace_label: &str,
        socket_path: &Path,
        resume_vendor_session: Option<&str>,
        permission_mode: Option<&str>,
        model: Option<&str>,
        mode: LaunchMode,
    ) -> Result<String> {
        let spawn_token = format!("{:032x}", random::<u128>());
        let mut command = Command::new(&runtime.node_path);
        crate::claude_managed_adapter::ClaudeManagedAdapter
            .configuration_source()
            .configure_launch(&mut command, Some(workspace_path))?;
        command
            .arg(&runtime.worker_entrypoint)
            // The daemon's environment is inherited deliberately. Claude
            // authenticates from the user's own credential state, and clearing
            // the environment strips what it needs to find it: dropping USER
            // alone makes an otherwise valid login fail to refresh. Ciao still
            // never reads, stores, or transports the credentials themselves.
            .env("PATH", &runtime.tool_path)
            // Spec 017 §6: the pinned artifact must not mutate. Inherited by the SDK and the
            // bundled CLI it spawns; without it a self-update rewrites the binary in place and
            // the digest gate above then refuses to spawn — a self-inflicted outage whose
            // cause reads as corruption. Probes and the plugin-validate test already set it.
            .env("DISABLE_AUTOUPDATER", "1")
            .env("CIAO_MANAGED_SOCKET", socket_path)
            .env("CIAO_MANAGED_SDK_PREFIX", &runtime.sdk_prefix)
            .env("CIAO_MANAGED_SESSION_ID", session_id)
            .env("CIAO_MANAGED_SPAWN_TOKEN", &spawn_token)
            .env("CIAO_MANAGED_WORKSPACE_LABEL", workspace_label)
            .env("CIAO_MANAGED_CLI_VERSION", &runtime.cli_version)
            .env("CIAO_MANAGED_SDK_VERSION", &runtime.sdk_version)
            .env("CIAO_MANAGED_CLI_PATH", &runtime.cli_path)
            .stdin(Stdio::null())
            // Worker output is discarded: it must never become a content path.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command.env_remove("CIAO_MANAGED_CODE_MODE");
        if mode == LaunchMode::Enable {
            command.env("CIAO_MANAGED_CODE_MODE", "1");
        }
        if let Some(resume) = resume_vendor_session {
            command.env("CIAO_MANAGED_RESUME_SESSION_ID", resume);
        }
        // Absent unless the conversation being resumed recorded one, so the worker's own
        // default is what an unset variable means — never a mode invented here.
        if let Some(mode) = permission_mode {
            command.env("CIAO_MANAGED_PERMISSION_MODE", mode);
        }
        // Same contract: absent means the worker picks, which is what an unset variable meant
        // before this existed. Never a model chosen here.
        if let Some(model) = model {
            command.env("CIAO_MANAGED_MODEL", model);
        }
        let child = command.spawn().context("spawn managed worker")?;
        self.workers.lock().insert(
            session_id.to_owned(),
            WorkerProcess {
                child,
                spawn_token: spawn_token.clone(),
            },
        );
        Ok(spawn_token)
    }

    /// Confirms a registration's one-time token and consumes it, so a replayed
    /// or foreign registration cannot bind to a live worker.
    pub(crate) fn consume_token(&self, session_id: &str, token: &str) -> bool {
        let mut workers = self.workers.lock();
        let Some(worker) = workers.get_mut(session_id) else {
            return false;
        };
        if worker.spawn_token.is_empty() || worker.spawn_token != token {
            return false;
        }
        worker.spawn_token.clear();
        true
    }

    /// Graceful stop, then termination. Returns once the process is reaped so
    /// single ownership of the vendor session is not left to chance.
    pub(crate) async fn stop(&self, session_id: &str) -> bool {
        let Some(mut worker) = self.workers.lock().remove(session_id) else {
            return false;
        };
        if let Some(pid) = worker.child.id().and_then(|pid| i32::try_from(pid).ok()) {
            // SIGTERM lets the worker close its SDK query and socket cleanly.
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
        match tokio::time::timeout(GRACEFUL_STOP, worker.child.wait()).await {
            Ok(_) => true,
            Err(_) => {
                let _ = worker.child.kill().await;
                let _ = worker.child.wait().await;
                true
            }
        }
    }

    /// Reaps workers that exited on their own. Returns the sessions whose
    /// worker is gone so the directory can record a truthful stored reason.
    pub(crate) fn reap(&self) -> Vec<(String, WorkerExit)> {
        let mut workers = self.workers.lock();
        let mut exited = Vec::new();
        workers.retain(|session_id, worker| match worker.child.try_wait() {
            Ok(Some(status)) => {
                exited.push((
                    session_id.clone(),
                    WorkerExit {
                        code: status.code(),
                    },
                ));
                false
            }
            Ok(None) => true,
            Err(_) => {
                exited.push((session_id.clone(), WorkerExit { code: None }));
                false
            }
        });
        exited
    }
}

/// How a worker that exited on its own ended, as the reaper saw it.
///
/// The code is the worker's only categorical account of why it ended, because its output is
/// discarded on purpose. What each code means is the shared fixture
/// `protocol/fixtures/phase5/managed-worker-exit-v1.json`, which `worker.mjs`'s tests and this
/// file's both hold their side to. `None` is a signal, or a wait that failed, and counts as a
/// crash like every other nonzero code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WorkerExit {
    pub(crate) code: Option<i32>,
}

impl WorkerExit {
    pub(crate) const CLEAN: Self = Self { code: Some(0) };

    pub(crate) fn stored_reason(self) -> &'static str {
        match self.cause() {
            "ended" => "stopped",
            crate::managed_session::CODE_MODE_TERMINAL_ONLY => {
                crate::managed_session::CODE_MODE_TERMINAL_ONLY
            }
            _ => "worker_crash",
        }
    }

    pub(crate) fn crashed(self) -> bool {
        self.code != Some(0)
    }

    /// The categorical cause the worker meant by its code, for the daemon's log.
    pub(crate) fn cause(self) -> &'static str {
        match self.code {
            Some(0) => "ended",
            Some(1) => "bridge_closed",
            Some(2) => "launch_refused",
            Some(3) => "vendor_ended_unprompted",
            Some(4) => "resume_refused",
            Some(5) => "resume_not_found",
            Some(6) => crate::managed_session::CODE_MODE_TERMINAL_ONLY,
            Some(_) => "unknown",
            None => "signal",
        }
    }
}

/// Best-effort foreign-owner evidence (Spec 006 §8.4). Grounded in the managed
/// conformance run: the vendor enforces no ownership, so Ciao looks for a
/// same-user process explicitly resuming this vendor session. Absence of
/// evidence never proves exclusivity, and this probe may only refuse.
/// Whether some *other* process is holding this conversation.
///
/// `ignoring` is the one process the caller is about to end itself. A takeover's whole job is to
/// close the terminal Claude and continue its conversation, and `PromotionTarget` names that
/// process — so counting it here refused the takeover for the existence of the very thing the
/// takeover removes. It only ever bit when the conversation had been opened with an explicit
/// `claude --resume <id>`, because that is what puts the session ID on a command line for this
/// scan to find; a plain `claude` never matched itself.
pub(crate) async fn foreign_owner_evidence(vendor_session_id: &str, ignoring: Option<u32>) -> bool {
    if vendor_session_id.is_empty() {
        return false;
    }
    #[cfg(target_os = "macos")]
    if let Some(found) =
        native_foreign_owner_subset(&[vendor_session_id.to_owned()], ignoring).await
    {
        return found.contains(vendor_session_id);
    }
    ps_foreign_owner_subset(&[vendor_session_id.to_owned()], ignoring)
        .await
        .contains(vendor_session_id)
}

/// Checks every live managed vendor session in a single process-table pass (zero subprocesses on
/// macOS via `ciao_native_process`, at most one `ps` invocation elsewhere).
pub(crate) async fn foreign_owner_evidence_set(
    vendor_session_ids: &[String],
) -> std::collections::HashSet<String> {
    let targets: Vec<String> = vendor_session_ids
        .iter()
        .filter(|id| !id.is_empty())
        .cloned()
        .collect();
    if targets.is_empty() {
        return std::collections::HashSet::new();
    }
    #[cfg(target_os = "macos")]
    if let Some(found) = native_foreign_owner_subset(&targets, None).await {
        return found;
    }
    ps_foreign_owner_subset(&targets, None).await
}

#[cfg(target_os = "macos")]
async fn native_foreign_owner_subset(
    targets: &[String],
    ignoring: Option<u32>,
) -> Option<std::collections::HashSet<String>> {
    let processes = crate::process::same_user_arguments(FOREIGN_OWNER_PS_TIMEOUT).await?;
    let mut matched = std::collections::HashSet::new();
    for (pid, args) in processes {
        if Some(pid) == ignoring {
            continue;
        }
        for target in targets {
            if !matched.contains(target) && arguments_match_foreign_owner(&args, target) {
                matched.insert(target.clone());
            }
        }
        if matched.len() == targets.len() {
            break;
        }
    }
    Some(matched)
}

async fn ps_foreign_owner_subset(
    targets: &[String],
    ignoring: Option<u32>,
) -> std::collections::HashSet<String> {
    let Some(ps) = crate::process::ps_binary() else {
        return std::collections::HashSet::new();
    };
    let args = [
        std::ffi::OsStr::new("-axww"),
        std::ffi::OsStr::new("-o"),
        std::ffi::OsStr::new("pid=,command="),
    ];
    let Ok(output) = crate::process::run_bounded_inheriting(
        ps,
        &args,
        FOREIGN_OWNER_PS_TIMEOUT,
        FOREIGN_OWNER_PS_CAP,
    )
    .await
    else {
        return std::collections::HashSet::new();
    };
    if !output.status_success {
        return std::collections::HashSet::new();
    }
    let listing = String::from_utf8_lossy(&output.stdout);
    targets
        .iter()
        .filter(|target| has_foreign_owner(&listing, target, ignoring))
        .cloned()
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn arguments_match_foreign_owner(arguments: &[String], vendor_session_id: &str) -> bool {
    !vendor_session_id.is_empty()
        && arguments.iter().any(|arg| arg.contains("claude"))
        && !arguments
            .iter()
            .any(|arg| arg.contains(MANAGED_PREFIX_MARKER))
        && arguments.iter().any(|arg| arg.contains(vendor_session_id))
}

/// The rule, over a process listing rather than over the machine.
///
/// Split out so it can be tested at all. The `claude` substring is loose enough that any command
/// line mentioning a `.claude` path matches it — a test that shelled out to the real `ps` was
/// answered by the shell running the test, whose command line held both that path and the
/// sentinel session ID the test had just written. Against a real 36-character session ID the
/// looseness is harmless, since a line has to carry that too.
///
/// ponytail: substring matching on a `ps` listing, not process ancestry. It holds because the
/// managed prefix is Ciao-owned and fixed; walk ppid to the worker if that stops being true.
fn has_foreign_owner(listing: &str, vendor_session_id: &str, ignoring: Option<u32>) -> bool {
    listing
        .lines()
        .filter(|line| line.contains("claude"))
        // Ciao's own worker resumes the same conversation, so before a spawn every match is
        // foreign, but a live session always matches itself. The worker runs the SDK's copy of
        // the binary out of Ciao's private prefix and a user's `claude` never does, so the
        // path is what separates us from them.
        .filter(|line| !line.contains(MANAGED_PREFIX_MARKER))
        .filter(|line| line.contains(vendor_session_id))
        .any(|line| {
            // `pid command…`. A line whose PID will not parse still counts: this probe is
            // one-sided on purpose, and dropping a line would lose evidence.
            let Some((pid, _)) = line.trim_start().split_once(char::is_whitespace) else {
                return true;
            };
            match (pid.parse::<u32>(), ignoring) {
                (Ok(pid), Some(ignored)) => pid != ignored,
                _ => true,
            }
        })
}

/// Path fragment unique to the SDK binary Ciao's own workers run.
pub(crate) const MANAGED_PREFIX_MARKER: &str = "managed/claude-sdk";

pub(crate) type SharedWorkerTable = Arc<WorkerTable>;

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    /// A takeover ends the terminal it is taking over, so that terminal cannot be the reason it
    /// is refused. Only an explicit `claude --resume <id>` ever put the session ID on a command
    /// line for this scan to match, which is why the false positive stayed hidden.
    #[test]
    fn the_process_a_takeover_ends_is_not_a_foreign_owner() {
        let session = "08805da6-a345-444f-a235-b1fa8eef2235";
        let mine = format!("  4242 claude --resume {session}");
        let theirs = format!("  99999 claude --resume {session}");
        let listing = format!("{mine}\n{theirs}\n");

        assert!(
            !has_foreign_owner(&mine, session, Some(4242)),
            "the only holder being the terminal this takeover ends is not a foreign owner"
        );
        assert!(
            has_foreign_owner(&listing, session, Some(4242)),
            "discounting one process must not discount another Claude holding the same session"
        );
        assert!(
            has_foreign_owner(&mine, session, None),
            "resume has no process of its own to discount, so the same line is evidence"
        );
        assert!(
            !has_foreign_owner(
                &format!("  4242 {MANAGED_PREFIX_MARKER}/claude --resume {session}"),
                session,
                None
            ),
            "Ciao's own worker is never a foreign owner of the conversation it was given"
        );
        assert!(!has_foreign_owner(&listing, "some-other-session", None));
        assert!(arguments_match_foreign_owner(
            &["claude".into(), "--resume".into(), session.into()],
            session
        ));
        assert!(!arguments_match_foreign_owner(
            &[
                format!("{MANAGED_PREFIX_MARKER}/claude"),
                "--resume".into(),
                session.into()
            ],
            session
        ));
    }

    #[test]
    fn an_absent_or_mismatched_pin_refuses_categorically() {
        let home = tempdir().unwrap();
        let entrypoint = home.path().join("worker.mjs");
        std::fs::write(&entrypoint, "// fixture").unwrap();

        // No prefix at all is a runtime problem, not a version problem.
        assert_eq!(
            ManagedRuntime::resolve(&home.path().join("missing"), &entrypoint).unwrap_err(),
            RuntimeIssue::Sdk
        );
        // A missing entrypoint refuses before anything is executed.
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &home.path().join("absent.mjs")).unwrap_err(),
            RuntimeIssue::Worker
        );

        // A wrong wrapper version is an unsupported pair.
        let wrapper = home
            .path()
            .join("node_modules")
            .join("@anthropic-ai/claude-agent-sdk");
        std::fs::create_dir_all(&wrapper).unwrap();
        std::fs::write(
            wrapper.join("package.json"),
            serde_json::json!({ "version": "0.0.1" }).to_string(),
        )
        .unwrap();
        std::fs::write(
            wrapper.join("manifest.json"),
            serde_json::json!({ "version": PINNED_MANAGED_CLI_VERSION, "platforms": {} })
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &entrypoint).unwrap_err(),
            RuntimeIssue::UnsupportedVersion
        );

        // The right versions with a wrong binary digest still refuse.
        std::fs::write(
            wrapper.join("package.json"),
            serde_json::json!({ "version": PINNED_CLAUDE_SDK_VERSION }).to_string(),
        )
        .unwrap();
        let platform = current_platform_token().unwrap();
        std::fs::write(
            wrapper.join("manifest.json"),
            serde_json::json!({
                "version": PINNED_MANAGED_CLI_VERSION,
                "platforms": { platform: { "checksum": "00".repeat(32) } },
            })
            .to_string(),
        )
        .unwrap();
        let binary = home
            .path()
            .join("node_modules")
            .join(format!("@anthropic-ai/claude-agent-sdk-{platform}"));
        std::fs::create_dir_all(&binary).unwrap();
        std::fs::write(binary.join("claude"), b"not the pinned binary").unwrap();
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &entrypoint).unwrap_err(),
            RuntimeIssue::UnsupportedVersion
        );

        // A verified pair with no recorded interpreter is still unusable: the
        // daemon's launchd PATH will not find a version-manager Node install,
        // so resolving `node` at spawn time is not something we may assume.
        let digest = hex(&Sha256::digest(b"not the pinned binary"));
        std::fs::write(
            wrapper.join("manifest.json"),
            serde_json::json!({
                "version": PINNED_MANAGED_CLI_VERSION,
                "platforms": { platform: { "checksum": digest } },
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &entrypoint).unwrap_err(),
            RuntimeIssue::Interpreter
        );

        // A recorded interpreter without execute permission used to make status report
        // "installed" while the daemon failed at process launch.
        let node = home.path().join("node");
        std::fs::write(&node, b"fixture").unwrap();
        std::fs::write(
            runtime_record_file(home.path()),
            serde_json::json!({ "node": node, "path": "/usr/bin:/bin" }).to_string(),
        )
        .unwrap();
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &entrypoint).unwrap_err(),
            RuntimeIssue::Interpreter
        );
        // Recording an executable interpreter completes the install.
        std::fs::write(
            runtime_record_file(home.path()),
            serde_json::json!({ "node": "/usr/bin/env", "path": "/usr/bin:/bin" }).to_string(),
        )
        .unwrap();
        let runtime = ManagedRuntime::resolve(home.path(), &entrypoint).unwrap();
        assert_eq!(runtime.cli_version, PINNED_MANAGED_CLI_VERSION);
        assert_eq!(runtime.sdk_version, PINNED_CLAUDE_SDK_VERSION);
        assert_eq!(runtime.node_path, PathBuf::from("/usr/bin/env"));
        assert_eq!(runtime.tool_path, "/usr/bin:/bin");

        // A recorded path that no longer exists is refused rather than spawned.
        std::fs::write(
            runtime_record_file(home.path()),
            serde_json::json!({ "node": "/nonexistent/node", "path": "/usr/bin" }).to_string(),
        )
        .unwrap();
        assert_eq!(
            ManagedRuntime::resolve(home.path(), &entrypoint).unwrap_err(),
            RuntimeIssue::Interpreter
        );
    }

    #[tokio::test]
    async fn production_launch_preserves_destination_and_resume_overrides() {
        let workspace = tempdir().unwrap();
        let entrypoint = workspace.path().join("capture.sh");
        std::fs::write(&entrypoint, r#"printf '%s\n' "$CIAO_AGENT_CONFIGURATION" "$PWD" "$PATH" "$CIAO_MANAGED_PERMISSION_MODE" "$CIAO_MANAGED_MODEL" "$CIAO_MANAGED_CODE_MODE" > launch.txt"#).unwrap();
        let runtime = ManagedRuntime {
            sdk_prefix: workspace.path().to_owned(),
            worker_entrypoint: entrypoint,
            cli_path: workspace.path().join("claude"),
            cli_version: PINNED_MANAGED_CLI_VERSION.into(),
            sdk_version: PINNED_CLAUDE_SDK_VERSION.into(),
            node_path: PathBuf::from("/bin/sh"),
            tool_path: "/fixture/tools:/usr/bin:/bin".into(),
        };
        let workers = WorkerTable::default();
        workers
            .spawn(
                &runtime,
                "configuration-fixture",
                workspace.path(),
                "workspace",
                &workspace.path().join("agent.sock"),
                Some("saved-session"),
                Some("plan"),
                Some("saved-model"),
                LaunchMode::Enable,
            )
            .unwrap();
        let exited = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let exited = workers.reap();
                if !exited.is_empty() {
                    break exited;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            exited,
            vec![("configuration-fixture".into(), WorkerExit { code: Some(0) })]
        );
        assert!(!exited[0].1.crashed());
        let capture = std::fs::read_to_string(workspace.path().join("launch.txt")).unwrap();
        assert_eq!(
            capture.lines().collect::<Vec<_>>(),
            vec![
                "destination",
                workspace.path().canonicalize().unwrap().to_str().unwrap(),
                runtime.tool_path.as_str(),
                "plan",
                "saved-model",
                "1"
            ]
        );
    }

    /// The worker and the reaper read one table of exit codes, so a cause the worker names is a
    /// cause the daemon's log names, and the crash verdict the store records agrees with it.
    #[test]
    fn every_worker_exit_code_names_the_cause_the_worker_meant() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase5/managed-worker-exit-v1.json"
        ))
        .unwrap();
        let exits = fixture["exits"].as_array().unwrap();
        assert!(!exits.is_empty());
        for exit in exits {
            let code = i32::try_from(exit["code"].as_i64().unwrap()).unwrap();
            let worker_exit = WorkerExit { code: Some(code) };
            if exit["cause"] == crate::managed_session::CODE_MODE_TERMINAL_ONLY {
                assert_eq!(
                    worker_exit.stored_reason(),
                    crate::managed_session::CODE_MODE_TERMINAL_ONLY
                );
            }
            assert_eq!(
                worker_exit.cause(),
                exit["cause"].as_str().unwrap(),
                "{code}"
            );
            assert_eq!(
                worker_exit.crashed(),
                exit["crash"].as_bool().unwrap(),
                "{code}"
            );
        }
        assert_eq!(WorkerExit { code: Some(99) }.cause(), "unknown");
        assert_eq!(WorkerExit { code: None }.cause(), "signal");
    }

    #[tokio::test]
    async fn spawn_tokens_are_single_use_and_workers_are_reaped() {
        let home = tempdir().unwrap();
        let entrypoint = home.path().join("worker.sh");
        // A shell script exiting with the worker's failed-start code stands in for a worker
        // whose vendor refused to resume; run through `/bin/sh` so the test needs no Node.
        std::fs::write(&entrypoint, "exit 3").unwrap();
        let runtime = ManagedRuntime {
            sdk_prefix: home.path().to_owned(),
            worker_entrypoint: entrypoint,
            cli_path: home.path().join("claude"),
            cli_version: PINNED_MANAGED_CLI_VERSION.into(),
            sdk_version: PINNED_CLAUDE_SDK_VERSION.into(),
            node_path: PathBuf::from("/bin/sh"),
            tool_path: "/usr/bin:/bin".into(),
        };
        let table = WorkerTable::default();
        let token = table
            .spawn(
                &runtime,
                "session-a",
                home.path(),
                "workspace",
                &home.path().join("agent.sock"),
                None,
                None,
                None,
                LaunchMode::Default,
            )
            .unwrap();

        // The token authenticates exactly one registration.
        assert!(!table.consume_token("session-a", "wrong-token"));
        assert!(table.consume_token("session-a", &token));
        assert!(!table.consume_token("session-a", &token));
        assert!(!table.consume_token("session-missing", &token));

        // A nonzero exit is reported as a crash and the entry is removed.
        let exited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let exited = table.reap();
                if !exited.is_empty() {
                    return exited;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        // The code itself survives the reap: it is the only categorical account of why a worker
        // ended that reaches the daemon's log (the worker's own output is discarded).
        assert_eq!(
            exited,
            vec![("session-a".to_owned(), WorkerExit { code: Some(3) })]
        );
        assert!(exited[0].1.crashed());
        // The entry is gone, so a second reap reports nothing and a stale token
        // can no longer bind.
        assert!(table.reap().is_empty());
        assert!(!table.consume_token("session-a", &token));
    }

    #[test]
    fn streaming_sha256_matches_whole_file_digest_across_multiple_chunks() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("multi-chunk.bin");
        // Larger than 2 × 64 KiB chunks with non-repeating bytes.
        let payload: Vec<u8> = (0..(HASH_CHUNK_BYTES * 2 + 1234))
            .map(|i| ((i.wrapping_mul(31)) ^ (i >> 7)) as u8)
            .collect();
        std::fs::write(&path, &payload).unwrap();
        let (streamed, identity) = sha256_file_streaming(&path).unwrap();
        assert_eq!(streamed, hex(&Sha256::digest(&payload)));
        let id = identity.unwrap();
        assert_eq!(id.len, payload.len() as u64);
        assert_eq!(id.ino, std::fs::metadata(&path).unwrap().ino());
    }
}
