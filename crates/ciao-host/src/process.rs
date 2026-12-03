//! Generic host process inspection and termination.
//!
//! Stateless and vocabulary-free: a pid goes in, a fact or a signal comes out. Nothing here
//! knows what an Agent Session, a route proof, a vendor dialect, or a workspace is, which is
//! why both the terminal/workspace runtime and the Agent runtime may call down into it.
//!
//! Every `ps` read goes through [`crate::workspace::run_bounded`], so it inherits the same
//! fixed-argv, cleaned-environment, timed, capped-output policy as every other non-PTY
//! provider invocation. Linux start identity instead reads bounded kernel procfs records: `ps`
//! derives its displayed start time from wall time, which can change for a still-live process.

use std::{
    io::{self, Read},
    path::Path,
    process::Stdio,
    sync::mpsc,
    time::{Duration, Instant},
};

use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};

use crate::workspace::{read_capped, run_bounded};

const MAX_PROCESS_ANCESTRY: usize = 64;
const MAX_NAMED_PROCESSES: usize = 256;
// Linux's comm is limited to 15 bytes. Longer names cannot be selected exactly by pgrep.
const MAX_PROCESS_NAME_BYTES: usize = 15;
const NAMED_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const MAX_VERSION_PROBE_BYTES: usize = 4 * 1024;
const SYNC_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How long `request_exit` waits for a SIGTERMed process to go away, as a poll interval and a
/// count rather than a deadline, because the poll is the only way to observe the exit.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const EXIT_POLL_ATTEMPTS: usize = 50;

pub(crate) fn ps_binary() -> Option<&'static Path> {
    [Path::new("/bin/ps"), Path::new("/usr/bin/ps")]
        .into_iter()
        .find(|path| path.is_file())
}

pub(crate) struct BoundedProcessOutput {
    pub(crate) status_success: bool,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stdout_truncated: bool,
}

/// Runs an executable asynchronously with inherited environment, `kill_on_drop(true)`, a strict
/// wall-clock deadline, and capped stdout capture.
pub(crate) async fn run_bounded_inheriting(
    program: &Path,
    args: &[&std::ffi::OsStr],
    deadline: Duration,
    stdout_cap: usize,
) -> io::Result<BoundedProcessOutput> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("child stdout was not piped"))?;
    let outcome = tokio::time::timeout(deadline, async move {
        let (stdout, stdout_truncated) = read_capped(stdout, stdout_cap).await;
        let status = child.wait().await?;
        Ok::<_, io::Error>(BoundedProcessOutput {
            status_success: status.success(),
            stdout,
            stdout_truncated,
        })
    })
    .await;
    match outcome {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "subprocess exceeded its deadline",
        )),
    }
}

/// Runs `<binary> --version` synchronously with a bounded timeout, capped stdout/stderr capture,
/// and guaranteed child kill+reap on timeout so a hung or chatty vendor CLI cannot wedge callers.
pub(crate) fn run_version_probe(binary: &Path) -> io::Result<std::process::Output> {
    run_version_probe_within(binary, VERSION_PROBE_TIMEOUT, MAX_VERSION_PROBE_BYTES)
}

pub(crate) fn run_version_probe_within(
    binary: &Path,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<std::process::Output> {
    let mut child = std::process::Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("version probe stdout was not piped"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("version probe stderr was not piped"))?;
    let stdout_rx = spawn_capped_reader(stdout_pipe, max_bytes);
    let stderr_rx = spawn_capped_reader(stderr_pipe, max_bytes);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "version probe timed out",
                    ));
                }
                std::thread::sleep(SYNC_POLL_INTERVAL.min(deadline - now));
            }
        }
    };
    let recv_bounded = |rx: mpsc::Receiver<Vec<u8>>| -> io::Result<Vec<u8>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        rx.recv_timeout(remaining).map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "version probe output reader timed out",
            )
        })
    };
    let stdout = recv_bounded(stdout_rx)?;
    let stderr = recv_bounded(stderr_rx)?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn spawn_capped_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut reader)
            .take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut buf);
        drop(reader);
        let _ = tx.send(buf);
    });
    rx
}

/// Outcome of a bounded OS process query (`ps`), separating an authoritative answer from a
/// helper timeout, truncated output, or missing binary under load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProcessAnswer<T> {
    Answered(T),
    Unanswered,
}

/// One bounded `ps -o <field>= -p <pid>` read, trimmed, separating a real answer (including the
/// process no longer existing) from a timed-out or truncated `ps` invocation.
async fn ps_field_answer(
    pid: u32,
    extra: &[&str],
    field: &str,
    strict: bool,
) -> ProcessAnswer<Option<String>> {
    let Some(binary) = ps_binary() else {
        return ProcessAnswer::Unanswered;
    };
    let pid_arg = pid.to_string();
    let mut args: Vec<&str> = Vec::with_capacity(extra.len() + 4);
    args.extend_from_slice(extra);
    args.extend_from_slice(&["-o", field, "-p", &pid_arg]);
    let Ok(output) = run_bounded(binary, &args).await else {
        return ProcessAnswer::Unanswered;
    };
    if output.stdout_truncated {
        return ProcessAnswer::Unanswered;
    }
    if !output.status_success {
        return if !exists(pid) {
            ProcessAnswer::Answered(None)
        } else {
            ProcessAnswer::Unanswered
        };
    }
    if strict && (!output.stderr.is_empty() || output.stdout.is_empty()) {
        return ProcessAnswer::Answered(None);
    }
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return ProcessAnswer::Unanswered;
    };
    ProcessAnswer::Answered(Some(text.trim().to_owned()))
}

/// One bounded `ps -o <field>= -p <pid>` read, trimmed, or `None` if it cannot be read.
///
/// `extra` carries the flags a field needs before `-o` — `-ww` for an unwrapped command line —
/// and is a fixed vocabulary chosen by this module, never remote input.
///
/// `strict` additionally refuses a read where `ps` wrote a diagnostic or printed nothing at all.
/// Fields whose value identifies the process (its argv, its start time) take it; fields where a
/// blank answer is a legitimate one — a process with no controlling terminal — do not.
async fn ps_field(pid: u32, extra: &[&str], field: &str, strict: bool) -> Option<String> {
    match ps_field_answer(pid, extra, field, strict).await {
        ProcessAnswer::Answered(value) => value,
        ProcessAnswer::Unanswered => None,
    }
}

/// This account's processes whose executable file is named `name` — the running copies of one
/// program, whatever launched them. Select by name before reading executable paths: a global
/// `ps` listing can exceed the provider output cap even when only one matching process exists.
/// Unsupported names and incomplete/oversized listings fail closed.
pub(crate) async fn named(name: &str) -> Vec<u32> {
    let Some(pattern) = process_name_pattern(name) else {
        return Vec::new();
    };
    tokio::time::timeout(NAMED_DISCOVERY_TIMEOUT, named_with_pattern(name, &pattern))
        .await
        .unwrap_or_default()
}

async fn named_with_pattern(name: &str, pattern: &str) -> Vec<u32> {
    let Some(pgrep) = [Path::new("/usr/bin/pgrep"), Path::new("/bin/pgrep")]
        .into_iter()
        .find(|path| path.is_file())
    else {
        return Vec::new();
    };
    let uid = nix::unistd::Uid::effective().as_raw();
    let uid_argument = uid.to_string();
    let Ok(output) = run_bounded(pgrep, &["-u", &uid_argument, "-x", pattern]).await else {
        return Vec::new();
    };
    if !output.status_success || output.stdout_truncated || !output.stderr.is_empty() {
        return Vec::new();
    }
    let Some(candidates) = parse_process_ids(&output.stdout) else {
        return Vec::new();
    };
    if candidates.is_empty() {
        return Vec::new();
    }
    let Some(binary) = ps_binary() else {
        return Vec::new();
    };
    let pids = candidates
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let Ok(output) = run_bounded(
        binary,
        &["-p", &pids, "-o", "pid=", "-o", "uid=", "-o", "comm="],
    )
    .await
    else {
        return Vec::new();
    };
    if !output.status_success || output.stdout_truncated || !output.stderr.is_empty() {
        return Vec::new();
    }
    parse_named(&output.stdout, name, uid)
        .into_iter()
        .filter(|pid| candidates.contains(pid))
        .collect()
}

fn process_name_pattern(name: &str) -> Option<String> {
    if name.is_empty()
        || name.len() > MAX_PROCESS_NAME_BYTES
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return None;
    }
    Some(name.replace('.', "\\."))
}

fn parse_process_ids(stdout: &[u8]) -> Option<Vec<u32>> {
    let mut pids = Vec::new();
    for line in std::str::from_utf8(stdout).ok()?.lines() {
        let token = line.trim();
        let pid: u32 = token.parse().ok()?;
        if pid == 0
            || i32::try_from(pid).is_err()
            || token != pid.to_string()
            || pids.contains(&pid)
            || pids.len() == MAX_NAMED_PROCESSES
        {
            return None;
        }
        pids.push(pid);
    }
    Some(pids)
}

fn parse_named(stdout: &[u8], name: &str, expected_uid: u32) -> Vec<u32> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| {
            let (pid, owner_and_comm) = line.trim_start().split_once(char::is_whitespace)?;
            let (uid, comm) = owner_and_comm
                .trim_start()
                .split_once(char::is_whitespace)?;
            if uid.parse::<u32>().ok()? != expected_uid {
                return None;
            }
            let file_name = Path::new(comm.trim()).file_name()?;
            (file_name == name)
                .then(|| pid.parse::<u32>().ok())
                .flatten()
        })
        .filter(|pid| *pid != 0)
        .collect()
}

pub(crate) fn lsof_binary() -> Option<&'static Path> {
    [Path::new("/usr/sbin/lsof"), Path::new("/usr/bin/lsof")]
        .into_iter()
        .find(|path| path.is_file())
}

/// The absolute paths a bounded `lsof -F n` answer names: its `n` records, minus the ones that
/// are not files (sockets, pipes, anything not rooted at `/`).
#[cfg(any(not(target_os = "linux"), test))]
fn parse_lsof_names(stdout: &[u8]) -> Vec<std::path::PathBuf> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| line.strip_prefix('n'))
        .filter(|name| name.starts_with('/'))
        .map(std::path::PathBuf::from)
        .collect()
}

/// The files a process holds open, as absolute paths. Linux reads `/proc/<pid>/fd`; elsewhere a
/// bounded `lsof`. Empty when unreadable — this is a fact about the process or nothing.
pub(crate) async fn open_files(pid: u32) -> Vec<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let directory = format!("/proc/{pid}/fd");
        tokio::task::spawn_blocking(move || {
            std::fs::read_dir(directory)
                .map(|entries| {
                    entries
                        .flatten()
                        .take(4096)
                        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                        .filter(|path| path.is_absolute())
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let Some(binary) = lsof_binary() else {
            return Vec::new();
        };
        let pid = pid.to_string();
        let Ok(output) = run_bounded(binary, &["-n", "-P", "-F", "n", "-p", &pid]).await else {
            return Vec::new();
        };
        if output.stdout_truncated {
            return Vec::new();
        }
        parse_lsof_names(&output.stdout)
    }
}

/// A process's working directory, or `None` if it cannot be read.
pub(crate) async fn cwd(pid: u32) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/cwd"))
            .ok()
            .filter(|path| path.is_absolute())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let binary = lsof_binary()?;
        let pid = pid.to_string();
        let output = run_bounded(
            binary,
            &["-a", "-n", "-P", "-d", "cwd", "-F", "n", "-p", &pid],
        )
        .await
        .ok()?;
        if !output.status_success || output.stdout_truncated {
            return None;
        }
        parse_lsof_names(&output.stdout).into_iter().next()
    }
}

/// Controlling terminal query preserving `Unanswered` when `ps` times out or cannot run.
pub(crate) async fn tty_answer(pid: u32) -> ProcessAnswer<Option<String>> {
    match ps_field_answer(pid, &[], "tty=", false).await {
        ProcessAnswer::Unanswered => ProcessAnswer::Unanswered,
        ProcessAnswer::Answered(None) => ProcessAnswer::Answered(None),
        ProcessAnswer::Answered(Some(token)) => {
            if token.is_empty() || token == "?" || token == "??" {
                ProcessAnswer::Answered(None)
            } else if token.starts_with("/dev/") {
                ProcessAnswer::Answered(Some(token))
            } else {
                ProcessAnswer::Answered(Some(format!("/dev/{token}")))
            }
        }
    }
}

/// The controlling terminal of a process, as `ps` names it and with the `/dev/` prefix it
/// omits. Callers validate the shape; this only reports what was read.
pub(crate) async fn tty(pid: u32) -> Option<String> {
    match tty_answer(pid).await {
        ProcessAnswer::Answered(value) => value,
        ProcessAnswer::Unanswered => None,
    }
}

/// The full command line of a process, bounded, or `None` if it cannot be read.
pub(crate) async fn command(pid: u32) -> Option<String> {
    ps_field(pid, &["-ww"], "command=", true).await
}

/// The original argument boundaries of a process, without shell/display quoting or environment
/// values. Role authentication must use this instead of splitting `command`'s presentation text.
pub(crate) async fn arguments(pid: u32) -> Option<Vec<String>> {
    if pid == 0 || i32::try_from(pid).is_err() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        tokio::time::timeout(Duration::from_secs(1), async {
            let bytes = read_bounded_proc_record(
                &std::path::PathBuf::from(format!("/proc/{pid}/cmdline")),
                MAX_PROCESS_ARGUMENT_BYTES,
            )
            .await?;
            parse_process_arguments(&bytes)
        })
        .await
        .ok()
        .flatten()
    }
    #[cfg(target_os = "macos")]
    {
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || ciao_native_process::native_arguments(pid)),
        )
        .await
        .ok()?
        .ok()?
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

/// Returns `(pid, argv)` for same-user processes without spawning `ps` where supported (macOS
/// `proc_listpids` + `KERN_PROCARGS2`), or `None` when callers should fall back to bounded `ps`.
#[cfg(target_os = "macos")]
pub(crate) async fn same_user_arguments(deadline: Duration) -> Option<Vec<(u32, Vec<String>)>> {
    tokio::time::timeout(
        deadline,
        tokio::task::spawn_blocking(|| {
            let pids = ciao_native_process::same_user_process_ids()?;
            let mut entries = Vec::with_capacity(pids.len());
            for pid in pids {
                if let Some(args) = ciao_native_process::native_arguments(pid) {
                    entries.push((pid, args));
                }
            }
            Some(entries)
        }),
    )
    .await
    .ok()?
    .ok()?
}

#[cfg(any(target_os = "linux", test))]
const MAX_PROCESS_ARGUMENT_BYTES: usize = 64 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_PROCESS_ARGUMENTS: usize = 256;

#[cfg(any(target_os = "linux", test))]
fn parse_process_arguments(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.is_empty() || bytes.len() > MAX_PROCESS_ARGUMENT_BYTES || bytes.last() != Some(&0) {
        return None;
    }
    let mut arguments = Vec::new();
    for argument in bytes[..bytes.len() - 1].split(|&byte| byte == 0) {
        if arguments.len() == MAX_PROCESS_ARGUMENTS {
            return None;
        }
        arguments.push(std::str::from_utf8(argument).ok()?.to_owned());
    }
    Some(arguments)
}

/// An opaque process-start identity component, never a display timestamp. Linux uses the boot
/// UUID plus `/proc/<pid>/stat` start ticks, fencing both PID reuse and reboot without wall-clock
/// conversion. Other platforms retain `ps lstart`. Unreadable/malformed Linux records fail closed
/// (no `ps` fallback). Callers must also bind the PID; raw components stay host-local.
///
/// The bound is the caller's, because what this fingerprint has to fit inside is the caller's
/// identifier vocabulary, not a fact about processes.
pub(crate) async fn start_fingerprint(pid: u32, max_bytes: usize) -> Option<String> {
    #[cfg(target_os = "linux")]
    let value = linux_start_fingerprint(Path::new("/proc"), pid).await?;
    #[cfg(not(target_os = "linux"))]
    let value = ps_field(pid, &[], "lstart=", true).await?;
    (!value.is_empty()
        && value.len() <= max_bytes
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' '))
    .then_some(value)
}

/// A kernel process incarnation for the local terminal-status contract. This is separate from
/// the existing start fingerprint: changing the latter would invalidate persisted route nonces.
/// Both native reads must agree, so a PID reused during inspection cannot combine incarnations.
pub(crate) async fn terminal_identity(pid: u32) -> Option<String> {
    if pid == 0 || i32::try_from(pid).is_err() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        tokio::time::timeout(Duration::from_secs(1), async {
            let first = linux_start_fingerprint(Path::new("/proc"), pid).await?;
            let second = linux_start_fingerprint(Path::new("/proc"), pid).await?;
            (first == second).then_some(first)
        })
        .await
        .ok()
        .flatten()
    }
    #[cfg(target_os = "macos")]
    {
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::task::spawn_blocking(move || ciao_native_process::native_identity(pid)),
        )
        .await
        .ok()?
        .ok()?
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

#[cfg(any(target_os = "linux", test))]
fn canonical_boot_uuid(boot: &str) -> Option<String> {
    (boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        }))
    .then(|| boot.to_ascii_lowercase())
}

#[cfg(any(target_os = "linux", test))]
const MAX_PROC_STAT_BYTES: usize = 4096;

#[cfg(any(target_os = "linux", test))]
async fn linux_start_fingerprint(proc_root: &Path, pid: u32) -> Option<String> {
    if pid == 0 || i32::try_from(pid).is_err() {
        return None;
    }
    // procfs reports zero file lengths; cap the actual reads rather than trusting metadata.
    tokio::time::timeout(Duration::from_secs(1), async {
        let boot =
            read_bounded_proc_record(&proc_root.join("sys/kernel/random/boot_id"), 37).await?;
        let stat =
            read_bounded_proc_record(&proc_root.join(format!("{pid}/stat")), MAX_PROC_STAT_BYTES)
                .await?;
        linux_identity_from_records(pid, &boot, &stat)
    })
    .await
    .ok()
    .flatten()
}

#[cfg(any(target_os = "linux", test))]
async fn read_bounded_proc_record(path: &Path, cap: usize) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let file = tokio::fs::File::open(path).await.ok()?;
    let mut bytes = Vec::new();
    file.take((cap + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .ok()?;
    (bytes.len() <= cap).then_some(bytes)
}

#[cfg(any(target_os = "linux", test))]
fn linux_identity_from_records(pid: u32, boot: &[u8], stat: &[u8]) -> Option<String> {
    let boot = std::str::from_utf8(boot).ok()?.trim_end_matches('\n');
    let boot = canonical_boot_uuid(boot)?;
    // comm is parenthesized, not escaped: it can contain spaces, ')' and non-UTF-8 bytes.
    // The numeric tail contains no ')', so only the final delimiter identifies field 3.
    if !stat.starts_with(format!("{pid} (").as_bytes()) {
        return None;
    }
    let close = stat.iter().rposition(|&byte| byte == b')')?;
    let tail = std::str::from_utf8(stat.get(close + 1..)?).ok()?;
    if !tail.starts_with(' ') {
        return None;
    }
    let ticks = tail.split_ascii_whitespace().nth(19)?; // field 22, tail begins at 3
    if ticks.is_empty() || !ticks.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let ticks: u64 = ticks.parse().ok()?;
    Some(format!("linux:{boot}:{ticks}"))
}

/// Linux's executable reference names the *mapped image*, even when argv[0] is relative or
/// an updater has unlinked/replaced its original pathname. Keep the procfs reference rather
/// than canonicalizing it to that replaceable pathname. Callers must validate the image at
/// use (and again after a probe); a process may exit or exec between inspections.
///
/// No PATH/argv fallback: those name an installation, not necessarily this running image.
#[cfg(target_os = "linux")]
pub(crate) fn kernel_executable(pid: u32) -> Option<std::path::PathBuf> {
    (pid != 0 && i32::try_from(pid).is_ok())
        .then(|| std::path::PathBuf::from(format!("/proc/{pid}/exe")))
}

/// The pathname the running image is still installed at — what may outlive the process, be
/// spawned later and be persisted as evidence, unlike the reference above. `None` once an
/// updater has unlinked or replaced it: the link then reads `… (deleted)` or names a different
/// inode, and no pathname could spawn this image again. Callers still bind the name they expect.
#[cfg(target_os = "linux")]
pub(crate) async fn installed_executable(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let reference = kernel_executable(pid)?;
    let path = tokio::fs::read_link(&reference).await.ok()?;
    let (image, installed) =
        tokio::join!(tokio::fs::metadata(&reference), tokio::fs::metadata(&path));
    let (image, installed) = (image.ok()?, installed.ok()?);
    ((image.dev(), image.ino()) == (installed.dev(), installed.ino())).then_some(path)
}

/// `posix_spawn` returns as soon as the child's exec releases the vfork parent, which the kernel
/// does a few instructions before that child's `mm` switches (`exec_mmap`), so for an instant
/// `/proc/<pid>/exe` still names the spawner's own image. A running TUI never sits in that
/// window; a test that inspects its child right after spawning does — one miss in 150 runs on
/// a Debian guest and one on a hosted runner, both reporting the test binary's inode.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn settled_executable(pid: u32) -> std::path::PathBuf {
    let reference = kernel_executable(pid).expect("a live child has an executable reference");
    let own = std::env::current_exe().expect("the test knows its own image");
    for _ in 0..2000 {
        if std::fs::read_link(&reference).is_ok_and(|target| target != own) {
            return reference;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    panic!("child {pid} never left the spawner's image");
}

/// An executable whose behavior is independent of argv[0], unlike multicall system tools.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn spawn_executable_fixture(binary: &Path) -> ExecutableFixture {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    std::fs::copy(std::env::current_exe().unwrap(), binary).unwrap();
    let child = std::process::Command::new(binary)
        .arg0(binary.file_name().unwrap())
        .args(["--ignored", "--exact", "process::tests::executable_fixture"])
        .env("CIAO_TEST_EXECUTABLE_FIXTURE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    ExecutableFixture(child)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) struct ExecutableFixture(pub(crate) std::process::Child);

#[cfg(all(test, target_os = "linux"))]
impl Drop for ExecutableFixture {
    fn drop(&mut self) {
        // Best-effort cleanup also runs when a discovery assertion panics.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) async fn parent_answer(pid: u32) -> ProcessAnswer<Option<u32>> {
    match ps_field_answer(pid, &[], "ppid=", false).await {
        ProcessAnswer::Unanswered => ProcessAnswer::Unanswered,
        ProcessAnswer::Answered(None) => ProcessAnswer::Answered(None),
        ProcessAnswer::Answered(Some(text)) if text.is_empty() => ProcessAnswer::Answered(None),
        ProcessAnswer::Answered(Some(text)) => match text.parse::<u32>() {
            Ok(parent) => ProcessAnswer::Answered(Some(parent)),
            Err(_) => ProcessAnswer::Unanswered,
        },
    }
}

pub(crate) async fn parent(pid: u32) -> Option<u32> {
    match parent_answer(pid).await {
        ProcessAnswer::Answered(parent) => parent,
        ProcessAnswer::Unanswered => None,
    }
}

pub(crate) async fn descends_from_answer(mut pid: u32, ancestor: u32) -> ProcessAnswer<bool> {
    for _ in 0..MAX_PROCESS_ANCESTRY {
        if pid == ancestor {
            return ProcessAnswer::Answered(true);
        }
        let parent = match parent_answer(pid).await {
            ProcessAnswer::Unanswered => return ProcessAnswer::Unanswered,
            ProcessAnswer::Answered(Some(parent)) => parent,
            ProcessAnswer::Answered(None) => return ProcessAnswer::Answered(false),
        };
        if parent == 0 || parent == pid {
            return ProcessAnswer::Answered(false);
        }
        pid = parent;
    }
    ProcessAnswer::Answered(false)
}

pub(crate) async fn descends_from(pid: u32, ancestor: u32) -> bool {
    matches!(
        descends_from_answer(pid, ancestor).await,
        ProcessAnswer::Answered(true)
    )
}

pub(crate) fn exists(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    i32::try_from(pid)
        .ok()
        .is_some_and(|pid| kill(Pid::from_raw(pid), None).is_ok())
}

/// Asks the process holding a terminal to exit, so its conversation can be taken over or its
/// session closed.
///
/// `SIGTERM`, never `SIGKILL`: the agent exits the way it would on `/exit`, which fires its
/// own end-of-session hook and lets Ciao downgrade the attached row honestly rather than
/// leaving one that still claims to be live. It also gives the agent its chance to finish
/// writing the transcript a managed worker is about to resume.
///
/// Returns whether the process is gone. A terminal that ignores the request refuses the
/// takeover, because the alternative is two processes appending to one conversation.
///
/// Bounded: this runs inside a lifecycle request a phone is waiting on.
pub(crate) async fn request_exit(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if !exists(pid) {
        return true;
    }
    if kill(Pid::from_raw(raw), Signal::SIGTERM).is_err() {
        // Losing the race between the check and the request is success, not failure.
        return !exists(pid);
    }
    for _ in 0..EXIT_POLL_ATTEMPTS {
        if !exists(pid) {
            return true;
        }
        tokio::time::sleep(EXIT_POLL_INTERVAL).await;
    }
    false
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "subprocess fixture, launched only by executable-identity tests"]
    fn executable_fixture() {
        assert_eq!(
            std::env::var("CIAO_TEST_EXECUTABLE_FIXTURE").as_deref(),
            Ok("1")
        );
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };

    use tempfile::tempdir;

    use super::*;

    /// `comm` is a path on macOS and a bare name on Linux. Recheck the UID in the targeted
    /// answer too: a pgrep candidate can exit and its PID can be reused before ps reads it.
    #[test]
    fn named_processes_match_the_executable_file_name_only() {
        let stdout = b"  101 501 /usr/local/lib/node_modules/codex/vendor/codex\n\
                       202 501 codex\n\
                       303 501 node\n\
                       404 501 /opt/codex-helper\n\
                       505 502 codex\n\
                       0 501 codex\n";
        assert_eq!(parse_named(stdout, "codex", 501), vec![101, 202]);
    }

    #[test]
    fn named_selection_is_literal_and_refuses_truncated_or_unbounded_names() {
        assert_eq!(process_name_pattern("codex"), Some("codex".into()));
        assert_eq!(process_name_pattern("a.b-c_d"), Some("a\\.b-c_d".into()));
        assert!(process_name_pattern("123456789012345").is_some());
        for name in [
            "",
            "1234567890123456",
            "-codex",
            "codex|sh",
            "/bin/codex",
            "c odex",
        ] {
            assert!(
                process_name_pattern(name).is_none(),
                "unexpected name: {name}"
            );
        }
    }

    #[test]
    fn named_pid_lists_are_complete_unique_and_bounded() {
        assert_eq!(parse_process_ids(b" 42\n123\n"), Some(vec![42, 123]));
        assert_eq!(parse_process_ids(b""), Some(Vec::new()));
        for output in [
            b"0\n".as_slice(),
            b"4294967295\n",
            b"42\n42\n",
            b"42 123\n",
            b"042\n",
            b"+42\n",
            b"42\n\n123\n",
            b"42\n\xff\n",
        ] {
            assert!(parse_process_ids(output).is_none());
        }
        let full = (1..=MAX_NAMED_PROCESSES)
            .map(|pid| format!("{pid}\n"))
            .collect::<String>();
        assert_eq!(
            parse_process_ids(full.as_bytes()).unwrap().len(),
            MAX_NAMED_PROCESSES
        );
        assert!(parse_process_ids(format!("{full}999999\n").as_bytes()).is_none());
    }

    #[tokio::test]
    async fn named_discovers_a_real_exact_executable_without_listing_unrelated_commands() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let found = named("sleep").await;
        let partial = named("slee").await;
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            found.contains(&pid),
            "the exact live executable must be discovered"
        );
        assert!(
            !partial.contains(&pid),
            "a prefix must never select the executable"
        );
        assert!(
            !named("sleep").await.contains(&pid),
            "a reaped process is absent"
        );
    }

    /// `lsof -F n` names every open descriptor; only absolute paths are files.
    #[test]
    fn lsof_names_keep_only_absolute_paths() {
        let stdout = b"p42\nfcwd\nn/Users/u/project\nf3\nnlocalhost:6768\nf4\nn/Users/u/.codex/sessions/x.jsonl\n";
        assert_eq!(
            parse_lsof_names(stdout),
            vec![
                std::path::PathBuf::from("/Users/u/project"),
                std::path::PathBuf::from("/Users/u/.codex/sessions/x.jsonl"),
            ]
        );
    }

    /// Spawns a real process that outlives the test unless signalled, so the process paths are
    /// exercised against a live pid rather than a mock.
    fn spawn_sleeper() -> std::process::Child {
        Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("test sleeper must spawn")
    }

    /// Spawns a terminal owner that installs `trap_action` for SIGTERM, and returns its pid only
    /// once that trap is actually armed.
    ///
    /// Two things here are load-bearing rather than incidental. The owner is deliberately **not**
    /// this test's child: `request_exit`'s real callers ask a user-launched process to exit and it
    /// is reaped by its own parent, whereas a direct child of this test would linger as an
    /// unreaped zombie — which still answers `kill(pid, 0)`, so it would never be observed to exit
    /// and every assertion below would read backwards. And the returned pid is withheld until the
    /// owner writes its ready marker, because a SIGTERM that arrives before the `trap` line runs
    /// is handled by the default action; that race made an owner which ignores SIGTERM look like
    /// one that honours it.
    fn spawn_orphan(directory: &Path, trap_action: &str) -> u32 {
        let script = directory.join("owner.sh");
        let ready = directory.join("ready");
        fs::write(
            &script,
            format!(
                "trap '{trap_action}' TERM\nprintf armed > \"{}\"\nsleep 30 &\nwait\n",
                ready.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let output = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("'{}' >/dev/null 2>&1 & printf %s \"$!\"", script.display()),
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .expect("test orphan must spawn");
        let pid: u32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .expect("the shell must report the background pid");
        for _ in 0..500 {
            if ready.exists() {
                return pid;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("test orphan {pid} never armed its SIGTERM trap");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_executable_refers_to_the_running_inode_not_relative_argv_or_replaced_install() {
        use std::os::unix::fs::MetadataExt;
        let home = tempdir().unwrap();
        let binary = home.path().join("codex");
        let mut fixture = spawn_executable_fixture(&binary);
        let child = &mut fixture.0;
        let reference = settled_executable(child.id());
        assert!(
            child.try_wait().unwrap().is_none(),
            "fixture must stay alive"
        );
        let original = fs::metadata(&reference).unwrap();
        assert_eq!(original.ino(), fs::metadata(&binary).unwrap().ino());
        let replacement = home.path().join("replacement");
        fs::copy("/bin/true", &replacement).unwrap();
        fs::rename(&replacement, &binary).unwrap();
        assert_ne!(fs::metadata(&binary).unwrap().ino(), original.ino());
        assert_eq!(fs::metadata(&reference).unwrap().ino(), original.ino());
        assert_eq!(
            fs::read(&reference).unwrap(),
            fs::read(std::env::current_exe().unwrap()).unwrap()
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(fs::metadata(&reference).is_err());
        assert!(kernel_executable(0).is_none());
        assert!(kernel_executable(u32::MAX).is_none());
    }

    #[test]
    fn existence_tracks_a_real_process_and_refuses_an_impossible_pid() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        assert!(exists(pid), "a just-spawned child must be visible");

        // A pid past i32 cannot name a process at all, and must read as absent rather than as a
        // signal aimed somewhere unintended.
        assert!(!exists(u32::MAX));

        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn request_exit_asks_with_sigterm_so_the_owner_can_flush_its_transcript() {
        let temp = tempdir().unwrap();
        let flushed = temp.path().join("flushed");
        // A SIGKILLed process cannot run a trap, so this marker existing is the proof that the
        // owner was *asked*: that is what lets the agent fire its end-of-session hook and finish
        // writing the transcript a managed worker is about to resume.
        let pid = spawn_orphan(
            temp.path(),
            &format!("printf gone > \"{}\"; exit 0", flushed.display()),
        );
        assert!(exists(pid), "precondition: the terminal owner is live");
        assert!(!flushed.exists(), "precondition: nothing has signalled yet");

        assert!(request_exit(pid).await, "a SIGTERM-able owner must exit");
        assert!(!exists(pid), "the owner must actually be gone");
        assert!(
            flushed.exists(),
            "the owner must have been SIGTERMed, not SIGKILLed"
        );
    }

    #[tokio::test]
    async fn an_owner_that_ignores_the_request_refuses_the_takeover() {
        let temp = tempdir().unwrap();
        // Refusal is the safety property: the alternative to giving up here is two processes
        // appending to one conversation.
        let pid = spawn_orphan(temp.path(), "");
        assert!(exists(pid), "precondition: the terminal owner is live");

        assert!(
            !request_exit(pid).await,
            "an owner still alive after the bounded wait must refuse the takeover"
        );
        assert!(exists(pid), "precondition: it refused by surviving");
        kill(Pid::from_raw(i32::try_from(pid).unwrap()), Signal::SIGKILL).unwrap();
    }

    #[tokio::test]
    async fn an_already_dead_owner_is_success_not_refusal() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        child.kill().unwrap();
        child.wait().unwrap();

        // Racing the owner to its own exit is the common case on a busy host: the takeover asked
        // for something that has already happened, which must not read as "the terminal refused".
        assert!(request_exit(pid).await);
    }

    #[tokio::test]
    async fn ancestry_walks_real_processes_and_stops_at_an_unrelated_one() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        let own = std::process::id();

        assert_eq!(parent(pid).await, Some(own), "the sleeper is our own child");
        assert!(descends_from(pid, own).await);
        assert!(descends_from(own, own).await, "a pid descends from itself");
        // pid 1 descends from nothing this test could have spawned, so it is the one ancestry
        // claim that must come back false however far the walk gets.
        assert!(!descends_from(own, pid).await);

        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn command_reads_the_argv_of_a_live_process_only() {
        let mut child = spawn_sleeper();
        let pid = child.id();

        let line = command(pid).await.expect("a live child has a command line");
        assert!(line.contains("sleep 30"), "unexpected command line: {line}");

        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            command(u32::MAX).await.is_none(),
            "an impossible pid must not yield a command line"
        );
    }

    #[test]
    fn process_arguments_preserve_exact_tokens_and_refuse_partial_or_oversized_records() {
        assert_eq!(
            parse_process_arguments(b"codex\0-c\0notify=[\"a b\"]\0app-server\0\0"),
            Some(vec![
                "codex".into(),
                "-c".into(),
                "notify=[\"a b\"]".into(),
                "app-server".into(),
                "".into()
            ])
        );
        assert_eq!(
            parse_process_arguments(b"\0\0"),
            Some(vec!["".into(), "".into()])
        );
        for malformed in [b"".as_slice(), b"codex", b"codex\0\xff\0"] {
            assert!(parse_process_arguments(malformed).is_none());
        }
        let mut maximum = vec![b'x'; MAX_PROCESS_ARGUMENT_BYTES - 1];
        maximum.push(0);
        assert!(parse_process_arguments(&maximum).is_some());
        maximum.push(0);
        assert!(parse_process_arguments(&maximum).is_none());
        assert_eq!(
            parse_process_arguments(&vec![0; MAX_PROCESS_ARGUMENTS])
                .unwrap()
                .len(),
            MAX_PROCESS_ARGUMENTS
        );
        assert!(parse_process_arguments(&vec![0; MAX_PROCESS_ARGUMENTS + 1]).is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn arguments_read_native_boundaries_without_environment_values() {
        use std::os::unix::process::CommandExt;

        let mut child = Command::new("/bin/sleep")
            .arg0("a sleep alias with spaces")
            .arg("30")
            .env_clear()
            .env("CIAO_TEST_SECRET", "must_not_be_an_argument")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let actual = arguments(pid).await;
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            actual,
            Some(vec!["a sleep alias with spaces".into(), "30".into()])
        );
        assert!(arguments(pid).await.is_none());
        assert!(arguments(0).await.is_none());
        assert!(arguments(u32::MAX).await.is_none());
    }

    const BOOT_A: &[u8] = b"12345678-1234-1234-1234-123456789abc\n";
    const BOOT_B: &[u8] = b"12345678-1234-1234-1234-123456789abd\n";

    fn stat_record(pid: u32, comm: &[u8], ticks: &str) -> Vec<u8> {
        let mut record = format!("{pid} (").into_bytes();
        record.extend_from_slice(comm);
        // state (3), eighteen fields (4..21), starttime (22), then unrelated fields.
        record.extend_from_slice(format!(") S {}{ticks} 999 888\n", "0 ".repeat(18)).as_bytes());
        record
    }

    #[test]
    fn linux_identity_parses_comm_and_fences_pid_reuse_and_reboot() {
        let first = stat_record(42, b"name with ) ( spaces\n\xff)", "12345");
        let same = stat_record(42, b"renamed", "12345");
        let reused = stat_record(42, b"renamed", "12346");
        let identity = linux_identity_from_records(42, BOOT_A, &first).unwrap();
        assert_eq!(identity, "linux:12345678-1234-1234-1234-123456789abc:12345");
        assert_eq!(
            Some(identity.clone()),
            linux_identity_from_records(42, BOOT_A, &same)
        );
        assert_ne!(
            Some(identity.clone()),
            linux_identity_from_records(42, BOOT_A, &reused)
        );
        assert_ne!(
            Some(identity),
            linux_identity_from_records(42, BOOT_B, &first)
        );
        assert!(linux_identity_from_records(43, BOOT_A, &first).is_none());
        for ticks in ["-1", "+1", "1x", "18446744073709551616"] {
            assert!(
                linux_identity_from_records(42, BOOT_A, &stat_record(42, b"x", ticks)).is_none()
            );
        }
        for boot in [
            b"".as_slice(),
            b"not-a-boot-id",
            b"12345678-1234-1234-1234-123456789abg",
        ] {
            assert!(linux_identity_from_records(42, boot, &first).is_none());
        }
        for stat in [b"".as_slice(), b"42 (broken", b"42 (x) S 0", b"42 (x)S 0"] {
            assert!(linux_identity_from_records(42, BOOT_A, stat).is_none());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn terminal_identity_tracks_a_real_incarnation_and_refuses_invalid_or_exited_pids() {
        assert!(terminal_identity(0).await.is_none());
        assert!(terminal_identity(u32::MAX).await.is_none());
        let mut child = spawn_sleeper();
        let pid = child.id();
        let first = terminal_identity(pid).await;
        let second = terminal_identity(pid).await;
        child.kill().unwrap();
        child.wait().unwrap();
        let first = first.expect("the native kernel must identify a live child");
        assert_eq!(second, Some(first.clone()), "a live incarnation is stable");
        #[cfg(target_os = "macos")]
        assert!(first.starts_with("macos:"));
        #[cfg(target_os = "linux")]
        assert!(first.starts_with("linux:"));
        assert!(first.len() <= 63);
        let mut fields = first.split(':');
        assert!(fields.next().is_some());
        let boot = fields.next().unwrap();
        assert_eq!(canonical_boot_uuid(boot).as_deref(), Some(boot));
        let number = fields.next().unwrap();
        assert_eq!(number.parse::<u64>().unwrap().to_string(), number);
        assert!(fields.next().is_none());
        assert!(
            terminal_identity(pid).await.is_none(),
            "a reaped process has no identity"
        );
    }

    #[tokio::test]
    async fn linux_identity_reads_are_bounded_and_fail_closed() {
        let temp = tempdir().unwrap();
        let boot = temp.path().join("sys/kernel/random/boot_id");
        let stat = temp.path().join("42/stat");
        fs::create_dir_all(boot.parent().unwrap()).unwrap();
        fs::create_dir_all(stat.parent().unwrap()).unwrap();
        assert!(linux_start_fingerprint(temp.path(), 42).await.is_none());
        fs::write(&boot, BOOT_A).unwrap();
        assert!(linux_start_fingerprint(temp.path(), 42).await.is_none());
        fs::write(&stat, stat_record(42, b"x", "18446744073709551615")).unwrap();
        assert_eq!(
            linux_start_fingerprint(temp.path(), 42)
                .await
                .unwrap()
                .len(),
            63
        );
        fs::write(&stat, vec![b'x'; MAX_PROC_STAT_BYTES + 1]).unwrap();
        assert!(linux_start_fingerprint(temp.path(), 42).await.is_none());
        fs::write(&stat, stat_record(42, b"x", "1")).unwrap();
        fs::write(&boot, [BOOT_A, b"\n"].concat()).unwrap();
        assert!(linux_start_fingerprint(temp.path(), 42).await.is_none());
        fs::remove_file(&boot).unwrap();
        assert!(linux_start_fingerprint(temp.path(), 42).await.is_none());
        assert!(linux_start_fingerprint(temp.path(), 0).await.is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_start_fingerprint_uses_boot_identity_and_kernel_ticks() {
        let pid = std::process::id();
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        // comm can itself contain spaces and ')'; fields after its final ')' start at 3.
        let ticks: u64 = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_ascii_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap();
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let expected = format!("linux:{}:{ticks}", boot.trim());
        let actual = start_fingerprint(pid, 64).await.unwrap();
        assert!(
            actual == expected,
            "identity must use boot ID and kernel ticks, not wall time"
        );
        assert!(start_fingerprint(u32::MAX, 64).await.is_none());
        assert!(start_fingerprint(0, 64).await.is_none());
    }

    #[tokio::test]
    async fn start_fingerprint_is_bounded_and_printable() {
        let own = std::process::id();
        let fingerprint = start_fingerprint(own, 64)
            .await
            .expect("this process has a start time");
        assert!(fingerprint.len() <= 64);
        assert!(
            fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        );
        // The bound is the caller's, and a fingerprint that does not fit is refused rather than
        // truncated into something two processes could share.
        assert!(start_fingerprint(own, 1).await.is_none());
    }

    #[tokio::test]
    async fn zero_and_init_pids_are_never_treated_as_live_or_signalled() {
        assert!(!exists(0));
        assert!(!request_exit(0).await);
        assert!(!request_exit(1).await);
    }

    #[test]
    fn version_probe_kills_hung_binaries_and_caps_stdout() {
        let dir = tempdir().unwrap();

        let hung = dir.path().join("hung-cli");
        fs::write(&hung, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&hung, fs::Permissions::from_mode(0o700)).unwrap();
        let started = Instant::now();
        let error = run_version_probe_within(&hung, Duration::from_millis(150), 4096).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));

        let chatty = dir.path().join("chatty-cli");
        fs::write(&chatty, "#!/bin/sh\nhead -c 65536 /dev/zero | tr '\\0' x\n").unwrap();
        fs::set_permissions(&chatty, fs::Permissions::from_mode(0o700)).unwrap();
        let output = run_version_probe_within(&chatty, Duration::from_secs(2), 512).unwrap();
        assert!(
            output.stdout.len() <= 513,
            "stdout capture must stay bounded (got {})",
            output.stdout.len()
        );
    }
}
