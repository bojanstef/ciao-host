//! Real CLI cancellation while `ciao agent install claude` waits on a hung vendor version probe.
//! No service, registry or user configuration.
//!
//! These replaced the npm-group tests when the managed runtime and its npm install were retired
//! (Spec 033). The version probe is bounded by its own timeout and was never in a process group
//! of its own, so what is asserted is the CLI's half: it answers the signal at once with the
//! conventional code and installs nothing.
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use nix::{
    sys::signal::{Signal, kill, killpg},
    unistd::Pid,
};

struct OwnedProcesses {
    cli: Child,
}

impl Drop for OwnedProcesses {
    fn drop(&mut self) {
        // The synthetic version probe and its sleeper inherit the fixture CLI's group.
        let _ = killpg(Pid::from_raw(self.cli.id() as i32), Signal::SIGKILL);
        let _ = self.cli.kill();
        let _ = self.cli.wait();
    }
}

fn script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn exercise(inherited_ignore: bool, interruption: Signal, expected_code: i32) {
    let root = tempfile::Builder::new()
        .prefix("ciao-setup-signal-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = fs::canonicalize(root.path()).unwrap();
    let bin = home.join("bin");
    fs::create_dir(&bin).unwrap();
    let ready = home.join("probe-pids");
    let later = home.join("second-version-probe");
    script(
        &bin.join("claude"),
        r#"#!/bin/sh
[ "$1" = "--version" ] || exit 1
if [ -f "$TEST_READY" ]; then
    touch "$TEST_SECOND_PROBE"
    exit 1
fi
trap '' INT TERM
sleep 60 &
echo "$$ $!" > "$TEST_READY"
wait
"#,
    );
    // A shell trap gives exec an ignored SIGINT without unsafe pre-exec hooks in the test.
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        if inherited_ignore {
            "trap '' INT; exec \"$@\""
        } else {
            "exec \"$@\""
        },
        "fixture",
        env!("CARGO_BIN_EXE_ciao"),
    ]);
    command
        .args(["agent", "install", "claude"])
        .env_clear()
        .env("HOME", &home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("TEST_READY", &ready)
        .env("TEST_SECOND_PROBE", &later)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    let mut processes = OwnedProcesses {
        cli: command.spawn().unwrap(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(&ready) {
            let pids: Vec<i32> = text
                .split_whitespace()
                .filter_map(|p| p.parse().ok())
                .collect();
            if pids.len() == 2 {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "fixture version probe did not start"
        );
        assert!(
            processes.cli.try_wait().unwrap().is_none(),
            "CLI exited before the fixture version probe"
        );
        thread::sleep(Duration::from_millis(5));
    }
    // Signal the CLI alone, not the terminal's whole foreground group: the probe ignores both
    // signals, so only the CLI's own handling can end the command before the probe's timeout.
    kill(Pid::from_raw(processes.cli.id() as i32), interruption).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = processes.cli.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "CLI ignored interruption");
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(expected_code));
    assert!(
        !later.exists(),
        "cancellation must not continue to a second version probe"
    );
    assert!(
        !home.join(".claude/skills").exists(),
        "cancellation must not install hooks"
    );
}

#[test]
fn ctrl_c_at_the_initial_prompt_works_with_one_runtime_worker() {
    use portable_pty::{CommandBuilder, PtySize, native_pty_system};
    let home = tempfile::tempdir().unwrap();
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_ciao"));
    command.env_clear();
    command.env("HOME", home.path());
    command.env("PATH", "/usr/bin:/bin");
    command.env("TOKIO_WORKER_THREADS", "1");
    let mut child = pair.slave.spawn_command(command).unwrap();
    struct Cleanup(Box<dyn portable_pty::ChildKiller + Send + Sync>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
        }
    }
    let _cleanup = Cleanup(child.clone_killer());
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::new();
        let mut byte = [0];
        while reader.read_exact(&mut byte).is_ok() {
            output.push(byte[0]);
            if output.ends_with(b"[Y/n] ") {
                let _ = send.send(());
                break;
            }
        }
    });
    receive
        .recv_timeout(Duration::from_secs(5))
        .expect("setup prompt");
    writer.write_all(b"\x03").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "prompt swallowed Ctrl-C on a one-worker host"
        );
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.exit_code(), 130);
}

#[test]
fn ctrl_c_cancels_install_and_its_descendants() {
    exercise(false, Signal::SIGINT, 130);
}

#[test]
fn inherited_ignored_ctrl_c_does_not_make_setup_uncancellable() {
    exercise(true, Signal::SIGINT, 130);
}

#[test]
fn termination_also_cancels_install_and_its_descendants() {
    exercise(false, Signal::SIGTERM, 143);
}
