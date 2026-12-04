//! `ciao peers exec` and `ciao peers shell` (Spec 035 §6): one program on a linked computer,
//! through this host's daemon. They print what the program prints, not JSON, and exit with its
//! status, or 255 and one JSON line on stderr when Ciao itself could not run it, as SSH does.

use std::{collections::VecDeque, io::IsTerminal as _, path::Path};

use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::unix::OwnedWriteHalf,
    sync::mpsc,
    task::JoinHandle,
};

use crate::{
    host_protocol::{Dimensions, MAX_DATA_PAYLOAD},
    ipc,
    peer_shell_protocol::{self as wire, Frame, FrameReader, PtySize},
};

/// Ciao's own failure, as distinct from the program's.
pub(crate) const FAILURE_STATUS: i32 = 255;
/// What a shell reports for a program killed by `SIGPIPE`: here, the reader of our output left.
const BROKEN_PIPE_STATUS: i32 = 128 + 13;

/// What the person, or their terminal, asks for while the program runs.
#[derive(Debug)]
pub(crate) enum Control {
    Signal(wire::Signal),
    Resize(Dimensions),
    /// Hang up, and exit with this status.
    HangUp(i32),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The program's status as a shell reports it, or the one a hangup chose.
    Status(i32),
    /// Ciao could not run the program, or lost it. The code says why.
    Failed(String),
}

/// Background tasks of one run, stopped when it returns so the socket closes with it.
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Run `request` on `host` through the daemon at `socket`. `input` is `None` for `-n`.
pub(crate) async fn run<I, O, E>(
    socket: &Path,
    host: &str,
    request: wire::Request,
    input: Option<I>,
    mut stdout: O,
    mut stderr: E,
    mut controls: mpsc::Receiver<Control>,
) -> Outcome
where
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    if request.validate().is_err() {
        return Outcome::Failed("invalid_arguments".into());
    }
    let opened =
        ipc::open_peer_shell(socket, json!({"op":"shell", "host":host, "open":request})).await;
    let ipc::PeerShellSocket { mut reader, writer } = match opened {
        Ok(socket) => socket,
        // A daemon older than this CLI does not know the request.
        Err(ipc::IpcError::Daemon { code, .. }) if code == "invalid_request" => {
            return Outcome::Failed("update_daemon".into());
        }
        Err(ipc::IpcError::Daemon { code, .. }) => return Outcome::Failed(code),
        Err(ipc::IpcError::Io(_)) => return Outcome::Failed("daemon_unavailable".into()),
        Err(error) => return Outcome::Failed(error.code().into()),
    };
    let (frames_out, outgoing) = mpsc::channel::<Frame>(8);
    let mut tasks = Tasks(vec![tokio::spawn(write_frames(writer, outgoing))]);
    match input {
        Some(input) => tasks
            .0
            .push(tokio::spawn(pump_input(input, frames_out.clone()))),
        None => {
            let _ = frames_out.send(Frame::InputEnd).await;
        }
    }
    let mut frames = FrameReader::default();
    let mut controls_open = true;
    // Signals and resizes go in order behind input already sent. Waiting for room must not hold
    // up output, or a hangup, while a program leaves its input unread.
    let mut queued: VecDeque<Frame> = VecDeque::new();
    loop {
        tokio::select! {
            frame = frames.next(&mut reader) => match frame {
                Ok(Some(Frame::Output(bytes))) => {
                    if stdout.write_all(&bytes).await.is_err() || stdout.flush().await.is_err() {
                        return Outcome::Status(BROKEN_PIPE_STATUS);
                    }
                }
                Ok(Some(Frame::Stderr(bytes))) => {
                    let _ = stderr.write_all(&bytes).await;
                    let _ = stderr.flush().await;
                }
                Ok(Some(Frame::Exit(exit))) => return Outcome::Status(exit.status()),
                Ok(Some(Frame::Error(refusal))) => {
                    return Outcome::Failed(refusal.code.as_str().into());
                }
                Ok(None) | Err(_) => return Outcome::Failed("connection_lost".into()),
                Ok(Some(_)) => return Outcome::Failed("protocol_violation".into()),
            },
            control = controls.recv(), if controls_open => match control {
                Some(Control::Signal(signal)) => queued.push_back(Frame::Signal(signal)),
                // Only the latest size matters.
                Some(Control::Resize(dimensions)) => match queued.back_mut() {
                    Some(Frame::Resize(last)) => *last = dimensions,
                    _ => queued.push_back(Frame::Resize(dimensions)),
                },
                Some(Control::HangUp(status)) => return Outcome::Status(status),
                None => controls_open = false,
            },
            room = frames_out.reserve(), if !queued.is_empty() => {
                if let (Ok(room), Some(frame)) = (room, queued.pop_front()) {
                    room.send(frame);
                }
            },
        }
    }
}

async fn write_frames(mut writer: OwnedWriteHalf, mut frames: mpsc::Receiver<Frame>) {
    while let Some(frame) = frames.recv().await {
        if wire::write(&mut writer, &frame).await.is_err() {
            return;
        }
    }
}

/// Stdin to the program, as it comes, then input end.
async fn pump_input<I: AsyncRead + Unpin>(mut input: I, frames: mpsc::Sender<Frame>) {
    let mut buffer = vec![0_u8; MAX_DATA_PAYLOAD];
    loop {
        let frame = match input.read(&mut buffer).await {
            Ok(0) | Err(_) => Frame::InputEnd,
            Ok(count) => Frame::Input(buffer[..count].to_vec()),
        };
        let ended = frame == Frame::InputEnd;
        if frames.send(frame).await.is_err() || ended {
            return;
        }
    }
}

fn report(outcome: Outcome) -> i32 {
    match outcome {
        Outcome::Status(status) => status,
        Outcome::Failed(code) => {
            eprintln!("{}", json!({ "error": code }));
            FAILURE_STATUS
        }
    }
}

/// `ciao peers exec`. Ctrl-C sends `INT` to the program; a second one hangs up.
pub(crate) async fn exec(
    socket: &Path,
    host: String,
    cwd: Option<String>,
    no_input: bool,
    argv: Vec<String>,
) -> i32 {
    let request = wire::Request {
        kind: wire::Kind::Exec,
        argv: Some(argv),
        cwd,
        pty: None,
    };
    let (controls, receiver) = mpsc::channel(4);
    let _interrupts = Tasks(vec![
        tokio::spawn(interrupts(controls.clone())),
        tokio::spawn(terminations(controls)),
    ]);
    let input = (!no_input).then(tokio::io::stdin);
    report(
        run(
            socket,
            &host,
            request,
            input,
            tokio::io::stdout(),
            tokio::io::stderr(),
            receiver,
        )
        .await,
    )
}

/// `ciao peers shell`: this terminal, in raw mode, becomes the remote one.
pub(crate) async fn shell(
    socket: &Path,
    host: String,
    cwd: Option<String>,
    argv: Vec<String>,
) -> i32 {
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "{}",
            json!({"error":"not_a_terminal", "hint":"ciao peers exec runs a program without a terminal"})
        );
        return FAILURE_STATUS;
    }
    let size = window_size().unwrap_or(PtySize { cols: 80, rows: 24 });
    let Ok(raw) = RawMode::enter() else {
        return report(Outcome::Failed("terminal_unavailable".into()));
    };
    let request = wire::Request {
        kind: wire::Kind::Shell,
        argv: (!argv.is_empty()).then_some(argv),
        cwd,
        pty: Some(size),
    };
    let (controls, receiver) = mpsc::channel(4);
    let _signals = Tasks(vec![
        tokio::spawn(resizes(controls.clone())),
        tokio::spawn(terminations(controls)),
    ]);
    let outcome = run(
        socket,
        &host,
        request,
        Some(tokio::io::stdin()),
        tokio::io::stdout(),
        tokio::io::stderr(),
        receiver,
    )
    .await;
    // Restored before anything is printed, and before the caller exits without unwinding.
    drop(raw);
    report(outcome)
}

async fn interrupts(controls: mpsc::Sender<Control>) {
    if tokio::signal::ctrl_c().await.is_err() {
        return;
    }
    let _ = controls.send(Control::Signal(wire::Signal::Int)).await;
    if tokio::signal::ctrl_c().await.is_ok() {
        let _ = controls.send(Control::HangUp(128 + 2)).await;
    }
}

/// `SIGTERM` or `SIGHUP` to this CLI hangs up the program, as closing an SSH client does.
async fn terminations(controls: mpsc::Sender<Control>) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut terminate), Ok(mut hangup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        return;
    };
    let status = tokio::select! {
        _ = terminate.recv() => 128 + 15,
        _ = hangup.recv() => 128 + 1,
    };
    let _ = controls.send(Control::HangUp(status)).await;
}

async fn resizes(controls: mpsc::Sender<Control>) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut changes) = signal(SignalKind::window_change()) else {
        return;
    };
    while changes.recv().await.is_some() {
        if let Some(size) = window_size()
            && controls
                .send(Control::Resize(size.dimensions()))
                .await
                .is_err()
        {
            return;
        }
    }
}

/// This terminal's size, within what the remote one accepts.
fn window_size() -> Option<PtySize> {
    let size = rustix::termios::tcgetwinsize(std::io::stdin()).ok()?;
    Some(PtySize {
        cols: size
            .ws_col
            .clamp(Dimensions::MIN_COLS, Dimensions::MAX_COLS),
        rows: size
            .ws_row
            .clamp(Dimensions::MIN_ROWS, Dimensions::MAX_ROWS),
    })
}

/// This terminal in raw mode until dropped, so every key, Ctrl-C included, goes to the remote
/// one.
struct RawMode {
    saved: rustix::termios::Termios,
}

impl RawMode {
    fn enter() -> rustix::io::Result<Self> {
        let saved = rustix::termios::tcgetattr(std::io::stdin())?;
        let mut raw = saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &raw,
        )?;
        Ok(Self { saved })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}
