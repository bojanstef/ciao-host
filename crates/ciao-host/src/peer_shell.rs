//! Spec 035: `ciao peers exec` and `ciao peers shell`, both ends. As a destination this host
//! runs a full-access peer's programs over `ciao/peer-shell/1`. As a source it carries its own
//! CLI's program to a destination, through the local socket (§6).

use std::{
    fmt,
    os::unix::process::ExitStatusExt as _,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Connection, RecvStream, SendStream, VarInt},
};
use nix::{
    sys::signal::{Signal as Sig, killpg},
    unistd::{AccessFlags, Pid, access},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{UnixStream, unix::OwnedReadHalf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

use super::{IPC_IO_TIMEOUT, RuntimeState, WaitingInput};
use crate::{
    host_protocol::{
        CONNECTION_AUTHORIZATION_DENIED, CONNECTION_BUSY, CONNECTION_SERVER_SHUTDOWN,
        HostProtocolError, MAX_DATA_PAYLOAD,
    },
    ipc::{error_response, success_response},
    peer_shell_protocol::{self as wire, ErrorCode, Frame, FrameReader, Kind},
    peers::{self, KeptUse, Outgoing},
    pty::{PtyError, PtyExit, PtySession},
};

/// How long a new stream may take to send its open frame.
const OPEN_WAIT: Duration = Duration::from_secs(10);
/// How long a source may take to reach its destination.
const DIAL_WAIT: Duration = Duration::from_secs(10);
/// How long a destination may take to start the program, once reached.
const OPENED_WAIT: Duration = Duration::from_secs(30);
/// How long a destination whose shell dial went unanswered may take to answer an agent request.
const AGENTS_WAIT: Duration = Duration::from_secs(5);

// ---- Destination ----

pub(super) async fn serve(connection: Connection, state: Arc<RuntimeState>) {
    serve_within(connection, state, peers::INBOUND_IDLE).await;
}

/// Admit a full-access source's connection and run one program per stream until it closes, is
/// revoked, or idles with no program running.
async fn serve_within(connection: Connection, state: Arc<RuntimeState>, idle: Duration) {
    let id = connection.remote_id();
    let key = id.to_string();
    // Under the effects gate, so a revoke cannot fall between the check and the registration it
    // closes.
    let refused = {
        let _effects = state.peers.effects.lock().await;
        if state.peers.full_access(id).is_none() {
            Some(CONNECTION_AUTHORIZATION_DENIED)
        } else if !state.peers.shells.admit(&key, &connection) {
            Some(CONNECTION_BUSY)
        } else {
            None
        }
    };
    if let Some(code) = refused {
        connection.close(VarInt::from_u32(code), b"peer shell refused");
        return;
    }
    tracing::info!(
        category = "peer_shell",
        source = %super::short_endpoint_id(id),
        kex = %crate::key_exchange::log_field(&connection),
        "peer shell connection opened"
    );
    let mut shutdown = state.shutdown.subscribe();
    let mut streams = JoinSet::new();
    loop {
        if *shutdown.borrow_and_update() {
            connection.close(
                VarInt::from_u32(CONNECTION_SERVER_SHUTDOWN),
                b"daemon shutdown",
            );
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() {
                    connection.close(VarInt::from_u32(CONNECTION_SERVER_SHUTDOWN), b"daemon shutdown");
                    break;
                }
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
            accepted = connection.accept_bi() => match accepted {
                Ok((send, recv)) => {
                    streams.spawn(run_stream(send, recv, connection.clone(), state.clone()));
                }
                Err(_) => break,
            },
            () = tokio::time::sleep(idle), if streams.is_empty() => {
                connection.close(VarInt::from_u32(0), b"peer idle");
                break;
            }
        }
    }
    // Each stream sees its connection close and hangs up its program.
    while streams.join_next().await.is_some() {}
    state.peers.shells.release(&key, &connection);
}

/// How a program's stream ended, for the log line.
enum Ended {
    Exited(wire::Exit),
    HungUp,
    Refused(ErrorCode),
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(wire::Exit::Code(code)) => write!(f, "exit {code}"),
            Self::Exited(wire::Exit::Signal(name)) => write!(f, "signal {name}"),
            Self::HungUp => f.write_str("hangup"),
            Self::Refused(code) => write!(f, "refused {}", code.as_str()),
        }
    }
}

/// One program, start to end. The log says who ran what kind of program, when, for how long and
/// how it ended; never the argv, the directory or a byte of input or output (Spec 035 §4, D3).
async fn run_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    connection: Connection,
    state: Arc<RuntimeState>,
) {
    let id = connection.remote_id();
    let source = super::short_endpoint_id(id);
    let open = match timeout(OPEN_WAIT, wire::read_one(&mut recv)).await {
        Ok(Ok(Frame::Open(open))) => open,
        _ => {
            let ended = refuse(&mut send, ErrorCode::InvalidRequest).await;
            tracing::info!(category = "peer_shell", source = %source, ended = %ended, "peer program refused");
            return;
        }
    };
    // Every open rechecks the grant, under the gate a revoke takes.
    let place = {
        let _effects = state.peers.effects.lock().await;
        match state.peers.full_access(id) {
            Some(grant) if grant.grant_id == open.grant_id => state
                .peers
                .shells
                .open_stream(&id.to_string())
                .ok_or(ErrorCode::StreamLimit),
            _ => Err(ErrorCode::AccessDenied),
        }
    };
    let kind = open.kind;
    let grant = open.grant_id.clone();
    let place = match place {
        Ok(place) => place,
        Err(code) => {
            let ended = refuse(&mut send, code).await;
            tracing::info!(category = "peer_shell", source = %source, grant = %grant, kind = kind.as_str(), ended = %ended, "peer program refused");
            return;
        }
    };
    let began = Instant::now();
    tracing::info!(category = "peer_shell", source = %source, grant = %grant, kind = kind.as_str(), "peer program opened");
    let ended = if *state.shutdown.borrow() {
        refuse(&mut send, ErrorCode::HostShuttingDown).await
    } else {
        match kind {
            Kind::Exec => exec(open, send, recv, &connection).await,
            Kind::Shell => shell(open, send, recv, &connection).await,
        }
    };
    tracing::info!(
        category = "peer_shell",
        source = %source,
        grant = %grant,
        kind = kind.as_str(),
        duration_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
        ended = %ended,
        "peer program ended"
    );
    drop(place);
}

async fn refuse(send: &mut SendStream, code: ErrorCode) -> Ended {
    let _ = wire::write(send, &Frame::Error(wire::Refusal { code })).await;
    let _ = send.finish();
    Ended::Refused(code)
}

/// The directory to start in: the one asked for, or the account's home.
fn working_directory(cwd: Option<&str>) -> Result<PathBuf, ErrorCode> {
    let directory = match cwd {
        Some(cwd) => PathBuf::from(cwd),
        None => {
            crate::pty::resolve_account()
                .map_err(|_| ErrorCode::ShellUnavailable)?
                .home
        }
    };
    if directory.is_dir() && access(&directory, AccessFlags::X_OK).is_ok() {
        Ok(directory)
    } else {
        Err(ErrorCode::CwdUnavailable)
    }
}

/// End both directions of a stream at once: a hangup, not an orderly finish.
fn tear_down(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(VarInt::from_u32(0));
    let _ = recv.stop(VarInt::from_u32(0));
}

fn exit_of(status: std::process::ExitStatus) -> wire::Exit {
    match (status.code(), status.signal()) {
        (Some(code), _) => wire::Exit::Code(code),
        (None, Some(number)) => wire::Exit::Signal(Sig::try_from(number).map_or_else(
            |_| number.to_string(),
            |signal| signal.as_str().trim_start_matches("SIG").to_owned(),
        )),
        (None, None) => wire::Exit::Code(255),
    }
}

/// What woke an `exec` stream up.
enum ExecStep {
    Frame(Result<Option<Frame>, HostProtocolError>),
    Room(Result<OwnedSemaphorePermit, tokio::sync::AcquireError>),
    Stdout(std::io::Result<usize>),
    Stderr(std::io::Result<usize>),
    Exited(wire::Exit),
    Gone,
}

/// `exec`: the program on pipes. Its stdout and stderr go out as they come, as fast as the
/// stream takes them; its input is held up to `MAX_BUFFERED_INPUT` and then the stream waits.
async fn exec(
    open: wire::Open,
    mut send: SendStream,
    mut recv: RecvStream,
    connection: &Connection,
) -> Ended {
    let cwd = match working_directory(open.cwd.as_deref()) {
        Ok(cwd) => cwd,
        Err(code) => return refuse(&mut send, code).await,
    };
    let mut child = match crate::pty::spawn_peer_exec(&open.argv.unwrap_or_default(), &cwd) {
        Ok(child) => child,
        Err(PtyError::ShellUnavailable) => {
            return refuse(&mut send, ErrorCode::ShellUnavailable).await;
        }
        Err(_) => return refuse(&mut send, ErrorCode::SpawnFailed).await,
    };
    // The program leads its own session, so its process ID is its group's.
    let group = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .map(Pid::from_raw);
    let (Some(group), Some(stdin), Some(mut stdout), Some(mut stderr)) = (
        group,
        child.stdin.take(),
        child.stdout.take(),
        child.stderr.take(),
    ) else {
        let _ = child.start_kill();
        return refuse(&mut send, ErrorCode::SpawnFailed).await;
    };
    // Reaped whatever becomes of the stream: a program that outlives a hangup is reaped when it
    // ends.
    let (exited_sender, mut exited) = oneshot::channel();
    tokio::spawn(async move {
        let _ = exited_sender.send(child.wait().await.map_or(wire::Exit::Code(255), exit_of));
    });
    let hang_up = |send: &mut SendStream, recv: &mut RecvStream| {
        let _ = killpg(group, Sig::SIGHUP);
        tear_down(send, recv);
        Ended::HungUp
    };
    if wire::write(&mut send, &Frame::Opened(wire::Opened { v: wire::VERSION }))
        .await
        .is_err()
    {
        return hang_up(&mut send, &mut recv);
    }
    let budget = Arc::new(Semaphore::new(wire::MAX_BUFFERED_INPUT));
    let (input, mut queued) = mpsc::unbounded_channel::<(Vec<u8>, OwnedSemaphorePermit)>();
    // Dropping the sender ends this task once the queue is written, which closes stdin.
    let mut input = Some(input);
    tokio::spawn(async move {
        let mut stdin = stdin;
        while let Some((bytes, _room)) = queued.recv().await {
            if stdin.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });
    let mut frames = FrameReader::default();
    let mut parked: Option<Vec<u8>> = None;
    let (mut stdout_open, mut stderr_open) = (true, true);
    let mut exit: Option<wire::Exit> = None;
    let mut out = vec![0_u8; MAX_DATA_PAYLOAD];
    let mut err = vec![0_u8; MAX_DATA_PAYLOAD];
    loop {
        if !stdout_open
            && !stderr_open
            && let Some(exit) = exit.take()
        {
            let _ = wire::write(&mut send, &Frame::Exit(exit.clone())).await;
            let _ = send.finish();
            return Ended::Exited(exit);
        }
        let waiting = parked
            .as_ref()
            .map_or(1, |bytes| u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        let step = tokio::select! {
            frame = frames.next(&mut recv), if parked.is_none() => ExecStep::Frame(frame),
            room = budget.clone().acquire_many_owned(waiting), if parked.is_some() => ExecStep::Room(room),
            read = stdout.read(&mut out), if stdout_open => ExecStep::Stdout(read),
            read = stderr.read(&mut err), if stderr_open => ExecStep::Stderr(read),
            status = &mut exited, if exit.is_none() => {
                ExecStep::Exited(status.unwrap_or(wire::Exit::Code(255)))
            }
            _ = send.stopped() => ExecStep::Gone,
            _ = connection.closed() => ExecStep::Gone,
        };
        match step {
            ExecStep::Frame(Ok(Some(Frame::Input(bytes)))) => {
                // Input after input end has nowhere to go.
                if let Some(sender) = &input {
                    let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                    match budget.clone().try_acquire_many_owned(size) {
                        Ok(room) => {
                            let _ = sender.send((bytes, room));
                        }
                        Err(_) => parked = Some(bytes),
                    }
                }
            }
            ExecStep::Room(Ok(room)) => {
                if let (Some(sender), Some(bytes)) = (&input, parked.take()) {
                    let _ = sender.send((bytes, room));
                }
            }
            ExecStep::Frame(Ok(Some(Frame::InputEnd))) => input = None,
            ExecStep::Frame(Ok(Some(Frame::Signal(signal)))) => {
                let _ = killpg(group, signal.to_nix());
            }
            // A pipe has no size.
            ExecStep::Frame(Ok(Some(Frame::Resize(_)))) => {}
            ExecStep::Stdout(Ok(count)) if count > 0 => {
                let frame = Frame::Output(out[..count].to_vec());
                if wire::write(&mut send, &frame).await.is_err() {
                    return hang_up(&mut send, &mut recv);
                }
            }
            ExecStep::Stdout(_) => stdout_open = false,
            ExecStep::Stderr(Ok(count)) if count > 0 => {
                let frame = Frame::Stderr(err[..count].to_vec());
                if wire::write(&mut send, &frame).await.is_err() {
                    return hang_up(&mut send, &mut recv);
                }
            }
            ExecStep::Stderr(_) => stderr_open = false,
            ExecStep::Exited(status) => exit = Some(status),
            // The source closed the stream, asked to hang up, broke the protocol or stopped
            // reading, or the connection went (revoked, idle, or the daemon stopping).
            ExecStep::Frame(_) | ExecStep::Room(Err(_)) | ExecStep::Gone => {
                return hang_up(&mut send, &mut recv);
            }
        }
    }
}

/// What woke a `shell` stream up.
enum ShellStep {
    Frame(Result<Option<Frame>, HostProtocolError>),
    Room(Result<crate::terminal_input::InputPermit, PtyError>),
    Output(Option<crate::pty::PtyOutput>),
    Exited(wire::Exit),
    Gone,
}

fn pty_exit(exit: Result<PtyExit, PtyError>) -> wire::Exit {
    let exit = match exit {
        Ok(PtyExit::Exited(code)) => {
            i32::try_from(code).map_or(wire::Exit::Code(255), wire::Exit::Code)
        }
        Ok(PtyExit::Signaled(name)) => {
            wire::Exit::Signal(name.trim_start_matches("SIG").to_owned())
        }
        Ok(PtyExit::Closed) | Err(_) => wire::Exit::Code(255),
    };
    // A name the wire cannot carry is reported as a failure rather than dropped.
    if wire::encode(&Frame::Exit(exit.clone())).is_ok() {
        exit
    } else {
        wire::Exit::Code(255)
    }
}

/// `shell`: a terminal, as `ssh -t` gives one.
async fn shell(
    open: wire::Open,
    mut send: SendStream,
    mut recv: RecvStream,
    connection: &Connection,
) -> Ended {
    let cwd = match working_directory(open.cwd.as_deref()) {
        Ok(cwd) => cwd,
        Err(code) => return refuse(&mut send, code).await,
    };
    let Some(size) = open.pty else {
        return refuse(&mut send, ErrorCode::InvalidRequest).await;
    };
    let mut session = match PtySession::spawn_peer(size.dimensions(), cwd, open.argv).await {
        Ok(session) => session,
        Err(PtyError::ShellUnavailable) => {
            return refuse(&mut send, ErrorCode::ShellUnavailable).await;
        }
        Err(_) => return refuse(&mut send, ErrorCode::SpawnFailed).await,
    };
    let hang_up = |session: PtySession, send: &mut SendStream, recv: &mut RecvStream| {
        session.hang_up();
        tear_down(send, recv);
        Ended::HungUp
    };
    if wire::write(&mut send, &Frame::Opened(wire::Opened { v: wire::VERSION }))
        .await
        .is_err()
    {
        return hang_up(session, &mut send, &mut recv);
    }
    let mut frames = FrameReader::default();
    let mut watcher = session.exit_watcher();
    let mut exit: Option<wire::Exit> = None;
    let mut output_finished = false;
    // A full input queue stops reading the stream, but output and exit are watched throughout,
    // so a program blocked on output can never wait on its own input.
    let mut waiting: Option<WaitingInput> = None;
    loop {
        if output_finished && let Some(exit) = exit.take() {
            let _ = session.finish_normal().await;
            let _ = wire::write(&mut send, &Frame::Exit(exit.clone())).await;
            let _ = send.finish();
            return Ended::Exited(exit);
        }
        let step = tokio::select! {
            frame = frames.next(&mut recv), if waiting.is_none() => ShellStep::Frame(frame),
            room = async {
                match waiting.as_mut() {
                    Some(waiting) => waiting.room.as_mut().await,
                    None => std::future::pending().await,
                }
            }, if waiting.is_some() => ShellStep::Room(room),
            output = session.next_output(), if !output_finished => ShellStep::Output(output),
            status = watcher.wait(), if exit.is_none() => ShellStep::Exited(pty_exit(status)),
            _ = send.stopped() => ShellStep::Gone,
            _ = connection.closed() => ShellStep::Gone,
        };
        match step {
            ShellStep::Frame(Ok(Some(Frame::Input(bytes)))) => {
                let input = session.input();
                let offered = match input.try_reserve(bytes.len()) {
                    Ok(Some(room)) => input.push(bytes, room),
                    Ok(None) => {
                        let room = Box::pin(input.reserve(bytes.len()));
                        waiting = Some(WaitingInput { bytes, room });
                        Ok(())
                    }
                    Err(error) => Err(error),
                };
                if offered.is_err() {
                    return hang_up(session, &mut send, &mut recv);
                }
            }
            ShellStep::Room(Ok(room)) => {
                if let Some(waiting) = waiting.take()
                    && session.input().push(waiting.bytes, room).is_err()
                {
                    return hang_up(session, &mut send, &mut recv);
                }
            }
            ShellStep::Frame(Ok(Some(Frame::Resize(dimensions)))) => {
                let _ = session.request_resize(dimensions);
            }
            ShellStep::Frame(Ok(Some(Frame::Signal(signal)))) => session.signal(signal.to_nix()),
            // A terminal has no end of input; Ctrl-D is a byte.
            ShellStep::Frame(Ok(Some(Frame::InputEnd))) => {}
            ShellStep::Output(Some(output)) => {
                let frame = Frame::Output(output.bytes().to_vec());
                if wire::write(&mut send, &frame).await.is_err() {
                    return hang_up(session, &mut send, &mut recv);
                }
            }
            ShellStep::Output(None) => output_finished = true,
            ShellStep::Exited(status) => exit = Some(status),
            ShellStep::Frame(_) | ShellStep::Room(Err(_)) | ShellStep::Gone => {
                return hang_up(session, &mut send, &mut recv);
            }
        }
    }
}

// ---- Source ----

/// What `ciao peers exec|shell` asks its own daemon for. A daemon older than this refuses it as
/// `invalid_request`, which the CLI reports as `update_daemon`.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum LocalShell {
    Shell { host: String, open: wire::Request },
}

/// Whether a local `peers` request is the upgrade, which keeps its socket afterwards.
pub(super) fn is_local_shell(body: &Value) -> bool {
    body.get("op").and_then(Value::as_str) == Some("shell")
}

/// Start the CLI's program on its destination, answer the CLI, then carry the program's frames
/// between the socket and the stream until either side ends, which hangs up the other.
pub(super) async fn local(
    mut stream: UnixStream,
    request_id: &str,
    body: Value,
    endpoint: &Endpoint,
    state: &Arc<RuntimeState>,
    request_slot: OwnedSemaphorePermit,
) -> Result<()> {
    let Ok(slot) = state.peers.outbound_shells.clone().try_acquire_owned() else {
        return reply(
            &mut stream,
            &error_response(
                request_id,
                "stream_limit",
                "Too many peer programs are running from this host.",
            ),
        )
        .await;
    };
    // The program may run for hours. Its socket must not hold a place every `ciao status` and
    // `ciao peers revoke` needs.
    drop(request_slot);
    let (mut send, mut recv, kept) = match open_remote(body, endpoint, state).await {
        Ok(opened) => opened,
        Err(code) => {
            return reply(
                &mut stream,
                &error_response(request_id, code, "The peer program could not be started."),
            )
            .await;
        }
    };
    if let Err(error) = reply(
        &mut stream,
        &success_response(request_id, json!({"state":"opened"})),
    )
    .await
    {
        tear_down(&mut send, &mut recv);
        return Err(error);
    }
    splice(stream, send, recv).await;
    drop(kept);
    drop(slot);
    Ok(())
}

/// One reply line, and the socket stays open: frames follow it.
async fn reply(stream: &mut UnixStream, response: &Value) -> Result<()> {
    let mut line = serde_json::to_vec(response)?;
    line.push(b'\n');
    timeout(IPC_IO_TIMEOUT, stream.write_all(&line))
        .await
        .map_err(|_| anyhow::anyhow!("local IPC response write timed out"))??;
    Ok(())
}

async fn open_remote(
    body: Value,
    endpoint: &Endpoint,
    state: &Arc<RuntimeState>,
) -> Result<(SendStream, RecvStream, KeptUse), &'static str> {
    let LocalShell::Shell { host, open } =
        serde_json::from_value(body).map_err(|_| "invalid_request")?;
    open.validate().map_err(|_| "invalid_request")?;
    let link = super::peer::link(&host, state)?;
    let id: EndpointId = link.peer.endpoint_id.parse().map_err(|_| "invalid_peer")?;
    let open = Frame::Open(open.open(link.grant_id.clone()));
    // A kept connection that has closed under us costs one more dial, never a failure.
    let mut fresh = false;
    loop {
        let (kept, dialed) = connect(endpoint, state, id, &link, fresh).await?;
        let (mut send, mut recv) = match kept.connection.open_bi().await {
            Ok(streams) => streams,
            Err(_) if !dialed => {
                fresh = true;
                continue;
            }
            Err(_) => return Err(lost(&kept.connection)),
        };
        if wire::write(&mut send, &open).await.is_err() {
            return Err(lost(&kept.connection));
        }
        return match timeout(OPENED_WAIT, wire::read_one(&mut recv)).await {
            Ok(Ok(Frame::Opened(_))) => Ok((send, recv, kept)),
            // A destination that cannot read this request is older or newer than this host.
            Ok(Ok(Frame::Error(wire::Refusal {
                code: ErrorCode::InvalidRequest,
            }))) => Err("unsupported_destination"),
            Ok(Ok(Frame::Error(refusal))) => Err(refusal.code.as_str()),
            Ok(_) => Err(lost(&kept.connection)),
            Err(_) => {
                tear_down(&mut send, &mut recv);
                Err("peer_unreachable")
            }
        };
    }
}

/// The kept connection to `id`, or a new one. `true` with it when it was dialed just now.
async fn connect(
    endpoint: &Endpoint,
    state: &Arc<RuntimeState>,
    id: EndpointId,
    link: &Outgoing,
    fresh: bool,
) -> Result<(KeptUse, bool), &'static str> {
    if !fresh && let Some(kept) = state.peers.shell_outbound.reuse(id) {
        return Ok((kept, false));
    }
    let lane = state.peers.shell_lane(id);
    let _turn = lane.lock().await;
    if !fresh && let Some(kept) = state.peers.shell_outbound.reuse(id) {
        return Ok((kept, false));
    }
    let connection = match timeout(DIAL_WAIT, dial(endpoint, id)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) if lacks_protocol(&error) => return Err("unsupported_destination"),
        Ok(Err(error)) => return Err(access_code(super::peer::connect_error(error))),
        Err(_) => return Err(unanswered_dial(endpoint, state, link).await),
    };
    // A link forgotten or replaced while dialing must not be used.
    if !state.peers.snapshot().outgoing.contains(link) {
        connection.close(VarInt::from_u32(0), b"peer forgotten");
        return Err("unknown_or_ambiguous_peer");
    }
    Ok((state.peers.shell_outbound.adopt(id, connection), true))
}

async fn dial(
    endpoint: &Endpoint,
    id: EndpointId,
) -> Result<Connection, iroh::endpoint::ConnectError> {
    let connecting = endpoint
        .connect_with_opts(id, wire::ALPN, iroh::endpoint::ConnectOptions::new())
        .await?;
    Ok(connecting.await?)
}

/// A shell dial that went unanswered: the destination is unreachable, or it predates Spec 035
/// and refused `ciao/peer-shell/1` without saying so. A post-quantum ClientHello (ADR 016) fills
/// two Initial packets, so the destination refuses the ALPN only after it has made the
/// connection, and noq-proto 1.0.1 sends no CONNECTION_CLOSE to a client it has not validated.
/// A destination that still answers a read-only agent request is reachable, so it lacks the
/// protocol.
async fn unanswered_dial(
    endpoint: &Endpoint,
    state: &Arc<RuntimeState>,
    link: &Outgoing,
) -> &'static str {
    let probe = super::peer::call(
        &link.peer.endpoint_id,
        peers::Action::Workspaces {},
        endpoint,
        state,
    );
    match timeout(AGENTS_WAIT, probe).await {
        Ok(Ok(_)) => "unsupported_destination",
        _ => "peer_unreachable",
    }
}

/// A destination that does not offer `ciao/peer-shell/1` fails the TLS handshake with
/// `no_application_protocol` (alert 120): it predates Spec 035. Only a ClientHello that fits in
/// one Initial packet hears it; `unanswered_dial` covers a post-quantum one.
fn lacks_protocol(error: &iroh::endpoint::ConnectError) -> bool {
    use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError, TransportErrorCode};
    const NO_APPLICATION_PROTOCOL: u8 = 120;
    let (ConnectError::Connection { source, .. }
    | ConnectError::Connecting {
        source: ConnectingError::ConnectionError { source, .. },
        ..
    }) = error
    else {
        return false;
    };
    matches!(source, ConnectionError::ConnectionClosed(close)
        if close.error_code == TransportErrorCode::crypto(NO_APPLICATION_PROTOCOL))
}

/// A destination closes a connection without full access as `authorization_denied`; to the
/// person that is `access_denied`.
fn access_code(code: &'static str) -> &'static str {
    match code {
        "authorization_denied" => "access_denied",
        other => other,
    }
}

fn lost(connection: &Connection) -> &'static str {
    access_code(super::peer::close_error(connection.close_reason()).unwrap_or("connection_lost"))
}

/// Copy bytes both ways, unread: the destination checks every frame. The CLI leaving hangs up at
/// once, not finished in order behind unread input. The destination ending its stream does too.
async fn splice(stream: UnixStream, mut send: SendStream, mut recv: RecvStream) {
    let Ok((stream, watch)) = watched(stream) else {
        tear_down(&mut send, &mut recv);
        return;
    };
    let (mut local_read, mut local_write) = stream.into_split();
    tokio::select! {
        () = forward_input(&mut local_read, &mut send, &watch) => {}
        () = async {
            let _ = tokio::io::copy(&mut recv, &mut local_write).await;
            let _ = local_write.shutdown().await;
        } => {}
    }
    tear_down(&mut send, &mut recv);
}

/// The CLI's frames to the destination, until the CLI leaves. A destination whose program has
/// ended stops reading them; that ends only this direction, so the rest of the program's output,
/// and then its exit, still reach the CLI. A program that reads no input holds a write here for
/// as long as it runs, and the CLI leaving still hangs it up.
async fn forward_input(local: &mut OwnedReadHalf, send: &mut SendStream, watch: &UnixStream) {
    let mut buffer = vec![0_u8; MAX_DATA_PAYLOAD];
    loop {
        let count = match local.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(count) => count,
        };
        tokio::select! {
            written = send.write_all(&buffer[..count]) => {
                if written.is_err() {
                    return left(watch).await;
                }
            }
            () = left(watch) => return,
        }
    }
}

/// The socket, and a second registration of it that only watches for the CLI leaving. Waiting
/// there consumes the watch's own readiness, never the reader's, so input left in the socket is
/// still read once the destination takes it again.
fn watched(stream: UnixStream) -> std::io::Result<(UnixStream, UnixStream)> {
    let stream = stream.into_std()?;
    let watch = stream.try_clone()?;
    Ok((UnixStream::from_std(stream)?, UnixStream::from_std(watch)?))
}

/// Resolves once the CLI has closed its end of the socket, even with input of its still queued
/// in front of the close, which nothing reads while the destination is not taking it.
async fn left(watch: &UnixStream) {
    loop {
        match watch.ready(Interest::READABLE).await {
            Ok(ready) if !ready.is_read_closed() => {
                // Input already waiting is no news: wait for the next change. A close is never
                // cleared, so one that lands meanwhile is seen on the next turn.
                let _ = watch.try_io(Interest::READABLE, || {
                    Err::<(), _>(std::io::ErrorKind::WouldBlock.into())
                });
            }
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Cursor,
        path::Path,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};
    use nix::{errno::Errno, sys::signal::kill};
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

    use super::*;
    use crate::{
        peer_shell_cli::{Control, Outcome},
        peers::{Descriptor, GrantScope, Incoming, PeerAccess, PeerProtocol},
    };

    async fn endpoint(alpns: Vec<Vec<u8>>, lookup: &MemoryLookup) -> Endpoint {
        Endpoint::builder(presets::N0DisableRelay)
            .secret_key(iroh::SecretKey::generate())
            .alpns(alpns)
            .address_lookup(lookup.clone())
            .transport_config(super::super::host_transport_config())
            .bind()
            .await
            .unwrap()
    }

    fn daemon_alpns() -> Vec<Vec<u8>> {
        super::super::endpoint_alpns()
    }

    /// A source and a destination on real Iroh over loopback, linked as "Build", and the
    /// source daemon's local socket, which the CLI's own code talks to.
    struct Lab {
        _homes: (TempDir, TempDir, TempDir),
        destination: Arc<RuntimeState>,
        client: Endpoint,
        host: Endpoint,
        /// The source's grant on the destination, as first given.
        grant: Incoming,
        /// The source daemon's socket, where `ciao` run with `HOME` = `cli_home` looks for it.
        socket: PathBuf,
        cli_home: PathBuf,
    }

    /// Where the CLI looks for its daemon under `home`, with no XDG variables set.
    fn cli_paths(home: &Path) -> crate::storage::CiaoPaths {
        #[cfg(target_os = "linux")]
        return crate::storage::CiaoPaths::for_linux_home(home, None, None, None);
        #[cfg(not(target_os = "linux"))]
        crate::storage::CiaoPaths::for_home(home)
    }

    async fn lab(alpns: Vec<Vec<u8>>, access: PeerAccess) -> Lab {
        lab_within(alpns, access, None).await
    }

    /// With `idle`, the destination serves peer-shell connections with that idle limit
    /// instead of [`peers::INBOUND_IDLE`].
    async fn lab_within(alpns: Vec<Vec<u8>>, access: PeerAccess, idle: Option<Duration>) -> Lab {
        let lookup = MemoryLookup::new();
        let host = endpoint(alpns, &lookup).await;
        let client = endpoint(Vec::new(), &lookup).await;
        lookup.add_endpoint_info(host.addr());
        let homes = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            // macOS caps a socket path at 104 bytes, and the default temporary directory is long.
            tempfile::Builder::new().tempdir_in("/tmp").unwrap(),
        );
        let destination =
            super::super::tests::test_state(host.id(), &homes.0.path().join("paired.json"));
        let incoming = Incoming {
            peer: Descriptor {
                endpoint_id: client.id().to_string(),
                name: "Laptop".into(),
            },
            grant_id: "grant-laptop".into(),
            issuer: host.id().to_string(),
            scope: GrantScope::All,
        };
        let grant = incoming.grant_id.clone();
        destination
            .peers
            .change(|s| {
                s.incoming.push(incoming.clone());
                if access == PeerAccess::Full {
                    s.full.insert(grant.clone());
                }
                Ok(())
            })
            .unwrap();
        let source =
            super::super::tests::test_state(client.id(), &homes.1.path().join("paired.json"));
        source
            .peers
            .change(|s| {
                s.outgoing.push(Outgoing {
                    peer: Descriptor {
                        endpoint_id: host.id().to_string(),
                        name: "Build".into(),
                    },
                    grant_id: grant.clone(),
                });
                Ok(())
            })
            .unwrap();
        tokio::spawn({
            let (host, destination) = (host.clone(), destination.clone());
            async move {
                while let Some(incoming) = host.accept().await {
                    let Ok(connection) = incoming.await else {
                        continue;
                    };
                    match idle {
                        Some(idle) if connection.alpn() == wire::ALPN => {
                            tokio::spawn(serve_within(connection, destination.clone(), idle));
                        }
                        _ => {
                            tokio::spawn(super::super::handle_authenticated_connection(
                                connection,
                                destination.clone(),
                            ));
                        }
                    }
                }
            }
        });
        let cli_home = homes.2.path().to_owned();
        let socket = cli_paths(&cli_home).socket_file;
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = super::super::bind_local_socket(&socket).await.unwrap();
        tokio::spawn(super::super::serve_ipc(listener, client.clone(), source));
        Lab {
            _homes: homes,
            destination,
            client,
            host,
            grant: incoming,
            socket,
            cli_home,
        }
    }

    fn program(kind: Kind, argv: &[&str]) -> wire::Request {
        wire::Request {
            kind,
            argv: Some(argv.iter().map(|a| (*a).to_owned()).collect()),
            cwd: None,
            pty: (kind == Kind::Shell).then_some(wire::PtySize { cols: 80, rows: 24 }),
        }
    }

    fn exec(argv: &[&str]) -> wire::Request {
        program(Kind::Exec, argv)
    }

    /// Run to the end with `input` (or `-n`), collecting stdout and stderr.
    async fn run(
        socket: &Path,
        request: wire::Request,
        input: Option<Vec<u8>>,
    ) -> (Outcome, Vec<u8>, Vec<u8>) {
        let (_controls, receiver) = mpsc::channel(1);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let outcome = crate::peer_shell_cli::run(
            socket,
            "Build",
            request,
            input.map(Cursor::new),
            &mut out,
            &mut err,
            receiver,
        )
        .await;
        (outcome, out, err)
    }

    /// A program left running, its stdout readable line by line, and its controls.
    struct Running {
        lines: BufReader<DuplexStream>,
        controls: mpsc::Sender<Control>,
        outcome: tokio::task::JoinHandle<Outcome>,
    }

    fn start(socket: &Path, request: wire::Request) -> Running {
        launch(socket, request, None::<Cursor<Vec<u8>>>)
    }

    fn launch<I>(socket: &Path, request: wire::Request, input: Option<I>) -> Running
    where
        I: tokio::io::AsyncRead + Unpin + Send + 'static,
    {
        let (controls, receiver) = mpsc::channel(4);
        let (out, lines) = tokio::io::duplex(64 * 1024);
        let socket = socket.to_owned();
        let outcome = tokio::spawn(async move {
            crate::peer_shell_cli::run(
                &socket,
                "Build",
                request,
                input,
                out,
                tokio::io::sink(),
                receiver,
            )
            .await
        });
        Running {
            lines: BufReader::new(lines),
            controls,
            outcome,
        }
    }

    /// A program fed endless input, and a count of what the source has taken of it.
    fn flood(socket: &Path, request: wire::Request) -> (Running, Arc<AtomicUsize>) {
        let taken = Arc::new(AtomicUsize::new(0));
        let running = launch(socket, request, Some(Endless(taken.clone())));
        (running, taken)
    }

    /// Wait until the source stops taking input, far short of what an unbounded queue would
    /// take, and return how much it took.
    async fn settled(taken: &AtomicUsize) -> usize {
        const CEILING: usize = 16 * 1024 * 1024;
        timeout(Duration::from_secs(10), async {
            let mut last = usize::MAX;
            loop {
                let now = taken.load(Ordering::Relaxed);
                assert!(
                    now < CEILING,
                    "{now} bytes taken for a program that reads none"
                );
                if now == last {
                    return now;
                }
                last = now;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("input stops being taken")
    }

    impl Running {
        async fn line(&mut self) -> String {
            let mut line = String::new();
            timeout(Duration::from_secs(10), self.lines.read_line(&mut line))
                .await
                .expect("a line within ten seconds")
                .unwrap();
            line.trim_end().to_owned()
        }

        async fn outcome(self) -> Outcome {
            timeout(Duration::from_secs(10), self.outcome)
                .await
                .expect("an outcome within ten seconds")
                .unwrap()
        }
    }

    fn alive(pid: i32) -> bool {
        !matches!(kill(Pid::from_raw(pid), None), Err(Errno::ESRCH))
    }

    async fn until(condition: impl Fn() -> bool) {
        timeout(Duration::from_secs(10), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("condition within ten seconds");
    }

    #[tokio::test]
    async fn peer_exec_carries_ten_mebibytes_stderr_and_the_status_byte_for_byte() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let input: Vec<u8> = (0..10 * 1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        let (outcome, out, err) = run(
            &lab.socket,
            exec(&["sh", "-c", "cat; printf 'to stderr' >&2; exit 3"]),
            Some(input.clone()),
        )
        .await;
        assert_eq!(outcome, Outcome::Status(3));
        assert!(
            out == input,
            "stdout differs: {} of {} bytes",
            out.len(),
            input.len()
        );
        assert_eq!(err, b"to stderr");
        // Arguments arrive exactly, through the login shell.
        let (outcome, out, _) = run(
            &lab.socket,
            exec(&["printf", "%s|", "a b", "\"q\"", "$HOME", ""]),
            None,
        )
        .await;
        assert_eq!(outcome, Outcome::Status(0));
        assert_eq!(String::from_utf8(out).unwrap(), "a b|\"q\"|$HOME||");
        // A missing program is the shell's 127, not a protocol error.
        let (outcome, _, _) = run(&lab.socket, exec(&["ciao-no-such-program"]), None).await;
        assert_eq!(outcome, Outcome::Status(127));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_exec_ends_input_runs_in_the_directory_and_refuses_a_missing_one() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let (outcome, out, _) = run(&lab.socket, exec(&["sh", "-c", "cat; echo done"]), None).await;
        assert_eq!((outcome, out), (Outcome::Status(0), b"done\n".to_vec()));
        let directory = tempfile::tempdir().unwrap();
        let canonical = directory.path().canonicalize().unwrap();
        let mut request = exec(&["pwd", "-P"]);
        request.cwd = Some(directory.path().to_str().unwrap().to_owned());
        let (outcome, out, _) = run(&lab.socket, request.clone(), None).await;
        assert_eq!(outcome, Outcome::Status(0));
        assert_eq!(
            String::from_utf8(out).unwrap().trim(),
            canonical.to_str().unwrap()
        );
        request.cwd = Some(
            directory
                .path()
                .join("missing")
                .to_str()
                .unwrap()
                .to_owned(),
        );
        let (outcome, _, _) = run(&lab.socket, request, None).await;
        assert_eq!(outcome, Outcome::Failed("cwd_unavailable".into()));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_exec_signals_reach_the_whole_process_group() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        // INT reaches the program itself.
        let mut program = start(
            &lab.socket,
            exec(&[
                "sh",
                "-c",
                "trap 'echo got-int; exit 7' INT; echo ready; while :; do sleep 1; done",
            ]),
        );
        assert_eq!(program.line().await, "ready");
        program
            .controls
            .send(Control::Signal(wire::Signal::Int))
            .await
            .unwrap();
        assert_eq!(program.line().await, "got-int");
        assert_eq!(program.outcome().await, Outcome::Status(7));
        // TERM reaches a background child too. Have the child report its own PID. With
        // `echo $!` the parent can signal readiness before the child has reset the
        // inherited TERM trap, leaving sleep alive with the output pipe open.
        let mut program = start(
            &lab.socket,
            exec(&[
                "sh",
                "-c",
                "trap 'echo got-term; exit 9' TERM; sh -c 'echo $$; exec sleep 60' & wait",
            ]),
        );
        let child: i32 = program.line().await.parse().unwrap();
        assert!(alive(child));
        program
            .controls
            .send(Control::Signal(wire::Signal::Term))
            .await
            .unwrap();
        assert_eq!(program.line().await, "got-term");
        assert_eq!(program.outcome().await, Outcome::Status(9));
        until(|| !alive(child)).await;
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_hangup_is_sighup_only_and_nohup_survives_it() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        // A pipe-backed program is hung up by the daemon, a terminal by closing it: both paths.
        for kind in [Kind::Exec, Kind::Shell] {
            let mut program = start(
                &lab.socket,
                program(
                    kind,
                    &[
                        "sh",
                        "-c",
                        // Reported only once nohup has made the hangup ignored and become `sleep`.
                        "nohup sleep 60 >/dev/null 2>&1 & pid=$!; \
                         until ps -o comm= -p $pid | grep -q sleep; do :; done; \
                         echo $$ $pid; while :; do sleep 1; done",
                    ],
                ),
            );
            let pids: Vec<i32> = program
                .line()
                .await
                .split(' ')
                .map(|pid| pid.parse().unwrap())
                .collect();
            let (shell, survivor) = (pids[0], pids[1]);
            assert_eq!(lab.destination.peers.shells.running().len(), 1);
            program.controls.send(Control::HangUp(130)).await.unwrap();
            assert_eq!(program.outcome().await, Outcome::Status(130));
            until(|| !alive(shell)).await;
            until(|| lab.destination.peers.shells.running().is_empty()).await;
            // D2: nothing follows the hangup, so what ignores it keeps running.
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(
                alive(survivor),
                "{kind:?}: nohup did not survive the hangup"
            );
            let _ = kill(Pid::from_raw(survivor), Sig::SIGKILL);
        }
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_revocation_and_narrowing_hang_up_at_once_and_refuse_later_opens() {
        for kind in [Kind::Exec, Kind::Shell] {
            for narrow in [false, true] {
                let case = format!("{kind:?} narrow={narrow}");
                let lab = lab(daemon_alpns(), PeerAccess::Full).await;
                let mut running = start(
                    &lab.socket,
                    program(kind, &["sh", "-c", "echo $$; exec sleep 60"]),
                );
                let pid: i32 = running.line().await.parse().unwrap();
                let source = lab.client.id().to_string();
                {
                    let _effects = lab.destination.peers.effects.lock().await;
                    if narrow {
                        lab.destination
                            .peers
                            .change(|s| {
                                s.full.clear();
                                Ok(())
                            })
                            .unwrap();
                    } else {
                        lab.destination.peers.revoke(&source).unwrap();
                    }
                }
                assert_eq!(
                    running.outcome().await,
                    Outcome::Failed("connection_lost".into()),
                    "{case}"
                );
                until(|| !alive(pid)).await;
                until(|| lab.destination.peers.shells.running().is_empty()).await;
                let (outcome, _, _) = run(&lab.socket, exec(&["true"]), None).await;
                assert_eq!(outcome, Outcome::Failed("access_denied".into()), "{case}");
                // Given back, it works on the first try: no closed connection is reused.
                lab.destination
                    .peers
                    .change(|s| {
                        if s.incoming.is_empty() {
                            s.incoming.push(lab.grant.clone());
                        }
                        s.full.insert(lab.grant.grant_id.clone());
                        Ok(())
                    })
                    .unwrap();
                let (outcome, out, _) = run(&lab.socket, exec(&["echo", "back"]), None).await;
                assert_eq!(
                    (outcome, out),
                    (Outcome::Status(0), b"back\n".to_vec()),
                    "{case}"
                );
                lab.client.close().await;
                lab.host.close().await;
            }
        }
    }

    #[tokio::test]
    async fn peer_programs_outlive_every_idle_clock_while_they_run() {
        // The destination's idle limit is one second here; QUIC's is 15 s and the source stops
        // reusing an idle connection after 20 s. A silent program outlasts all three.
        let lab = lab_within(
            daemon_alpns(),
            PeerAccess::Full,
            Some(Duration::from_secs(1)),
        )
        .await;
        let silent = Duration::from_secs(22);
        assert!(silent > peers::OUTBOUND_IDLE + Duration::from_secs(1));
        let mut quiet = start(
            &lab.socket,
            exec(&["sh", "-c", "echo up; sleep 22; echo still-here; exit 4"]),
        );
        assert_eq!(quiet.line().await, "up");
        tokio::time::sleep(peers::OUTBOUND_IDLE + Duration::from_secs(1)).await;
        // Another program meanwhile shares the connection and leaves the first one alone.
        let (outcome, out, _) = run(&lab.socket, exec(&["echo", "beside"]), None).await;
        assert_eq!((outcome, out), (Outcome::Status(0), b"beside\n".to_vec()));
        assert_eq!(quiet.line().await, "still-here");
        assert_eq!(quiet.outcome().await, Outcome::Status(4));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_shell_connection_with_nothing_running_closes_when_idle() {
        let lab = lab_within(
            daemon_alpns(),
            PeerAccess::Full,
            Some(Duration::from_secs(1)),
        )
        .await;
        let connection = lab.client.connect(lab.host.id(), wire::ALPN).await.unwrap();
        let reason = timeout(Duration::from_secs(10), connection.closed())
            .await
            .expect("an idle connection closes");
        assert!(
            matches!(&reason, iroh::endpoint::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(0)),
            "{reason:?}"
        );
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_shell_resizes_and_runs_the_account_shell_without_argv() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let mut sized = start(
            &lab.socket,
            program(
                Kind::Shell,
                &[
                    "sh",
                    "-c",
                    "trap 'stty size' WINCH; echo ready; while :; do sleep 0.1; done",
                ],
            ),
        );
        assert_eq!(sized.line().await, "ready");
        sized
            .controls
            .send(Control::Resize(crate::host_protocol::Dimensions {
                cols: 100,
                rows: 30,
                pixel_width: 0,
                pixel_height: 0,
            }))
            .await
            .unwrap();
        assert_eq!(sized.line().await, "30 100");
        sized.controls.send(Control::HangUp(130)).await.unwrap();
        assert_eq!(sized.outcome().await, Outcome::Status(130));
        // No argv: the account's own interactive login shell, typed into.
        let mut default = program(Kind::Shell, &[]);
        default.argv = None;
        let (outcome, _, _) = run(&lab.socket, default, Some(b"exit 3\n".to_vec())).await;
        assert_eq!(outcome, Outcome::Status(3));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_every_open_must_name_the_current_grant() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let connection = lab.client.connect(lab.host.id(), wire::ALPN).await.unwrap();
        for (grant, expected) in [
            ("grant-old", Some(ErrorCode::AccessDenied)),
            ("grant-laptop", None),
        ] {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let open = exec(&["true"]).open(grant.into());
            wire::write(&mut send, &Frame::Open(open)).await.unwrap();
            let reply = wire::read_one(&mut recv).await.unwrap();
            match expected {
                Some(code) => assert_eq!(reply, Frame::Error(wire::Refusal { code })),
                None => assert_eq!(reply, Frame::Opened(wire::Opened { v: wire::VERSION })),
            }
        }
        // Not an open first: refused, and the program never starts.
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        wire::write(&mut send, &Frame::Input(b"x".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            wire::read_one(&mut recv).await.unwrap(),
            Frame::Error(wire::Refusal {
                code: ErrorCode::InvalidRequest
            })
        );
        connection.close(VarInt::from_u32(0), b"done");
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_exec_needs_full_access_and_a_destination_that_offers_it() {
        let agents = lab(daemon_alpns(), PeerAccess::Agents).await;
        let (outcome, _, _) = run(&agents.socket, exec(&["true"]), None).await;
        assert_eq!(outcome, Outcome::Failed("access_denied".into()));
        agents.client.close().await;
        agents.host.close().await;
        // A destination from before Spec 035 offers only the agent protocols.
        let older = PeerProtocol::ACCEPTED.map(|p| p.alpn().to_vec()).to_vec();
        let older = lab(older, PeerAccess::Full).await;
        let (outcome, _, _) = run(&older.socket, exec(&["true"]), None).await;
        assert_eq!(outcome, Outcome::Failed("unsupported_destination".into()));
        older.client.close().await;
        older.host.close().await;
    }

    #[tokio::test]
    async fn peer_programs_are_limited_per_source_and_count_as_plain_terminals() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let mut programs = Vec::new();
        for _ in 0..peers::MAX_SHELL_STREAMS_PER_SOURCE {
            let mut program = start(&lab.socket, exec(&["sh", "-c", "echo up; exec sleep 60"]));
            assert_eq!(program.line().await, "up");
            programs.push(program);
        }
        let (outcome, _, _) = run(&lab.socket, exec(&["true"]), None).await;
        assert_eq!(outcome, Outcome::Failed("stream_limit".into()));
        let status = lab.destination.status();
        assert_eq!(
            status.active_terminals,
            Some(peers::MAX_SHELL_STREAMS_PER_SOURCE)
        );
        assert_eq!(
            status.active_terminal_devices.as_ref().map(Vec::len),
            Some(peers::MAX_SHELL_STREAMS_PER_SOURCE)
        );
        // An update would end them, so the installer refuses, as for a plain login shell.
        assert!(
            crate::install::refuse_if_active_work(
                status.active_terminals,
                status.resumable_terminals
            )
            .is_err()
        );
        for program in programs {
            program.controls.send(Control::HangUp(130)).await.unwrap();
            assert_eq!(program.outcome().await, Outcome::Status(130));
        }
        until(|| lab.destination.peers.shells.running().is_empty()).await;
        assert_eq!(lab.destination.status().active_terminals, Some(0));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_shell_runs_in_a_terminal_of_the_size_asked_for() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let request = wire::Request {
            kind: Kind::Shell,
            argv: Some(vec![
                "sh".into(),
                "-c".into(),
                "stty size; tty -s && echo tty".into(),
            ]),
            cwd: None,
            pty: Some(wire::PtySize {
                cols: 120,
                rows: 40,
            }),
        };
        let (outcome, out, _) = run(&lab.socket, request, None).await;
        assert_eq!(outcome, Outcome::Status(0));
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("40 120"), "{out:?}");
        assert!(out.contains("tty"), "{out:?}");
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_exec_from_a_cli_newer_than_its_daemon_says_update_daemon() {
        // What an older daemon answers to any `peers` body it does not know.
        let home = tempfile::tempdir().unwrap();
        let socket = home.path().join("old.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let reply = error_response(
                request["request_id"].as_str().unwrap(),
                "invalid_request",
                "Peer operation refused; inspect the safe category and local grants.",
            );
            write
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
        });
        let (outcome, _, _) = run(&socket, exec(&["true"]), None).await;
        assert_eq!(outcome, Outcome::Failed("update_daemon".into()));
    }

    /// Endless zeros, counting what was taken.
    struct Endless(Arc<AtomicUsize>);

    impl tokio::io::AsyncRead for Endless {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let count = buf.remaining();
            buf.put_slice(&vec![0; count]);
            self.0.fetch_add(count, Ordering::Relaxed);
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn peer_exec_waits_for_whichever_side_stops_reading() {
        use tokio::io::AsyncReadExt as _;
        const OUTPUT: usize = 64 * 1024 * 1024;
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("marker");
        let marker_arg = marker.to_str().unwrap();

        // Output: with nobody reading here, a program writing 64 MiB waits instead of finishing.
        let script = format!("echo ready; head -c {OUTPUT} /dev/zero; : > \"$1\"");
        let mut running = start(&lab.socket, exec(&["sh", "-c", &script, "sh", marker_arg]));
        assert_eq!(running.line().await, "ready");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!marker.exists(), "the program wrote 64 MiB with no reader");
        let mut rest = Vec::new();
        timeout(
            Duration::from_secs(60),
            running.lines.read_to_end(&mut rest),
        )
        .await
        .expect("the rest within a minute")
        .unwrap();
        assert_eq!(rest.len(), OUTPUT);
        assert!(marker.exists());
        assert_eq!(running.outcome().await, Outcome::Status(0));

        // Input: a program that reads none of it holds the source at a bounded amount, and its
        // exit still ends the command while input is left.
        std::fs::remove_file(&marker).unwrap();
        let (mut running, taken) = flood(
            &lab.socket,
            exec(&[
                "sh",
                "-c",
                "echo ready; while [ ! -e \"$1\" ]; do sleep 0.1; done; exit 7",
                "sh",
                marker_arg,
            ]),
        );
        assert_eq!(running.line().await, "ready");
        let taken = settled(&taken).await;
        assert!(taken > wire::MAX_BUFFERED_INPUT, "{taken}");
        std::fs::write(&marker, b"").unwrap();
        let outcome = running.outcome().await;
        assert_eq!(outcome, Outcome::Status(7));
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_exec_input_resumes_after_the_program_held_it_up() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("marker");
        let marker_arg = marker.to_str().unwrap();
        // Straight through, then held up until the source stopped taking it, then read.
        for (held, size) in [(false, 4 * 1024 * 1024_u64), (true, 32 * 1024 * 1024)] {
            let script = if held {
                "echo ready; while [ ! -e \"$1\" ]; do sleep 0.1; done; wc -c"
            } else {
                "echo ready; wc -c"
            };
            let taken = Arc::new(AtomicUsize::new(0));
            let mut running = launch(
                &lab.socket,
                exec(&["sh", "-c", script, "sh", marker_arg]),
                Some(Endless(taken.clone()).take(size)),
            );
            assert_eq!(running.line().await, "ready");
            if held {
                settled(&taken).await;
                std::fs::write(&marker, b"").unwrap();
            }
            assert_eq!(
                running.line().await.trim(),
                size.to_string(),
                "held: {held}"
            );
            assert_eq!(running.outcome().await, Outcome::Status(0));
        }
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    async fn peer_hangup_reaches_a_program_whose_input_is_backed_up() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        // Hanging up alone, and after a signal that has to wait behind the unread input.
        for (controls, status) in [
            (vec![Control::HangUp(129)], 129),
            (
                vec![Control::Signal(wire::Signal::Int), Control::HangUp(130)],
                130,
            ),
        ] {
            let (mut running, taken) =
                flood(&lab.socket, exec(&["sh", "-c", "echo $$; exec sleep 1000"]));
            let pid: i32 = running.line().await.parse().unwrap();
            settled(&taken).await;
            for control in controls {
                running.controls.send(control).await.unwrap();
            }
            assert_eq!(running.outcome().await, Outcome::Status(status));
            until(|| !alive(pid)).await;
            until(|| lab.destination.peers.shells.running().is_empty()).await;
        }
        lab.client.close().await;
        lab.host.close().await;
    }

    /// `target/debug/ciao`, beside this test binary's `deps` directory.
    fn ciao_binary() -> PathBuf {
        let test = std::env::current_exe().unwrap();
        test.parent().unwrap().parent().unwrap().join("ciao")
    }

    /// `ciao peers <args>` from the real binary, run as the user whose home is `home`.
    fn cli(home: &Path, args: &[&str]) -> tokio::process::Command {
        use std::process::Stdio;
        let mut command = tokio::process::Command::new(ciao_binary());
        command
            .arg("peers")
            .args(args)
            .env("HOME", home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    #[tokio::test]
    #[ignore = "runs target/debug/ciao, which `cargo test -p ciao-host` (not --lib) builds first"]
    async fn peer_cli_binary_exits_and_signals_as_ssh_does() {
        use std::process::Stdio;
        use tokio::io::AsyncReadExt as _;
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        let ciao = |args: &[&str]| cli(&lab.cli_home, args);
        let wait = |child: tokio::process::Child| async move {
            timeout(Duration::from_secs(10), child.wait_with_output())
                .await
                .expect("the CLI exits within ten seconds")
                .unwrap()
        };

        // Everything printed arrives before the status, which is the program's own.
        let out = wait(
            ciao(&[
                "exec",
                "--host",
                "Build",
                "--",
                "sh",
                "-c",
                "head -c 3000000 /dev/zero; echo oops >&2; exit 6",
            ])
            .spawn()
            .unwrap(),
        )
        .await;
        assert_eq!(out.status.code(), Some(6));
        assert_eq!(out.stdout.len(), 3_000_000);
        assert_eq!(out.stderr, b"oops\n");

        // Standard input reaches the program and ends it; with -n there is none to wait for.
        let mut child = ciao(&["exec", "--host", "Build", "--", "cat"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"typed").await.unwrap();
        drop(stdin);
        let out = wait(child).await;
        assert_eq!(
            (out.status.code(), out.stdout),
            (Some(0), b"typed".to_vec())
        );
        let mut child = ciao(&["exec", "-n", "--host", "Build", "--", "cat"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let held = child.stdin.take();
        assert_eq!(wait(child).await.status.code(), Some(0));
        drop(held);

        // Ciao's own failure: 255 and one JSON line, whatever the program would have said.
        let out = wait(
            ciao(&["exec", "--host", "Nowhere", "--", "true"])
                .spawn()
                .unwrap(),
        )
        .await;
        assert_eq!(out.status.code(), Some(255));
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert!(error["error"].is_string(), "{error}");
        let out = wait(ciao(&["shell", "--host", "Build"]).spawn().unwrap()).await;
        assert_eq!(out.status.code(), Some(255));
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["error"], "not_a_terminal");

        // A reader that leaves is SIGPIPE's 141, and the program is hung up with it.
        let mut child = ciao(&["exec", "--host", "Build", "--", "yes"])
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut some = [0_u8; 4096];
        stdout.read_exact(&mut some).await.unwrap();
        drop(stdout);
        assert_eq!(wait(child).await.status.code(), Some(141));
        until(|| lab.destination.peers.shells.running().is_empty()).await;

        // Ctrl-C is the program's; a second one hangs up. SIGTERM hangs up at once.
        for (signals, status) in [
            (vec![Sig::SIGINT, Sig::SIGINT], 130),
            (vec![Sig::SIGTERM], 143),
        ] {
            let mut child = ciao(&[
                "exec",
                "--host",
                "Build",
                "--",
                "sh",
                "-c",
                "trap 'echo got-int' INT; echo ready; while :; do sleep 1; done",
            ])
            .spawn()
            .unwrap();
            let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
            let mut next = async || {
                timeout(Duration::from_secs(10), lines.next_line())
                    .await
                    .expect("a line within ten seconds")
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(next().await, "ready");
            let pid = Pid::from_raw(i32::try_from(child.id().unwrap()).unwrap());
            for (index, signal) in signals.iter().enumerate() {
                kill(pid, *signal).unwrap();
                if index + 1 < signals.len() {
                    assert_eq!(next().await, "got-int");
                }
            }
            let status_of = timeout(Duration::from_secs(10), child.wait())
                .await
                .expect("the CLI exits within ten seconds")
                .unwrap();
            assert_eq!(status_of.code(), Some(status), "{signals:?}");
            until(|| lab.destination.peers.shells.running().is_empty()).await;
        }

        // A terminal: its size goes along, and a resize follows. Raw mode passes Ctrl-C through.
        let pty = portable_pty::native_pty_system();
        let pair = pty
            .openpty(portable_pty::PtySize {
                rows: 33,
                cols: 101,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut command = portable_pty::CommandBuilder::new(ciao_binary());
        command.args([
            "peers",
            "shell",
            "--host",
            "Build",
            "--",
            "sh",
            "-c",
            "stty size; trap 'echo got-int' INT; trap 'stty size; exit 5' WINCH; \
             echo ready; while :; do sleep 0.1; done",
        ]);
        command.env("HOME", &lab.cli_home);
        command.env_remove("XDG_CONFIG_HOME");
        command.env_remove("XDG_STATE_HOME");
        let mut child = pair.slave.spawn_command(command).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (seen, mut screen) = mpsc::unbounded_channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(count @ 1..) = std::io::Read::read(&mut reader, &mut buffer) {
                if seen.send(buffer[..count].to_vec()).is_err() {
                    return;
                }
            }
        });
        let mut text = String::new();
        let mut expect = async |needle: &str| {
            timeout(Duration::from_secs(10), async {
                while !text.contains(needle) {
                    let bytes = screen.recv().await.expect("the terminal stays open");
                    text.push_str(&String::from_utf8_lossy(&bytes));
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{needle:?} never appeared in {text:?}"));
        };
        expect("33 101").await;
        expect("ready").await;
        std::io::Write::write_all(&mut writer, &[0x03]).unwrap();
        expect("got-int").await;
        pair.master
            .resize(portable_pty::PtySize {
                rows: 40,
                cols: 120,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        expect("40 120").await;
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.exit_code(), 5);
        lab.client.close().await;
        lab.host.close().await;
    }

    #[tokio::test]
    #[ignore = "runs target/debug/ciao, which `cargo test -p ciao-host` (not --lib) builds first"]
    async fn peer_cli_binary_sets_keeps_and_narrows_access() {
        let lab = lab(daemon_alpns(), PeerAccess::Full).await;
        // The destination's own CLI, through the destination daemon's socket.
        let home = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        let socket = cli_paths(home.path()).socket_file;
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = super::super::bind_local_socket(&socket).await.unwrap();
        tokio::spawn(super::super::serve_ipc(
            listener,
            lab.host.clone(),
            lab.destination.clone(),
        ));
        let run = async |home: &Path, args: &[&str]| {
            timeout(Duration::from_secs(10), cli(home, args).output())
                .await
                .expect("the CLI exits within ten seconds")
                .unwrap()
        };
        let admin = async |args: &[&str]| {
            let out = run(home.path(), args).await;
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let access = async |endpoint: &str| {
            let out = run(home.path(), &["list"]).await;
            assert!(out.status.success());
            let listing: Value = serde_json::from_slice(&out.stdout).unwrap();
            listing["incoming"]
                .as_array()
                .unwrap_or_else(|| panic!("no incoming grants in {listing}"))
                .iter()
                .find(|grant| grant["peer"]["endpoint_id"] == endpoint)
                .unwrap_or_else(|| panic!("no grant for {endpoint} in {listing}"))["access"]
                .clone()
        };

        // A new grant is Start agents unless it says otherwise; leaving --access out keeps it.
        let other = iroh::SecretKey::generate().public().to_string();
        let third = iroh::SecretKey::generate().public().to_string();
        admin(&[
            "grant",
            "--endpoint",
            &other,
            "--name",
            "Other",
            "--all",
            "--access",
            "full",
        ])
        .await;
        assert_eq!(access(&other).await, "full");
        admin(&["update", "--endpoint", &other, "--all"]).await;
        assert_eq!(access(&other).await, "full");
        admin(&[
            "update",
            "--endpoint",
            &other,
            "--all",
            "--access",
            "agents",
        ])
        .await;
        assert_eq!(access(&other).await, "agents");
        admin(&["update", "--endpoint", &other, "--all"]).await;
        assert_eq!(access(&other).await, "agents");
        admin(&["grant", "--endpoint", &third, "--name", "Third", "--all"]).await;
        assert_eq!(access(&third).await, "agents");

        // A level the CLI does not know changes nothing.
        let source = lab.client.id().to_string();
        let out = run(
            home.path(),
            &["update", "--endpoint", &source, "--all", "--access", "root"],
        )
        .await;
        assert!(!out.status.success());
        assert_eq!(access(&source).await, "full");

        // What the destination's CLI sets is what the source meets.
        let exec = async || run(&lab.cli_home, &["exec", "--host", "Build", "--", "true"]).await;
        admin(&[
            "update",
            "--endpoint",
            &source,
            "--all",
            "--access",
            "agents",
        ])
        .await;
        let out = exec().await;
        assert_eq!(out.status.code(), Some(255));
        let error: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(error["error"], "access_denied");
        admin(&["update", "--endpoint", &source, "--all", "--access", "full"]).await;
        assert_eq!(exec().await.status.code(), Some(0));
        lab.client.close().await;
        lab.host.close().await;
    }
}
