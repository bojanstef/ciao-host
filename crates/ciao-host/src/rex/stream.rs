//! Live Rex terminal viewer (`rex.attach`, Spec 036 §6).
//!
//! Each open Ciao terminal owns one Rex control connection (`kind: "app"`, `platform: "ios"`)
//! and one Rex data connection (`rex.data.terminal.v1`). Opening follows the measured §6.1
//! stream-first sequence: verify block, open data stream, skip the Ghostty snapshot with O(1)
//! memory up to the first nonce-matched `resize`, take ownership and resize, wait up to 2 s for
//! the matching `resize` marker, read the tail `format(vt)` first screen, then stream live output
//! with backpressure, single-in-flight coalesced UTF-8 writes, latest-wins resizes, and status
//! 1000 close on detach.

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
    },
};

use crate::{
    host_protocol::{Dimensions, HOST_PENDING_OUTPUT_BYTES, MAX_DATA_PAYLOAD},
    pty::{PtyError, PtyExit, QueueHighWaterMarks},
    terminal_input::{InputChunk, InputQueue},
};

use super::{
    DATA_REF_TERMINAL, RexConfig, RexError, SUBPROTOCOL_DATA, connect_socket,
    control::{ClientRole, ControlMessage, RexControl, RexMethod, parse_bounded_json},
    note_drift, note_drift_by, program_matches, resolve_block,
};

const DATA_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const SNAPSHOT_SKIP_TIMEOUT: Duration = Duration::from_secs(5);
const RESIZE_MARKER_TIMEOUT: Duration = Duration::from_secs(2);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const CLEANUP_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum Rex binary snapshot bytes skipped before refusing the open (64 MiB scrollback + 1 MiB).
const MAX_SNAPSHOT_BYTES: usize = 65 * 1024 * 1024;
/// Maximum payload bytes inside a single nonce-matched `rex1` APC message.
const MAX_APC_BYTES: usize = 64 * 1024;
/// Maximum bytes of live output buffered during the 2 s Step-5 resize marker wait.
const MAX_POST_MARKER_BUFFER: usize = 1024 * 1024;
/// Maximum WebSocket binary frame read on `/api/data` (Rex sends 1..=65,536 bytes).
const MAX_DATA_WS_FRAME: usize = 128 * 1024;
/// Maximum tail bytes pulled from `format(vt)` for the phone's first screen (2,000-line scrollback + screen).
const FIRST_SCREEN_MAX_BYTES: usize = 512 * 1024;
const FIRST_SCREEN_MAX_BLOB_READS: usize = 24;
/// Maximum bytes per `com.superlogical.terminal.write` batch (leaves room for JSON escaping).
const MAX_WRITE_BATCH_BYTES: usize = 16 * 1024;
/// Maximum bytes kept as leading terminal mode setup sequences on tail `format(vt)` cuts.
const MAX_VT_MODE_PREFIX_BYTES: usize = 2048;

pub(crate) struct RexOutput {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl RexOutput {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone)]
pub(crate) struct RexExitWatcher {
    receiver: watch::Receiver<Option<Result<PtyExit, PtyError>>>,
}

impl RexExitWatcher {
    pub(crate) fn verdict(&self) -> Option<Result<PtyExit, PtyError>> {
        self.receiver.borrow().clone()
    }

    pub(crate) async fn wait(&mut self) -> Result<PtyExit, PtyError> {
        loop {
            if let Some(result) = self.receiver.borrow().clone() {
                return result;
            }
            self.receiver
                .changed()
                .await
                .map_err(|_| PtyError::WaitFailed)?;
        }
    }
}

pub(crate) struct RexSession {
    terminal_id: String,
    input: InputQueue,
    resize: watch::Sender<Dimensions>,
    output: mpsc::Receiver<RexOutput>,
    exit: watch::Receiver<Option<Result<PtyExit, PtyError>>>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    output_high_water: Arc<AtomicUsize>,
}

impl RexSession {
    pub(crate) async fn attach(
        config: RexConfig,
        session: String,
        block: String,
        host: String,
        program_id: Option<String>,
        size: Dimensions,
    ) -> Result<Self, PtyError> {
        // 1. Open control WS as a Viewer (`kind: "app"`, `platform: "ios"`, `name: "Ciao"`).
        let mut control = RexControl::connect(&config, ClientRole::Viewer)
            .await
            .map_err(map_open_control_error)?;

        // 2. Verify host_id and block identity (including one-shot cross-session move lookup).
        let resolved = match resolve_block(&mut control, &host, &session, &block, true).await {
            Ok(resolved) => resolved,
            Err(err) => {
                control.close().await;
                return Err(map_open_control_error(err));
            }
        };
        let resolved_session = resolved.session_id;
        if let Some(id) = program_id.as_deref()
            && (session != resolved_session
                || !program_matches(&mut control, &session, &block, id, RPC_TIMEOUT).await)
        {
            control.close().await;
            return Err(PtyError::SessionUnavailable);
        }

        // 3. Request a single-use data ticket and open `/api/data`.
        let connect_reply = match control
            .call(
                RexMethod::DataConnect,
                Some(json!({
                    "session_id": resolved_session,
                    "block_id": block,
                    "data_ref_id": DATA_REF_TERMINAL,
                    "subprotocol": SUBPROTOCOL_DATA,
                })),
                RPC_TIMEOUT,
            )
            .await
        {
            Ok(reply) => reply,
            Err(err) => {
                control.close().await;
                return Err(map_open_data_connect_error(err));
            }
        };
        let Some(ticket) = connect_reply.get("ticket").and_then(Value::as_str) else {
            control.close().await;
            return Err(PtyError::ProviderUnavailable);
        };
        let (mut data_ws, nonce) = match open_data_ws(&config, ticket).await {
            Ok(pair) => pair,
            Err(err) => {
                control.close().await;
                return Err(map_open_data_ws_error(err));
            }
        };

        let mut filter = RexStreamFilter::new(nonce, None);
        let mut sanitizer = VtQuerySanitizer::new();
        let mut post_marker_bytes = Vec::new();
        let mut saw_child_exited: Option<i64> = None;
        let mut block_closed_during_open = false;

        // 4. Skip the binary snapshot up to the first nonce-matched `resize` APC.
        let initial_resize = match skip_snapshot(
            &mut data_ws,
            &mut control,
            &mut filter,
            &mut sanitizer,
            &mut post_marker_bytes,
            &mut saw_child_exited,
        )
        .await
        {
            Ok(resize) => resize,
            Err(err) => {
                close_ws_clean(data_ws).await;
                control.close().await;
                return Err(map_open_stream_error(err));
            }
        };

        // 5. Claim ownership (`take`) and resize to the phone's dimensions.
        if let Err(err) = control
            .call(
                RexMethod::SessionOwnBlock,
                Some(json!({
                    "session_id": resolved_session,
                    "block_ids": [block],
                    "mode": "take",
                })),
                RPC_TIMEOUT,
            )
            .await
        {
            close_ws_clean(data_ws).await;
            control.close().await;
            return Err(map_open_data_connect_error(err));
        }

        if let Err(err) = control
            .call(
                RexMethod::TerminalResize,
                Some(json!({
                    "session_id": resolved_session,
                    "block_id": block,
                    "args": resize_args(size),
                })),
                RPC_TIMEOUT,
            )
            .await
        {
            close_ws_clean(data_ws).await;
            control.close().await;
            return Err(map_open_data_connect_error(err));
        }

        // Wait for the matching `resize` marker if the dimensions changed (event-driven, 2 s cap).
        if (initial_resize.cols, initial_resize.rows) != (size.cols, size.rows) {
            match wait_for_resize_marker(
                &mut data_ws,
                &mut control,
                &mut filter,
                &mut sanitizer,
                size,
                &mut post_marker_bytes,
                &mut saw_child_exited,
            )
            .await
            {
                Ok(ResizeWaitOutcome::Matched | ResizeWaitOutcome::TimedOut) => {}
                Ok(ResizeWaitOutcome::BlockClosed) => {
                    block_closed_during_open = true;
                }
                Err(err) => {
                    close_ws_clean(data_ws).await;
                    control.close().await;
                    return Err(map_open_stream_error(err));
                }
            }
        }

        // 6. Read the first screen (`format(vt)` with extras + tail `blob_read`).
        let first_screen = if block_closed_during_open {
            Vec::new()
        } else {
            match fetch_first_screen_vt(&mut control, &resolved_session, &block).await {
                Ok(bytes) => bytes,
                Err(RexError::Rpc { ref code })
                    if matches!(code.as_str(), "not_found" | "session_not_found") =>
                {
                    block_closed_during_open = true;
                    Vec::new()
                }
                Err(err) => {
                    close_ws_clean(data_ws).await;
                    control.close().await;
                    return Err(map_open_stream_error(err));
                }
            }
        };

        if let Some(id) = program_id.as_deref()
            && (block_closed_during_open
                || saw_child_exited.is_some()
                || !program_matches(&mut control, &session, &block, id, RPC_TIMEOUT).await)
        {
            close_ws_clean(data_ws).await;
            control.close().await;
            return Err(PtyError::SessionUnavailable);
        }

        let mut first_screen_sanitizer = VtQuerySanitizer::new();
        let mut sanitized_first_screen = first_screen_sanitizer.push(&first_screen);
        sanitized_first_screen.extend_from_slice(&first_screen_sanitizer.finish());

        let mut initial_output = VecDeque::new();
        push_chunked(&mut initial_output, &sanitized_first_screen);
        push_chunked(&mut initial_output, &post_marker_bytes);

        let (input, input_rx) = InputQueue::new();
        let (resize_tx, resize_rx) = watch::channel(size);
        let output_sem = Arc::new(Semaphore::new(HOST_PENDING_OUTPUT_BYTES));
        let (output_tx, output_rx) = mpsc::channel(HOST_PENDING_OUTPUT_BYTES);
        let (exit_tx, exit_rx) = watch::channel(None);
        let (stop_tx, stop_rx) = oneshot::channel();
        let output_high_water = Arc::new(AtomicUsize::new(0));
        let terminal_id = crate::protocol::base64url(&rand::random::<[u8; 16]>());

        let task = tokio::spawn(run_live_loop(LiveLoopArgs {
            control,
            data_ws,
            filter,
            sanitizer,
            session_id: resolved_session,
            block_id: block,
            initial_output,
            initial_child_exited: saw_child_exited,
            block_closed_during_open,
            input_rx,
            resize_rx,
            output_tx,
            output_sem,
            output_high_water: output_high_water.clone(),
            exit_tx,
            stop_rx,
        }));

        Ok(Self {
            terminal_id,
            input,
            resize: resize_tx,
            output: output_rx,
            exit: exit_rx,
            stop: Some(stop_tx),
            task,
            output_high_water,
        })
    }

    pub(crate) fn terminal_id(&self) -> &str {
        &self.terminal_id
    }

    pub(crate) fn exit_watcher(&self) -> RexExitWatcher {
        RexExitWatcher {
            receiver: self.exit.clone(),
        }
    }

    pub(crate) async fn next_output(&mut self) -> Option<RexOutput> {
        self.output.recv().await
    }

    pub(crate) fn input(&self) -> &InputQueue {
        &self.input
    }

    pub(crate) fn request_resize(&self, size: Dimensions) -> Result<(), PtyError> {
        self.resize.send(size).map_err(|_| PtyError::ResizeFailed)
    }

    pub(crate) fn queue_high_water_marks(&self) -> QueueHighWaterMarks {
        QueueHighWaterMarks {
            input_bytes: self.input.high_water(),
            output_bytes: self.output_high_water.load(Ordering::Relaxed),
        }
    }

    pub(crate) async fn cleanup(&mut self) -> Result<(), PtyError> {
        self.input.close();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if timeout(CLEANUP_WAIT_TIMEOUT, &mut self.task).await.is_err() {
            self.task.abort();
        }
        Ok(())
    }

    pub(crate) async fn finish_normal(&mut self) -> Result<PtyExit, PtyError> {
        let mut watcher = self.exit_watcher();
        let verdict = watcher.wait().await;
        let _ = self.cleanup().await;
        verdict
    }
}

struct LiveLoopArgs {
    control: RexControl,
    data_ws: WebSocketStream<UnixStream>,
    filter: RexStreamFilter,
    sanitizer: VtQuerySanitizer,
    session_id: String,
    block_id: String,
    initial_output: VecDeque<Vec<u8>>,
    initial_child_exited: Option<i64>,
    block_closed_during_open: bool,
    input_rx: mpsc::Receiver<InputChunk>,
    resize_rx: watch::Receiver<Dimensions>,
    output_tx: mpsc::Sender<RexOutput>,
    output_sem: Arc<Semaphore>,
    output_high_water: Arc<AtomicUsize>,
    exit_tx: watch::Sender<Option<Result<PtyExit, PtyError>>>,
    stop_rx: oneshot::Receiver<()>,
}

async fn run_live_loop(mut args: LiveLoopArgs) {
    let my_client_id = args.control.client_id().map(str::to_owned);
    let mut last_child_exited = args.initial_child_exited;
    let mut needs_reown = false;
    let mut utf8_carry = Utf8Carry::default();
    let mut pending_write = String::new();
    let mut write_in_flight: Option<(String, Instant)> = None;
    let mut pending_resize: Option<Dimensions> = None;
    let mut resize_in_flight: Option<(String, Instant)> = None;
    let mut own_in_flight: Option<(String, Instant)> = None;
    let mut input_closed = false;

    // Drain initial first screen + post-marker output through the bounded output queue first,
    // staying responsive to `stop_rx` and `control` pings while sending.
    let mut pending_output = args.initial_output;

    let mut flush_initial_stopped = false;
    while let Some(chunk) = pending_output.pop_front() {
        let len = u32::try_from(chunk.len()).unwrap_or(1);
        let permit = tokio::select! {
            _ = &mut args.stop_rx => {
                flush_initial_stopped = true;
                break;
            }
            permit = args.output_sem.clone().acquire_many_owned(len) => {
                match permit {
                    Ok(p) => p,
                    Err(_) => {
                        flush_initial_stopped = true;
                        break;
                    }
                }
            }
        };
        record_output_high_water(&args.output_sem, &args.output_high_water);
        if args
            .output_tx
            .send(RexOutput {
                bytes: chunk,
                _permit: permit,
            })
            .await
            .is_err()
        {
            flush_initial_stopped = true;
            break;
        }
    }

    if flush_initial_stopped {
        close_ws_clean(args.data_ws).await;
        args.control.close().await;
        let _ = args.exit_tx.send(Some(Ok(PtyExit::Closed)));
        return;
    }

    if args.block_closed_during_open {
        close_ws_clean(args.data_ws).await;
        args.control.close().await;
        let _ = args
            .exit_tx
            .send(Some(Ok(exit_from_code(last_child_exited))));
        return;
    }

    let mut data_ready_permit: Option<OwnedSemaphorePermit> = None;

    let verdict: Result<PtyExit, PtyError> = loop {
        // Dispatch queued control operations (at most one write, one resize, or one own_block in flight).
        if own_in_flight.is_none()
            && needs_reown
            && (!pending_write.is_empty() || pending_resize.is_some())
            && write_in_flight.is_none()
            && resize_in_flight.is_none()
        {
            match args
                .control
                .send_request(
                    RexMethod::SessionOwnBlock,
                    Some(json!({
                        "session_id": args.session_id,
                        "block_ids": [args.block_id],
                        "mode": "take",
                    })),
                )
                .await
            {
                Ok(id) => own_in_flight = Some((id, Instant::now() + RPC_TIMEOUT)),
                Err(_) => break Err(PtyError::WaitFailed),
            }
        }

        if own_in_flight.is_none() && write_in_flight.is_none() && !pending_write.is_empty() {
            // Coalesce any immediately ready queued input before sending the next single write.
            while !input_closed && pending_write.len() < MAX_WRITE_BATCH_BYTES {
                match args.input_rx.try_recv() {
                    Ok(chunk) => {
                        let (text, dropped) = utf8_carry.push(chunk.bytes());
                        if dropped > 0 {
                            note_drift_by("input", "invalid_utf8", "", None, dropped as u64);
                        }
                        pending_write.push_str(&text);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        input_closed = true;
                        break;
                    }
                }
            }
            let batch = take_utf8_prefix(&mut pending_write, MAX_WRITE_BATCH_BYTES);
            if !batch.is_empty() {
                match args
                    .control
                    .send_request(
                        RexMethod::TerminalWrite,
                        Some(json!({
                            "session_id": args.session_id,
                            "block_id": args.block_id,
                            "args": {"data": batch},
                        })),
                    )
                    .await
                {
                    Ok(id) => write_in_flight = Some((id, Instant::now() + RPC_TIMEOUT)),
                    Err(RexError::TooLarge) => break Err(PtyError::InputClosed),
                    Err(_) => break Err(PtyError::WaitFailed),
                }
            }
        }

        if own_in_flight.is_none()
            && resize_in_flight.is_none()
            && let Some(dims) = pending_resize.take()
        {
            match args
                .control
                .send_request(
                    RexMethod::TerminalResize,
                    Some(json!({
                        "session_id": args.session_id,
                        "block_id": args.block_id,
                        "args": resize_args(dims),
                    })),
                )
                .await
            {
                Ok(id) => resize_in_flight = Some((id, Instant::now() + RPC_TIMEOUT)),
                Err(_) => break Err(PtyError::WaitFailed),
            }
        }

        // Flush any already-decoded output chunks before reading more from `data_ws`.
        if let Some(chunk) = pending_output.pop_front() {
            let len = u32::try_from(chunk.len()).unwrap_or(1);
            let permit = tokio::select! {
                _ = &mut args.stop_rx => break Ok(PtyExit::Closed),
                permit = args.output_sem.clone().acquire_many_owned(len) => {
                    match permit {
                        Ok(p) => p,
                        Err(_) => break Ok(PtyExit::Closed),
                    }
                }
            };
            record_output_high_water(&args.output_sem, &args.output_high_water);
            if args
                .output_tx
                .send(RexOutput {
                    bytes: chunk,
                    _permit: permit,
                })
                .await
                .is_err()
            {
                break Ok(PtyExit::Closed);
            }
            continue;
        }

        let earliest_deadline = [
            own_in_flight.as_ref().map(|(_, d)| *d),
            write_in_flight.as_ref().map(|(_, d)| *d),
            resize_in_flight.as_ref().map(|(_, d)| *d),
        ]
        .into_iter()
        .flatten()
        .min();

        let has_data_room = data_ready_permit.is_some();

        tokio::select! {
            _ = &mut args.stop_rx => {
                break Ok(PtyExit::Closed);
            }
            permit = args.output_sem.clone().acquire_many_owned(MAX_DATA_PAYLOAD as u32), if !has_data_room => {
                match permit {
                    Ok(p) => data_ready_permit = Some(p),
                    Err(_) => break Ok(PtyExit::Closed),
                }
            }
            frame = args.data_ws.next(), if has_data_room => {
                match frame {
                    Some(Ok(Message::Binary(bytes))) => {
                        let segments = match args.filter.push(&bytes) {
                            Ok(segs) => segs,
                            Err(FilterError::ApcTooLarge | FilterError::SnapshotTooLarge) => {
                                break Err(PtyError::WaitFailed);
                            }
                        };
                        let mut produced_output = false;
                        for seg in segments {
                            match seg {
                                StreamSegment::Output(out) => {
                                    let clean = args.sanitizer.push(&out);
                                    if !clean.is_empty() {
                                        produced_output = true;
                                        push_chunked(&mut pending_output, &clean);
                                    }
                                }
                                StreamSegment::Apc(apc) => match apc {
                                    RexApc::Resize { owner, .. } => {
                                        if owner.as_deref() != my_client_id.as_deref() {
                                            needs_reown = true;
                                        }
                                    }
                                    RexApc::ChildExited { exit_code } => {
                                        last_child_exited = Some(exit_code);
                                    }
                                    RexApc::Theme | RexApc::Unknown => {}
                                },
                            }
                        }
                        if produced_output {
                            // Release the reservation permit; exact per-chunk permits are acquired when queueing.
                            data_ready_permit = None;
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        if args.data_ws.flush().await.is_err() {
                            break Err(PtyError::WaitFailed);
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                        if code == 4000 {
                            let trailing_raw = args.filter.finish_ground();
                            let mut trailing = args.sanitizer.push(&trailing_raw);
                            trailing.extend_from_slice(&args.sanitizer.finish());
                            if !trailing.is_empty() {
                                drop(data_ready_permit.take());
                                for chunk in trailing.chunks(MAX_DATA_PAYLOAD) {
                                    if let Ok(permit) = args
                                        .output_sem
                                        .clone()
                                        .acquire_many_owned(chunk.len() as u32)
                                        .await
                                    {
                                        record_output_high_water(
                                            &args.output_sem,
                                            &args.output_high_water,
                                        );
                                        let _ = args
                                            .output_tx
                                            .send(RexOutput {
                                                bytes: chunk.to_vec(),
                                                _permit: permit,
                                            })
                                            .await;
                                    }
                                }
                            }
                            break Ok(exit_from_code(last_child_exited));
                        }
                        break Err(PtyError::WaitFailed);
                    }
                    Some(Ok(Message::Text(_) | Message::Frame(_)))
                    | Some(Err(_))
                    | None => {
                        break Err(PtyError::WaitFailed);
                    }
                }
            }
            msg = args.control.next_message() => {
                match msg {
                    Ok(ControlMessage::Response { id, result }) => {
                        if own_in_flight.as_ref().is_some_and(|(req, _)| *req == id) {
                            own_in_flight = None;
                            match result {
                                Ok(_) => needs_reown = false,
                                Err(RexError::Rpc { ref code })
                                    if matches!(code.as_str(), "session_not_found" | "not_found") =>
                                {
                                    break Ok(exit_from_code(last_child_exited));
                                }
                                Err(_) => break Err(PtyError::WaitFailed),
                            }
                        } else if write_in_flight.as_ref().is_some_and(|(req, _)| *req == id) {
                            write_in_flight = None;
                            match result {
                                Ok(_) => {}
                                Err(RexError::Rpc { ref code })
                                    if matches!(code.as_str(), "session_not_found" | "not_found") =>
                                {
                                    break Ok(exit_from_code(last_child_exited));
                                }
                                Err(RexError::Rpc { ref code })
                                    if matches!(code.as_str(), "bad_request" | "too_large") =>
                                {
                                    break Err(PtyError::InputClosed);
                                }
                                Err(_) => break Err(PtyError::WaitFailed),
                            }
                        } else if resize_in_flight.as_ref().is_some_and(|(req, _)| *req == id) {
                            resize_in_flight = None;
                            match result {
                                Ok(_) => {}
                                Err(RexError::Rpc { ref code })
                                    if matches!(code.as_str(), "session_not_found" | "not_found") =>
                                {
                                    break Ok(exit_from_code(last_child_exited));
                                }
                                Err(_) => break Err(PtyError::WaitFailed),
                            }
                        }
                    }
                    Ok(ControlMessage::Event(ev)) => {
                        if let Some(new_owner) = extract_block_owner_change(&ev, &args.block_id)
                            && new_owner.as_deref() != my_client_id.as_deref()
                        {
                            needs_reown = true;
                        }
                    }
                    Err(_) => break Err(PtyError::WaitFailed),
                }
            }
            chunk = args.input_rx.recv(), if !input_closed => {
                match chunk {
                    Some(chunk) => {
                        let (text, dropped) = utf8_carry.push(chunk.bytes());
                        if dropped > 0 {
                            note_drift_by("input", "invalid_utf8", "", None, dropped as u64);
                        }
                        pending_write.push_str(&text);
                    }
                    None => input_closed = true,
                }
            }
            changed = args.resize_rx.changed() => {
                if changed.is_ok() {
                    pending_resize = Some(*args.resize_rx.borrow());
                }
            }
            _ = async {
                if let Some(deadline) = earliest_deadline {
                    sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                break Err(PtyError::WaitFailed);
            }
        }
    };

    // Publish verdict BEFORE closing queues so daemon sees the authoritative reason.
    let _ = args.exit_tx.send(Some(verdict));
    // Close data WS with status 1000 first, then control WS with status 1000 (Spec 036 §6.5).
    close_ws_clean(args.data_ws).await;
    args.control.close().await;
}

fn exit_from_code(code: Option<i64>) -> PtyExit {
    match code {
        Some(c) if c >= 0 => PtyExit::Exited(u32::try_from(c).unwrap_or(u32::MAX)),
        _ => PtyExit::Closed,
    }
}

fn record_output_high_water(sem: &Semaphore, high_water: &AtomicUsize) {
    let in_use = HOST_PENDING_OUTPUT_BYTES.saturating_sub(sem.available_permits());
    high_water.fetch_max(in_use, Ordering::Relaxed);
}

fn push_chunked(queue: &mut VecDeque<Vec<u8>>, bytes: &[u8]) {
    for chunk in bytes.chunks(MAX_DATA_PAYLOAD) {
        if !chunk.is_empty() {
            queue.push_back(chunk.to_vec());
        }
    }
}

fn take_utf8_prefix(buf: &mut String, max_bytes: usize) -> String {
    if buf.len() <= max_bytes {
        return std::mem::take(buf);
    }
    let cut = buf.floor_char_boundary(max_bytes);
    if cut == 0 {
        return String::new();
    }
    let rest = buf.split_off(cut);
    std::mem::replace(buf, rest)
}

fn extract_block_owner_change(event: &Value, block_id: &str) -> Option<Option<String>> {
    let payload = event.get("payload")?;
    if payload.get("type").and_then(Value::as_str) != Some("session_event") {
        return None;
    }
    let inner = payload.get("payload")?.get("event")?;
    if inner.get("type").and_then(Value::as_str) != Some("block_owner_changed") {
        return None;
    }
    let fields = inner.get("payload")?;
    if fields.get("block_id").and_then(Value::as_str) != Some(block_id) {
        return None;
    }
    Some(
        fields
            .get("owner")
            .and_then(Value::as_str)
            .map(str::to_owned),
    )
}

fn resize_args(size: Dimensions) -> Value {
    let mut args = json!({
        "columns": size.cols,
        "rows": size.rows,
    });
    if size.pixel_width > 0 && size.pixel_height > 0 {
        let cell_w = size.pixel_width / size.cols.max(1);
        let cell_h = size.pixel_height / size.rows.max(1);
        if cell_w >= 1 && cell_h >= 1 {
            args["cell_width_px"] = json!(cell_w);
            args["cell_height_px"] = json!(cell_h);
        }
    }
    args
}

async fn open_data_ws(
    config: &RexConfig,
    ticket_b64: &str,
) -> Result<(WebSocketStream<UnixStream>, u64), RexError> {
    let ticket = URL_SAFE_NO_PAD
        .decode(ticket_b64)
        .map_err(|_| RexError::Protocol)?;
    if ticket.len() != 16 {
        return Err(RexError::Protocol);
    }
    let stream = connect_socket(config).await?;
    let mut req = "ws://localhost/api/data"
        .into_client_request()
        .map_err(|_| RexError::Protocol)?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL_DATA),
    );
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_DATA_WS_FRAME))
        .max_frame_size(Some(MAX_DATA_WS_FRAME));
    let (mut ws, response) = timeout(
        DATA_HANDSHAKE_TIMEOUT,
        client_async_with_config(req, stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| RexError::Timeout)?
    .map_err(|_| RexError::DataLost)?;

    let agreed = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok());
    if agreed != Some(SUBPROTOCOL_DATA) {
        return Err(RexError::Protocol);
    }

    let mut hello = [0_u8; 17];
    hello[0] = 0x01;
    hello[1..17].copy_from_slice(&ticket);
    timeout(
        DATA_HANDSHAKE_TIMEOUT,
        ws.send(Message::Binary(hello.to_vec().into())),
    )
    .await
    .map_err(|_| RexError::Timeout)?
    .map_err(|_| RexError::DataLost)?;

    let nonce = timeout(DATA_HANDSHAKE_TIMEOUT, read_data_welcome(&mut ws))
        .await
        .map_err(|_| RexError::Timeout)??;
    Ok((ws, nonce))
}

async fn read_data_welcome(ws: &mut WebSocketStream<UnixStream>) -> Result<u64, RexError> {
    loop {
        let frame = match ws.next().await {
            Some(Ok(frame)) => frame,
            Some(Err(_)) | None => return Err(RexError::DataLost),
        };
        match frame {
            Message::Binary(bytes) => {
                if bytes.len() == 32 && bytes[0] == 0x81 {
                    let nonce =
                        u64::from_le_bytes(bytes[24..32].try_into().expect("8-byte nonce slice"));
                    if nonce == 0 {
                        return Err(RexError::Protocol);
                    }
                    return Ok(nonce);
                }
                if bytes.len() >= 2 && bytes[0] == 0x82 {
                    return Err(map_data_reject(bytes[1]));
                }
                return Err(RexError::Protocol);
            }
            Message::Ping(_) => {
                ws.flush().await.map_err(|_| RexError::DataLost)?;
            }
            Message::Pong(_) => {}
            Message::Close(frame) => {
                let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                return Err(match code {
                    1008 | 4000 => RexError::TargetGone,
                    _ => RexError::DataLost,
                });
            }
            Message::Text(_) | Message::Frame(_) => return Err(RexError::Protocol),
        }
    }
}

pub(crate) fn map_data_reject(reason: u8) -> RexError {
    match reason {
        0x01 | 0x03 | 0x07 => RexError::TargetGone,
        _ => RexError::DataLost,
    }
}

struct InitialResize {
    cols: u16,
    rows: u16,
}

async fn skip_snapshot(
    data_ws: &mut WebSocketStream<UnixStream>,
    control: &mut RexControl,
    filter: &mut RexStreamFilter,
    sanitizer: &mut VtQuerySanitizer,
    post_marker_bytes: &mut Vec<u8>,
    saw_child_exited: &mut Option<i64>,
) -> Result<InitialResize, RexError> {
    let deadline = Instant::now() + SNAPSHOT_SKIP_TIMEOUT;
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => return Err(RexError::Timeout),
            ctrl = control.next_message() => {
                if ctrl.is_err() {
                    return Err(RexError::DataLost);
                }
            }
            frame = data_ws.next() => {
                match frame {
                    Some(Ok(Message::Binary(bytes))) => {
                        let segments = filter.push(&bytes).map_err(|_| RexError::DataLost)?;
                        let mut found_resize = None;
                        for seg in segments {
                            match seg {
                                StreamSegment::Apc(RexApc::Resize { cols, rows, .. }) => {
                                    if found_resize.is_none() {
                                        found_resize = Some(InitialResize { cols, rows });
                                    }
                                }
                                StreamSegment::Apc(RexApc::ChildExited { exit_code }) => {
                                    *saw_child_exited = Some(exit_code);
                                }
                                StreamSegment::Output(out) => {
                                    if found_resize.is_some() {
                                        let clean = sanitizer.push(&out);
                                        append_bounded(post_marker_bytes, &clean)?;
                                    }
                                }
                                StreamSegment::Apc(RexApc::Theme | RexApc::Unknown) => {}
                            }
                        }
                        if let Some(resize) = found_resize {
                            return Ok(resize);
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        data_ws.flush().await.map_err(|_| RexError::DataLost)?;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                        return Err(match code {
                            1008 | 4000 => RexError::TargetGone,
                            _ => RexError::DataLost,
                        });
                    }
                    Some(Ok(Message::Text(_) | Message::Frame(_)))
                    | Some(Err(_))
                    | None => return Err(RexError::DataLost),
                }
            }
        }
    }
}

enum ResizeWaitOutcome {
    Matched,
    TimedOut,
    BlockClosed,
}

async fn wait_for_resize_marker(
    data_ws: &mut WebSocketStream<UnixStream>,
    control: &mut RexControl,
    filter: &mut RexStreamFilter,
    sanitizer: &mut VtQuerySanitizer,
    target: Dimensions,
    post_marker_bytes: &mut Vec<u8>,
    saw_child_exited: &mut Option<i64>,
) -> Result<ResizeWaitOutcome, RexError> {
    let deadline = Instant::now() + RESIZE_MARKER_TIMEOUT;
    loop {
        tokio::select! {
            _ = sleep_until(deadline) => return Ok(ResizeWaitOutcome::TimedOut),
            ctrl = control.next_message() => {
                if ctrl.is_err() {
                    return Err(RexError::DataLost);
                }
            }
            frame = data_ws.next() => {
                match frame {
                    Some(Ok(Message::Binary(bytes))) => {
                        let segments = filter.push(&bytes).map_err(|_| RexError::DataLost)?;
                        let mut matched = false;
                        for seg in segments {
                            match seg {
                                StreamSegment::Apc(RexApc::Resize { cols, rows, .. })
                                    if cols == target.cols && rows == target.rows =>
                                {
                                    // Drop bytes from before our resize; Step 6's `format(vt)` covers them.
                                    post_marker_bytes.clear();
                                    sanitizer.reset();
                                    matched = true;
                                }
                                StreamSegment::Apc(RexApc::ChildExited { exit_code }) => {
                                    *saw_child_exited = Some(exit_code);
                                }
                                StreamSegment::Output(out) => {
                                    let clean = sanitizer.push(&out);
                                    append_bounded(post_marker_bytes, &clean)?;
                                }
                                StreamSegment::Apc(_) => {}
                            }
                        }
                        if matched {
                            return Ok(ResizeWaitOutcome::Matched);
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        data_ws.flush().await.map_err(|_| RexError::DataLost)?;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                        if code == 4000 {
                            return Ok(ResizeWaitOutcome::BlockClosed);
                        }
                        return Err(RexError::DataLost);
                    }
                    Some(Ok(Message::Text(_) | Message::Frame(_)))
                    | Some(Err(_))
                    | None => return Err(RexError::DataLost),
                }
            }
        }
    }
}

fn append_bounded(buf: &mut Vec<u8>, extra: &[u8]) -> Result<(), RexError> {
    if buf.len().saturating_add(extra.len()) > MAX_POST_MARKER_BUFFER {
        return Err(RexError::DataLost);
    }
    buf.extend_from_slice(extra);
    Ok(())
}

async fn fetch_first_screen_vt(
    control: &mut RexControl,
    session_id: &str,
    block_id: &str,
) -> Result<Vec<u8>, RexError> {
    let chunk_limit = (control.max_message_bytes() / 2).clamp(32 * 1024, 256 * 1024);
    let reply = control
        .call(
            RexMethod::TerminalFormat,
            Some(json!({
                "session_id": session_id,
                "block_id": block_id,
                "args": {
                    "format": "vt",
                    "extra_cursor": true,
                    "extra_style": true,
                    "extra_modes": true,
                    "extra_scrolling_region": true,
                    "extra_keyboard": true,
                    "extra_kitty_keyboard": true,
                    "extra_charsets": true,
                    "max_bytes": chunk_limit,
                }
            })),
            RPC_TIMEOUT,
        )
        .await?;

    let content = reply
        .get("content")
        .and_then(Value::as_str)
        .ok_or(RexError::Protocol)?;
    let blob_id = reply.get("id").and_then(Value::as_u64);
    let total = reply
        .get("total")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());

    let Some(id) = blob_id else {
        // Whole output arrived in one reply.
        if content.len() <= FIRST_SCREEN_MAX_BYTES {
            return Ok(content.as_bytes().to_vec());
        }
        let start = content.floor_char_boundary(content.len() - FIRST_SCREEN_MAX_BYTES);
        return Ok(assemble_vt_tail(content, &content[start..]));
    };

    let total_bytes = total.unwrap_or(content.len());
    let tail_start = total_bytes.saturating_sub(FIRST_SCREEN_MAX_BYTES);

    if tail_start <= content.len() {
        let mut full = content.to_owned();
        let mut offset = content.len();
        for _ in 0..FIRST_SCREEN_MAX_BLOB_READS {
            let chunk = control
                .call(
                    RexMethod::TerminalBlobRead,
                    Some(json!({
                        "session_id": session_id,
                        "block_id": block_id,
                        "args": {
                            "id": id,
                            "offset": offset,
                            "max_bytes": chunk_limit,
                        }
                    })),
                    RPC_TIMEOUT,
                )
                .await?;
            let data = chunk
                .get("data")
                .and_then(Value::as_str)
                .ok_or(RexError::Protocol)?;
            full.push_str(data);
            offset = offset.saturating_add(data.len());
            if chunk.get("eof").and_then(Value::as_bool) == Some(true) || data.is_empty() {
                break;
            }
        }
        if full.len() <= FIRST_SCREEN_MAX_BYTES {
            Ok(full.into_bytes())
        } else {
            let start = full.floor_char_boundary(full.len() - FIRST_SCREEN_MAX_BYTES);
            Ok(assemble_vt_tail(content, &full[start..]))
        }
    } else {
        let mut tail = String::new();
        let mut offset = tail_start;
        for _ in 0..FIRST_SCREEN_MAX_BLOB_READS {
            let chunk = control
                .call(
                    RexMethod::TerminalBlobRead,
                    Some(json!({
                        "session_id": session_id,
                        "block_id": block_id,
                        "args": {
                            "id": id,
                            "offset": offset,
                            "max_bytes": chunk_limit,
                        }
                    })),
                    RPC_TIMEOUT,
                )
                .await?;
            let data = chunk
                .get("data")
                .and_then(Value::as_str)
                .ok_or(RexError::Protocol)?;
            tail.push_str(data);
            offset = offset.saturating_add(data.len());
            if chunk.get("eof").and_then(Value::as_bool) == Some(true) || data.is_empty() {
                break;
            }
        }
        Ok(assemble_vt_tail(content, &tail))
    }
}

/// Preserves Ghostty's leading terminal-mode setup sequences (`extra_modes`, `extra_keyboard`,
/// `extra_kitty_keyboard`, `extra_charsets`, `extra_scrolling_region`) from byte 0 of `head`
/// while cutting `tail` cleanly past the first `\n` so mid-UTF-8 replacement chars and partial
/// lines are discarded. Every subsequent Ghostty `format(vt)` line emits its own full SGR style.
pub(crate) fn assemble_vt_tail(head: &str, tail: &str) -> Vec<u8> {
    let prefix = extract_vt_mode_prefix(head);
    let body = match tail.find('\n') {
        Some(nl) => &tail[nl + 1..],
        None => tail,
    };
    let mut out = Vec::with_capacity(prefix.len() + body.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

pub(crate) fn extract_vt_mode_prefix(head: &str) -> &str {
    let bytes = head.as_bytes();
    let limit = bytes.len().min(MAX_VT_MODE_PREFIX_BYTES);
    let mut i = 0;
    while i < limit && bytes[i] == 0x1b {
        if i + 1 >= limit {
            break;
        }
        match bytes[i + 1] {
            b'[' => {
                // CSI sequence: parameter bytes 0x30..=0x3f, intermediate 0x20..=0x2f, final 0x40..=0x7e.
                let mut j = i + 2;
                while j < limit && (0x20..=0x3f).contains(&bytes[j]) {
                    j += 1;
                }
                if j >= limit || !(0x40..=0x7e).contains(&bytes[j]) {
                    break;
                }
                let final_byte = bytes[j];
                // Stop before SGR (`m`) or cursor positioning (`H`/`f`) — those belong to line/screen content.
                if matches!(final_byte, b'h' | b'l' | b'u' | b'r') {
                    i = j + 1;
                } else {
                    break;
                }
            }
            b'(' | b')' | b'*' | b'+' => {
                // Charset designation: ESC ( X
                if i + 2 < limit && (0x20..=0x7e).contains(&bytes[i + 2]) {
                    i += 3;
                } else {
                    break;
                }
            }
            b'=' | b'>' => {
                // Application / normal keypad mode
                i += 2;
            }
            _ => break,
        }
    }
    &head[..i]
}

async fn close_ws_clean(mut ws: WebSocketStream<UnixStream>) {
    let _ = timeout(
        CLOSE_TIMEOUT,
        ws.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        })),
    )
    .await;
}

/// Spec 036 §6.6 error mapping for control-phase open failures.
pub(crate) fn map_open_control_error(err: RexError) -> PtyError {
    match err {
        RexError::TargetGone => PtyError::SessionUnavailable,
        RexError::NotRunning
        | RexError::UnsupportedRevision
        | RexError::Unavailable
        | RexError::Protocol
        | RexError::Timeout
        | RexError::TooLarge
        | RexError::Closed(_)
        | RexError::Rpc { .. } => PtyError::ProviderUnavailable,
        RexError::DataLost => PtyError::WaitFailed,
    }
}

pub(crate) fn map_open_data_connect_error(err: RexError) -> PtyError {
    match err {
        RexError::Rpc { ref code }
            if matches!(code.as_str(), "not_found" | "session_not_found") =>
        {
            PtyError::SessionUnavailable
        }
        RexError::TargetGone => PtyError::SessionUnavailable,
        _ => PtyError::WaitFailed,
    }
}

pub(crate) fn map_open_data_ws_error(err: RexError) -> PtyError {
    match err {
        RexError::TargetGone => PtyError::SessionUnavailable,
        RexError::NotRunning | RexError::Unavailable => PtyError::ProviderUnavailable,
        _ => PtyError::WaitFailed,
    }
}

pub(crate) fn map_open_stream_error(err: RexError) -> PtyError {
    match err {
        RexError::TargetGone => PtyError::SessionUnavailable,
        _ => PtyError::WaitFailed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RexApc {
    Resize {
        cols: u16,
        rows: u16,
        owner: Option<String>,
    },
    Theme,
    ChildExited {
        exit_code: i64,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StreamSegment {
    Output(Vec<u8>),
    Apc(RexApc),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterError {
    SnapshotTooLarge,
    ApcTooLarge,
}

enum FilterState {
    Ground { tail: Vec<u8> },
    InApc { body: Vec<u8> },
}

/// Streaming O(1)-memory snapshot skipper and nonce-authenticated `rex1` APC stripper.
///
/// Only APCs starting with the exact channel nonce (`ESC _ rex1;<nonce>;`) are intercepted and
/// stripped. Program-printed look-alikes with any other nonce pass through untouched.
pub(crate) struct RexStreamFilter {
    prefix: Vec<u8>,
    state: FilterState,
    skipping_snapshot: bool,
    dropped_snapshot_bytes: usize,
    max_snapshot_bytes: usize,
    max_apc_bytes: usize,
    version: Option<String>,
}

impl RexStreamFilter {
    pub(crate) fn new(nonce: u64, version: Option<String>) -> Self {
        Self::with_bounds(nonce, version, MAX_SNAPSHOT_BYTES, MAX_APC_BYTES)
    }

    pub(crate) fn with_bounds(
        nonce: u64,
        version: Option<String>,
        max_snapshot_bytes: usize,
        max_apc_bytes: usize,
    ) -> Self {
        Self {
            prefix: format!("\x1b_rex1;{nonce};").into_bytes(),
            state: FilterState::Ground { tail: Vec::new() },
            skipping_snapshot: true,
            dropped_snapshot_bytes: 0,
            max_snapshot_bytes,
            max_apc_bytes,
            version,
        }
    }

    pub(crate) fn push(&mut self, incoming: &[u8]) -> Result<Vec<StreamSegment>, FilterError> {
        let mut segments = Vec::new();
        let mut cursor = incoming;

        while !cursor.is_empty() {
            match &mut self.state {
                FilterState::Ground { tail } => {
                    let mut combined = Vec::with_capacity(tail.len() + cursor.len());
                    combined.extend_from_slice(tail);
                    combined.extend_from_slice(cursor);
                    tail.clear();

                    if let Some(pos) = find_subslice(&combined, &self.prefix) {
                        if pos > 0 {
                            if self.skipping_snapshot {
                                self.dropped_snapshot_bytes =
                                    self.dropped_snapshot_bytes.saturating_add(pos);
                                if self.dropped_snapshot_bytes > self.max_snapshot_bytes {
                                    return Err(FilterError::SnapshotTooLarge);
                                }
                            } else {
                                segments.push(StreamSegment::Output(combined[..pos].to_vec()));
                            }
                        }
                        let after = pos + self.prefix.len();
                        let remaining_from_incoming = combined.len() - after;
                        // `after` is strictly within `combined`; compute slice in `incoming`.
                        let advance = cursor.len() - remaining_from_incoming;
                        cursor = &cursor[advance..];
                        self.state = FilterState::InApc { body: Vec::new() };
                    } else {
                        let keep = longest_prefix_suffix(&combined, &self.prefix);
                        let emit_len = combined.len() - keep;
                        if emit_len > 0 {
                            if self.skipping_snapshot {
                                self.dropped_snapshot_bytes =
                                    self.dropped_snapshot_bytes.saturating_add(emit_len);
                                if self.dropped_snapshot_bytes > self.max_snapshot_bytes {
                                    return Err(FilterError::SnapshotTooLarge);
                                }
                            } else {
                                segments.push(StreamSegment::Output(combined[..emit_len].to_vec()));
                            }
                        }
                        tail.extend_from_slice(&combined[emit_len..]);
                        cursor = &[];
                    }
                }
                FilterState::InApc { body } => {
                    // Search for ESC \ (0x1b 0x5c), allowing ESC at end of previous chunk.
                    let prev_len = body.len();
                    let take = cursor.len().min(
                        self.max_apc_bytes
                            .saturating_add(2)
                            .saturating_sub(prev_len)
                            .saturating_add(1),
                    );
                    body.extend_from_slice(&cursor[..take]);
                    let search_start = prev_len.saturating_sub(1);
                    if let Some(rel) = find_subslice(&body[search_start..], b"\x1b\\") {
                        let st_pos = search_start + rel;
                        if st_pos > self.max_apc_bytes {
                            return Err(FilterError::ApcTooLarge);
                        }
                        let consumed_in_body = st_pos + 2;
                        let consumed_from_cursor = consumed_in_body - prev_len;
                        let apc = parse_rex_apc(&body[..st_pos], self.version.as_deref());
                        if self.skipping_snapshot && matches!(apc, RexApc::Resize { .. }) {
                            self.skipping_snapshot = false;
                        }
                        segments.push(StreamSegment::Apc(apc));
                        cursor = &cursor[consumed_from_cursor..];
                        self.state = FilterState::Ground { tail: Vec::new() };
                    } else {
                        if body.len() > self.max_apc_bytes + 1 {
                            return Err(FilterError::ApcTooLarge);
                        }
                        cursor = &cursor[take..];
                    }
                }
            }
        }
        Ok(segments)
    }

    /// Flushes any buffered partial-prefix bytes when the stream ends cleanly.
    pub(crate) fn finish_ground(&mut self) -> Vec<u8> {
        if self.skipping_snapshot {
            return Vec::new();
        }
        match &mut self.state {
            FilterState::Ground { tail } => std::mem::take(tail),
            FilterState::InApc { .. } => Vec::new(),
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Length of the longest proper prefix of `needle` that matches a suffix of `data`.
fn longest_prefix_suffix(data: &[u8], needle: &[u8]) -> usize {
    let max = (needle.len().saturating_sub(1)).min(data.len());
    for len in (1..=max).rev() {
        if data[data.len() - len..] == needle[..len] {
            return len;
        }
    }
    0
}

fn parse_rex_apc(bytes: &[u8], version: Option<&str>) -> RexApc {
    let Some(val) = parse_bounded_json(bytes) else {
        note_drift("data_apc", "invalid", "", version);
        return RexApc::Unknown;
    };
    let Some(kind) = val.get("type").and_then(Value::as_str) else {
        note_drift("data_apc", "invalid", "", version);
        return RexApc::Unknown;
    };
    match kind {
        "resize" => {
            let cols = val
                .get("cols")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let rows = val
                .get("rows")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(0);
            let owner = val.get("owner").and_then(Value::as_str).map(str::to_owned);
            RexApc::Resize { cols, rows, owner }
        }
        "theme" => RexApc::Theme,
        "child_exited" => {
            let exit_code = val.get("exit_code").and_then(Value::as_i64).unwrap_or(-1);
            RexApc::ChildExited { exit_code }
        }
        other => {
            note_drift("data_apc", "unknown_event", other, version);
            RexApc::Unknown
        }
    }
}

/// Carries an incomplete trailing UTF-8 sequence (at most 3 bytes) across terminal input frames
/// and drops invalid non-UTF-8 bytes with an exact count for Spec 017 drift accounting (§6.4).
#[derive(Debug, Default)]
pub(crate) struct Utf8Carry {
    carry: Vec<u8>,
}

impl Utf8Carry {
    pub(crate) fn push(&mut self, incoming: &[u8]) -> (String, usize) {
        let mut buf = Vec::with_capacity(self.carry.len() + incoming.len());
        buf.extend_from_slice(&self.carry);
        buf.extend_from_slice(incoming);
        self.carry.clear();

        let mut out = String::new();
        let mut dropped = 0_usize;
        let mut rest = buf.as_slice();
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        out.push_str(
                            std::str::from_utf8(&rest[..valid_len]).expect("validated UTF-8"),
                        );
                    }
                    rest = &rest[valid_len..];
                    match err.error_len() {
                        Some(bad_len) => {
                            dropped += bad_len;
                            rest = &rest[bad_len..];
                        }
                        None => {
                            // Incomplete trailing scalar (1..=3 bytes); carry to next frame.
                            self.carry.extend_from_slice(rest);
                            break;
                        }
                    }
                }
            }
        }
        (out, dropped)
    }
}

/// Maximum CSI bytes buffered while checking whether a sequence is a terminal query.
const MAX_CSI_BYTES: usize = 256;
/// Maximum OSC bytes buffered for color-query inspection (`OSC 4/5/10..19/21`).
const MAX_OSC_BUFFERED_BYTES: usize = 4096;
/// Maximum bytes skipped in a single dropped OSC/DCS/APC string before returning to ground.
const MAX_DROPPED_STRING_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SanitizerState {
    Ground,
    Esc,
    Csi {
        buf: Vec<u8>,
    },
    OscHead {
        buf: Vec<u8>,
    },
    OscBuffer {
        code: u32,
        payload_start: usize,
        buf: Vec<u8>,
        saw_esc: bool,
    },
    OscDrop {
        saw_esc: bool,
        dropped: usize,
    },
    OscPassthrough {
        saw_esc: bool,
    },
    DcsHead {
        buf: Vec<u8>,
        saw_esc: bool,
    },
    DcsDrop {
        saw_esc: bool,
        dropped: usize,
    },
    DcsPassthrough {
        saw_esc: bool,
    },
    ApcHead {
        buf: Vec<u8>,
        saw_esc: bool,
    },
    ApcDrop {
        saw_esc: bool,
        dropped: usize,
    },
    ApcPassthrough {
        saw_esc: bool,
    },
}

/// Streaming VT query sanitizer for Rex's `/api/data` terminal stream.
///
/// Rex Server runs its own server-side libghostty terminal emulator that answers every VT query
/// (`DSR 5n/6n/DECXCPR`, `DECRQM`, `OSC 4/5/10..19/21`, `OSC 52;?`, `OSC 7501;?`, `OSC 5522`,
/// `OSC 72`, Kitty keyboard `?u`, `DA1/DA2/DA3`, `DECID`, `XTVERSION`, `DECRQSS`, `XTGETTCAP`,
/// `DECRQCRA`, `XTWINOPS` reports, mode 2033/2048 reports, Kitty graphics/glyph APCs) directly to
/// the PTY while forwarding raw PTY output verbatim to connected `/api/data` clients. Leaving those
/// queries in the stream causes remote Ciao clients (`GhosttyVTEngine`) to send duplicate replies
/// one RTT later — e.g. `agy`'s `/exit` emits `CSI 6 n`, receives Rex's immediate reply, exits back
/// to the shell, and Ciao's late `CSI <row>;<col> R` lands directly in `zsh`.
///
/// Every state-mutating and display sequence — including `OSC 7501` status reports, `OSC 52`
/// clipboard writes, `OSC 8` hyperlinks, `OSC 7` pwd, `OSC 133` semantic prompts, `CSI >4n`,
/// `CSI !p`, `CSI >5u`/`<1u`, `CSI 0 q`, and non-query APCs — passes through untouched.
#[derive(Debug)]
pub(crate) struct VtQuerySanitizer {
    state: SanitizerState,
}

impl VtQuerySanitizer {
    pub(crate) fn new() -> Self {
        Self {
            state: SanitizerState::Ground,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.state = SanitizerState::Ground;
    }

    pub(crate) fn push(&mut self, incoming: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(incoming.len());
        let mut i = 0;
        while i < incoming.len() {
            if matches!(self.state, SanitizerState::Ground) {
                let rest = &incoming[i..];
                match rest.iter().position(|&b| b == 0x1b) {
                    Some(pos) => {
                        out.extend_from_slice(&rest[..pos]);
                        i += pos + 1;
                        self.state = SanitizerState::Esc;
                    }
                    None => {
                        out.extend_from_slice(rest);
                        break;
                    }
                }
                continue;
            }
            let b = incoming[i];
            i += 1;
            self.step(b, &mut out);
        }
        out
    }

    /// Flushes any buffered incomplete sequence when the stream closes cleanly.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        match std::mem::replace(&mut self.state, SanitizerState::Ground) {
            SanitizerState::Ground
            | SanitizerState::OscDrop { .. }
            | SanitizerState::DcsDrop { .. }
            | SanitizerState::ApcDrop { .. } => {}
            SanitizerState::Esc => out.push(0x1b),
            SanitizerState::Csi { buf } | SanitizerState::OscHead { buf } => {
                out.extend_from_slice(&buf);
            }
            SanitizerState::OscBuffer { buf, saw_esc, .. }
            | SanitizerState::DcsHead { buf, saw_esc }
            | SanitizerState::ApcHead { buf, saw_esc } => {
                out.extend_from_slice(&buf);
                if saw_esc {
                    out.push(0x1b);
                }
            }
            SanitizerState::OscPassthrough { saw_esc }
            | SanitizerState::DcsPassthrough { saw_esc }
            | SanitizerState::ApcPassthrough { saw_esc } => {
                if saw_esc {
                    out.push(0x1b);
                }
            }
        }
        out
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        // Loop only when an unexpected ESC aborts an in-progress string and hands the following
        // byte directly to `Esc` (at most one re-dispatch per input byte).
        loop {
            match std::mem::replace(&mut self.state, SanitizerState::Ground) {
                SanitizerState::Ground => {
                    if b == 0x1b {
                        self.state = SanitizerState::Esc;
                    } else {
                        out.push(b);
                    }
                    return;
                }
                SanitizerState::Esc => {
                    match b {
                        b'[' => {
                            let mut buf = Vec::with_capacity(16);
                            buf.extend_from_slice(b"\x1b[");
                            self.state = SanitizerState::Csi { buf };
                        }
                        b']' => {
                            let mut buf = Vec::with_capacity(32);
                            buf.extend_from_slice(b"\x1b]");
                            self.state = SanitizerState::OscHead { buf };
                        }
                        b'P' => {
                            let mut buf = Vec::with_capacity(8);
                            buf.extend_from_slice(b"\x1bP");
                            self.state = SanitizerState::DcsHead {
                                buf,
                                saw_esc: false,
                            };
                        }
                        b'_' => {
                            let mut buf = Vec::with_capacity(12);
                            buf.extend_from_slice(b"\x1b_");
                            self.state = SanitizerState::ApcHead {
                                buf,
                                saw_esc: false,
                            };
                        }
                        // DECID (ESC Z): primary device attributes query.
                        b'Z' => {}
                        0x1b => {
                            out.push(0x1b);
                            self.state = SanitizerState::Esc;
                        }
                        other => {
                            out.push(0x1b);
                            out.push(other);
                        }
                    }
                    return;
                }
                SanitizerState::Csi { mut buf } => {
                    match b {
                        0x1b => {
                            out.extend_from_slice(&buf);
                            self.state = SanitizerState::Esc;
                        }
                        0x18 | 0x1a => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                        }
                        0x00..=0x17 | 0x19 | 0x1c..=0x1f => {
                            // ECMA-48 executes C0 controls inside CSI without ending the sequence.
                            out.push(b);
                            self.state = SanitizerState::Csi { buf };
                        }
                        0x20..=0x3f => {
                            buf.push(b);
                            if buf.len() >= MAX_CSI_BYTES {
                                out.extend_from_slice(&buf);
                            } else {
                                self.state = SanitizerState::Csi { buf };
                            }
                        }
                        0x40..=0x7e => {
                            buf.push(b);
                            filter_csi(&buf, out);
                        }
                        _ => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                        }
                    }
                    return;
                }
                SanitizerState::OscHead { mut buf } => {
                    let digits = buf.len().saturating_sub(2);
                    if b.is_ascii_digit() && digits < 8 {
                        buf.push(b);
                        self.state = SanitizerState::OscHead { buf };
                        return;
                    }
                    if b == b';' && digits > 0 {
                        let code = std::str::from_utf8(&buf[2..])
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok());
                        buf.push(b';');
                        match code {
                            // Kitty DnD (72) and Clipboard (5522) reply via write_pty.
                            // Rex already consumed the OSC 7577 resume report. Its command
                            // and environment have no display role and must stay local.
                            Some(72 | 5522 | 7577) => {
                                self.state = SanitizerState::OscDrop {
                                    saw_esc: false,
                                    dropped: buf.len(),
                                };
                            }
                            Some(code @ (4 | 5 | 10..=19 | 21 | 52 | 7501)) => {
                                let payload_start = buf.len();
                                self.state = SanitizerState::OscBuffer {
                                    code,
                                    payload_start,
                                    buf,
                                    saw_esc: false,
                                };
                            }
                            _ => {
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::OscPassthrough { saw_esc: false };
                            }
                        }
                        return;
                    }
                    match b {
                        0x07 | 0x18 | 0x1a => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                        }
                        0x1b => {
                            out.extend_from_slice(&buf);
                            self.state = SanitizerState::Esc;
                        }
                        _ => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                            self.state = SanitizerState::OscPassthrough { saw_esc: false };
                        }
                    }
                    return;
                }
                SanitizerState::OscBuffer {
                    code,
                    payload_start,
                    mut buf,
                    saw_esc,
                } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                filter_osc(code, payload_start, &buf, b"\x1b\\", out);
                                return;
                            }
                            0x1b => {
                                out.extend_from_slice(&buf);
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                // Aborted OSC followed by a fresh ESC sequence: flush the aborted
                                // bytes and re-dispatch `b` in `Esc`.
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x07 => {
                            filter_osc(code, payload_start, &buf, b"\x07", out);
                            return;
                        }
                        0x18 | 0x1a => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::OscBuffer {
                                code,
                                payload_start,
                                buf,
                                saw_esc: true,
                            };
                            return;
                        }
                        _ => {
                            // Fast-passthrough for non-query `OSC 7501` reports and `OSC 52` writes
                            // so large clipboard copies or status reports are streamed immediately.
                            let payload = &buf[payload_start..];
                            let must_passthrough = match code {
                                7501 => !payload.is_empty() || b != b'?',
                                52 => {
                                    if let Some(sep) = payload.iter().position(|&c| c == b';') {
                                        let data = &payload[sep + 1..];
                                        !data.is_empty() || b != b'?'
                                    } else {
                                        payload.len() >= 64
                                    }
                                }
                                _ => buf.len() >= MAX_OSC_BUFFERED_BYTES,
                            };
                            if must_passthrough {
                                out.extend_from_slice(&buf);
                                out.push(b);
                                self.state = SanitizerState::OscPassthrough { saw_esc: false };
                            } else {
                                buf.push(b);
                                self.state = SanitizerState::OscBuffer {
                                    code,
                                    payload_start,
                                    buf,
                                    saw_esc: false,
                                };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::OscDrop { saw_esc, dropped } => {
                    if saw_esc {
                        match b {
                            b'\\' => return,
                            0x1b => {
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x07 => return,
                        0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::OscDrop {
                                saw_esc: true,
                                dropped: dropped.saturating_add(1),
                            };
                            return;
                        }
                        _ => {
                            let next = dropped.saturating_add(1);
                            if next < MAX_DROPPED_STRING_BYTES {
                                self.state = SanitizerState::OscDrop {
                                    saw_esc: false,
                                    dropped: next,
                                };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::OscPassthrough { saw_esc } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                out.extend_from_slice(b"\x1b\\");
                                return;
                            }
                            0x1b => {
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x07 | 0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::OscPassthrough { saw_esc: true };
                            return;
                        }
                        _ => {
                            out.push(b);
                            self.state = SanitizerState::OscPassthrough { saw_esc: false };
                            return;
                        }
                    }
                }
                SanitizerState::DcsHead { mut buf, saw_esc } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                out.extend_from_slice(&buf);
                                out.extend_from_slice(b"\x1b\\");
                                return;
                            }
                            0x1b => {
                                out.extend_from_slice(&buf);
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::DcsHead { buf, saw_esc: true };
                            return;
                        }
                        _ => {
                            buf.push(b);
                            let payload = &buf[2..];
                            // DECRQSS (`ESC P $ q`) and XTGETTCAP (`ESC P + q`).
                            if payload == b"$q" || payload == b"+q" {
                                self.state = SanitizerState::DcsDrop {
                                    saw_esc: false,
                                    dropped: buf.len(),
                                };
                            } else if b"$q".starts_with(payload) || b"+q".starts_with(payload) {
                                self.state = SanitizerState::DcsHead {
                                    buf,
                                    saw_esc: false,
                                };
                            } else {
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::DcsPassthrough { saw_esc: false };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::DcsDrop { saw_esc, dropped } => {
                    if saw_esc {
                        match b {
                            b'\\' => return,
                            0x1b => {
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::DcsDrop {
                                saw_esc: true,
                                dropped: dropped.saturating_add(1),
                            };
                            return;
                        }
                        _ => {
                            let next = dropped.saturating_add(1);
                            if next < MAX_DROPPED_STRING_BYTES {
                                self.state = SanitizerState::DcsDrop {
                                    saw_esc: false,
                                    dropped: next,
                                };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::DcsPassthrough { saw_esc } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                out.extend_from_slice(b"\x1b\\");
                                return;
                            }
                            0x1b => {
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::DcsPassthrough { saw_esc: true };
                            return;
                        }
                        _ => {
                            out.push(b);
                            self.state = SanitizerState::DcsPassthrough { saw_esc: false };
                            return;
                        }
                    }
                }
                SanitizerState::ApcHead { mut buf, saw_esc } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                out.extend_from_slice(&buf);
                                out.extend_from_slice(b"\x1b\\");
                                return;
                            }
                            0x1b => {
                                out.extend_from_slice(&buf);
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.extend_from_slice(&buf);
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::ApcHead { buf, saw_esc: true };
                            return;
                        }
                        _ => {
                            buf.push(b);
                            let payload = &buf[2..];
                            // Kitty graphics (`ESC _ G ...`) and Ghostty glyph protocol (`ESC _ 25a1;...`).
                            if payload == b"G" || payload == b"25a1;" {
                                self.state = SanitizerState::ApcDrop {
                                    saw_esc: false,
                                    dropped: buf.len(),
                                };
                            } else if b"25a1;".starts_with(payload) {
                                self.state = SanitizerState::ApcHead {
                                    buf,
                                    saw_esc: false,
                                };
                            } else {
                                out.extend_from_slice(&buf);
                                self.state = SanitizerState::ApcPassthrough { saw_esc: false };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::ApcDrop { saw_esc, dropped } => {
                    if saw_esc {
                        match b {
                            b'\\' => return,
                            0x1b => {
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::ApcDrop {
                                saw_esc: true,
                                dropped: dropped.saturating_add(1),
                            };
                            return;
                        }
                        _ => {
                            let next = dropped.saturating_add(1);
                            if next < MAX_DROPPED_STRING_BYTES {
                                self.state = SanitizerState::ApcDrop {
                                    saw_esc: false,
                                    dropped: next,
                                };
                            }
                            return;
                        }
                    }
                }
                SanitizerState::ApcPassthrough { saw_esc } => {
                    if saw_esc {
                        match b {
                            b'\\' => {
                                out.extend_from_slice(b"\x1b\\");
                                return;
                            }
                            0x1b => {
                                out.push(0x1b);
                                self.state = SanitizerState::Esc;
                                return;
                            }
                            _ => {
                                self.state = SanitizerState::Esc;
                                continue;
                            }
                        }
                    }
                    match b {
                        0x18 | 0x1a => {
                            out.push(b);
                            return;
                        }
                        0x1b => {
                            self.state = SanitizerState::ApcPassthrough { saw_esc: true };
                            return;
                        }
                        _ => {
                            out.push(b);
                            self.state = SanitizerState::ApcPassthrough { saw_esc: false };
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn filter_csi(seq: &[u8], out: &mut Vec<u8>) {
    debug_assert!(seq.len() >= 3 && seq[0] == 0x1b && seq[1] == b'[');
    let final_byte = seq[seq.len() - 1];
    let body = &seq[2..seq.len() - 1];
    let (prefix, rest) = match body.first() {
        Some(&p @ (b'<' | b'=' | b'>' | b'?')) => (Some(p), &body[1..]),
        _ => (None, body),
    };
    let param_end = rest
        .iter()
        .position(|b| !matches!(b, b'0'..=b'9' | b';' | b':'))
        .unwrap_or(rest.len());
    let params = &rest[..param_end];
    let intermediates = &rest[param_end..];
    if !intermediates.iter().all(|b| (0x20..=0x2f).contains(b)) {
        out.extend_from_slice(seq);
        return;
    }

    match final_byte {
        // DSR / CPR / DECXCPR / color-scheme / visibility queries (`CSI 5n`, `CSI 6n`, `CSI ?6n`,
        // `CSI ?996n`, `CSI ?2033n`). Preserves `CSI >...n` (modifyOtherKeys).
        b'n' if intermediates.is_empty() && matches!(prefix, None | Some(b'?')) => return,
        // DECRQM (`CSI ...$p`, `CSI ?...$p`). Preserves `CSI !p` (DECSTR).
        b'p' if intermediates == b"$" && matches!(prefix, None | Some(b'?')) => return,
        // DA1 / DA2 / DA3 (`CSI c`, `CSI >c`, `CSI =c`).
        b'c' if intermediates.is_empty() && matches!(prefix, None | Some(b'>') | Some(b'=')) => {
            return;
        }
        // XTVERSION (`CSI >q`, `CSI >0q`). Preserves DECSCUSR (`CSI n SP q`) & DECSCA (`CSI n " q`).
        b'q' if intermediates.is_empty() && prefix == Some(b'>') => return,
        // Kitty keyboard query (`CSI ?u`). Preserves `CSI u`, `CSI >...u`, `CSI <...u`, `CSI =...u`.
        b'u' if intermediates.is_empty() && prefix == Some(b'?') => return,
        // XTWINOPS pixel/cell/char/screen/title report queries (`CSI 14/16/18/19/21 t`).
        b't' if intermediates.is_empty()
            && prefix.is_none()
            && matches!(params, b"14" | b"16" | b"18" | b"19" | b"21") =>
        {
            return;
        }
        // DECRQCRA rectangular checksum query (`CSI ...*y`). Preserves XTCHECKSUM (`CSI ...#y`).
        b'y' if intermediates == b"*" && prefix.is_none() => return,
        // DECSET / DECRQM-restore of modes that immediately emit reports on enable (`?2033`
        // visibility and `?2048` in-band size reports). Filter only those numbers from multi-mode
        // sequences so sibling modes (`CSI ?1049;2033h`) remain intact.
        b'h' | b'r'
            if intermediates.is_empty()
                && prefix == Some(b'?')
                && !params.is_empty()
                && params.iter().all(|b| b.is_ascii_digit() || *b == b';') =>
        {
            let has_reporting_mode = params
                .split(|&c| c == b';')
                .any(|p| p == b"2033" || p == b"2048");
            if has_reporting_mode {
                let kept: Vec<&[u8]> = params
                    .split(|&c| c == b';')
                    .filter(|p| !p.is_empty() && *p != b"2033" && *p != b"2048")
                    .collect();
                if !kept.is_empty() {
                    out.extend_from_slice(b"\x1b[?");
                    for (idx, mode) in kept.iter().enumerate() {
                        if idx > 0 {
                            out.push(b';');
                        }
                        out.extend_from_slice(mode);
                    }
                    out.push(final_byte);
                }
                return;
            }
        }
        _ => {}
    }

    out.extend_from_slice(seq);
}

fn filter_osc(code: u32, payload_start: usize, buf: &[u8], term: &[u8], out: &mut Vec<u8>) {
    let payload = &buf[payload_start..];
    match code {
        // OSC 7501 support query (`ESC ] 7501 ; ?`). Reports (`state=...`) pass through.
        7501 => {
            if payload == b"?" {
                return;
            }
        }
        // OSC 52 clipboard read query (`ESC ] 52 ; <sel> ; ?`). Writes pass through.
        52 => {
            if let Some(sep) = payload.iter().position(|&c| c == b';')
                && &payload[sep + 1..] == b"?"
            {
                return;
            }
        }
        // Xterm palette/special color operations (`OSC 4;idx;spec;...` and `OSC 5;idx;spec;...`).
        4 | 5 => {
            let parts: Vec<&[u8]> = payload.split(|&c| c == b';').collect();
            let (pairs, remainder) = parts.as_chunks::<2>();
            if !pairs.is_empty() && remainder.is_empty() {
                let has_query = pairs.iter().any(|[_, spec]| *spec == b"?");
                if has_query {
                    let kept: Vec<&[u8]> = pairs
                        .iter()
                        .filter(|[_, spec]| *spec != b"?")
                        .flat_map(|[idx, spec]| [*idx, *spec])
                        .collect();
                    if !kept.is_empty() {
                        out.extend_from_slice(&buf[..payload_start]);
                        for (idx, part) in kept.iter().enumerate() {
                            if idx > 0 {
                                out.push(b';');
                            }
                            out.extend_from_slice(part);
                        }
                        out.extend_from_slice(term);
                    }
                    return;
                }
            }
        }
        // Xterm dynamic color operations (`OSC 10..19;spec0;spec1;...`).
        10..=19 => {
            let specs: Vec<&[u8]> = payload.split(|&c| c == b';').collect();
            if specs.contains(&b"?".as_slice()) {
                for (offset, spec) in specs.iter().enumerate() {
                    if spec.is_empty() || *spec == b"?" {
                        continue;
                    }
                    let target = code.saturating_add(offset as u32);
                    if target <= 19 {
                        out.extend_from_slice(format!("\x1b]{target};").as_bytes());
                        out.extend_from_slice(spec);
                        out.extend_from_slice(term);
                    }
                }
                return;
            }
        }
        // Kitty color protocol (`OSC 21;key=val;...`). Drop only `key=?` queries.
        21 => {
            let entries: Vec<&[u8]> = payload.split(|&c| c == b';').collect();
            let is_query = |entry: &&[u8]| {
                entry
                    .iter()
                    .position(|&c| c == b'=')
                    .is_some_and(|eq| entry[eq + 1..].trim_ascii() == b"?")
            };
            if entries.iter().any(is_query) {
                let kept: Vec<&[u8]> = entries.into_iter().filter(|e| !is_query(e)).collect();
                if !kept.is_empty() {
                    out.extend_from_slice(&buf[..payload_start]);
                    for (idx, entry) in kept.iter().enumerate() {
                        if idx > 0 {
                            out.push(b';');
                        }
                        out.extend_from_slice(entry);
                    }
                    out.extend_from_slice(term);
                }
                return;
            }
        }
        _ => {}
    }
    out.extend_from_slice(buf);
    out.extend_from_slice(term);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_skips_snapshot_strips_split_apc_and_preserves_forged_nonce() {
        let nonce = 9876543210_u64;
        let mut filter = RexStreamFilter::new(nonce, None);
        let stream = [
            b"GHOSTSNP\x00\x01binary_snapshot_payload".as_slice(),
            format!("\x1b_rex1;{nonce};{{\"type\":\"resize\",\"cols\":80,\"rows\":24,\"owner\":null}}\x1b\\").as_bytes(),
            b"hello ",
            b"\x1b_rex1;11111;{\"type\":\"resize\",\"cols\":1,\"rows\":1}\x1b\\", // forged nonce!
            format!("\x1b_rex1;{nonce};{{\"type\":\"theme\",\"scheme\":\"dark\"}}\x1b\\").as_bytes(),
            b"world",
            format!("\x1b_rex1;{nonce};{{\"type\":\"child_exited\",\"exit_code\":7}}\x1b\\").as_bytes(),
        ]
        .concat();

        // Feed 1 byte at a time to exercise every possible chunk boundary split.
        let mut output = Vec::new();
        let mut apcs = Vec::new();
        for byte in stream {
            for seg in filter.push(&[byte]).unwrap() {
                match seg {
                    StreamSegment::Output(b) => output.extend_from_slice(&b),
                    StreamSegment::Apc(a) => apcs.push(a),
                }
            }
        }
        output.extend_from_slice(&filter.finish_ground());

        assert_eq!(
            output,
            b"hello \x1b_rex1;11111;{\"type\":\"resize\",\"cols\":1,\"rows\":1}\x1b\\world"
        );
        assert_eq!(
            apcs,
            vec![
                RexApc::Resize {
                    cols: 80,
                    rows: 24,
                    owner: None,
                },
                RexApc::Theme,
                RexApc::ChildExited { exit_code: 7 },
            ]
        );
    }

    #[test]
    fn filter_enforces_snapshot_and_apc_length_bounds() {
        let mut snap_filter = RexStreamFilter::with_bounds(42, None, 16, 64);
        assert_eq!(
            snap_filter.push(&[b'x'; 20]),
            Err(FilterError::SnapshotTooLarge)
        );

        let mut apc_filter = RexStreamFilter::with_bounds(42, None, 1024, 48);
        let ok_resize = b"\x1b_rex1;42;{\"type\":\"resize\",\"cols\":80,\"rows\":24}\x1b\\";
        assert!(apc_filter.push(ok_resize).is_ok());

        let huge_apc = [b"\x1b_rex1;42;".as_slice(), &[b'a'; 56], b"\x1b\\"].concat();
        assert_eq!(apc_filter.push(&huge_apc), Err(FilterError::ApcTooLarge));
    }

    #[test]
    fn utf8_carry_reassembles_split_multibyte_and_drops_invalid_bytes() {
        let mut carry = Utf8Carry::default();
        // '😀' is F0 9F 98 80; split across 3 frames with invalid 0xFF interspersed.
        let (t1, d1) = carry.push(&[b'A', 0xF0, 0x9F]);
        assert_eq!((t1.as_str(), d1), ("A", 0));

        let (t2, d2) = carry.push(&[0x98, 0x80, 0xFF, b'B', 0xE4]);
        assert_eq!((t2.as_str(), d2), ("😀B", 1));

        // '中' is E4 B8 AD
        let (t3, d3) = carry.push(&[0xB8, 0xAD, 0x00]);
        assert_eq!((t3.as_str(), d3), ("中\0", 0));
    }

    #[test]
    fn vt_tail_assembly_preserves_modes_and_per_line_styles() {
        let head = "\x1b[?2004h\x1b[?1049h\x1b[0m\x1b[38;5;1mline1\x1b[0m\r\n";
        let tail = "\u{fffd}partial\r\n\x1b[0m\x1b[38;5;2mgreen\x1b[0m\r\n\x1b[5;1H\x1b[0m";
        let assembled = String::from_utf8(assemble_vt_tail(head, tail)).unwrap();
        assert!(assembled.starts_with("\x1b[?2004h\x1b[?1049h"));
        assert!(!assembled.contains('\u{fffd}'));
        assert!(!assembled.contains("partial"));
        assert!(assembled.contains("\x1b[0m\x1b[38;5;2mgreen\x1b[0m"));
        assert!(assembled.ends_with("\x1b[5;1H\x1b[0m"));
    }

    #[test]
    fn error_mapping_matches_spec_036_section_6_6() {
        assert_eq!(
            map_open_control_error(RexError::NotRunning),
            PtyError::ProviderUnavailable
        );
        assert_eq!(
            map_open_control_error(RexError::UnsupportedRevision),
            PtyError::ProviderUnavailable
        );
        assert_eq!(
            map_open_control_error(RexError::TargetGone),
            PtyError::SessionUnavailable
        );
        for reason in [0x01, 0x03, 0x07] {
            assert_eq!(
                map_open_data_ws_error(map_data_reject(reason)),
                PtyError::SessionUnavailable
            );
        }
        for reason in [0x02, 0x04, 0x05, 0x06, 0x99] {
            assert_eq!(
                map_open_data_ws_error(map_data_reject(reason)),
                PtyError::WaitFailed
            );
        }
    }

    /// Drives a real `RexSession::attach` against an in-process mock Rex Unix-socket server to
    /// prove: (1) strictly one `write` in flight with coalescing, (2) re-taking ownership after
    /// `block_owner_changed`, and (3) clean status-1000 close on both WebSockets on detach.
    #[tokio::test]
    async fn mock_rex_server_enforces_one_write_in_flight_reown_and_clean_close() {
        exercise_mock(MockOperation::Attach, MockProgram::Direct).await;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockProgram {
        Direct,
        Live,
        AlreadyExited,
        ExitsDuringOpen,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockOperation {
        Attach,
        Preview,
    }

    #[tokio::test]
    async fn selected_program_must_survive_both_connect_and_initial_capture() {
        for program in [
            MockProgram::AlreadyExited,
            MockProgram::ExitsDuringOpen,
            MockProgram::Live,
        ] {
            exercise_mock(MockOperation::Attach, program).await;
        }
    }

    #[tokio::test]
    async fn preview_rejects_a_program_that_exited_before_or_during_capture() {
        for program in [
            MockProgram::Direct,
            MockProgram::AlreadyExited,
            MockProgram::ExitsDuringOpen,
            MockProgram::Live,
        ] {
            exercise_mock(MockOperation::Preview, program).await;
        }
    }

    async fn exercise_mock(operation: MockOperation, program: MockProgram) {
        use tokio::net::UnixListener;
        use tokio_tungstenite::accept_hdr_async;
        use tokio_tungstenite::tungstenite::handshake::server::{
            Callback, ErrorResponse, Request, Response,
        };

        struct EchoSubprotocol(&'static str);
        impl Callback for EchoSubprotocol {
            #[allow(clippy::result_large_err)]
            fn on_request(
                self,
                req: &Request,
                mut resp: Response,
            ) -> Result<Response, ErrorResponse> {
                assert_eq!(req.uri().path(), self.0);
                let proto = req.headers().get("sec-websocket-protocol").unwrap().clone();
                resp.headers_mut().insert("sec-websocket-protocol", proto);
                Ok(resp)
            }
        }

        const HOST: &str = "00000000-0000-7000-8000-000000000000";
        const SID: &str = "session:00000000-0000-7000-8000-000000000001";
        const WID: &str = "window:00000000-0000-7000-8000-000000000002";
        const BID: &str = "block:00000000-0000-7000-8000-000000000003";
        const TICKET: [u8; 16] = [7_u8; 16];
        const NONCE: u64 = 0x1122_3344_5566_7788;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("server.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let (writes_tx, mut writes_rx) = mpsc::unbounded_channel::<String>();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<String>();
        let live = json!({"foreground": {
            "name":"codex", "pid":std::process::id(),
            "user_id":nix::unistd::Uid::effective().as_raw()
        }});
        let selected = if program == MockProgram::Direct {
            None
        } else {
            Some(super::super::catalog::program_id(BID, &live).await.unwrap())
        };

        let server = tokio::spawn(async move {
            // Accept connection 1: control WS.
            let (ctrl_stream, _) = listener.accept().await.unwrap();
            let mut ctrl_ws = accept_hdr_async(ctrl_stream, EchoSubprotocol("/api/control"))
                .await
                .unwrap();

            // Expect hello, send welcome.
            let Message::Text(hello_txt) = ctrl_ws.next().await.unwrap().unwrap() else {
                panic!("expected text hello");
            };
            assert!(hello_txt.len() < 512);
            let hello: Value = serde_json::from_str(&hello_txt).unwrap();
            assert_eq!(hello["api_revision"], 31);
            ctrl_ws
                .send(Message::Text(
                    json!({
                        "type": "welcome",
                        "protocol": "rex.control.v1",
                        "api_revision": 31,
                        "limits": {"max_message_bytes": 1_048_576},
                        "client": {"id": "client:ciao", "reconnect_token": "secret"}
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();

            let listener = Arc::new(listener);
            let mut data_task: Option<JoinHandle<()>> = None;
            let mut in_flight_writes = 0_usize;
            let mut own_count = 0_usize;
            let mut checked = 0;

            while let Some(Ok(frame)) = ctrl_ws.next().await {
                match frame {
                    Message::Text(text) => {
                        let req: Value = serde_json::from_str(&text).unwrap();
                        let id = req["id"].as_str().unwrap().to_owned();
                        let method = req["method"].as_str().unwrap();
                        let payload = match method {
                            "server.status" => json!({"host_id": HOST}),
                            "session.attach" => json!({
                                "client_id": "client:ciao",
                                "view": {
                                    "revision": 1,
                                    "session_id": SID,
                                    "label": "work",
                                    "windows": [{
                                        "window_id": WID,
                                        "label": "sh",
                                        "layers": [{
                                            "layer_id": "layer:00000000-0000-7000-8000-000000000009",
                                            "kind": "tiled",
                                            "bounds": [0, 0, 1, 1],
                                            "blocks": [{
                                                "block_id": BID,
                                                "label": "sh",
                                                "creator_name": "com.superlogical.terminal",
                                                "host_id": HOST
                                            }]
                                        }]
                                    }]
                                }
                            }),
                            "com.superlogical.terminal.process" => {
                                assert_eq!(req["payload"]["block_id"], BID);
                                checked += 1;
                                if program == MockProgram::AlreadyExited
                                    || (program == MockProgram::ExitsDuringOpen && checked == 2)
                                {
                                    json!({"last_exit":{"code":0}})
                                } else {
                                    live.clone()
                                }
                            }
                            "data.connect" => {
                                assert!(operation == MockOperation::Attach);
                                assert!(program != MockProgram::AlreadyExited);
                                assert_eq!(checked, usize::from(program != MockProgram::Direct));
                                let listener_for_data = listener.clone();
                                data_task = Some(tokio::spawn(async move {
                                    let (data_stream, _) =
                                        listener_for_data.accept().await.unwrap();
                                    let mut data_ws =
                                        accept_hdr_async(data_stream, EchoSubprotocol("/api/data"))
                                            .await
                                            .unwrap();
                                    let Message::Binary(hello_bin) =
                                        data_ws.next().await.unwrap().unwrap()
                                    else {
                                        panic!("expected binary HELLO");
                                    };
                                    assert_eq!(hello_bin.len(), 17);
                                    assert_eq!(hello_bin[0], 0x01);
                                    assert_eq!(&hello_bin[1..], &TICKET);
                                    let mut welcome = [0_u8; 32];
                                    welcome[0] = 0x81;
                                    welcome[24..32].copy_from_slice(&NONCE.to_le_bytes());
                                    data_ws
                                        .send(Message::Binary(welcome.to_vec().into()))
                                        .await
                                        .unwrap();
                                    // Snapshot + initial resize (80x24 matches requested size).
                                    let mut initial = b"GHOSTSNP_FAKE".to_vec();
                                    initial.extend_from_slice(
                                        format!(
                                            "\x1b_rex1;{NONCE};{{\"type\":\"resize\",\"cols\":80,\"rows\":24,\"owner\":\"client:ciao\"}}\x1b\\"
                                        )
                                        .as_bytes(),
                                    );
                                    data_ws.send(Message::Binary(initial.into())).await.unwrap();
                                    // Wait for clean close 1000 from Ciao.
                                    if let Some(Ok(Message::Close(Some(cf)))) = data_ws.next().await
                                    {
                                        assert_eq!(u16::from(cf.code), 1000);
                                    }
                                }));
                                json!({
                                    "ticket": URL_SAFE_NO_PAD.encode(TICKET),
                                    "expires_in_ms": 60_000
                                })
                            }
                            "session.own_block" => {
                                own_count += 1;
                                let _ = events_tx.send(format!("own:{own_count}"));
                                json!({"blocks": [{"block_id": BID, "owner": "client:ciao"}]})
                            }
                            "com.superlogical.terminal.resize" => json!({}),
                            "com.superlogical.terminal.format" => {
                                assert!(program != MockProgram::AlreadyExited);
                                assert_eq!(checked, usize::from(program != MockProgram::Direct));
                                json!({"content": "prompt$ "})
                            }
                            "com.superlogical.terminal.write" => {
                                in_flight_writes += 1;
                                assert_eq!(
                                    in_flight_writes, 1,
                                    "must never pipeline a second write before the first completes"
                                );
                                let data = req["payload"]["args"]["data"].as_str().unwrap();
                                let _ = writes_tx.send(data.to_owned());
                                let bytes_written = data.len();
                                // After the first write, simulate another client taking ownership.
                                if data == "first" {
                                    ctrl_ws
                                        .send(Message::Text(
                                            json!({
                                                "type": "event",
                                                "seq": 1,
                                                "payload": {
                                                    "type": "session_event",
                                                    "payload": {
                                                        "session_id": SID,
                                                        "event": {
                                                            "type": "block_owner_changed",
                                                            "payload": {
                                                                "block_id": BID,
                                                                "owner": "client:other"
                                                            }
                                                        }
                                                    }
                                                }
                                            })
                                            .to_string()
                                            .into(),
                                        ))
                                        .await
                                        .unwrap();
                                }
                                in_flight_writes -= 1;
                                json!({"bytes_written": bytes_written})
                            }
                            other => panic!("unexpected Rex method {other}"),
                        };
                        ctrl_ws
                            .send(Message::Text(
                                json!({
                                    "type": "response",
                                    "id": id,
                                    "seq": 0,
                                    "payload": payload
                                })
                                .to_string()
                                .into(),
                            ))
                            .await
                            .unwrap();
                    }
                    Message::Close(Some(cf)) => {
                        assert_eq!(u16::from(cf.code), 1000);
                        let _ = events_tx.send("ctrl_close_1000".into());
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(t) = data_task {
                t.await.unwrap();
            }
            if operation == MockOperation::Preview {
                assert_eq!(own_count, 0);
            }
            assert_eq!(
                checked,
                match program {
                    MockProgram::Direct => 0,
                    MockProgram::AlreadyExited => 1,
                    MockProgram::ExitsDuringOpen | MockProgram::Live => 2,
                }
            );
        });

        if operation == MockOperation::Preview {
            let result =
                super::super::preview(&RexConfig::at(sock), SID, BID, HOST, selected.as_deref())
                    .await;
            server.await.unwrap();
            match program {
                MockProgram::Live | MockProgram::Direct => assert!(result.is_some()),
                MockProgram::AlreadyExited | MockProgram::ExitsDuringOpen => {
                    assert!(result.is_none())
                }
            }
            assert!(writes_rx.try_recv().is_err());
            return;
        }

        let size = Dimensions {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let result = RexSession::attach(
            RexConfig::at(sock),
            SID.into(),
            BID.into(),
            HOST.into(),
            selected,
            size,
        )
        .await;
        if matches!(
            program,
            MockProgram::AlreadyExited | MockProgram::ExitsDuringOpen
        ) {
            assert!(matches!(result, Err(PtyError::SessionUnavailable)));
            server.await.unwrap();
            assert!(writes_rx.try_recv().is_err());
            return;
        }
        let mut session = result.expect("attach to mock Rex server");

        let first_screen = session.next_output().await.expect("first screen");
        assert_eq!(first_screen.bytes(), b"prompt$ ");
        assert_eq!(events_rx.recv().await.as_deref(), Some("own:1"));

        session.input().send(b"first".to_vec()).await.unwrap();
        assert_eq!(writes_rx.recv().await.as_deref(), Some("first"));

        // Send next input; the mock server pushed `block_owner_changed`, so Ciao must reclaim ownership!
        session.input().send(b"second".to_vec()).await.unwrap();
        assert_eq!(writes_rx.recv().await.as_deref(), Some("second"));
        assert_eq!(events_rx.recv().await.as_deref(), Some("own:2"));

        session.cleanup().await.unwrap();
        assert_eq!(events_rx.recv().await.as_deref(), Some("ctrl_close_1000"));
        server.await.unwrap();
    }

    fn sanitize_all_at_once(input: &[u8]) -> Vec<u8> {
        let mut s = VtQuerySanitizer::new();
        let mut out = s.push(input);
        out.extend_from_slice(&s.finish());
        out
    }

    fn sanitize_byte_by_byte(input: &[u8]) -> Vec<u8> {
        let mut s = VtQuerySanitizer::new();
        let mut out = Vec::new();
        for &b in input {
            out.extend_from_slice(&s.push(&[b]));
        }
        out.extend_from_slice(&s.finish());
        out
    }

    #[test]
    fn sanitizer_strips_agy_startup_and_exit_queries_while_keeping_display_and_status() {
        let stream = concat!(
            // agy startup queries
            "\x1b[?2026$p\x1b[?2027$p\x1b]11;?\x07\x1b]7501;?\x07",
            // agy mode & keyboard setup (must survive!)
            "\x1b[>4m\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[>4;2m\x1b[>5u",
            // kitty keyboard query (must be stripped!)
            "\x1b[?u",
            // OSC 7501 status report (must survive!)
            "\x1b]7501;state=working:app=antigravity\x07",
            "hello",
            // agy /exit burst: DSR CPR query (must be stripped!) followed by cleanup (must survive!)
            "\x1b[6n\x1b[>4m\x1b[<1u\r\n\n\x1b[J\x1b[0 q\x1b[?2027l",
            "\x1b]7501;state=idle:app=antigravity\x07",
        )
        .as_bytes();

        let expected = concat!(
            "\x1b[>4m\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[>4;2m\x1b[>5u",
            "\x1b]7501;state=working:app=antigravity\x07",
            "hello",
            "\x1b[>4m\x1b[<1u\r\n\n\x1b[J\x1b[0 q\x1b[?2027l",
            "\x1b]7501;state=idle:app=antigravity\x07",
        )
        .as_bytes();

        assert_eq!(sanitize_all_at_once(stream), expected);
        assert_eq!(sanitize_byte_by_byte(stream), expected);
    }

    #[test]
    fn sanitizer_drops_resume_reports_between_visible_bytes_even_across_frames() {
        let stream = b"a\x1b]7577;payload\x07b\x1b]7577;other\x1b\\c\x1b]7577;\x07d";
        assert_eq!(sanitize_byte_by_byte(stream), b"abcd");
        let mut sanitizer = VtQuerySanitizer::new();
        assert_eq!(sanitizer.push(b"x\x1b]7577;incomplete"), b"x");
        assert!(sanitizer.finish().is_empty());
    }

    #[test]
    fn sanitizer_strips_all_vt_query_families_and_preserves_lookalikes() {
        let stream = concat!(
            // Queries (all must be stripped)
            "A",
            "\x1b[5n\x1b[6n\x1b[?6n\x1b[?996n\x1b[?2033n",
            "\x1b[4$p\x1b[?2026$p",
            "\x1b[c\x1b[0c\x1b[>c\x1b[>0c\x1b[=c\x1b[=0c\x1bZ",
            "\x1b[>q\x1b[>0q",
            "\x1b[?u",
            "\x1b[14t\x1b[16t\x1b[18t\x1b[19t\x1b[21t",
            "\x1b[1;0;1;1;24;80*y",
            "\x1b[?2033h\x1b[?2048h",
            "\x1b]7501;?\x07\x1b]7501;?\x1b\\",
            "\x1b]52;c;?\x07\x1b]52;;?\x1b\\",
            "\x1b]10;?\x07\x1b]11;?\x1b\\\x1b]10;?;?;?\x07",
            "\x1b]4;0;?\x07\x1b]21;foreground=?;background=?\x1b\\",
            "\x1b]5522;type=read:id=r1;dGV4dC9wbGFpbg==\x1b\\",
            "\x1b]72;t=q\x07",
            "\x1bP$qm\x1b\\\x1bP+q544e\x1b\\",
            "\x1b_Ga=q,i=1,s=1,v=1;AAAA\x1b\\",
            "\x1b_25a1;s\x1b\\",
            "B",
            // Lookalikes and state mutations (all must survive verbatim!)
            "\x1b[>4n",                              // disable modifyOtherKeys (NOT DSR!)
            "\x1b[!p",                               // DECSTR soft reset (NOT DECRQM!)
            "\x1b[2 q\x1b[0\"q",                     // DECSCUSR & DECSCA (NOT XTVERSION!)
            "\x1b[u\x1b[>5u\x1b[<1u\x1b[=1;1u",      // restore cursor & kitty push/pop/set
            "\x1b[8;24;80t\x1b[22;0t\x1b[23;0t",     // XTWINOPS resize / title stack
            "\x1b[1#y",                              // XTCHECKSUM (NOT DECRQCRA!)
            "\x1b[?1049;2033;2004h", // multi-mode DECSET: keeps 1049 & 2004, drops 2033
            "\x1b]52;c;Y2lhbw==\x07", // OSC 52 clipboard WRITE
            "\x1b]7501;state=done:app=claude\x1b\\", // OSC 7501 report
            "\x1b]0;Window Title\x07", // OSC 0 title
            "\x1b]8;;https://example.com\x1b\\", // OSC 8 hyperlink
            "\x1b]11;#000000\x07",   // OSC 11 color SET
            "\x1b]10;?;#112233\x07", // mixed dynamic color: drops 10 query, keeps 11 set
            "\x1b]4;0;?;1;#ff0000\x07", // mixed palette: drops 0 query, keeps 1 set
            "\x1b]21;foreground=?;background=#000000\x1b\\", // mixed kitty color: keeps background set
            "\x1b_rex1;11111;{\"type\":\"resize\"}\x1b\\",   // forged non-matching APC
            "\x1bPother\x1b\\",                              // non-query DCS
            "C",
        )
        .as_bytes();

        let expected = concat!(
            "AB",
            "\x1b[>4n",
            "\x1b[!p",
            "\x1b[2 q\x1b[0\"q",
            "\x1b[u\x1b[>5u\x1b[<1u\x1b[=1;1u",
            "\x1b[8;24;80t\x1b[22;0t\x1b[23;0t",
            "\x1b[1#y",
            "\x1b[?1049;2004h",
            "\x1b]52;c;Y2lhbw==\x07",
            "\x1b]7501;state=done:app=claude\x1b\\",
            "\x1b]0;Window Title\x07",
            "\x1b]8;;https://example.com\x1b\\",
            "\x1b]11;#000000\x07",
            "\x1b]11;#112233\x07",
            "\x1b]4;1;#ff0000\x07",
            "\x1b]21;background=#000000\x1b\\",
            "\x1b_rex1;11111;{\"type\":\"resize\"}\x1b\\",
            "\x1bPother\x1b\\",
            "C",
        )
        .as_bytes();

        assert_eq!(sanitize_all_at_once(stream), expected);
        assert_eq!(sanitize_byte_by_byte(stream), expected);
    }

    #[test]
    fn sanitizer_streams_large_osc52_write_without_buffering_and_handles_aborted_osc() {
        let big_payload = "A".repeat(60 * 1024);
        let osc52_write = format!("\x1b]52;c;{big_payload}\x07");
        let mut s = VtQuerySanitizer::new();
        // Feed everything before the terminator — must stream out immediately, not buffer 60 KiB.
        let before_term = s.push(&osc52_write.as_bytes()[..osc52_write.len() - 1]);
        assert_eq!(before_term.len(), osc52_write.len() - 1);
        let term = s.push(b"\x07");
        assert_eq!(term, b"\x07");

        // An aborted OSC immediately followed by a CSI 6n query must still strip the CSI 6n.
        let aborted = b"\x1b]0;unterminated\x1b[6nafter";
        assert_eq!(sanitize_all_at_once(aborted), b"\x1b]0;unterminatedafter");
        assert_eq!(sanitize_byte_by_byte(aborted), b"\x1b]0;unterminatedafter");
    }
}
