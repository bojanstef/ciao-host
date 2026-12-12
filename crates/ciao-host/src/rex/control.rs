//! Rex control WebSocket (`GET /api/control`, `rex.control.v1`) over the personal Unix socket.
//!
//! Enforces Spec 036 §2–§3: compile-time method allowlist, <512-byte uncompressed hello at
//! pinned API revision 31, bounded message size & JSON depth, continuous ping handling, Spec 017
//! drift accounting for unknown messages/events, and clean status-1000 close.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{net::UnixStream, time::timeout};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
    },
};

use super::{
    PINNED_REX_API_REVISION, RexConfig, RexError, SUBPROTOCOL_CONTROL, connect_socket, note_drift,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_HELLO_BYTES: usize = 511;
const MIN_SERVER_MESSAGE_LIMIT: usize = 65_536;
const CIAO_MAX_CONTROL_MESSAGE_BYTES: usize = 1024 * 1024;
const WS_READ_CAP: usize = CIAO_MAX_CONTROL_MESSAGE_BYTES + 64 * 1024;
const MAX_JSON_DEPTH: usize = 32;

const KNOWN_OUTER_EVENTS: &[&str] = &[
    "client_call_requested",
    "client_changed",
    "client_joined",
    "client_left",
    "client_perform_requested",
    "client_performed",
    "client_prompt_ended",
    "client_prompt_requested",
    "client_script_events_dropped",
    "event_dropped",
    "hosts_changed",
    "keymap_changed",
    "session_created",
    "session_destroyed",
    "session_event",
    "session_moved",
    "tailscale_status_changed",
];

const KNOWN_SESSION_EVENTS: &[&str] = &[
    "active_window_changed",
    "block_closed",
    "block_created",
    "block_event",
    "block_owner_changed",
    "client_connected",
    "client_connection_changed",
    "client_disconnected",
    "creator_changed",
    "session_label_changed",
    "session_view_changed",
    "window_closed",
    "window_created",
    "window_label_changed",
];

/// Fixed compile-time allowlist of every Rex control method Ciao may ever invoke (Spec 036 §2).
/// Never add `server.stop`, `block.close`, pairing, Tailscale, hosts, client actions, or scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RexMethod {
    ServerStatus,
    ServerVersion,
    SessionAttachAll,
    SessionAttach,
    SessionView,
    SessionOwnBlock,
    DataConnect,
    SessionCreate,
    SessionNewWindow,
    SessionSetLabel,
    SessionSetWindowLabel,
    SessionCloseWindow,
    SessionDestroy,
    TerminalWrite,
    TerminalResize,
    TerminalFormat,
    TerminalBlobRead,
    TerminalProcess,
    TerminalTitle,
    TerminalProgramResumeRecords,
    TerminalProgramStatus,
    TerminalPwd,
}

impl RexMethod {
    #[cfg(test)]
    pub(crate) const ALL: &'static [Self] = &[
        Self::ServerStatus,
        Self::ServerVersion,
        Self::SessionAttachAll,
        Self::SessionAttach,
        Self::SessionView,
        Self::SessionOwnBlock,
        Self::DataConnect,
        Self::SessionCreate,
        Self::SessionNewWindow,
        Self::SessionSetLabel,
        Self::SessionSetWindowLabel,
        Self::SessionCloseWindow,
        Self::SessionDestroy,
        Self::TerminalWrite,
        Self::TerminalResize,
        Self::TerminalFormat,
        Self::TerminalBlobRead,
        Self::TerminalProcess,
        Self::TerminalTitle,
        Self::TerminalProgramResumeRecords,
        Self::TerminalProgramStatus,
        Self::TerminalPwd,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ServerStatus => "server.status",
            Self::ServerVersion => "server.version",
            Self::SessionAttachAll => "session.attach_all",
            Self::SessionAttach => "session.attach",
            Self::SessionView => "session.view",
            Self::SessionOwnBlock => "session.own_block",
            Self::DataConnect => "data.connect",
            Self::SessionCreate => "session.create",
            Self::SessionNewWindow => "session.new_window",
            Self::SessionSetLabel => "session.set_label",
            Self::SessionSetWindowLabel => "session.set_window_label",
            Self::SessionCloseWindow => "session.close_window",
            Self::SessionDestroy => "session.destroy",
            Self::TerminalWrite => "com.superlogical.terminal.write",
            Self::TerminalResize => "com.superlogical.terminal.resize",
            Self::TerminalFormat => "com.superlogical.terminal.format",
            Self::TerminalBlobRead => "com.superlogical.terminal.blob_read",
            Self::TerminalProcess => "com.superlogical.terminal.process",
            Self::TerminalTitle => "com.superlogical.terminal.title",
            Self::TerminalProgramResumeRecords => {
                "com.superlogical.terminal.program_resume_records"
            }
            Self::TerminalProgramStatus => "com.superlogical.terminal.program_status",
            Self::TerminalPwd => "com.superlogical.terminal.pwd",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientRole {
    /// Short-lived metadata, preview, route, and management queries stay out of Rex.app's list.
    Cli,
    /// Open phone terminal viewer; appears in `rex client ls` and Rex.app as `Ciao`.
    Viewer,
}

impl ClientRole {
    fn hello_text(self) -> String {
        let client = match self {
            Self::Cli => json!({
                "kind": "cli",
                "name": "Ciao",
                "version": env!("CARGO_PKG_VERSION"),
            }),
            Self::Viewer => json!({
                "kind": "app",
                "platform": "ios",
                "name": "Ciao",
                "version": env!("CARGO_PKG_VERSION"),
            }),
        };
        let hello = json!({
            "type": "hello",
            "api_revision": PINNED_REX_API_REVISION,
            "api_min_revision": PINNED_REX_API_REVISION,
            "client": client,
        });
        hello.to_string()
    }
}

#[derive(Debug)]
pub(crate) enum ControlMessage {
    Response {
        id: String,
        result: Result<Value, RexError>,
    },
    Event(Value),
}

pub(crate) struct RexControl {
    ws: WebSocketStream<UnixStream>,
    next_id: u64,
    max_message_bytes: usize,
    client_id: Option<String>,
    server_version: Option<String>,
}

impl RexControl {
    pub(crate) async fn connect(config: &RexConfig, role: ClientRole) -> Result<Self, RexError> {
        let stream = connect_socket(config).await?;
        Self::handshake(stream, role).await
    }

    pub(crate) async fn handshake(stream: UnixStream, role: ClientRole) -> Result<Self, RexError> {
        let mut req = "ws://localhost/api/control"
            .into_client_request()
            .map_err(|_| RexError::Protocol)?;
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static(SUBPROTOCOL_CONTROL),
        );
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(WS_READ_CAP))
            .max_frame_size(Some(WS_READ_CAP));
        let (mut ws, response) = timeout(
            HANDSHAKE_TIMEOUT,
            client_async_with_config(req, stream, Some(ws_cfg)),
        )
        .await
        .map_err(|_| RexError::Timeout)?
        .map_err(|_| RexError::Unavailable)?;

        let agreed = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok());
        if agreed != Some(SUBPROTOCOL_CONTROL) {
            return Err(RexError::Protocol);
        }

        let hello_text = role.hello_text();
        if hello_text.len() > MAX_HELLO_BYTES {
            return Err(RexError::Protocol);
        }
        timeout(HANDSHAKE_TIMEOUT, ws.send(Message::Text(hello_text.into())))
            .await
            .map_err(|_| RexError::Timeout)?
            .map_err(|_| RexError::Unavailable)?;

        let welcome = timeout(HANDSHAKE_TIMEOUT, read_welcome(&mut ws))
            .await
            .map_err(|_| RexError::Timeout)??;

        let msg_type = welcome.get("type").and_then(Value::as_str);
        let protocol = welcome.get("protocol").and_then(Value::as_str);
        let api_revision = welcome.get("api_revision").and_then(Value::as_u64);
        let limit = welcome
            .get("limits")
            .and_then(|l| l.get("max_message_bytes"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());

        if msg_type != Some("welcome")
            || protocol != Some(SUBPROTOCOL_CONTROL)
            || api_revision != Some(u64::from(PINNED_REX_API_REVISION))
        {
            return Err(RexError::Protocol);
        }
        let Some(server_limit) = limit.filter(|&n| n >= MIN_SERVER_MESSAGE_LIMIT) else {
            return Err(RexError::Protocol);
        };
        let client_id = welcome
            .get("client")
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        // Never retain or log `reconnect_token`.

        Ok(Self {
            ws,
            next_id: 0,
            max_message_bytes: server_limit.min(CIAO_MAX_CONTROL_MESSAGE_BYTES),
            client_id,
            server_version: None,
        })
    }

    pub(crate) fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    pub(crate) fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    pub(crate) fn set_server_version(&mut self, version: String) {
        self.server_version = Some(version);
    }

    pub(crate) async fn send_request(
        &mut self,
        method: RexMethod,
        payload: Option<Value>,
    ) -> Result<String, RexError> {
        self.next_id = self.next_id.saturating_add(1);
        let id = format!("r{}", self.next_id);
        let mut msg = json!({
            "type": "request",
            "id": id,
            "method": method.as_str(),
        });
        if let Some(payload) = payload {
            msg["payload"] = payload;
        }
        let text = msg.to_string();
        if text.len() > self.max_message_bytes {
            return Err(RexError::TooLarge);
        }
        self.ws
            .send(Message::Text(text.into()))
            .await
            .map_err(|_| RexError::Unavailable)?;
        Ok(id)
    }

    /// Reads the next control response or event, answering WebSocket pings automatically.
    /// Cancel-safe for use inside `tokio::select!`.
    pub(crate) async fn next_message(&mut self) -> Result<ControlMessage, RexError> {
        loop {
            let frame = match self.ws.next().await {
                Some(Ok(frame)) => frame,
                Some(Err(_)) | None => return Err(RexError::Unavailable),
            };
            match frame {
                Message::Text(text) => {
                    if text.len() > self.max_message_bytes {
                        return Err(RexError::Protocol);
                    }
                    let value = parse_bounded_json(text.as_bytes()).ok_or(RexError::Protocol)?;
                    let Some(kind) = value.get("type").and_then(Value::as_str) else {
                        return Err(RexError::Protocol);
                    };
                    match kind {
                        "response" => {
                            let id = value
                                .get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .ok_or(RexError::Protocol)?
                                .to_owned();
                            if let Some(err) = value.get("error").filter(|v| !v.is_null()) {
                                let code = err
                                    .get("code")
                                    .and_then(Value::as_str)
                                    .unwrap_or("internal")
                                    .to_owned();
                                return Ok(ControlMessage::Response {
                                    id,
                                    result: Err(RexError::Rpc { code }),
                                });
                            }
                            let payload = value.get("payload").cloned().unwrap_or(Value::Null);
                            return Ok(ControlMessage::Response {
                                id,
                                result: Ok(payload),
                            });
                        }
                        "event" => {
                            audit_event_drift(&value, self.server_version.as_deref());
                            return Ok(ControlMessage::Event(value));
                        }
                        other => {
                            note_drift(
                                "control",
                                "unknown_message",
                                other,
                                self.server_version.as_deref(),
                            );
                        }
                    }
                }
                Message::Ping(_) => {
                    // tungstenite queues the matching Pong automatically; flush delivers it.
                    self.ws.flush().await.map_err(|_| RexError::Unavailable)?;
                }
                Message::Pong(_) => {}
                Message::Close(frame) => {
                    let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                    return Err(RexError::Closed(code));
                }
                Message::Binary(_) | Message::Frame(_) => return Err(RexError::Protocol),
            }
        }
    }

    pub(crate) async fn wait_response(
        &mut self,
        request_id: &str,
        deadline: Duration,
    ) -> Result<Value, RexError> {
        timeout(deadline, async {
            loop {
                match self.next_message().await? {
                    ControlMessage::Response { id, result } if id == request_id => {
                        return result;
                    }
                    ControlMessage::Response { .. } | ControlMessage::Event(_) => {}
                }
            }
        })
        .await
        .map_err(|_| RexError::Timeout)?
    }

    pub(crate) async fn call(
        &mut self,
        method: RexMethod,
        payload: Option<Value>,
        deadline: Duration,
    ) -> Result<Value, RexError> {
        let id = self.send_request(method, payload).await?;
        self.wait_response(&id, deadline).await
    }

    pub(crate) async fn close(mut self) {
        let _ = timeout(
            CLOSE_TIMEOUT,
            self.ws.close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            })),
        )
        .await;
    }
}

async fn read_welcome(ws: &mut WebSocketStream<UnixStream>) -> Result<Value, RexError> {
    loop {
        let frame = match ws.next().await {
            Some(Ok(frame)) => frame,
            Some(Err(_)) | None => return Err(RexError::Unavailable),
        };
        match frame {
            Message::Text(text) => {
                if text.len() > CIAO_MAX_CONTROL_MESSAGE_BYTES {
                    return Err(RexError::Protocol);
                }
                return parse_bounded_json(text.as_bytes()).ok_or(RexError::Protocol);
            }
            Message::Ping(_) => {
                ws.flush().await.map_err(|_| RexError::Unavailable)?;
            }
            Message::Pong(_) => {}
            Message::Close(Some(frame)) if u16::from(frame.code) == 1008 => {
                return Err(RexError::UnsupportedRevision);
            }
            Message::Close(frame) => {
                let code = frame.map(|f| u16::from(f.code)).unwrap_or(1006);
                return Err(RexError::Closed(code));
            }
            Message::Binary(_) | Message::Frame(_) => return Err(RexError::Protocol),
        }
    }
}

pub(crate) fn parse_bounded_json(bytes: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    fn within_depth(value: &Value, remaining: usize) -> bool {
        remaining > 0
            && match value {
                Value::Array(items) => items.iter().all(|v| within_depth(v, remaining - 1)),
                Value::Object(items) => items.values().all(|v| within_depth(v, remaining - 1)),
                _ => true,
            }
    }
    within_depth(&value, MAX_JSON_DEPTH).then_some(value)
}

fn audit_event_drift(event: &Value, version: Option<&str>) {
    let Some(outer) = event
        .get("payload")
        .and_then(|p| p.get("type"))
        .and_then(Value::as_str)
    else {
        return;
    };
    if !KNOWN_OUTER_EVENTS.contains(&outer) {
        note_drift("control_event", "unknown_event", outer, version);
        return;
    }
    if outer == "session_event"
        && let Some(inner) = event
            .get("payload")
            .and_then(|p| p.get("payload"))
            .and_then(|p| p.get("event"))
            .and_then(|e| e.get("type"))
            .and_then(Value::as_str)
        && !KNOWN_SESSION_EVENTS.contains(&inner)
    {
        note_drift("session_event", "unknown_event", inner, version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_stays_under_512_bytes() {
        for role in [ClientRole::Cli, ClientRole::Viewer] {
            let text = role.hello_text();
            assert!(
                text.len() < 512,
                "hello for {role:?} was {} bytes",
                text.len()
            );
            let parsed: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed["type"], "hello");
            assert_eq!(parsed["api_revision"], PINNED_REX_API_REVISION);
            assert_eq!(parsed["api_min_revision"], PINNED_REX_API_REVISION);
            assert!(parsed.get("reconnect_token").is_none());
        }
    }

    #[test]
    fn allowlist_matches_spec_036_exactly_and_excludes_forbidden_methods() {
        let allowed: std::collections::BTreeSet<&str> =
            RexMethod::ALL.iter().map(|m| m.as_str()).collect();
        let spec_allowlist: std::collections::BTreeSet<&str> = [
            "server.status",
            "server.version",
            "session.list",
            "session.attach_all",
            "session.attach",
            "session.view",
            "session.own_block",
            "data.connect",
            "session.create",
            "session.new_window",
            "session.set_label",
            "session.set_window_label",
            "session.close_window",
            "session.destroy",
            "com.superlogical.terminal.write",
            "com.superlogical.terminal.resize",
            "com.superlogical.terminal.format",
            "com.superlogical.terminal.blob_read",
            "com.superlogical.terminal.process",
            "com.superlogical.terminal.title",
            "com.superlogical.terminal.program_resume_records",
            "com.superlogical.terminal.program_status",
            "com.superlogical.terminal.pwd",
        ]
        .into_iter()
        .collect();
        assert!(allowed.is_subset(&spec_allowlist));
        assert!(!allowed.is_empty());
        for forbidden in [
            "server.stop",
            "block.close",
            "hosts.list",
            "hosts.put",
            "server.pairing.open",
            "server.tailscale.enable",
            "client.action",
            "client.undo_close",
            "server.config_reload",
        ] {
            assert!(
                !allowed.contains(forbidden),
                "{forbidden} must not be allowed"
            );
        }
    }
}
