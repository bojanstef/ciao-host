use std::{collections::VecDeque, io, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub const HOST_ALPN: &[u8] = b"ciao/host/1";
pub const HOST_PROTOCOL_VERSION: u8 = 1;
pub const STREAM_KIND_RPC: u8 = 0x01;
pub const STREAM_KIND_TERMINAL: u8 = 0x02;
pub const STREAM_KIND_AGENT: u8 = 0x03;
// Stream kinds are allocated once, here, even for features that are not built yet (Spec 007
// §11.5): 0x04 is reserved for Spec 008 (git diff snapshot) and 0x06 for Spec 010 (terminal
// state sync). Neither is implemented — both bytes must keep decoding as unknown until their
// specs land, so do not add enum variants for them.
pub const STREAM_KIND_UPLOAD: u8 = 0x05;
/// Spec 015 file preview, host to phone. 0x07 rather than the next free byte because 0x06 is
/// still spoken for above.
pub const STREAM_KIND_DOWNLOAD: u8 = 0x07;
/// Loopback port forwarding, phone to host: one stream per TCP connection the app's own
/// loopback listener accepts, so a WebView on the phone can load a dev server bound to
/// `127.0.0.1` here. 0x08 is simply the next free byte.
pub const STREAM_KIND_FORWARD: u8 = 0x08;
/// Spec 026: paired-phone administration, separate from the restricted peer ALPN.
pub const STREAM_KIND_PEERS: u8 = 0x09;

pub const MAX_RPC_BODY: usize = 16 * 1024;
pub const MAX_OPEN_PAYLOAD: usize = 4 * 1024;
pub const MAX_OPENED_PAYLOAD: usize = 4 * 1024;
pub const MAX_EXIT_PAYLOAD: usize = 1024;
pub const MAX_ERROR_PAYLOAD: usize = 1024;
pub const MAX_DATA_PAYLOAD: usize = 16 * 1024;

pub const MAX_TERMINAL_STREAMS: u16 = 1;
pub const MAX_INCOMING_BIDI_STREAMS: u16 = 32;
/// Concurrent forward streams, held well under `MAX_INCOMING_BIDI_STREAMS` on purpose. A
/// browser opens up to six parallel connections per origin (plus WebSocket/SSE upgrades and
/// optional companion API ports) and QUIC makes an over-quota `open_bi` *wait* rather than fail,
/// so an uncapped forward would starve the terminal's own stream and read as the terminal
/// freezing. Reserving twenty bidirectional streams for non-forward traffic keeps terminal, RPC,
/// and agent streams clear even under parallel page loads.
pub const MAX_FORWARD_STREAMS: usize = 12;
pub const MAX_INCOMING_UNI_STREAMS: u16 = 0;
pub const MAX_NORMAL_CONNECTIONS: usize = 16;
pub const MAX_NORMAL_CONNECTIONS_PER_ENDPOINT: usize = 2;
pub const MAX_PENDING_HANDSHAKES: usize = 32;
pub const MAX_ACTIVE_PTYS: usize = 8;
pub const MAX_ACTIVE_PTYS_PER_ENDPOINT: usize = 2;
pub const MAX_ACTIVE_AGENT_SUBSCRIPTIONS: usize = 16;
/// One live subscription per device (Spec 005 §11). Enforced by *superseding* the endpoint's
/// existing subscription rather than refusing the new one — see `try_add_superseding`. Kept as
/// the written statement of the bound; the grant path derives the behaviour from it.
///
/// This bounds *conversations*, not the directory. Listing every agent on every host is a
/// request/response `list` that takes no lease, which is why one open conversation never
/// limited what the home screen can show.
///
/// If directory push is built, this becomes a per-kind bound rather than a per-endpoint one:
/// a phone would hold a directory subscription *and* a conversation subscription, and under
/// today's rule opening a conversation would silently supersede the directory stream — the
/// live list going dead the moment you tapped into something being the exact failure this
/// enforcement style is otherwise designed to avoid.
pub const MAX_ACTIVE_AGENT_SUBSCRIPTIONS_PER_ENDPOINT: usize = 1;

pub const HOST_STREAM_RECEIVE_WINDOW: u32 = 128 * 1024;
pub const HOST_CONNECTION_RECEIVE_WINDOW: u32 = 512 * 1024;
pub const HOST_SEND_WINDOW: u64 = 512 * 1024;
pub const HOST_PENDING_INPUT_BYTES: usize = 64 * 1024;
pub const HOST_PENDING_OUTPUT_BYTES: usize = 256 * 1024;
pub const IOS_PENDING_INPUT_BYTES: usize = 64 * 1024;
pub const PASTE_MAX_BYTES: usize = 64 * 1024;
pub const SCROLLBACK_LINES: usize = 2_000;
pub const KITTY_IMAGE_CACHE_BYTES: usize = 8 * 1024 * 1024;

pub const STREAM_PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
pub const HOST_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
pub const CLIENT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

pub const MAX_SESSIONS_PER_PROVIDER: usize = 64;
/// Spec 021 §3.3: tabs are garnish on a session row. Twelve is more than a phone list can
/// usefully show, and the 16KB response bound needs a number it can reason about.
/// Raised from 12 on 2026-08-25. Twelve was sized for a herdr session whose tabs are the work
/// (three workspaces, seven tabs in the busy one). A herdr user who puts the project name on the
/// *workspace* instead runs thirty-five workspaces of two tabs each, and twelve cut that to a
/// meaningless prefix — six rows reading `claude`, `shell`, `claude`. 128 is that observed
/// ceiling with room, and `encode_snapshot_response_bounded` — which sheds *trailing tabs*, not
/// whole listings — is the bound that actually protects the frame. This one only keeps a
/// runaway provider from making the encoder do the whole job.
pub const MAX_TABS_PER_SESSION: usize = 128;
pub const MAX_TAB_ID_BYTES: usize = 64;
pub const MAX_TAB_LABEL_BYTES: usize = 64;
pub const MAX_TAB_STATUS_BYTES: usize = 16;
pub const MAX_TAB_AGENT_BYTES: usize = 32;
pub const MAX_SESSION_NAME_BYTES: usize = 64;
/// The hello advertises 16 as of `port.forward.v1`, so **the list is full**. A seventeenth is a
/// wire break in both directions — the app validates this same bound, so an over-long list fails
/// the whole hello rather than dropping a capability, and every app ever shipped enforces 16.
/// Raising it means raising it on both sides and shipping the host after the app. See
/// `docs/PROTOCOL.md` §5; `the_capability_is_advertised_and_the_hello_still_fits_its_bound`
/// fails first.
pub const MAX_CAPABILITY_ENTRIES: usize = 16;
pub const MAX_CAPABILITY_BYTES: usize = 64;
pub const MAX_PROVIDER_VERSION_BYTES: usize = 64;
pub const MAX_HOST_DISPLAY_NAME_BYTES: usize = 64;
pub const MAX_HOST_METADATA_TOKEN_BYTES: usize = 32;
/// Longest path token accepted, matching the practical `PATH_MAX` on both host platforms.
pub const MAX_PATH_BYTES: usize = 4096;

pub const CAPABILITY_TERMINAL_SHELL: &str = "terminal.shell";
pub const CAPABILITY_HOST_INFO: &str = "host.info";
pub const CAPABILITY_WORKSPACE_SNAPSHOT: &str = "workspace.snapshot";
pub const CAPABILITY_TERMINAL_TMUX: &str = "terminal.tmux";
pub const CAPABILITY_TERMINAL_HERDR: &str = "terminal.herdr";
pub const CAPABILITY_AGENT_SESSION: &str = "agent.session.v1";
pub const CAPABILITY_TERMINAL_AGENT_ROUTE: &str = "terminal.agent_route.v1";
pub const CAPABILITY_NOTIFICATIONS_REGISTER: &str = "notifications.register";
/// Spec 018: an app-created, per-host ActivityKit instance whose opaque update token and
/// per-session opt-ins are registered over the already authorized host RPC.
pub const CAPABILITY_LIVE_ACTIVITY_REGISTER: &str = "live_activity.register";
pub const MAX_LIVE_ACTIVITY_SELECTIONS: usize = 8;
/// Spec 007 §4: the dedicated upload stream (`STREAM_KIND_UPLOAD`). Advertised so the app can
/// hide the attach affordance against a host that predates uploads.
pub const CAPABILITY_FILE_PUT: &str = "file.put.v1";
pub const CAPABILITY_FILE_GET: &str = "file.get.v1";
/// The host can dial one of its own loopback ports on a forward stream (`STREAM_KIND_FORWARD`),
/// so the app can draw a dev server running here. Advertised because a host that predates the
/// stream kind resets it, and a browser error page cannot explain a version skew — the app hides
/// "Open on Host" instead and leaves the link to the system browser, as it did before.
pub const CAPABILITY_PORT_FORWARD: &str = "port.forward.v1";
/// Spec 021: the host can enumerate multiplexer tabs into the workspace snapshot and honor a
/// tab focus hint on attach. Advertised so the app only asks hosts that understand the param —
/// an old app's snapshot decode fails closed on any unknown key, so emission is opt-in.
pub const CAPABILITY_WORKSPACE_TABS: &str = "workspace.tabs.v1";
/// The host can report the slash commands a terminal pane's agent would accept, so the phone
/// can offer them natively instead of leaving the composer to hide the TUI's own menu.
/// Advertised because a host that predates it answers `unsupported_method`, and the picker has
/// to be absent rather than empty-and-broken against one.
pub const CAPABILITY_TERMINAL_COMMANDS: &str = "terminal.commands.v1";

/// A push ticket is opaque here on purpose. The host carries it to the relay and never opens it;
/// only the relay that sealed it can. What is checked is the shape, at the trust boundary, so a
/// paired device cannot steer the relay request with anything but base64url text.
pub const MIN_PUSH_TICKET_BYTES: usize = 64;
pub const MAX_PUSH_TICKET_BYTES: usize = 512;

pub fn valid_push_ticket(value: &str) -> bool {
    (MIN_PUSH_TICKET_BYTES..=MAX_PUSH_TICKET_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub const PROVIDER_STATE_AVAILABLE: &str = "available";
pub const PROVIDER_STATE_NOT_INSTALLED: &str = "not_installed";
pub const PROVIDER_STATE_UNSUPPORTED_VERSION: &str = "unsupported_version";
pub const PROVIDER_STATE_ERROR: &str = "error";

pub const METHOD_AGENT_USAGE_V1: &str = "agent.usage.v1";
pub const MAX_USAGE_PROVIDERS: usize = 8;
pub const MAX_USAGE_TOKEN_BYTES: usize = 32;
pub const MAX_USAGE_ID_BYTES: usize = 64;
pub const MAX_USAGE_LABEL_BYTES: usize = 64;
pub const ACCOUNT_FINGERPRINT_HEX_BYTES: usize = 16;
pub const MAX_USAGE_GROUPS: usize = 8;
pub const MAX_USAGE_WINDOWS_PER_GROUP: usize = 8;
pub const MAX_USAGE_WINDOW_PERCENT: u8 = 100;
pub const MAX_USAGE_WINDOW_MINUTES: u32 = 525_600;
pub const MIN_VALID_USAGE_UNIX_SECONDS: u64 = 86_401;

/// Spec 029: the newest workspace snapshot, `v2`'s result plus `agent_integrations`. The older
/// methods never carry that field, because the apps that ask them decode results strictly.
pub const METHOD_WORKSPACE_SNAPSHOT_V4: &str = "workspace.snapshot.v4";
pub const METHOD_WORKSPACE_SNAPSHOT_V5: &str = "workspace.snapshot.v5";
pub const METHOD_WORKSPACE_SNAPSHOT_V6: &str = "workspace.snapshot.v6";
pub const METHOD_WORKSPACE_SNAPSHOT_V7: &str = "workspace.snapshot.v7";
pub const METHOD_WORKSPACE_SNAPSHOT_V8: &str = "workspace.snapshot.v8";
pub const METHOD_WORKSPACE_SNAPSHOT_V3: &str = "workspace.snapshot.v3";
/// Spec 029 §2 bounds: one entry per agent the host detects, and short `[a-z_]` tokens.
pub const MAX_AGENT_INTEGRATION_ENTRIES: usize = 8;
pub const MAX_AGENT_INTEGRATION_TOKEN_BYTES: usize = 32;

/// Spec 003 §5.4: `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, enforced identically in Rust and Swift.
pub fn valid_session_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_SESSION_NAME_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
}

/// Spec 021 §3.3: a tab id is provider-issued routing data that later rides back inside an
/// argv (`select-window -t`, `tab focus`), so its alphabet is pinned. tmux `@N` window ids and
/// herdr `wX:tN` ids both fit; shell metacharacters and separators never do.
pub fn valid_tab_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_TAB_ID_BYTES
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'@')
        // A bare `@` or an id of pure punctuation names nothing on either provider.
        && bytes.iter().any(u8::is_ascii_alphanumeric)
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b':' | b'.' | b'_' | b'-')
        })
}

/// The exact shape of a tmux window id: `@` followed by ASCII digits (`@0`..`@9999999999`).
pub fn valid_tmux_window_id(id: &str) -> bool {
    id.len() > 1
        && id.len() <= 11
        && id.starts_with('@')
        && id[1..].bytes().all(|byte| byte.is_ascii_digit())
}

/// Core resets its terminal counter when its state is wiped. Bind the address to the
/// persistent core identity so a saved route can never open the replacement `t1`.
pub fn valid_herdr_core_tab_id(id: &str) -> bool {
    let Some((core, terminal)) = id.split_once(':') else {
        return false;
    };
    let Some(number) = terminal.strip_prefix('t') else {
        return false;
    };
    if id.len() > MAX_TAB_ID_BYTES || !valid_machine_token(core) {
        return false;
    }
    // Core's counter uses a decimal leading digit and a base-30 tail, not decimal tN.
    // Count the shorter ranges as well so overflow is refused exactly as upstream does.
    const SYMBOLS: &[u8] = b"0123456789bcdfghjkmnpqrstvwxyz";
    let mut digits = number.bytes();
    let Some(first @ b'1'..=b'9') = digits.next() else {
        return false;
    };
    let mut value = u64::from(first - b'1');
    let (mut before, mut size) = (0_u64, 9_u64);
    for digit in digits {
        let Some(digit) = SYMBOLS.iter().position(|symbol| *symbol == digit) else {
            return false;
        };
        let Some(next) = value
            .checked_mul(30)
            .and_then(|v| v.checked_add(digit as u64))
        else {
            return false;
        };
        let Some(next_before) = before.checked_add(size) else {
            return false;
        };
        let Some(next_size) = size.checked_mul(30) else {
            return false;
        };
        (value, before, size) = (next, next_before, next_size);
    }
    before
        .checked_add(value)
        .and_then(|v| v.checked_add(1))
        .is_some_and(|v| u32::try_from(v).is_ok())
}

/// Labels are display text the host has already sanitized (Spec 021 §4.3): bounded,
/// control-free UTF-8.
pub fn valid_tab_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_TAB_LABEL_BYTES && !label.chars().any(char::is_control)
}

/// `status` is an open set the app filters (`"working"` is the only rendered value), but its
/// shape is pinned so provider drift can add words without ever adding structure.
pub fn valid_tab_status(status: &str) -> bool {
    !status.is_empty()
        && status.len() <= MAX_TAB_STATUS_BYTES
        && status
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// `agent` is the provider's own name for what it detected in a tab (`claude`, `codex`, `pi`):
/// an open set the app draws by name, shape-pinned like `status` — a lowercase word, digits and
/// joiners allowed after the first letter — so a new agent is a new word, never new structure.
pub fn valid_tab_agent(agent: &str) -> bool {
    let bytes = agent.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_TAB_AGENT_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    Tmux,
    Herdr,
    HerdrCore,
    Rex,
}

impl ProviderKind {
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Tmux => "tmux",
            Self::Herdr => "herdr",
            Self::HerdrCore => "herdr_core",
            Self::Rex => "rex",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalTarget {
    Shell,
    TmuxAttach,
    TmuxCreate,
    HerdrAttach,
    HerdrCreate,
    HerdrCoreAttach,
    OrcaAttach,
    RexAttach,
    AgentRoute,
}

impl TerminalTarget {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "shell" => Some(Self::Shell),
            "tmux.attach" => Some(Self::TmuxAttach),
            "tmux.create" => Some(Self::TmuxCreate),
            "herdr.attach" => Some(Self::HerdrAttach),
            "herdr.create" => Some(Self::HerdrCreate),
            "orca.attach" => Some(Self::OrcaAttach),
            "herdr_core.attach" => Some(Self::HerdrCoreAttach),
            "rex.attach" => Some(Self::RexAttach),
            "agent_route" => Some(Self::AgentRoute),
            _ => None,
        }
    }

    pub const fn wire(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::TmuxAttach => "tmux.attach",
            Self::TmuxCreate => "tmux.create",
            Self::HerdrAttach => "herdr.attach",
            Self::HerdrCreate => "herdr.create",
            Self::HerdrCoreAttach => "herdr_core.attach",
            Self::OrcaAttach => "orca.attach",
            Self::RexAttach => "rex.attach",
            Self::AgentRoute => "agent_route",
        }
    }

    pub const fn provider(self) -> Option<ProviderKind> {
        match self {
            Self::Shell | Self::OrcaAttach => None,
            Self::TmuxAttach | Self::TmuxCreate => Some(ProviderKind::Tmux),
            Self::HerdrAttach | Self::HerdrCreate => Some(ProviderKind::Herdr),
            Self::HerdrCoreAttach => Some(ProviderKind::HerdrCore),
            Self::RexAttach => Some(ProviderKind::Rex),
            Self::AgentRoute => None,
        }
    }

    pub const fn requires_session(self) -> bool {
        !matches!(self, Self::Shell)
    }
}

pub const CONNECTION_AUTHORIZATION_DENIED: u32 = 0x100;
pub const CONNECTION_PROTOCOL_VIOLATION: u32 = 0x101;
pub const CONNECTION_BUSY: u32 = 0x102;
pub const CONNECTION_SERVER_SHUTDOWN: u32 = 0x103;
/// Closes a same-installation connection displaced by a newer one (audit 2026-08-04 fix 2).
/// Its usual recipient is a suspension corpse that will never read it.
pub const CONNECTION_SUPERSEDED: u32 = 0x104;
pub const STREAM_CANCELLED: u32 = 0x200;
pub const STREAM_MALFORMED: u32 = 0x201;
pub const STREAM_FRAME_TOO_LARGE: u32 = 0x202;
pub const STREAM_UNEXPECTED: u32 = 0x203;
pub const STREAM_TERMINAL_LIMIT: u32 = 0x204;
pub const STREAM_PTY_FAILURE: u32 = 0x205;
pub const STREAM_BACKPRESSURE: u32 = 0x206;
pub const STREAM_INTERNAL: u32 = 0x207;
/// More forward streams than `MAX_FORWARD_STREAMS` allows on one connection.
pub const STREAM_FORWARD_LIMIT: u32 = 0x208;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Peers,
    Rpc,
    Terminal,
    Agent,
    Upload,
    Download,
    Forward,
}

impl StreamKind {
    pub const fn byte(self) -> u8 {
        match self {
            Self::Peers => STREAM_KIND_PEERS,
            Self::Rpc => STREAM_KIND_RPC,
            Self::Terminal => STREAM_KIND_TERMINAL,
            Self::Agent => STREAM_KIND_AGENT,
            Self::Upload => STREAM_KIND_UPLOAD,
            Self::Download => STREAM_KIND_DOWNLOAD,
            Self::Forward => STREAM_KIND_FORWARD,
        }
    }

    pub fn from_byte(value: u8) -> Result<Self, HostProtocolError> {
        match value {
            STREAM_KIND_PEERS => Ok(Self::Peers),
            STREAM_KIND_RPC => Ok(Self::Rpc),
            STREAM_KIND_TERMINAL => Ok(Self::Terminal),
            STREAM_KIND_AGENT => Ok(Self::Agent),
            STREAM_KIND_UPLOAD => Ok(Self::Upload),
            STREAM_KIND_DOWNLOAD => Ok(Self::Download),
            STREAM_KIND_FORWARD => Ok(Self::Forward),
            _ => Err(HostProtocolError::UnknownStreamKind),
        }
    }
}

#[derive(Debug, Error)]
pub enum HostProtocolError {
    #[error("stream ended while reading a protocol value")]
    Truncated,
    #[error("unsupported host protocol version")]
    UnsupportedVersion,
    #[error("unknown host stream kind")]
    UnknownStreamKind,
    #[error("stream preface timed out")]
    PrefaceTimeout,
    #[error("payload cannot be empty")]
    ZeroLength,
    #[error("payload exceeds its frame-type limit")]
    FrameTooLarge,
    #[error("payload contains malformed JSON")]
    MalformedJson,
    #[error("request ID is invalid")]
    InvalidRequestId,
    #[error("host RPC method is unsupported")]
    UnsupportedMethod,
    #[error("host RPC request parameters are invalid")]
    InvalidParams,
    #[error("terminal dimensions are invalid")]
    InvalidDimensions,
    #[error("terminal target is unsupported")]
    UnsupportedTarget,
    #[error("terminal session target is invalid")]
    InvalidTarget,
    #[error("terminal identifier is invalid")]
    InvalidTerminalId,
    #[error("terminal control value is invalid")]
    InvalidControlValue,
    #[error("terminal frame type is unknown")]
    UnknownFrameType,
    #[error("terminal frame direction is invalid")]
    UnexpectedDirection,
    #[error("protocol message order is invalid")]
    UnexpectedOrder,
    #[error("stream I/O failed: {0}")]
    Io(#[from] io::Error),
}

pub fn encode_stream_preface(kind: StreamKind) -> [u8; 2] {
    [HOST_PROTOCOL_VERSION, kind.byte()]
}

pub fn decode_stream_preface(bytes: [u8; 2]) -> Result<StreamKind, HostProtocolError> {
    if bytes[0] != HOST_PROTOCOL_VERSION {
        return Err(HostProtocolError::UnsupportedVersion);
    }
    StreamKind::from_byte(bytes[1])
}

pub async fn read_stream_preface<R>(reader: &mut R) -> Result<StreamKind, HostProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = [0_u8; 2];
    read_exact(reader, &mut bytes).await?;
    decode_stream_preface(bytes)
}

pub async fn read_stream_preface_with_timeout<R>(
    reader: &mut R,
    duration: Duration,
) -> Result<StreamKind, HostProtocolError>
where
    R: AsyncRead + Unpin,
{
    timeout(duration, read_stream_preface(reader))
        .await
        .map_err(|_| HostProtocolError::PrefaceTimeout)?
}

pub async fn write_stream_preface<W>(
    writer: &mut W,
    kind: StreamKind,
) -> Result<(), HostProtocolError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&encode_stream_preface(kind)).await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHelloParams {
    pub min_protocol: u16,
    pub max_protocol: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHelloRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: HostHelloParams,
}

impl HostHelloRequest {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION
            || self.params.min_protocol > u16::from(HOST_PROTOCOL_VERSION)
            || self.params.max_protocol < u16::from(HOST_PROTOCOL_VERSION)
            || self.params.min_protocol > self.params.max_protocol
        {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if self.method != "host.hello" {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLimits {
    pub max_terminal_streams: u16,
    pub max_frame_payload_bytes: u32,
    pub max_cols: u16,
    pub max_rows: u16,
    pub max_pixel_width: u16,
    pub max_pixel_height: u16,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_terminal_streams: MAX_TERMINAL_STREAMS,
            max_frame_payload_bytes: MAX_DATA_PAYLOAD as u32,
            max_cols: Dimensions::MAX_COLS,
            max_rows: Dimensions::MAX_ROWS,
            max_pixel_width: Dimensions::MAX_PIXEL,
            max_pixel_height: Dimensions::MAX_PIXEL,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHelloResult {
    pub selected_protocol: u16,
    pub host_endpoint_id: String,
    pub installation_endpoint_id: String,
    pub capabilities: Vec<String>,
    pub limits: HostLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostHelloResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: HostHelloResult,
}

impl HostHelloResponse {
    pub fn new(
        request_id: String,
        host_endpoint_id: String,
        installation_endpoint_id: String,
    ) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result: HostHelloResult {
                selected_protocol: u16::from(HOST_PROTOCOL_VERSION),
                host_endpoint_id,
                installation_endpoint_id,
                capabilities: vec![
                    CAPABILITY_TERMINAL_SHELL.into(),
                    CAPABILITY_HOST_INFO.into(),
                    CAPABILITY_WORKSPACE_SNAPSHOT.into(),
                    CAPABILITY_TERMINAL_TMUX.into(),
                    CAPABILITY_TERMINAL_HERDR.into(),
                    CAPABILITY_AGENT_SESSION.into(),
                    CAPABILITY_TERMINAL_AGENT_ROUTE.into(),
                    CAPABILITY_NOTIFICATIONS_REGISTER.into(),
                    CAPABILITY_LIVE_ACTIVITY_REGISTER.into(),
                    CAPABILITY_FILE_PUT.into(),
                    CAPABILITY_FILE_GET.into(),
                    CAPABILITY_PORT_FORWARD.into(),
                    CAPABILITY_WORKSPACE_TABS.into(),
                    CAPABILITY_TERMINAL_COMMANDS.into(),
                ],
                limits: HostLimits::default(),
            },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION
            || self.message_type != "response"
            || self.result.selected_protocol != u16::from(HOST_PROTOCOL_VERSION)
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_capabilities(&self.result.capabilities)?;
        validate_request_id(&self.request_id)?;
        validate_endpoint_id_text(&self.result.host_endpoint_id)?;
        validate_endpoint_id_text(&self.result.installation_endpoint_id)?;
        if self.result.limits.max_terminal_streams == 0
            || self.result.limits.max_frame_payload_bytes == 0
            || self.result.limits.max_cols < Dimensions::MIN_COLS
            || self.result.limits.max_rows < Dimensions::MIN_ROWS
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcErrorResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: Option<String>,
    pub error: RpcErrorBody,
}

impl RpcErrorResponse {
    pub fn new(request_id: Option<String>, code: &str, message: &str) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "error".into(),
            request_id,
            error: RpcErrorBody {
                code: code.into(),
                message: message.into(),
            },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "error" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        if let Some(request_id) = &self.request_id {
            validate_request_id(request_id)?;
        }
        validate_code_and_message(&self.error.code, &self.error.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcResponse {
    Hello(HostHelloResponse),
    Error(RpcErrorResponse),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotParams {
    /// Spec 021 §3.2: the app asks for tabs only when the hello advertised
    /// `workspace.tabs.v1`. Old apps send `{}`, this decodes false, and the response stays
    /// byte-identical to the pre-tabs protocol their strict codec requires.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tabs: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Which pane the phone wants a command list for, named the way it named the pane when it
/// opened the terminal.
///
/// Deliberately not a directory. The phone knows the pane's directory — the snapshot told it —
/// but a path from a phone is a path the host would then run a CLI in, and the host has no way
/// to tell one the user is standing in from one they are not. These two values are provider
/// vocabulary the host itself issued, so the host resolves the directory the same way file
/// preview does, and the phone never gets to choose where anything runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalCommandsParams {
    pub target: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalCommandsRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: TerminalCommandsParams,
}

impl TerminalCommandsRequest {
    pub fn new(request_id: String, target: TerminalTarget, session: String) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: CAPABILITY_TERMINAL_COMMANDS.into(),
            params: TerminalCommandsParams {
                target: target.wire().into(),
                session,
                tab: None,
                block: None,
                host: None,
            },
        }
    }

    /// The provider this pane belongs to, or a refusal. A target with no provider — a plain
    /// shell, an agent route — has no multiplexer to ask, so it is refused here rather than
    /// answered with an empty list that would read as "this pane has no commands".
    pub fn validated_provider(&self) -> Result<ProviderKind, HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" || self.method != CAPABILITY_TERMINAL_COMMANDS {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)?;
        let target = TerminalTarget::from_wire(&self.params.target)
            .ok_or(HostProtocolError::UnsupportedTarget)?;
        if target == TerminalTarget::RexAttach {
            if !rex_protocol::valid_session_id(&self.params.session)
                || self.params.tab.is_some()
                || !self
                    .params
                    .block
                    .as_deref()
                    .is_some_and(rex_protocol::valid_block_id)
                || !self
                    .params
                    .host
                    .as_deref()
                    .is_some_and(rex_protocol::valid_host_id)
            {
                return Err(HostProtocolError::InvalidTarget);
            }
            return Ok(ProviderKind::Rex);
        }
        if self.params.block.is_some() || self.params.host.is_some() {
            return Err(HostProtocolError::InvalidTarget);
        }
        if !valid_session_name(&self.params.session) {
            return Err(HostProtocolError::InvalidControlValue);
        }
        if target == TerminalTarget::HerdrCoreAttach {
            if !self
                .params
                .tab
                .as_deref()
                .is_some_and(valid_herdr_core_tab_id)
            {
                return Err(HostProtocolError::InvalidTarget);
            }
        } else if self.params.tab.is_some() {
            return Err(HostProtocolError::InvalidTarget);
        }
        target
            .provider()
            .ok_or(HostProtocolError::UnsupportedTarget)
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        self.validated_provider()?;
        Ok(())
    }
}

pub const METHOD_TERMINAL_TAB_CREATE: &str = "terminal.tab.create.v1";
pub const METHOD_DESKTOP_TAB_CREATE: &str = "terminal.tab.create.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreTabPlacement {
    Legacy,
    Desktop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalTabCreateParams {
    pub target: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalTabCreateRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: TerminalTabCreateParams,
}

impl TerminalTabCreateRequest {
    pub fn placement(&self) -> Result<CoreTabPlacement, HostProtocolError> {
        match self.method.as_str() {
            METHOD_TERMINAL_TAB_CREATE => Ok(CoreTabPlacement::Legacy),
            METHOD_DESKTOP_TAB_CREATE if self.params.target == "herdr_core.attach" => {
                Ok(CoreTabPlacement::Desktop)
            }
            _ => Err(HostProtocolError::InvalidControlValue),
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        validate_request_id(&self.request_id)?;
        self.placement()?;
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "request" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        self.params.validate()
    }
}

impl TerminalTabCreateParams {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if !valid_session_name(&self.session) {
            return Err(HostProtocolError::InvalidTarget);
        }
        match (self.target.as_str(), self.tab.as_deref()) {
            ("herdr.attach", None) => Ok(()),
            ("herdr_core.attach", Some(tab)) if valid_herdr_core_tab_id(tab) => Ok(()),
            _ => Err(HostProtocolError::InvalidTarget),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TerminalTabCreateResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: &'static str,
    pub request_id: String,
    pub result: CreatedTerminalTab,
}

#[derive(Debug, Serialize)]
pub struct CreatedTerminalTab {
    pub tab: String,
}

/// Bounds on what may reach a phone. The owner's own machine reports 136 commands, so the
/// ceiling is set above the real world rather than at it, and an overshoot is truncated with a
/// drift note rather than refused whole.
pub(crate) const MAX_SLASH_COMMANDS: usize = 256;
pub(crate) const MAX_COMMAND_NAME_BYTES: usize = 64;
/// Per command. The vendor ships at most two today (`/usage` carries `/cost` and `/stats`); the
/// ceiling is above the real world rather than at it, and an overshoot is truncated.
pub(crate) const MAX_COMMAND_ALIASES: usize = 4;
pub(crate) const MAX_COMMAND_HINT_BYTES: usize = 64;
/// Vendor descriptions run past 400 bytes — they are model-facing prose, not row labels. A row
/// on a phone shows about this much, and the rest would be frame budget spent on text nobody
/// can read.
pub(crate) const MAX_COMMAND_DESCRIPTION_BYTES: usize = 96;

/// One offerable command, already bounded and safe to put on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlashCommand {
    /// Without the leading slash, exactly as the vendor spells it. `woz:woz-review` and
    /// `ios-feature-loop` are both ordinary.
    pub name: String,
    /// The vendor's argument hint (`<file>`, `[low|medium|high]`), or empty. Present because a
    /// command that takes arguments is the case where inserting-not-sending matters.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
    /// Truncated vendor prose. Unlike the model catalogue — which drops descriptions because a
    /// model's display name says what it is — a list of ninety-four skills is unreadable
    /// without one: `example-discovery` and `example-tasks` name nothing on their own.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The vendor's alternate names, which it ships and this used to discard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Set for the hand-kept terminal-only commands, so a phone can mark them as belonging to
    /// the TUI rather than to the vendor's advertised surface.
    #[serde(default, skip_serializing_if = "is_not_set")]
    pub terminal: bool,
}

fn is_not_set(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalCommandsResult {
    /// Empty whenever the host cannot vouch for a list: no agent in the pane, an agent that is
    /// not Claude, no managed runtime installed, a probe that failed. The phone shows no picker
    /// for all of them, because none of them is a pane where a guessed command would land.
    pub commands: Vec<SlashCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalCommandsResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: TerminalCommandsResult,
}

impl TerminalCommandsResponse {
    pub fn new(request_id: String, commands: Vec<SlashCommand>) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result: TerminalCommandsResult { commands },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "response" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)?;
        validate_slash_commands(&self.result.commands)
    }
}

/// The same bounds the host applied when it built the list, checked again at the wire. A phone
/// decoding this runs the identical check, so neither side is trusting the other's arithmetic.
pub fn validate_slash_commands(commands: &[SlashCommand]) -> Result<(), HostProtocolError> {
    if commands.len() > MAX_SLASH_COMMANDS {
        return Err(HostProtocolError::InvalidControlValue);
    }
    for command in commands {
        if command.name.is_empty()
            || command.name.len() > MAX_COMMAND_NAME_BYTES
            || command.hint.len() > MAX_COMMAND_HINT_BYTES
            || command.description.len() > MAX_COMMAND_DESCRIPTION_BYTES
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        // A name becomes a row, gains a slash, and is typed into a terminal. Whitespace and
        // control bytes have no business making that trip.
        if !command
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        // An alias is typed exactly like a name, so it is held to the name's rule. Nothing here
        // relaxes because the field is optional.
        if command.aliases.len() > MAX_COMMAND_ALIASES {
            return Err(HostProtocolError::InvalidControlValue);
        }
        for alias in &command.aliases {
            if alias.is_empty()
                || alias.len() > MAX_COMMAND_NAME_BYTES
                || !alias.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.')
                })
            {
                return Err(HostProtocolError::InvalidControlValue);
            }
        }
        if command
            .hint
            .bytes()
            .chain(command.description.bytes())
            .any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
    }
    Ok(())
}

pub const METHOD_TERMINAL_PREVIEW: &str = "terminal.preview.v1";
pub const MAX_PREVIEW_ID_BYTES: usize = 64;
pub const MIN_PREVIEW_COLS: u16 = 20;
pub const MAX_PREVIEW_COLS: u16 = 500;
pub const MIN_PREVIEW_ROWS: u16 = 5;
pub const MAX_PREVIEW_ROWS: u16 = 200;
pub const MAX_PREVIEW_SCREEN_BYTES: usize = 10_240;

pub fn valid_preview_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_PREVIEW_ID_BYTES).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum TerminalPreviewTarget {
    #[serde(rename = "tmux.attach")]
    TmuxAttach {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab: Option<String>,
    },
    #[serde(rename = "herdr.attach")]
    HerdrAttach {
        session: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab: Option<String>,
    },
    #[serde(rename = "herdr_core.attach")]
    HerdrCoreAttach { session: String, tab: String },
    #[serde(rename = "orca.attach")]
    OrcaAttach { workspace: String, pane: String },
    #[serde(rename = "rex.attach")]
    RexAttach {
        session: String,
        block: String,
        host: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "rex_protocol::present_program_id"
        )]
        program_id: Option<String>,
    },
    #[serde(rename = "agent_route")]
    AgentRoute { route_id: String },
}

impl TerminalPreviewTarget {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        let valid = match self {
            Self::TmuxAttach { session, tab } => {
                valid_session_name(session) && tab.as_deref().is_none_or(valid_tmux_window_id)
            }
            Self::HerdrAttach { session, tab } => {
                valid_session_name(session) && tab.as_deref().is_none_or(valid_tab_id)
            }
            Self::HerdrCoreAttach { session, tab } => {
                valid_session_name(session) && valid_herdr_core_tab_id(tab)
            }
            Self::OrcaAttach { workspace, pane } => {
                valid_session_name(workspace)
                    && orca_protocol::valid_workspace_id(workspace)
                    && orca_protocol::valid_pane(pane)
            }
            Self::RexAttach {
                session,
                block,
                host,
                program_id,
            } => {
                rex_protocol::valid_session_id(session)
                    && rex_protocol::valid_block_id(block)
                    && rex_protocol::valid_host_id(host)
                    && program_id
                        .as_deref()
                        .is_none_or(rex_protocol::valid_program_id)
            }
            Self::AgentRoute { route_id } => valid_session_name(route_id),
        };
        valid.then_some(()).ok_or(HostProtocolError::InvalidParams)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalPreviewParams {
    pub id: String,
    pub target: TerminalPreviewTarget,
}

impl TerminalPreviewParams {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if !valid_preview_id(&self.id) {
            return Err(HostProtocolError::InvalidParams);
        }
        self.target.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalPreviewRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: TerminalPreviewParams,
}

impl TerminalPreviewRequest {
    pub fn new(request_id: String, id: String, target: TerminalPreviewTarget) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: METHOD_TERMINAL_PREVIEW.into(),
            params: TerminalPreviewParams { id, target },
        }
    }

    pub fn decode(body: &[u8]) -> Result<Self, HostProtocolError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            v: u8,
            #[serde(rename = "type")]
            message_type: String,
            request_id: String,
            method: String,
            params: Value,
        }

        validate_body_size(body, MAX_RPC_BODY)?;
        let envelope: Envelope =
            serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
        if envelope.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if envelope.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&envelope.request_id)?;
        if envelope.method != METHOD_TERMINAL_PREVIEW {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        let params: TerminalPreviewParams = serde_json::from_value(envelope.params)
            .map_err(|_| HostProtocolError::InvalidParams)?;
        params.validate()?;
        Ok(Self {
            v: envelope.v,
            message_type: envelope.message_type,
            request_id: envelope.request_id,
            method: envelope.method,
            params,
        })
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if self.method != METHOD_TERMINAL_PREVIEW {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        self.params.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalPreviewState {
    Live,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalPreviewResult {
    pub id: String,
    pub state: TerminalPreviewState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_b64: Option<String>,
}

impl TerminalPreviewResult {
    pub fn live(id: String, cols: u16, rows: u16, screen_bytes: &[u8]) -> Self {
        let cols = cols.clamp(MIN_PREVIEW_COLS, MAX_PREVIEW_COLS);
        let rows = rows.clamp(MIN_PREVIEW_ROWS, MAX_PREVIEW_ROWS);
        let screen_b64 =
            (!screen_bytes.is_empty()).then(|| crate::protocol::base64url(screen_bytes));
        Self {
            id,
            state: TerminalPreviewState::Live,
            cols: Some(cols),
            rows: Some(rows),
            screen_b64,
        }
    }

    pub fn unavailable(id: String) -> Self {
        Self {
            id,
            state: TerminalPreviewState::Unavailable,
            cols: None,
            rows: None,
            screen_b64: None,
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if !valid_preview_id(&self.id) {
            return Err(HostProtocolError::InvalidControlValue);
        }
        match self.state {
            TerminalPreviewState::Live => {
                let Some(cols) = self.cols else {
                    return Err(HostProtocolError::InvalidDimensions);
                };
                let Some(rows) = self.rows else {
                    return Err(HostProtocolError::InvalidDimensions);
                };
                if !(MIN_PREVIEW_COLS..=MAX_PREVIEW_COLS).contains(&cols)
                    || !(MIN_PREVIEW_ROWS..=MAX_PREVIEW_ROWS).contains(&rows)
                {
                    return Err(HostProtocolError::InvalidDimensions);
                }
                if let Some(screen_b64) = &self.screen_b64 {
                    if screen_b64.contains('=') {
                        return Err(HostProtocolError::InvalidControlValue);
                    }
                    let decoded = URL_SAFE_NO_PAD
                        .decode(screen_b64)
                        .map_err(|_| HostProtocolError::InvalidControlValue)?;
                    if decoded.is_empty()
                        || decoded.len() > MAX_PREVIEW_SCREEN_BYTES
                        || crate::protocol::base64url(&decoded) != *screen_b64
                    {
                        return Err(HostProtocolError::InvalidControlValue);
                    }
                }
                Ok(())
            }
            TerminalPreviewState::Unavailable => {
                if self.cols.is_some() || self.rows.is_some() || self.screen_b64.is_some() {
                    return Err(HostProtocolError::InvalidControlValue);
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalPreviewResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: TerminalPreviewResult,
}

impl TerminalPreviewResponse {
    pub fn new(request_id: String, result: TerminalPreviewResult) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result,
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "response" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)?;
        self.result.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalPreviewRpcResponse {
    Preview(TerminalPreviewResponse),
    Error(RpcErrorResponse),
}

pub fn decode_terminal_preview_response(
    body: &[u8],
) -> Result<TerminalPreviewRpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: TerminalPreviewResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(TerminalPreviewRpcResponse::Preview(response))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(TerminalPreviewRpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: WorkspaceSnapshotParams,
}

impl WorkspaceSnapshotRequest {
    pub fn new(request_id: String) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: "workspace.snapshot".into(),
            params: WorkspaceSnapshotParams::default(),
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if !matches!(
            self.method.as_str(),
            "workspace.snapshot"
                | "workspace.snapshot.v2"
                | METHOD_WORKSPACE_SNAPSHOT_V3
                | METHOD_WORKSPACE_SNAPSHOT_V4
                | METHOD_WORKSPACE_SNAPSHOT_V5
                | METHOD_WORKSPACE_SNAPSHOT_V6
                | METHOD_WORKSPACE_SNAPSHOT_V7
                | METHOD_WORKSPACE_SNAPSHOT_V8
        ) {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoParams {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: HostInfoParams,
}

impl HostInfoRequest {
    pub fn new(request_id: String) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: "host.info".into(),
            params: HostInfoParams {},
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if self.method != "host.info" {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoResult {
    pub v: u8,
    pub display_name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution_version: Option<String>,
    pub architecture: String,
    /// Stable opaque machine identity (hashed, never the raw machine id) that survives
    /// `ciao reset`, letting the app forget a re-paired machine's dead previous identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_token: Option<String>,
    /// The host's own `ciao` version, so a report from the app can name the build that produced
    /// it. Optional on the wire because a host predating this field sends nothing, which is also
    /// why `HOST_PROTOCOL_VERSION` is deliberately not bumped: an additive optional field the
    /// decoders already tolerate, versus a bump that would make every current host read as
    /// unsupported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl HostInfoResult {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION
            || !valid_host_display_name(&self.display_name)
            || !matches!(self.platform.as_str(), "macos" | "linux")
            || !matches!(self.architecture.as_str(), "aarch64" | "x86_64")
            || self
                .distribution
                .as_deref()
                .is_some_and(|value| !valid_host_metadata_token(value))
            || self
                .distribution_version
                .as_deref()
                .is_some_and(|value| !valid_host_metadata_token(value))
            || self
                .machine_token
                .as_deref()
                .is_some_and(|value| !valid_machine_token(value))
            || self
                .version
                .as_deref()
                .is_some_and(|value| !valid_host_metadata_token(value))
            || (self.platform == "macos"
                && (self.distribution.is_some() || self.distribution_version.is_some()))
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfoResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: HostInfoResult,
}

impl HostInfoResponse {
    pub fn new(request_id: String, result: HostInfoResult) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result,
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "response" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)?;
        self.result.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsRegisterParams {
    /// The relay ticket this host may push to. Absent revokes: the phone is telling this host to
    /// stop being able to reach it, which is what unpairing from the app side amounts to when
    /// the connection is still up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsRegisterRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: NotificationsRegisterParams,
}

impl NotificationsRegisterRequest {
    pub fn new(request_id: String, ticket: Option<String>) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: CAPABILITY_NOTIFICATIONS_REGISTER.into(),
            params: NotificationsRegisterParams { ticket },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if self.method != CAPABILITY_NOTIFICATIONS_REGISTER {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        if self
            .params
            .ticket
            .as_deref()
            .is_some_and(|ticket| !valid_push_ticket(ticket))
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsRegisterResult {
    pub v: u8,
    /// True while this host holds a ticket, so the phone can tell "stored" from "revoked"
    /// without the host ever echoing the ticket back.
    pub registered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsRegisterResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: NotificationsRegisterResult,
}

impl NotificationsRegisterResponse {
    pub fn new(request_id: String, registered: bool) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result: NotificationsRegisterResult {
                v: HOST_PROTOCOL_VERSION,
                registered,
            },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION
            || self.message_type != "response"
            || self.result.v != HOST_PROTOCOL_VERSION
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveActivitySelectionMutation {
    pub session_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveActivityRegisterParams {
    /// The relay's opaque handle on this ActivityKit instance's push-update token. Absent clears
    /// the registration and every selection; present with no mutation rotates only the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// One explicit add/remove. Sending the whole selected set would make a stale app snapshot
    /// erase an opt-in the host already holds; mutations make concurrent retries idempotent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<LiveActivitySelectionMutation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveActivityRegisterRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: LiveActivityRegisterParams,
}

impl LiveActivityRegisterRequest {
    pub fn new(
        request_id: String,
        ticket: Option<String>,
        selection: Option<LiveActivitySelectionMutation>,
    ) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "request".into(),
            request_id,
            method: CAPABILITY_LIVE_ACTIVITY_REGISTER.into(),
            params: LiveActivityRegisterParams { ticket, selection },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if self.message_type != "request" {
            return Err(HostProtocolError::UnexpectedOrder);
        }
        validate_request_id(&self.request_id)?;
        if self.method != CAPABILITY_LIVE_ACTIVITY_REGISTER {
            return Err(HostProtocolError::UnsupportedMethod);
        }
        if self
            .params
            .ticket
            .as_deref()
            .is_some_and(|ticket| !valid_push_ticket(ticket))
            || (self.params.ticket.is_none() && self.params.selection.is_some())
            || self
                .params
                .selection
                .as_ref()
                .is_some_and(|selection| !valid_live_activity_session_id(&selection.session_id))
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveActivityRegisterResult {
    pub v: u8,
    pub registered: bool,
    pub selected_sessions: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveActivityRegisterResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: LiveActivityRegisterResult,
}

impl LiveActivityRegisterResponse {
    pub fn new(request_id: String, selected_sessions: usize) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result: LiveActivityRegisterResult {
                v: HOST_PROTOCOL_VERSION,
                registered: selected_sessions > 0,
                selected_sessions: u8::try_from(selected_sessions).unwrap_or(u8::MAX),
            },
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION
            || self.message_type != "response"
            || self.result.v != HOST_PROTOCOL_VERSION
            || usize::from(self.result.selected_sessions) > MAX_LIVE_ACTIVITY_SELECTIONS
            || self.result.registered != (self.result.selected_sessions > 0)
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)
    }
}

pub fn valid_live_activity_session_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[path = "herdr_management.rs"]
pub mod herdr_management;

#[path = "rex_management.rs"]
pub mod rex_management;

/// Pure Rex catalog wire DTOs and strict identifier validators (Spec 036 §4–§5), owned by
/// `host.foundation` so protocol framing never depends upward on `host.terminal`.
pub mod rex_protocol {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Serialize};

    use super::{
        HostProtocolError, MAX_SESSIONS_PER_PROVIDER, MAX_TABS_PER_SESSION,
        valid_live_activity_session_id, valid_tab_agent, valid_tab_label, valid_tab_status,
        validate_provider_version,
    };

    pub const MAX_SESSIONS: usize = MAX_SESSIONS_PER_PROVIDER;
    pub const MAX_WINDOWS_PER_SESSION: usize = MAX_TABS_PER_SESSION;
    pub const MAX_BLOCKS_PER_WINDOW: usize = 64;
    pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
    pub enum RexSnapshot {
        Available {
            version: String,
            host: String,
            sessions: Vec<RexSession>,
            omitted: u32,
        },
        NotRunning,
        Unsupported,
        Unavailable,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct RexSession {
        pub id: String,
        pub label: String,
        pub windows: Vec<RexWindow>,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct RexWindow {
        pub id: String,
        pub label: String,
        pub active: bool,
        pub blocks: Vec<RexBlock>,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct RexBlock {
        pub id: String,
        pub label: String,
        pub focused: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub agent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub agent_session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub program_id: Option<String>,
    }

    /// An omitted guard requests the block itself. An explicit null must never
    /// turn a guarded preview or attach into an unguarded one.
    pub(super) fn present_program_id<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        String::deserialize(deserializer).map(Some)
    }

    pub fn valid_program_id(s: &str) -> bool {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    pub fn valid_host_id(s: &str) -> bool {
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            })
    }

    pub fn valid_session_id(s: &str) -> bool {
        s.strip_prefix("session:").is_some_and(valid_host_id)
    }

    pub fn valid_window_id(s: &str) -> bool {
        s.strip_prefix("window:").is_some_and(valid_host_id)
    }

    pub fn valid_block_id(s: &str) -> bool {
        s.strip_prefix("block:").is_some_and(valid_host_id)
    }

    pub fn valid_idempotency_key(s: &str) -> bool {
        (1..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    impl RexSnapshot {
        pub(crate) fn validate(&self) -> Result<(), HostProtocolError> {
            let Self::Available {
                version,
                host,
                sessions,
                ..
            } = self
            else {
                return Ok(());
            };
            validate_provider_version(Some(version))?;
            if !valid_host_id(host) || sessions.len() > MAX_SESSIONS {
                return Err(HostProtocolError::InvalidControlValue);
            }
            let mut seen_sessions = BTreeSet::new();
            let mut seen_blocks = BTreeSet::new();
            for session in sessions {
                if !valid_session_id(&session.id)
                    || !seen_sessions.insert(session.id.as_str())
                    || !valid_tab_label(&session.label)
                    || session.windows.len() > MAX_WINDOWS_PER_SESSION
                    || session.windows.iter().filter(|w| w.active).count() > 1
                {
                    return Err(HostProtocolError::InvalidControlValue);
                }
                let mut seen_windows = BTreeSet::new();
                for window in &session.windows {
                    if !valid_window_id(&window.id)
                        || !seen_windows.insert(window.id.as_str())
                        || !valid_tab_label(&window.label)
                        || window.blocks.is_empty()
                        || window.blocks.len() > MAX_BLOCKS_PER_WINDOW
                        || window.blocks.iter().filter(|b| b.focused).count() > 1
                    {
                        return Err(HostProtocolError::InvalidControlValue);
                    }
                    for block in &window.blocks {
                        if !valid_block_id(&block.id)
                            || !seen_blocks.insert(block.id.as_str())
                            || !valid_tab_label(&block.label)
                            || !block.title.as_deref().is_none_or(valid_tab_label)
                            || !block.program_id.as_deref().is_none_or(valid_program_id)
                            || !block.status.as_deref().is_none_or(valid_tab_status)
                            || !block.agent.as_deref().is_none_or(valid_tab_agent)
                            || !block
                                .agent_session_id
                                .as_deref()
                                .is_none_or(valid_live_activity_session_id)
                        {
                            return Err(HostProtocolError::InvalidControlValue);
                        }
                    }
                }
            }
            Ok(())
        }

        /// Drops trailing whole windows (keeping each remaining window's block list intact for
        /// member-checked closes) and then trailing whole sessions, incrementing `omitted`.
        pub(crate) fn shorten(&mut self) -> bool {
            let Self::Available {
                sessions, omitted, ..
            } = self
            else {
                return false;
            };
            let Some(session) = sessions.last_mut() else {
                return false;
            };
            if session.windows.len() > 1 {
                session.windows.pop();
            } else {
                sessions.pop();
            }
            *omitted = omitted.saturating_add(1);
            true
        }
    }
}

/// Pure Orca catalog & management wire DTOs and validators, owned by `host.foundation` so
/// protocol framing never depends upward on `host.terminal`.
pub mod orca_protocol {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Serialize};

    use super::{HostProtocolError, valid_session_name, valid_tab_label, validate_request_id};

    pub(crate) const MAX_ROWS: usize = 128;

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
    pub enum OrcaSnapshot {
        Available {
            repositories: Vec<Repository>,
            truncated: bool,
            can_attach: bool,
            can_remove_worktrees: bool,
        },
        Unavailable,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Repository {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub folder: bool,
        pub id: String,
        pub name: String,
        pub worktrees: Vec<Worktree>,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Worktree {
        pub id: String,
        pub name: String,
        pub tabs: Vec<Tab>,
        pub removable: bool,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Tab {
        pub id: String,
        pub name: String,
        pub panes: Vec<Pane>,
    }

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Pane {
        pub key: String,
        pub name: String,
    }

    pub(crate) fn valid_workspace_id(s: &str) -> bool {
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            })
    }

    pub(crate) fn valid_pane(key: &str) -> bool {
        key.split_once(':')
            .is_some_and(|(tab, leaf)| valid_workspace_id(tab) && valid_workspace_id(leaf))
    }

    impl OrcaSnapshot {
        pub(crate) fn validate(&self) -> Result<(), HostProtocolError> {
            let Self::Available { repositories, .. } = self else {
                return Ok(());
            };
            fn valid_rows<T>(rows: &[T], id: impl Fn(&T) -> &str) -> bool {
                let mut seen = BTreeSet::new();
                rows.len() <= MAX_ROWS && rows.iter().all(|row| seen.insert(id(row)))
            }
            let valid = valid_rows(repositories, |r| &r.id)
                && repositories.iter().all(|r| {
                    valid_workspace_id(&r.id)
                        && valid_tab_label(&r.name)
                        && valid_rows(&r.worktrees, |w| &w.id)
                        && r.worktrees.iter().all(|w| {
                            valid_workspace_id(&w.id)
                                && valid_tab_label(&w.name)
                                && valid_rows(&w.tabs, |t| &t.id)
                                && w.tabs.iter().all(|t| {
                                    valid_workspace_id(&t.id)
                                        && valid_tab_label(&t.name)
                                        && !t.panes.is_empty()
                                        && valid_rows(&t.panes, |p| &p.key)
                                        && t.panes.iter().all(|p| {
                                            valid_tab_label(&p.name)
                                                && p.key.split_once(':').is_some_and(
                                                    |(tab, leaf)| {
                                                        tab == t.id && valid_workspace_id(leaf)
                                                    },
                                                )
                                        })
                                })
                        })
                });
            valid
                .then_some(())
                .ok_or(HostProtocolError::InvalidControlValue)
        }

        pub(crate) fn shorten(&mut self) -> bool {
            let Self::Available {
                repositories,
                truncated,
                ..
            } = self
            else {
                return false;
            };
            let Some(repo) = repositories.last_mut() else {
                return false;
            };
            *truncated = true;
            if let Some(worktree) = repo.worktrees.last_mut() {
                if let Some(tab) = worktree.tabs.last_mut() {
                    if tab.panes.len() > 1 {
                        tab.panes.pop();
                    } else {
                        worktree.tabs.pop();
                    }
                } else {
                    repo.worktrees.pop();
                }
            } else {
                repositories.pop();
            }
            true
        }
    }

    pub const METHOD: &str = "orca.manage.v1";

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Request {
        v: u8,
        #[serde(rename = "type")]
        kind: String,
        pub request_id: String,
        method: String,
        pub params: Action,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Action {
        CreateWorktree {
            repo: String,
            name: String,
        },
        RemoveWorktree {
            repo: String,
            workspace: String,
        },
        CreateTab {
            repo: String,
            workspace: String,
        },
        RenameTab {
            repo: String,
            workspace: String,
            pane: String,
            name: String,
        },
        CloseTab {
            repo: String,
            workspace: String,
            pane: String,
        },
    }

    impl Request {
        #[cfg(test)]
        pub(crate) fn for_test(request_id: String, params: Action) -> Self {
            Self {
                v: 1,
                kind: "request".into(),
                request_id,
                method: METHOD.into(),
                params,
            }
        }

        pub(crate) fn decode(bytes: &[u8]) -> Result<Self, HostProtocolError> {
            let req: Self =
                serde_json::from_slice(bytes).map_err(|_| HostProtocolError::MalformedJson)?;
            validate_request_id(&req.request_id)?;
            if req.v != 1 || req.kind != "request" || req.method != METHOD {
                return Err(HostProtocolError::InvalidControlValue);
            }
            let valid = match &req.params {
                Action::CreateWorktree { repo, name } => {
                    valid_workspace_id(repo) && valid_session_name(name)
                }
                Action::RemoveWorktree { repo, workspace }
                | Action::CreateTab { repo, workspace } => {
                    valid_workspace_id(repo) && valid_workspace_id(workspace)
                }
                Action::CloseTab {
                    repo,
                    workspace,
                    pane,
                } => valid_workspace_id(repo) && valid_workspace_id(workspace) && valid_pane(pane),
                Action::RenameTab {
                    repo,
                    workspace,
                    pane,
                    name,
                } => {
                    valid_workspace_id(repo)
                        && valid_workspace_id(workspace)
                        && valid_pane(pane)
                        && valid_tab_label(name)
                        && name.trim() == name
                }
            };
            valid.then_some(req).ok_or(HostProtocolError::InvalidTarget)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUsageReadRequest {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub method: String,
    pub params: AgentUsageReadParams,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUsageReadParams {
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUsageReadResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: AgentUsageReadResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUsageReadResult {
    pub v: u8,
    pub fetched_at_unix_seconds: u64,
    pub providers: Vec<AgentProviderUsage>,
}

// Each known spelling has one owner. New vocabulary survives a decode/encode round trip.
macro_rules! usage_token {
    ($name:ident { $($variant:ident => $token:literal),+ }) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub enum $name {
            $($variant,)+
            Other(String),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $token,)+
                    Self::Other(token) => token,
                }
            }
        }

        impl TryFrom<String> for $name {
            type Error = HostProtocolError;

            fn try_from(token: String) -> Result<Self, Self::Error> {
                if !valid_usage_token(&token) {
                    return Err(HostProtocolError::InvalidControlValue);
                }
                Ok(match token.as_str() {
                    $($token => Self::$variant,)+
                    _ => Self::Other(token),
                })
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.as_str().to_owned()
            }
        }
    };
}

usage_token!(UsageProvider { Claude => "claude", Codex => "codex", Agy => "agy" });
usage_token!(UsageState {
    Available => "available", PlanOnly => "plan_only", ApiKey => "api_key",
    Unauthenticated => "unauthenticated", UnsupportedVersion => "unsupported_version",
    Unavailable => "unavailable"
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProviderUsage {
    pub provider: UsageProvider,
    pub state: UsageState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credits_label: Option<String>,
    pub groups: Vec<UsageQuotaGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageQuotaGroup {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub windows: Vec<UsageWindow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageWindow {
    pub id: String,
    pub label: String,
    pub used_percent: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resets_at_unix_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u32>,
}

fn valid_usage_token(token: &str) -> bool {
    (1..=MAX_USAGE_TOKEN_BYTES).contains(&token.len())
        && token.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

pub(crate) fn valid_usage_id(id: &str) -> bool {
    id.len() <= MAX_USAGE_ID_BYTES
        && id.bytes().any(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn valid_usage_label(label: &str) -> bool {
    label.len() <= MAX_USAGE_LABEL_BYTES
        && !label.trim().is_empty()
        && !label.bytes().any(|b| b.is_ascii_control())
}

impl AgentUsageReadResponse {
    /// The per-field bounds allow heavily escaped labels across many groups to fill a frame.
    /// Retain every provider and at least one window for each available provider.
    pub(crate) fn encode_bounded(mut self) -> Result<Vec<u8>, HostProtocolError> {
        self.result.validate()?;
        loop {
            match encode_rpc(&self) {
                Err(HostProtocolError::FrameTooLarge) => {}
                encoded => return encoded,
            }
            let providers = &mut self.result.providers;
            if let Some(group) = providers
                .iter_mut()
                .flat_map(|p| &mut p.groups)
                .filter(|g| g.windows.len() > 1)
                .max_by_key(|g| g.windows.len())
            {
                group.windows.pop();
            } else if let Some(provider) = providers
                .iter_mut()
                .filter(|p| p.groups.len() > 1)
                .max_by_key(|p| p.groups.len())
            {
                provider.groups.pop();
            } else {
                return Err(HostProtocolError::FrameTooLarge);
            }
        }
    }
}

impl AgentUsageReadResult {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        let mut seen = std::collections::HashSet::new();
        if self.fetched_at_unix_seconds < MIN_VALID_USAGE_UNIX_SECONDS
            || self.providers.len() > MAX_USAGE_PROVIDERS
            || !self
                .providers
                .iter()
                .all(|p| seen.insert(p.provider.as_str()) && p.valid())
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

impl AgentProviderUsage {
    fn valid(&self) -> bool {
        valid_usage_token(self.provider.as_str())
            && valid_usage_token(self.state.as_str())
            && self.plan_label.as_deref().is_none_or(valid_usage_label)
            && self.credits_label.as_deref().is_none_or(valid_usage_label)
            && self.account_fingerprint.as_ref().is_none_or(|s| {
                s.len() == ACCOUNT_FINGERPRINT_HEX_BYTES
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
            && self.groups.len() <= MAX_USAGE_GROUPS
            && (self.state.as_str() != UsageState::Available.as_str() || !self.groups.is_empty())
            && self.groups.iter().all(|g| {
                valid_usage_id(&g.id)
                    && g.title.as_deref().is_none_or(valid_usage_label)
                    && (1..=MAX_USAGE_WINDOWS_PER_GROUP).contains(&g.windows.len())
                    && g.windows.iter().all(UsageWindow::valid)
            })
    }
}

impl UsageWindow {
    fn valid(&self) -> bool {
        valid_usage_id(&self.id)
            && valid_usage_label(&self.label)
            && self.used_percent <= MAX_USAGE_WINDOW_PERCENT
            && self
                .resets_at_unix_seconds
                .is_none_or(|s| s >= MIN_VALID_USAGE_UNIX_SECONDS)
            && self
                .window_minutes
                .is_none_or(|m| (1..=MAX_USAGE_WINDOW_MINUTES).contains(&m))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcRequest {
    AgentUsageRead(AgentUsageReadRequest),
    Hello(HostHelloRequest),
    HostInfo(HostInfoRequest),
    WorkspaceSnapshot(WorkspaceSnapshotRequest),
    NotificationsRegister(NotificationsRegisterRequest),
    LiveActivityRegister(LiveActivityRegisterRequest),
    TerminalCommands(TerminalCommandsRequest),
    TerminalPreview(TerminalPreviewRequest),
    TerminalTabCreate(TerminalTabCreateRequest),
    HerdrManagement(herdr_management::Request),
    OrcaManagement(orca_protocol::Request),
    RexManagement(rex_management::Request),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationsRpcResponse {
    Registered(NotificationsRegisterResponse),
    Error(RpcErrorResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveActivityRpcResponse {
    Registered(LiveActivityRegisterResponse),
    Error(RpcErrorResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostInfoRpcResponse {
    Info(HostInfoResponse),
    Error(RpcErrorResponse),
}

/// Spec 021 §3.3: one shared tab shape for both providers. `id` is the provider's stable
/// routing handle (`@N` tmux window id, `wX:tN` herdr tab id), `label` is sanitized display
/// text, and `status` is herdr's per-tab agent state carried verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTabEntry {
    pub id: String,
    pub label: String,
    pub focused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// The Agent Session this tab holds, when the host has a live route proving one is there.
    ///
    /// Deliberately not capability-gated. Spec 021 §7.1 already made a tab's unknown keys
    /// ignorable on both sides so the garnish could grow without breaking a phone that predates
    /// it, and this is that growth: an older app skips the field, a newer app against an older
    /// host never sees one, and neither direction changes a byte it already understood.
    ///
    /// It is an opaque Ciao session ID — the same one the Agents list keys on — and never a
    /// vendor ID, path, or route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    /// The agent the *provider* sees running in this tab — herdr's own detection, read off
    /// `pane list` — whether or not Ciao has heard from it. `agent_session_id` needs the agent
    /// to have registered with this daemon, and an attached agent registers only on its next
    /// hook event: after a daemon restart every idle one is invisible until it is spoken to.
    /// This is the provider's word for what is there, so the phone can say "Claude · idle"
    /// instead of drawing a session that seems empty. A name, never a vendor session ID.
    ///
    /// Absent on tmux (it detects nothing), on a tab with no agent pane, and from any host
    /// predating this — the same ignorable-garnish growth `agent_session_id` took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The herdr workspace this tab lives in, as its **label** and never its id — the id is
    /// already the tab id's prefix, and a group header reading `w9` names nothing.
    ///
    /// herdr's own model is session → workspace → tab, and `herdr tab list` returns every tab
    /// in the session flattened across workspaces. Which level carries the meaning is the
    /// user's choice, not herdr's: name your tabs and the flat list reads fine, name your
    /// workspaces and it reads as `claude, shell, claude, shell`. Carrying the label lets the
    /// app draw the level herdr actually has.
    ///
    /// Absent on tmux (no such level), absent when the session has one workspace (a header
    /// repeated over every row is not information), and absent from any host predating this —
    /// the same ignorable-garnish growth `agent_session_id` took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

/// Which live pane holds which Agent Session, keyed as a workspace tab row names itself:
/// provider, session name, tab id. Built by the session supervisor, consumed by the snapshot
/// builder; see `AgentRouteProof::tab_key`.
pub type AgentTabIndex = std::collections::HashMap<(ProviderKind, String, String), String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TmuxSessionEntry {
    pub name: String,
    pub attached: bool,
    pub windows: u32,
    pub created_unix: u64,
    /// Present only when the snapshot request asked for tabs (Spec 021 §3.2) and the windows
    /// were enumerable; never an empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tabs: Option<Vec<SessionTabEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HerdrSessionEntry {
    pub name: String,
    pub running: bool,
    pub is_default: bool,
    /// Same contract as the tmux field; additionally absent for any session not running,
    /// since a stopped herdr has no socket to ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tabs: Option<Vec<SessionTabEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TmuxProviderSnapshot {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<Vec<TmuxSessionEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HerdrProviderSnapshot {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<Vec<HerdrSessionEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceProviders {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orca: Option<Box<orca_protocol::OrcaSnapshot>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rex: Option<Box<rex_protocol::RexSnapshot>>,
    pub tmux: TmuxProviderSnapshot,
    pub herdr: HerdrProviderSnapshot,
    /// Emitted only for workspace.snapshot.v2. The legacy response must retain exactly
    /// its old keys because deployed apps decode the provider object strictly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub herdr_core: Option<HerdrProviderSnapshot>,
}

/// Spec 029: one agent integration as the phone is told it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIntegrationEntry {
    pub agent: IntegrationAgent,
    pub state: IntegrationState,
}

/// The agent an entry is about. An open vocabulary: a newer host may name an agent this build
/// does not know, which decodes as `Other` (shape-checked) and is shown as nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum IntegrationAgent {
    Claude,
    Codex,
    Pi,
    Agy,
    Opencode,
    Other(String),
}

/// What the host found for that agent's integration. Open in the same way as the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum IntegrationState {
    Installed,
    Missing,
    /// Codex: hooks installed, Codex not yet told to trust them.
    NeedsApproval,
    Outdated,
    /// Installed, but the agent runs a version this build refuses, which hides its sessions
    /// exactly as a missing integration does.
    UnsupportedVersion,
    Other(String),
}

impl IntegrationAgent {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Agy => "agy",
            Self::Opencode => "opencode",
            Self::Other(token) => token,
        }
    }
}

impl IntegrationState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Installed => "installed",
            Self::Missing => "missing",
            Self::NeedsApproval => "needs_approval",
            Self::Outdated => "outdated",
            Self::UnsupportedVersion => "unsupported_version",
            Self::Other(token) => token,
        }
    }
}

impl TryFrom<String> for IntegrationAgent {
    type Error = HostProtocolError;

    fn try_from(token: String) -> Result<Self, Self::Error> {
        if !valid_agent_integration_token(&token) {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(match token.as_str() {
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "pi" => Self::Pi,
            "agy" => Self::Agy,
            "opencode" => Self::Opencode,
            _ => Self::Other(token),
        })
    }
}

impl TryFrom<String> for IntegrationState {
    type Error = HostProtocolError;

    fn try_from(token: String) -> Result<Self, Self::Error> {
        if !valid_agent_integration_token(&token) {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(match token.as_str() {
            "installed" => Self::Installed,
            "missing" => Self::Missing,
            "needs_approval" => Self::NeedsApproval,
            "outdated" => Self::Outdated,
            "unsupported_version" => Self::UnsupportedVersion,
            _ => Self::Other(token),
        })
    }
}

impl From<IntegrationAgent> for String {
    fn from(agent: IntegrationAgent) -> Self {
        agent.as_str().to_owned()
    }
}

impl From<IntegrationState> for String {
    fn from(state: IntegrationState) -> Self {
        state.as_str().to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotResult {
    pub v: u8,
    pub providers: WorkspaceProviders,
    pub omitted_sessions: u32,
    /// Emitted only for `workspace.snapshot.v3`, and only once the host's first integration probe
    /// has finished (Spec 029 §3). The older results keep exactly their old keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_integrations: Option<Vec<AgentIntegrationEntry>>,
}

fn valid_agent_integration_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_AGENT_INTEGRATION_TOKEN_BYTES
        && token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotResponse {
    pub v: u8,
    #[serde(rename = "type")]
    pub message_type: String,
    pub request_id: String,
    pub result: WorkspaceSnapshotResult,
}

fn validate_provider_state(state: &str) -> Result<(), HostProtocolError> {
    match state {
        PROVIDER_STATE_AVAILABLE
        | PROVIDER_STATE_NOT_INSTALLED
        | PROVIDER_STATE_UNSUPPORTED_VERSION
        | PROVIDER_STATE_ERROR => Ok(()),
        _ => Err(HostProtocolError::InvalidControlValue),
    }
}

fn validate_provider_version(version: Option<&str>) -> Result<(), HostProtocolError> {
    let Some(version) = version else {
        return Ok(());
    };
    if version.is_empty()
        || version.len() > MAX_PROVIDER_VERSION_BYTES
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(HostProtocolError::InvalidControlValue);
    }
    Ok(())
}

fn validate_provider_shape<T>(
    state: &str,
    version: Option<&str>,
    sessions: Option<&[T]>,
    session_name: impl Fn(&T) -> &str,
    session_tabs: impl Fn(&T) -> Option<&[SessionTabEntry]>,
) -> Result<(), HostProtocolError> {
    validate_provider_state(state)?;
    validate_provider_version(version)?;
    match sessions {
        Some(sessions) if state == PROVIDER_STATE_AVAILABLE => {
            if sessions.len() > MAX_SESSIONS_PER_PROVIDER {
                return Err(HostProtocolError::InvalidControlValue);
            }
            for session in sessions {
                if !valid_session_name(session_name(session)) {
                    return Err(HostProtocolError::InvalidControlValue);
                }
                if let Some(tabs) = session_tabs(session) {
                    validate_session_tabs(tabs)?;
                }
            }
            Ok(())
        }
        None if state != PROVIDER_STATE_AVAILABLE => Ok(()),
        _ => Err(HostProtocolError::InvalidControlValue),
    }
}

/// Spec 021 §3.3. An empty list is refused on purpose: "no tabs" is spelled by omitting the
/// field, so there is exactly one wire shape per meaning.
fn validate_session_tabs(tabs: &[SessionTabEntry]) -> Result<(), HostProtocolError> {
    if tabs.is_empty()
        || tabs.len() > MAX_TABS_PER_SESSION
        || tabs.iter().filter(|tab| tab.focused).count() > 1
    {
        return Err(HostProtocolError::InvalidControlValue);
    }
    for tab in tabs {
        if !valid_tab_id(&tab.id)
            || !valid_tab_label(&tab.label)
            || !tab.status.as_deref().is_none_or(valid_tab_status)
            || !tab.agent.as_deref().is_none_or(valid_tab_agent)
            || !tab.workspace.as_deref().is_none_or(valid_tab_label)
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
    }
    Ok(())
}

impl WorkspaceSnapshotResult {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        validate_provider_shape(
            &self.providers.tmux.state,
            self.providers.tmux.version.as_deref(),
            self.providers.tmux.sessions.as_deref(),
            |session: &TmuxSessionEntry| session.name.as_str(),
            |session: &TmuxSessionEntry| session.tabs.as_deref(),
        )?;
        validate_provider_shape(
            &self.providers.herdr.state,
            self.providers.herdr.version.as_deref(),
            self.providers.herdr.sessions.as_deref(),
            |session: &HerdrSessionEntry| session.name.as_str(),
            |session: &HerdrSessionEntry| session.tabs.as_deref(),
        )?;
        if let Some(orca) = &self.providers.orca {
            orca.validate()?;
        }
        if let Some(rex) = &self.providers.rex {
            rex.validate()?;
        }
        if let Some(core) = &self.providers.herdr_core {
            validate_provider_shape(
                &core.state,
                core.version.as_deref(),
                core.sessions.as_deref(),
                |session: &HerdrSessionEntry| session.name.as_str(),
                |session: &HerdrSessionEntry| session.tabs.as_deref(),
            )?;
            if core.sessions.iter().flatten().any(|session| {
                session
                    .tabs
                    .iter()
                    .flatten()
                    .any(|tab| !valid_herdr_core_tab_id(&tab.id))
            }) {
                return Err(HostProtocolError::InvalidControlValue);
            }
        }
        if let Some(entries) = &self.agent_integrations
            && (entries.len() > MAX_AGENT_INTEGRATION_ENTRIES
                || !entries.iter().all(|entry| {
                    valid_agent_integration_token(entry.agent.as_str())
                        && valid_agent_integration_token(entry.state.as_str())
                }))
        {
            return Err(HostProtocolError::InvalidControlValue);
        }
        Ok(())
    }
}

impl WorkspaceSnapshotResponse {
    pub fn new(request_id: String, result: WorkspaceSnapshotResult) -> Self {
        Self {
            v: HOST_PROTOCOL_VERSION,
            message_type: "response".into(),
            request_id,
            result,
        }
    }

    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.message_type != "response" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_request_id(&self.request_id)?;
        self.result.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRpcResponse {
    Snapshot(Box<WorkspaceSnapshotResponse>),
    Error(RpcErrorResponse),
}

pub fn validate_capabilities(capabilities: &[String]) -> Result<(), HostProtocolError> {
    if capabilities.is_empty()
        || capabilities.len() > MAX_CAPABILITY_ENTRIES
        || !capabilities
            .iter()
            .any(|entry| entry == CAPABILITY_TERMINAL_SHELL)
        || !capabilities.iter().all(|entry| {
            !entry.is_empty()
                && entry.len() <= MAX_CAPABILITY_BYTES
                && entry.bytes().all(|byte| byte.is_ascii_graphic())
        })
    {
        return Err(HostProtocolError::InvalidControlValue);
    }
    Ok(())
}

/// Sheds garnish, then rows, until the encoded response fits `MAX_RPC_BODY`.
///
/// A real command surface does not fit. The owner's own Mac reports 136 commands, which encode
/// to **18358 bytes** against a 16384-byte ceiling — so the frame was refused, `write_rpc`'s
/// error was discarded by its caller, and the phone's decode returned an empty catalogue. Every
/// layer reported success and no picker ever appeared. Bounding by `MAX_SLASH_COMMANDS` alone
/// was never enough: 256 commands cannot fit in 16 KB at any per-field bound this uses.
///
/// The order follows Spec 021 §6, which settled the same question for the session list: a row
/// without its garnish beats no row at all. Descriptions go first and from the end, because a
/// name is what gets typed and a description is what makes it readable; hints next; whole
/// commands only when stripping everything still will not fit. The vendor orders this list, and
/// dropping from the end keeps that order rather than inventing a ranking.
pub fn encode_terminal_commands_response_bounded(
    mut response: TerminalCommandsResponse,
) -> Result<(Vec<u8>, TerminalCommandsResponse), HostProtocolError> {
    loop {
        match encode_rpc(&response) {
            Ok(encoded) => return Ok((encoded, response)),
            Err(HostProtocolError::FrameTooLarge) => {}
            Err(error) => return Err(error),
        }
        if let Some(command) = response
            .result
            .commands
            .iter_mut()
            .rev()
            .find(|command| !command.description.is_empty())
        {
            command.description.clear();
            continue;
        }
        if let Some(command) = response
            .result
            .commands
            .iter_mut()
            .rev()
            .find(|command| !command.hint.is_empty())
        {
            command.hint.clear();
            continue;
        }
        // Aliases outlive descriptions and hints: prose makes a row readable, but an alias is
        // often the only spelling the user knows — `/woz-review` rather than `/woz:woz-review`.
        // A row nobody can find is worth less than a row nobody can read.
        if let Some(command) = response
            .result
            .commands
            .iter_mut()
            .rev()
            .find(|command| !command.aliases.is_empty())
        {
            command.aliases.clear();
            continue;
        }
        if response.result.commands.pop().is_some() {
            continue;
        }
        // An empty list that still will not encode is a broken envelope, not a big list.
        return Err(HostProtocolError::FrameTooLarge);
    }
}

/// Cuts a quarter off the longest listing across all providers. Order within a listing is
/// the provider's, so the cut comes off the end.
fn shorten_longest_tab_list(response: &mut WorkspaceSnapshotResponse) -> bool {
    let providers = &mut response.result.providers;
    let herdr = providers.herdr.sessions.iter_mut().flatten();
    let longest = herdr
        .filter_map(|entry| entry.tabs.as_mut())
        .chain(
            providers
                .herdr_core
                .iter_mut()
                .flat_map(|provider| provider.sessions.iter_mut().flatten())
                .filter_map(|entry| entry.tabs.as_mut()),
        )
        .chain(
            providers
                .tmux
                .sessions
                .iter_mut()
                .flatten()
                .filter_map(|entry| entry.tabs.as_mut()),
        )
        .filter(|tabs| tabs.len() > 1)
        .max_by_key(|tabs| tabs.len());
    let Some(tabs) = longest else { return false };
    // Strictly decreasing for every length this can see: 2 → 1, 3 → 2, 128 → 96.
    tabs.truncate((tabs.len() * 3 / 4).max(1));
    true
}

/// Drops sessions deterministically until the encoded response fits `MAX_RPC_BODY`: Core,
/// then legacy Herdr, from the end; finally the oldest tmux sessions by `created_unix`.
/// Every dropped session increments `omitted_sessions`.
pub fn encode_snapshot_response_bounded(
    mut response: WorkspaceSnapshotResponse,
) -> Result<(Vec<u8>, WorkspaceSnapshotResponse), HostProtocolError> {
    loop {
        match encode_rpc(&response) {
            Ok(encoded) => return Ok((encoded, response)),
            Err(HostProtocolError::FrameTooLarge) => {}
            Err(error) => return Err(error),
        }
        // Spec 021 §6: tabs are sacrificed first, one session at a time, in exactly the order
        // sessions would be dropped — a session row without its garnish beats no row at all.
        // Stripped tabs never touch `omitted_sessions`: degradation is not omission.
        //
        // Shortening the longest listing goes before nulling whole ones (2026-08-25). An
        // element cap cannot bound an encoded frame — 128 tabs is ~11KB of real labels and 27KB
        // of maxed ones — so this loop is where a long list is really cut, and cutting it to
        // *nothing* would hand the one user who needs the workspace level the empty list it was
        // built to fix. A quarter at a time rather than one tab at a time: shedding singly is
        // the same end state reached in thousands of re-encodes, and a listing this long is
        // being scanned, not counted.
        if response
            .result
            .providers
            .orca
            .as_deref_mut()
            .is_some_and(orca_protocol::OrcaSnapshot::shorten)
        {
            continue;
        }
        if response
            .result
            .providers
            .rex
            .as_deref_mut()
            .is_some_and(rex_protocol::RexSnapshot::shorten)
        {
            continue;
        }
        if shorten_longest_tab_list(&mut response) {
            continue;
        }
        if let Some(sessions) = response.result.providers.herdr.sessions.as_mut()
            && let Some(session) = sessions.iter_mut().rev().find(|entry| entry.tabs.is_some())
        {
            session.tabs = None;
            continue;
        }
        if let Some(sessions) = response.result.providers.tmux.sessions.as_mut() {
            let strip = sessions
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.tabs.is_some())
                .min_by_key(|(index, entry)| (entry.created_unix, *index))
                .map(|(index, _)| index);
            if let Some(index) = strip {
                sessions[index].tabs = None;
                continue;
            }
        }
        // A Core session without its terminal binding cannot be opened. Keep its last tab
        // until the whole session must go, and count that omission like every other row.
        if let Some(sessions) = response
            .result
            .providers
            .herdr_core
            .as_mut()
            .and_then(|provider| provider.sessions.as_mut())
            && sessions.pop().is_some()
        {
            response.result.omitted_sessions = response.result.omitted_sessions.saturating_add(1);
            continue;
        }
        let herdr = response.result.providers.herdr.sessions.as_mut();
        if let Some(sessions) = herdr
            && sessions.pop().is_some()
        {
            response.result.omitted_sessions = response.result.omitted_sessions.saturating_add(1);
            continue;
        }
        let tmux = response.result.providers.tmux.sessions.as_mut();
        if let Some(sessions) = tmux
            && !sessions.is_empty()
        {
            let oldest = sessions
                .iter()
                .enumerate()
                .min_by_key(|(index, session)| (session.created_unix, *index))
                .map(|(index, _)| index)
                .expect("non-empty session list has a minimum");
            sessions.remove(oldest);
            response.result.omitted_sessions = response.result.omitted_sessions.saturating_add(1);
            continue;
        }
        return Err(HostProtocolError::FrameTooLarge);
    }
}

pub fn validate_request_id(value: &str) -> Result<(), HostProtocolError> {
    if value.contains('=') {
        return Err(HostProtocolError::InvalidRequestId);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| HostProtocolError::InvalidRequestId)?;
    if decoded.len() != 16 {
        return Err(HostProtocolError::InvalidRequestId);
    }
    Ok(())
}

pub fn validate_endpoint_id_text(value: &str) -> Result<(), HostProtocolError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(HostProtocolError::InvalidControlValue)
    }
}

/// Normalizes a locally derived presentation name by trimming Unicode whitespace, then applies
/// the exact wire bounds. The normalized value is never used as a path, identifier, or argv.
pub fn normalize_host_display_name(value: &str) -> Option<String> {
    let normalized = value.trim();
    valid_host_display_name(normalized).then(|| normalized.to_owned())
}

pub fn valid_host_display_name(value: &str) -> bool {
    let byte_count = value.len();
    if byte_count == 0 || byte_count > MAX_HOST_DISPLAY_NAME_BYTES || value.trim() != value {
        return false;
    }
    value.chars().all(|character| {
        let scalar = character as u32;
        !matches!(scalar, 0x0000..=0x001f | 0x007f..=0x009f | 0x2028 | 0x2029)
            && !matches!(scalar, 0x202a..=0x202e | 0x2066..=0x2069)
    })
}

pub fn valid_host_metadata_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HOST_METADATA_TOKEN_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

/// Machine tokens are exactly 32 lowercase hex characters: the truncated hash the host
/// derives from its stable machine identifier (the hashing, in host_info, is what keeps
/// the raw id off the wire; this grammar just pins the format byte-exactly).
pub fn valid_machine_token(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub fn decode_rpc_request(body: &[u8]) -> Result<RpcRequest, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let method = value
        .as_object()
        .and_then(|object| object.get("method"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match method {
        "host.hello" => {
            let request: HostHelloRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::Hello(request))
        }
        "host.info" => {
            let request: HostInfoRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::HostInfo(request))
        }
        METHOD_AGENT_USAGE_V1 => {
            let request: AgentUsageReadRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            if request.v != HOST_PROTOCOL_VERSION {
                return Err(HostProtocolError::UnsupportedVersion);
            }
            if request.message_type != "request" {
                return Err(HostProtocolError::UnexpectedOrder);
            }
            validate_request_id(&request.request_id)?;
            Ok(RpcRequest::AgentUsageRead(request))
        }
        "workspace.snapshot"
        | "workspace.snapshot.v2"
        | METHOD_WORKSPACE_SNAPSHOT_V3
        | METHOD_WORKSPACE_SNAPSHOT_V4
        | METHOD_WORKSPACE_SNAPSHOT_V5
        | METHOD_WORKSPACE_SNAPSHOT_V6
        | METHOD_WORKSPACE_SNAPSHOT_V7
        | METHOD_WORKSPACE_SNAPSHOT_V8 => {
            let request: WorkspaceSnapshotRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::WorkspaceSnapshot(request))
        }
        CAPABILITY_NOTIFICATIONS_REGISTER => {
            let request: NotificationsRegisterRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::NotificationsRegister(request))
        }
        CAPABILITY_LIVE_ACTIVITY_REGISTER => {
            let request: LiveActivityRegisterRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::LiveActivityRegister(request))
        }
        orca_protocol::METHOD => {
            orca_protocol::Request::decode(body).map(RpcRequest::OrcaManagement)
        }
        rex_management::CREATE | rex_management::SESSION_ACTION | rex_management::TAB_ACTION => {
            rex_management::decode(body).map(RpcRequest::RexManagement)
        }
        herdr_management::SPACES
        | herdr_management::CREATE
        | herdr_management::SPACE_ACTION
        | herdr_management::DESKTOP_TAB_ACTION
        | herdr_management::TUI_INSPECT
        | herdr_management::TAB_ACTION => {
            herdr_management::decode(body).map(RpcRequest::HerdrManagement)
        }
        METHOD_TERMINAL_TAB_CREATE | METHOD_DESKTOP_TAB_CREATE => {
            let request: TerminalTabCreateRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::TerminalTabCreate(request))
        }
        CAPABILITY_TERMINAL_COMMANDS => {
            let request: TerminalCommandsRequest =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            request.validate()?;
            Ok(RpcRequest::TerminalCommands(request))
        }
        METHOD_TERMINAL_PREVIEW => {
            TerminalPreviewRequest::decode(body).map(RpcRequest::TerminalPreview)
        }
        _ => Err(HostProtocolError::UnsupportedMethod),
    }
}

pub fn decode_notifications_response(
    body: &[u8],
) -> Result<NotificationsRpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: NotificationsRegisterResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(NotificationsRpcResponse::Registered(response))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(NotificationsRpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

pub fn decode_live_activity_response(
    body: &[u8],
) -> Result<LiveActivityRpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: LiveActivityRegisterResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(LiveActivityRpcResponse::Registered(response))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(LiveActivityRpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

pub fn decode_host_info_response(body: &[u8]) -> Result<HostInfoRpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: HostInfoResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(HostInfoRpcResponse::Info(response))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(HostInfoRpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

pub fn decode_snapshot_response(body: &[u8]) -> Result<SnapshotRpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: WorkspaceSnapshotResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(SnapshotRpcResponse::Snapshot(Box::new(response)))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(SnapshotRpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

pub fn decode_rpc_response(body: &[u8]) -> Result<RpcResponse, HostProtocolError> {
    validate_body_size(body, MAX_RPC_BODY)?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
    let message_type = value
        .as_object()
        .and_then(|object| object.get("type"))
        .and_then(Value::as_str)
        .ok_or(HostProtocolError::MalformedJson)?;
    match message_type {
        "response" => {
            let response: HostHelloResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(RpcResponse::Hello(response))
        }
        "error" => {
            let response: RpcErrorResponse =
                serde_json::from_slice(body).map_err(|_| HostProtocolError::MalformedJson)?;
            response.validate()?;
            Ok(RpcResponse::Error(response))
        }
        _ => Err(HostProtocolError::UnexpectedOrder),
    }
}

pub fn encode_rpc<T: Serialize>(value: &T) -> Result<Vec<u8>, HostProtocolError> {
    let body = serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)?;
    validate_body_size(&body, MAX_RPC_BODY)?;
    let mut encoded = Vec::with_capacity(4 + body.len());
    encoded.extend_from_slice(&(body.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&body);
    Ok(encoded)
}

pub async fn read_rpc_body<R>(reader: &mut R) -> Result<Vec<u8>, HostProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; 4];
    read_exact(reader, &mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(HostProtocolError::ZeroLength);
    }
    if length > MAX_RPC_BODY {
        return Err(HostProtocolError::FrameTooLarge);
    }
    let mut body = vec![0_u8; length];
    read_exact(reader, &mut body).await?;
    Ok(body)
}

pub async fn write_rpc<W, T>(writer: &mut W, value: &T) -> Result<(), HostProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    writer.write_all(&encode_rpc(value)?).await?;
    Ok(())
}

#[derive(Debug, Default)]
pub struct RpcFrameDecoder {
    buffer: Vec<u8>,
}

impl RpcFrameDecoder {
    pub fn push(&mut self, incoming: &[u8]) -> Result<Vec<Vec<u8>>, HostProtocolError> {
        const MAX_BUFFERED: usize = (MAX_RPC_BODY + 4) * MAX_INCOMING_BIDI_STREAMS as usize;
        if incoming.len() > MAX_BUFFERED.saturating_sub(self.buffer.len()) {
            return Err(HostProtocolError::FrameTooLarge);
        }
        self.buffer.extend_from_slice(incoming);
        let mut bodies = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let length =
                u32::from_be_bytes(self.buffer[..4].try_into().expect("four-byte RPC header"))
                    as usize;
            if length == 0 {
                return Err(HostProtocolError::ZeroLength);
            }
            if length > MAX_RPC_BODY {
                return Err(HostProtocolError::FrameTooLarge);
            }
            if self.buffer.len() < 4 + length {
                break;
            }
            bodies.push(self.buffer[4..4 + length].to_vec());
            self.buffer.drain(..4 + length);
        }
        Ok(bodies)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dimensions {
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

impl Dimensions {
    pub const MIN_COLS: u16 = 2;
    pub const MAX_COLS: u16 = 500;
    pub const MIN_ROWS: u16 = 1;
    pub const MAX_ROWS: u16 = 300;
    pub const MAX_PIXEL: u16 = 16_384;

    pub fn validate(self) -> Result<Self, HostProtocolError> {
        if !(Self::MIN_COLS..=Self::MAX_COLS).contains(&self.cols)
            || !(Self::MIN_ROWS..=Self::MAX_ROWS).contains(&self.rows)
            || self.pixel_width > Self::MAX_PIXEL
            || self.pixel_height > Self::MAX_PIXEL
        {
            return Err(HostProtocolError::InvalidDimensions);
        }
        Ok(self)
    }

    pub fn encode_resize(self) -> Result<[u8; 8], HostProtocolError> {
        self.validate()?;
        let mut bytes = [0_u8; 8];
        bytes[0..2].copy_from_slice(&self.cols.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.rows.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.pixel_width.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.pixel_height.to_be_bytes());
        Ok(bytes)
    }

    pub fn decode_resize(bytes: &[u8]) -> Result<Self, HostProtocolError> {
        if bytes.len() != 8 {
            return Err(HostProtocolError::InvalidDimensions);
        }
        Self {
            cols: u16::from_be_bytes([bytes[0], bytes[1]]),
            rows: u16::from_be_bytes([bytes[2], bytes[3]]),
            pixel_width: u16::from_be_bytes([bytes[4], bytes[5]]),
            pixel_height: u16::from_be_bytes([bytes[6], bytes[7]]),
        }
        .validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalOpen {
    pub v: u8,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// A one-shot focus hint for legacy providers. For Herdr Core this is instead the
    /// required, identity-bound terminal address; a stale address must fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
    /// Required for `rex.attach`: the permanent Rex block ID (`block:<uuid>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    /// Required for `rex.attach`: the local Rex server's `host_id` UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Optional v8 guard on a Rex program. Never used to find a block.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "rex_protocol::present_program_id"
    )]
    pub program_id: Option<String>,
    #[serde(flatten)]
    pub dimensions: Dimensions,
}

impl TerminalOpen {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        self.validated_target()?;
        Ok(())
    }

    /// Every open is fully validated before any process spawn: the target must be one of the
    /// fixed enum values, and a bounded session/route ID must be present exactly when required
    /// and must satisfy the provider's strict identifier grammar.
    pub fn validated_target(&self) -> Result<TerminalTarget, HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        let target =
            TerminalTarget::from_wire(&self.target).ok_or(HostProtocolError::UnsupportedTarget)?;
        if target == TerminalTarget::RexAttach {
            if !self
                .session
                .as_deref()
                .is_some_and(rex_protocol::valid_session_id)
                || !self
                    .block
                    .as_deref()
                    .is_some_and(rex_protocol::valid_block_id)
                || !self
                    .host
                    .as_deref()
                    .is_some_and(rex_protocol::valid_host_id)
                || !self
                    .program_id
                    .as_deref()
                    .is_none_or(rex_protocol::valid_program_id)
                || self.tab.is_some()
            {
                return Err(HostProtocolError::InvalidTarget);
            }
            self.dimensions.validate()?;
            return Ok(target);
        }
        if self.block.is_some() || self.host.is_some() || self.program_id.is_some() {
            return Err(HostProtocolError::InvalidTarget);
        }
        match (&self.session, target.requires_session()) {
            (None, false) => {}
            (Some(session), true) if valid_session_name(session) => {}
            _ => return Err(HostProtocolError::InvalidTarget),
        }
        if target == TerminalTarget::OrcaAttach {
            if !self
                .session
                .as_deref()
                .is_some_and(orca_protocol::valid_workspace_id)
                || !self.tab.as_deref().is_some_and(orca_protocol::valid_pane)
            {
                return Err(HostProtocolError::InvalidTarget);
            }
        } else if target == TerminalTarget::HerdrCoreAttach {
            if !self.tab.as_deref().is_some_and(valid_herdr_core_tab_id) {
                return Err(HostProtocolError::InvalidTarget);
            }
        } else if let Some(tab) = &self.tab {
            // A tab hint is meaningful only where there is an existing multiplexer session to
            // focus inside; every other target refuses it rather than ignoring it.
            let attach = matches!(
                target,
                TerminalTarget::TmuxAttach | TerminalTarget::HerdrAttach
            );
            if !attach || !valid_tab_id(tab) {
                return Err(HostProtocolError::InvalidTarget);
            }
        }
        self.dimensions.validate()?;
        Ok(target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalOpened {
    pub v: u8,
    pub terminal_id: String,
    #[serde(flatten)]
    pub dimensions: Dimensions,
    pub term: String,
}

impl TerminalOpened {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION || self.term != "xterm-256color" {
            return Err(HostProtocolError::InvalidControlValue);
        }
        validate_terminal_id(&self.terminal_id)?;
        self.dimensions.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalExit {
    pub v: u8,
    pub terminal_id: String,
    pub kind: String,
    pub code: Option<u32>,
    pub signal: Option<String>,
}

impl TerminalExit {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        validate_terminal_id(&self.terminal_id)?;
        match self.kind.as_str() {
            "closed" | "server_shutdown" if self.code.is_none() && self.signal.is_none() => Ok(()),
            "exited" if self.code.is_some() && self.signal.is_none() => Ok(()),
            "signaled" if self.code.is_none() => {
                let signal = self
                    .signal
                    .as_deref()
                    .ok_or(HostProtocolError::InvalidControlValue)?;
                if !signal.is_empty()
                    && signal.len() <= 32
                    && signal.bytes().all(|byte| byte.is_ascii())
                {
                    Ok(())
                } else {
                    Err(HostProtocolError::InvalidControlValue)
                }
            }
            _ => Err(HostProtocolError::InvalidControlValue),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalError {
    pub v: u8,
    pub terminal_id: Option<String>,
    pub code: String,
    pub message: String,
}

impl TerminalError {
    pub fn validate(&self) -> Result<(), HostProtocolError> {
        if self.v != HOST_PROTOCOL_VERSION {
            return Err(HostProtocolError::UnsupportedVersion);
        }
        if let Some(terminal_id) = &self.terminal_id {
            validate_terminal_id(terminal_id)?;
        }
        validate_code_and_message(&self.code, &self.message)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalFrame {
    Open(TerminalOpen),
    Opened(TerminalOpened),
    Input(Vec<u8>),
    Output(Vec<u8>),
    Resize(Dimensions),
    Close,
    Exit(TerminalExit),
    Error(TerminalError),
}

impl TerminalFrame {
    pub const fn frame_type(&self) -> u8 {
        match self {
            Self::Open(_) => 0x01,
            Self::Opened(_) => 0x02,
            Self::Input(_) => 0x03,
            Self::Output(_) => 0x04,
            Self::Resize(_) => 0x05,
            Self::Close => 0x06,
            Self::Exit(_) => 0x07,
            Self::Error(_) => 0x08,
        }
    }
}

pub fn terminal_frame_payload_limit(frame_type: u8) -> Result<usize, HostProtocolError> {
    match frame_type {
        0x01 => Ok(MAX_OPEN_PAYLOAD),
        0x02 => Ok(MAX_OPENED_PAYLOAD),
        0x03 | 0x04 => Ok(MAX_DATA_PAYLOAD),
        0x05 => Ok(8),
        0x06 => Ok(0),
        0x07 => Ok(MAX_EXIT_PAYLOAD),
        0x08 => Ok(MAX_ERROR_PAYLOAD),
        _ => Err(HostProtocolError::UnknownFrameType),
    }
}

pub fn encode_terminal_frame(frame: &TerminalFrame) -> Result<Vec<u8>, HostProtocolError> {
    let payload = match frame {
        TerminalFrame::Open(value) => {
            value.validate()?;
            serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)?
        }
        TerminalFrame::Opened(value) => {
            value.validate()?;
            serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)?
        }
        TerminalFrame::Input(value) | TerminalFrame::Output(value) => value.clone(),
        TerminalFrame::Resize(value) => value.encode_resize()?.to_vec(),
        TerminalFrame::Close => Vec::new(),
        TerminalFrame::Exit(value) => {
            value.validate()?;
            serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)?
        }
        TerminalFrame::Error(value) => {
            value.validate()?;
            serde_json::to_vec(value).map_err(|_| HostProtocolError::MalformedJson)?
        }
    };
    validate_terminal_payload(frame.frame_type(), &payload)?;
    let mut encoded = Vec::with_capacity(5 + payload.len());
    encoded.push(frame.frame_type());
    encoded.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

pub fn decode_terminal_frame(
    frame_type: u8,
    payload: &[u8],
) -> Result<TerminalFrame, HostProtocolError> {
    validate_terminal_payload(frame_type, payload)?;
    match frame_type {
        0x01 => {
            let value: TerminalOpen = strict_json(payload)?;
            value.validate()?;
            Ok(TerminalFrame::Open(value))
        }
        0x02 => {
            let value: TerminalOpened = strict_json(payload)?;
            value.validate()?;
            Ok(TerminalFrame::Opened(value))
        }
        0x03 => Ok(TerminalFrame::Input(payload.to_vec())),
        0x04 => Ok(TerminalFrame::Output(payload.to_vec())),
        0x05 => Ok(TerminalFrame::Resize(Dimensions::decode_resize(payload)?)),
        0x06 => Ok(TerminalFrame::Close),
        0x07 => {
            let value: TerminalExit = strict_json(payload)?;
            value.validate()?;
            Ok(TerminalFrame::Exit(value))
        }
        0x08 => {
            let value: TerminalError = strict_json(payload)?;
            value.validate()?;
            Ok(TerminalFrame::Error(value))
        }
        _ => Err(HostProtocolError::UnknownFrameType),
    }
}

pub async fn read_terminal_frame<R>(reader: &mut R) -> Result<TerminalFrame, HostProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; 5];
    read_exact(reader, &mut header).await?;
    let frame_type = header[0];
    let length =
        u32::from_be_bytes(header[1..5].try_into().expect("four-byte frame length")) as usize;
    let limit = terminal_frame_payload_limit(frame_type)?;
    if length > limit {
        return Err(HostProtocolError::FrameTooLarge);
    }
    validate_terminal_payload_length(frame_type, length)?;
    let mut payload = vec![0_u8; length];
    read_exact(reader, &mut payload).await?;
    decode_terminal_frame(frame_type, &payload)
}

pub async fn write_terminal_frame<W>(
    writer: &mut W,
    frame: &TerminalFrame,
) -> Result<(), HostProtocolError>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&encode_terminal_frame(frame)?).await?;
    Ok(())
}

#[derive(Debug, Default)]
pub struct TerminalFrameDecoder {
    buffer: Vec<u8>,
}

impl TerminalFrameDecoder {
    pub fn push(&mut self, incoming: &[u8]) -> Result<Vec<TerminalFrame>, HostProtocolError> {
        const MAX_BUFFERED: usize = (MAX_DATA_PAYLOAD + 5) * MAX_INCOMING_BIDI_STREAMS as usize;
        if incoming.len() > MAX_BUFFERED.saturating_sub(self.buffer.len()) {
            return Err(HostProtocolError::FrameTooLarge);
        }
        self.buffer.extend_from_slice(incoming);
        let mut frames = Vec::new();
        loop {
            if self.buffer.len() < 5 {
                break;
            }
            let frame_type = self.buffer[0];
            let length = u32::from_be_bytes(
                self.buffer[1..5]
                    .try_into()
                    .expect("four-byte terminal frame length"),
            ) as usize;
            let limit = terminal_frame_payload_limit(frame_type)?;
            if length > limit {
                return Err(HostProtocolError::FrameTooLarge);
            }
            validate_terminal_payload_length(frame_type, length)?;
            if self.buffer.len() < 5 + length {
                break;
            }
            frames.push(decode_terminal_frame(
                frame_type,
                &self.buffer[5..5 + length],
            )?);
            self.buffer.drain(..5 + length);
        }
        Ok(frames)
    }
}

/// Frame reader that is safe to drop mid-read, unlike `read_terminal_frame`, whose `read_exact`
/// loses already-consumed bytes when a `tokio::select!` picks another branch. The terminal bridge
/// drops its read future on every PTY output event, so under fragmented delivery (an LTE relay
/// path) a partial header vanished and the stream desynced into "The terminal frame was
/// malformed". Bytes here are consumed only by single completed `read` calls — cancellation-safe
/// by tokio's contract — and buffered in the decoder, which outlives the future.
#[derive(Debug)]
pub struct TerminalFrameReader {
    decoder: TerminalFrameDecoder,
    queue: VecDeque<TerminalFrame>,
    buffer: Vec<u8>,
}

impl Default for TerminalFrameReader {
    fn default() -> Self {
        Self {
            decoder: TerminalFrameDecoder::default(),
            queue: VecDeque::new(),
            buffer: vec![0_u8; 8 * 1024],
        }
    }
}

impl TerminalFrameReader {
    /// Cancellation-safe: dropping the returned future never loses stream position.
    pub async fn next<R>(&mut self, reader: &mut R) -> Result<TerminalFrame, HostProtocolError>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            if let Some(frame) = self.queue.pop_front() {
                return Ok(frame);
            }
            let count = match reader.read(&mut self.buffer).await {
                Ok(0) => return Err(HostProtocolError::Truncated),
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(HostProtocolError::Truncated);
                }
                Err(error) => return Err(HostProtocolError::Io(error)),
            };
            self.queue.extend(self.decoder.push(&self.buffer[..count])?);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDirection {
    ClientToHost,
    HostToClient,
}

pub fn validate_frame_direction(
    frame: &TerminalFrame,
    direction: FrameDirection,
) -> Result<(), HostProtocolError> {
    let valid = matches!(
        (direction, frame),
        (
            FrameDirection::ClientToHost,
            TerminalFrame::Open(_)
                | TerminalFrame::Input(_)
                | TerminalFrame::Resize(_)
                | TerminalFrame::Close
        ) | (
            FrameDirection::HostToClient,
            TerminalFrame::Opened(_)
                | TerminalFrame::Output(_)
                | TerminalFrame::Exit(_)
                | TerminalFrame::Error(_)
        )
    );
    valid
        .then_some(())
        .ok_or(HostProtocolError::UnexpectedDirection)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostReceiveState {
    AwaitingOpen,
    Attached,
    Finished,
}

impl HostReceiveState {
    pub fn accept(self, frame: &TerminalFrame) -> Result<Self, HostProtocolError> {
        validate_frame_direction(frame, FrameDirection::ClientToHost)?;
        match (self, frame) {
            (Self::AwaitingOpen, TerminalFrame::Open(_)) => Ok(Self::Attached),
            (Self::Attached, TerminalFrame::Input(_) | TerminalFrame::Resize(_)) => {
                Ok(Self::Attached)
            }
            (Self::Attached, TerminalFrame::Close) => Ok(Self::Finished),
            _ => Err(HostProtocolError::UnexpectedOrder),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientReceiveState {
    AwaitingOpened,
    Attached,
    Finished,
}

impl ClientReceiveState {
    pub fn accept(self, frame: &TerminalFrame) -> Result<Self, HostProtocolError> {
        validate_frame_direction(frame, FrameDirection::HostToClient)?;
        match (self, frame) {
            (Self::AwaitingOpened, TerminalFrame::Opened(_)) => Ok(Self::Attached),
            (Self::AwaitingOpened, TerminalFrame::Error(_)) => Ok(Self::Finished),
            (Self::Attached, TerminalFrame::Output(_)) => Ok(Self::Attached),
            (Self::Attached, TerminalFrame::Exit(_) | TerminalFrame::Error(_)) => {
                Ok(Self::Finished)
            }
            _ => Err(HostProtocolError::UnexpectedOrder),
        }
    }
}

fn validate_terminal_id(value: &str) -> Result<(), HostProtocolError> {
    if value.contains('=') {
        return Err(HostProtocolError::InvalidTerminalId);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| HostProtocolError::InvalidTerminalId)?;
    if decoded.len() == 16 {
        Ok(())
    } else {
        Err(HostProtocolError::InvalidTerminalId)
    }
}

fn validate_code_and_message(code: &str, message: &str) -> Result<(), HostProtocolError> {
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        || message.len() > 256
    {
        return Err(HostProtocolError::InvalidControlValue);
    }
    Ok(())
}

fn validate_body_size(body: &[u8], maximum: usize) -> Result<(), HostProtocolError> {
    if body.is_empty() {
        return Err(HostProtocolError::ZeroLength);
    }
    if body.len() > maximum {
        return Err(HostProtocolError::FrameTooLarge);
    }
    Ok(())
}

fn validate_terminal_payload(frame_type: u8, payload: &[u8]) -> Result<(), HostProtocolError> {
    let limit = terminal_frame_payload_limit(frame_type)?;
    if payload.len() > limit {
        return Err(HostProtocolError::FrameTooLarge);
    }
    validate_terminal_payload_length(frame_type, payload.len())
}

fn validate_terminal_payload_length(
    frame_type: u8,
    length: usize,
) -> Result<(), HostProtocolError> {
    match frame_type {
        0x03 | 0x04 if length == 0 => Err(HostProtocolError::ZeroLength),
        0x05 if length != 8 => Err(HostProtocolError::InvalidDimensions),
        0x06 if length != 0 => Err(HostProtocolError::InvalidControlValue),
        0x01 | 0x02 | 0x07 | 0x08 if length == 0 => Err(HostProtocolError::ZeroLength),
        _ => Ok(()),
    }
}

fn strict_json<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, HostProtocolError> {
    serde_json::from_slice(payload).map_err(|_| HostProtocolError::MalformedJson)
}

async fn read_exact<R>(reader: &mut R, buffer: &mut [u8]) -> Result<(), HostProtocolError>
where
    R: AsyncRead + Unpin,
{
    match reader.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Err(HostProtocolError::Truncated)
        }
        Err(error) => Err(HostProtocolError::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    const REQUEST_ID: &str = "AAECAwQFBgcICQoLDA0ODw";
    const TERMINAL_ID: &str = "EBESExQVFhcYGRobHB0eHw";
    const HOST_ID: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
    const INSTALLATION_ID: &str =
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    fn hello_request() -> HostHelloRequest {
        HostHelloRequest {
            v: 1,
            message_type: "request".into(),
            request_id: REQUEST_ID.into(),
            method: "host.hello".into(),
            params: HostHelloParams {
                min_protocol: 1,
                max_protocol: 1,
            },
        }
    }

    fn dimensions() -> Dimensions {
        Dimensions {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    fn opened() -> TerminalOpened {
        TerminalOpened {
            v: 1,
            terminal_id: TERMINAL_ID.into(),
            dimensions: dimensions(),
            term: "xterm-256color".into(),
        }
    }

    #[test]
    fn agent_usage_shared_wire_contract() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/agent-usage-v1.json"
        ))
        .unwrap();
        for (key, refresh) in [
            ("request", false),
            ("refresh_request", true),
            ("minimal_request", false),
        ] {
            let RpcRequest::AgentUsageRead(req) =
                decode_rpc_request(&serde_json::to_vec(&fixture[key]).unwrap()).unwrap()
            else {
                panic!("unexpected request in {key}");
            };
            assert_eq!(req.params.refresh, refresh);
        }
        let error: RpcErrorResponse =
            serde_json::from_value(fixture["unsupported_response"].clone()).unwrap();
        error.validate().unwrap();
        assert_eq!(error.error.code, "method_unknown");
        for key in [
            "response",
            "states_response",
            "future_response",
            "empty_response",
        ] {
            let response: AgentUsageReadResponse =
                serde_json::from_value(fixture[key].clone()).unwrap();
            response.result.validate().unwrap();
            assert_eq!(serde_json::to_value(response).unwrap(), fixture[key]);
        }
        for case in fixture["refused_responses"].as_array().unwrap() {
            if let Ok(response) =
                serde_json::from_value::<AgentUsageReadResponse>(case["response"].clone())
            {
                assert!(response.result.validate().is_err(), "{}", case["why"]);
            }
        }
        let mut invalid = fixture["minimal_request"].clone();
        invalid["params"]["unknown"] = serde_json::json!(true);
        assert!(decode_rpc_request(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }

    #[test]
    fn usage_bounds_apply_to_future_providers_and_utf8_labels() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/agent-usage-v1.json"
        ))
        .unwrap();
        let mut result: AgentUsageReadResult =
            serde_json::from_value(fixture["future_response"]["result"].clone()).unwrap();
        let mut provider = result.providers.pop().unwrap();
        let group = &mut provider.groups[0];
        group.id = "a".repeat(MAX_USAGE_ID_BYTES);
        let window = &mut group.windows[0];
        window.label = "é".repeat(MAX_USAGE_LABEL_BYTES / 2);
        window.used_percent = MAX_USAGE_WINDOW_PERCENT;
        window.window_minutes = Some(MAX_USAGE_WINDOW_MINUTES);
        window.resets_at_unix_seconds = Some(MIN_VALID_USAGE_UNIX_SECONDS);
        result.providers = vec![provider];
        result.fetched_at_unix_seconds = MIN_VALID_USAGE_UNIX_SECONDS;
        result.validate().unwrap();

        let valid = serde_json::to_value(result).unwrap();
        for (path, invalid) in [
            ("/v", serde_json::json!(2)),
            (
                "/fetched_at_unix_seconds",
                serde_json::json!(MIN_VALID_USAGE_UNIX_SECONDS - 1),
            ),
            (
                "/providers/0/provider",
                serde_json::json!("a".repeat(MAX_USAGE_TOKEN_BYTES + 1)),
            ),
            ("/providers/0/state", serde_json::json!("future-state")),
            ("/providers/0/groups/0/id", serde_json::json!("._-")),
            (
                "/providers/0/groups/0/id",
                serde_json::json!("a".repeat(MAX_USAGE_ID_BYTES + 1)),
            ),
            ("/providers/0/groups/0/windows", serde_json::json!([])),
            (
                "/providers/0/groups/0/windows/0/label",
                serde_json::json!(" ".repeat(3)),
            ),
            (
                "/providers/0/groups/0/windows/0/label",
                serde_json::json!("a\u{7f}b"),
            ),
            (
                "/providers/0/groups/0/windows/0/label",
                serde_json::json!("é".repeat(MAX_USAGE_LABEL_BYTES / 2 + 1)),
            ),
            (
                "/providers/0/groups/0/windows/0/window_minutes",
                serde_json::json!(0),
            ),
            (
                "/providers/0/groups/0/windows/0/window_minutes",
                serde_json::json!(MAX_USAGE_WINDOW_MINUTES + 1),
            ),
        ] {
            let mut changed = valid.clone();
            *changed.pointer_mut(path).unwrap() = invalid;
            assert!(
                !serde_json::from_value::<AgentUsageReadResult>(changed)
                    .is_ok_and(|value| value.validate().is_ok()),
                "{path}"
            );
        }
    }

    #[test]
    fn agent_usage_encodes_large_valid_answers_within_the_rpc_frame() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/agent-usage-v1.json"
        ))
        .unwrap();
        let mut response: AgentUsageReadResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        let provider = &mut response.result.providers[2];
        let mut group = provider.groups[0].clone();
        let mut window = group.windows[0].clone();
        window.label = "\"".repeat(MAX_USAGE_LABEL_BYTES);
        window.id = "a".repeat(MAX_USAGE_ID_BYTES);
        group.windows = vec![window; MAX_USAGE_WINDOWS_PER_GROUP];
        provider.groups = vec![group; MAX_USAGE_GROUPS];
        response.result.validate().unwrap();
        assert!(matches!(
            encode_rpc(&response),
            Err(HostProtocolError::FrameTooLarge)
        ));
        let bytes = response.encode_bounded().unwrap();
        let decoded: AgentUsageReadResponse = serde_json::from_slice(&bytes[4..]).unwrap();
        assert!(bytes.len() <= MAX_RPC_BODY + 4);
        assert_eq!(decoded.result.providers.len(), 3);
        assert_eq!(decoded.result.providers[2].groups.len(), MAX_USAGE_GROUPS);
        decoded.result.validate().unwrap();
    }

    #[test]
    fn stream_preface_version_and_kind_are_strict() {
        assert_eq!(decode_stream_preface([1, 1]).unwrap(), StreamKind::Rpc);
        assert_eq!(decode_stream_preface([1, 2]).unwrap(), StreamKind::Terminal);
        assert_eq!(decode_stream_preface([1, 3]).unwrap(), StreamKind::Agent);
        assert_eq!(decode_stream_preface([1, 5]).unwrap(), StreamKind::Upload);
        assert_eq!(decode_stream_preface([1, 7]).unwrap(), StreamKind::Download);
        assert_eq!(decode_stream_preface([1, 8]).unwrap(), StreamKind::Forward);
        assert!(matches!(
            decode_stream_preface([2, 1]),
            Err(HostProtocolError::UnsupportedVersion)
        ));
        // 0x04 (Spec 008) and 0x06 (Spec 010) are reserved by comment only; until those specs
        // are built, both bytes must keep failing as unknown.
        assert!(matches!(
            decode_stream_preface([1, 4]),
            Err(HostProtocolError::UnknownStreamKind)
        ));
        assert!(matches!(
            decode_stream_preface([1, 6]),
            Err(HostProtocolError::UnknownStreamKind)
        ));
    }

    #[tokio::test]
    async fn stream_preface_timeout_is_bounded() {
        let (_writer, mut reader) = tokio::io::duplex(8);
        assert!(matches!(
            read_stream_preface_with_timeout(&mut reader, Duration::from_millis(10)).await,
            Err(HostProtocolError::PrefaceTimeout)
        ));
    }

    #[test]
    fn rpc_fragmentation_coalescing_and_strict_json() {
        let first = encode_rpc(&hello_request()).unwrap();
        let second = encode_rpc(&hello_request()).unwrap();
        let mut decoder = RpcFrameDecoder::default();
        assert!(decoder.push(&first[..2]).unwrap().is_empty());
        assert!(decoder.push(&first[2..7]).unwrap().is_empty());
        let mut tail = first[7..].to_vec();
        tail.extend_from_slice(&second);
        let bodies = decoder.push(&tail).unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(
            decode_rpc_request(&bodies[0]).unwrap(),
            RpcRequest::Hello(hello_request())
        );

        for malformed in [
            br#"{"v":1,"type":"request","request_id":"AAECAwQFBgcICQoLDA0ODw","method":"host.hello","params":{"min_protocol":1,"max_protocol":1},"extra":true}"#.as_slice(),
            br#"{"v":1,"v":1,"type":"request","request_id":"AAECAwQFBgcICQoLDA0ODw","method":"host.hello","params":{"min_protocol":1,"max_protocol":1}}"#.as_slice(),
            br#"not-json"#.as_slice(),
        ] {
            assert!(matches!(
                decode_rpc_request(malformed),
                Err(HostProtocolError::MalformedJson)
            ));
        }
    }

    #[test]
    fn rpc_lengths_ids_methods_versions_and_correlation_are_bounded() {
        assert!(matches!(
            RpcFrameDecoder::default().push(&0_u32.to_be_bytes()),
            Err(HostProtocolError::ZeroLength)
        ));
        assert!(matches!(
            RpcFrameDecoder::default().push(&((MAX_RPC_BODY + 1) as u32).to_be_bytes()),
            Err(HostProtocolError::FrameTooLarge)
        ));

        let mut request = hello_request();
        request.request_id = "short".into();
        assert!(matches!(
            request.validate(),
            Err(HostProtocolError::InvalidRequestId)
        ));
        request = hello_request();
        request.method = "shell.exec".into();
        assert!(matches!(
            request.validate(),
            Err(HostProtocolError::UnsupportedMethod)
        ));
        request = hello_request();
        request.params.min_protocol = 2;
        assert!(matches!(
            request.validate(),
            Err(HostProtocolError::UnsupportedVersion)
        ));

        let response =
            HostHelloResponse::new(REQUEST_ID.into(), HOST_ID.into(), INSTALLATION_ID.into());
        response.validate().unwrap();
        assert_eq!(response.request_id, hello_request().request_id);
        assert_eq!(response.result.limits, HostLimits::default());
    }

    #[test]
    fn shared_host_hello_fixture_is_golden() {
        #[derive(Deserialize)]
        struct Fixture {
            request: Value,
            response: Value,
            error: Value,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase1/host-hello-v1.json"
        );
        let fixture: Fixture = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let request = decode_rpc_request(&serde_json::to_vec(&fixture.request).unwrap()).unwrap();
        assert_eq!(request, RpcRequest::Hello(hello_request()));
        let response =
            decode_rpc_response(&serde_json::to_vec(&fixture.response).unwrap()).unwrap();
        assert!(matches!(response, RpcResponse::Hello(_)));
        let error = decode_rpc_response(&serde_json::to_vec(&fixture.error).unwrap()).unwrap();
        assert!(matches!(error, RpcResponse::Error(_)));
    }

    #[test]
    fn shared_host_info_fixture_and_hostile_fields_are_strict() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase3/host-info-v1.json"
        );
        let fixture: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let request_body = serde_json::to_vec(fixture.get("request").unwrap()).unwrap();
        assert_eq!(
            decode_rpc_request(&request_body).unwrap(),
            RpcRequest::HostInfo(HostInfoRequest::new(REQUEST_ID.into()))
        );
        let response_body = serde_json::to_vec(fixture.get("response").unwrap()).unwrap();
        let HostInfoRpcResponse::Info(response) =
            decode_host_info_response(&response_body).unwrap()
        else {
            panic!("expected host info response");
        };
        assert_eq!(response.result.display_name, "fixture-host");
        assert_eq!(response.result.platform, "linux");
        assert_eq!(response.result.distribution.as_deref(), Some("debian"));
        assert_eq!(response.result.distribution_version.as_deref(), Some("13"));
        assert_eq!(response.result.architecture, "x86_64");
        assert_eq!(
            response.result.machine_token.as_deref(),
            Some("3f2a9c8d1e4b5a6f7c8d9e0f1a2b3c4d")
        );

        for value in fixture
            .get("valid_display_names")
            .unwrap()
            .as_array()
            .unwrap()
        {
            assert!(valid_host_display_name(value.as_str().unwrap()));
        }
        for value in fixture
            .get("invalid_display_names")
            .unwrap()
            .as_array()
            .unwrap()
        {
            assert!(!valid_host_display_name(value.as_str().unwrap()));
        }
        for value in fixture.get("valid_tokens").unwrap().as_array().unwrap() {
            assert!(valid_host_metadata_token(value.as_str().unwrap()));
        }
        for value in fixture.get("invalid_tokens").unwrap().as_array().unwrap() {
            assert!(!valid_host_metadata_token(value.as_str().unwrap()));
        }
        for value in fixture
            .get("valid_machine_tokens")
            .unwrap()
            .as_array()
            .unwrap()
        {
            assert!(valid_machine_token(value.as_str().unwrap()));
        }
        for value in fixture
            .get("invalid_machine_tokens")
            .unwrap()
            .as_array()
            .unwrap()
        {
            assert!(!valid_machine_token(value.as_str().unwrap()));
        }

        let mut unknown = fixture.get("response").unwrap().clone();
        unknown["result"]["authority"] = json!(true);
        assert!(matches!(
            decode_host_info_response(&serde_json::to_vec(&unknown).unwrap()),
            Err(HostProtocolError::MalformedJson)
        ));
        let mac_with_distribution = HostInfoResult {
            v: 1,
            display_name: "fixture-host".into(),
            platform: "macos".into(),
            distribution: Some("macos".into()),
            distribution_version: None,
            architecture: "aarch64".into(),
            machine_token: None,
            version: None,
        };
        assert!(mac_with_distribution.validate().is_err());

        let bad_machine_token = HostInfoResult {
            v: 1,
            display_name: "fixture-host".into(),
            platform: "linux".into(),
            distribution: None,
            distribution_version: None,
            architecture: "x86_64".into(),
            machine_token: Some("Not-Hex".into()),
            version: None,
        };
        assert!(bad_machine_token.validate().is_err());

        // A host predating the version field sends nothing, and that has to decode rather than
        // fail. This is why the field is additive and optional instead of a protocol bump: a bump
        // would make every already-installed host read as unsupported to gain one diagnostic.
        let mut without_version = fixture.get("response").unwrap().clone();
        without_version["result"]
            .as_object_mut()
            .unwrap()
            .remove("version");
        let decoded = decode_host_info_response(&serde_json::to_vec(&without_version).unwrap());
        assert!(matches!(
            decoded,
            Ok(HostInfoRpcResponse::Info(response)) if response.result.version.is_none()
        ));

        let bad_version = HostInfoResult {
            v: 1,
            display_name: "fixture-host".into(),
            platform: "linux".into(),
            distribution: None,
            distribution_version: None,
            architecture: "x86_64".into(),
            machine_token: None,
            version: Some("0.1.8 (dirty)".into()),
        };
        assert!(bad_version.validate().is_err());
    }

    #[test]
    fn terminal_frames_fragment_coalesce_and_preserve_opaque_bytes() {
        let raw = vec![0xff, 0xf0, 0x80, b'a', 0x00];
        let output = TerminalFrame::Output(raw.clone());
        let resize = TerminalFrame::Resize(dimensions());
        let first = encode_terminal_frame(&output).unwrap();
        let second = encode_terminal_frame(&resize).unwrap();
        let mut decoder = TerminalFrameDecoder::default();
        assert!(decoder.push(&first[..3]).unwrap().is_empty());
        let mut tail = first[3..].to_vec();
        tail.extend_from_slice(&second);
        assert_eq!(decoder.push(&tail).unwrap(), vec![output, resize]);
    }

    #[test]
    fn every_terminal_frame_payload_limit_is_enforced_before_payload_use() {
        for (frame_type, limit) in [
            (0x01, MAX_OPEN_PAYLOAD),
            (0x02, MAX_OPENED_PAYLOAD),
            (0x03, MAX_DATA_PAYLOAD),
            (0x04, MAX_DATA_PAYLOAD),
            (0x05, 8),
            (0x06, 0),
            (0x07, MAX_EXIT_PAYLOAD),
            (0x08, MAX_ERROR_PAYLOAD),
        ] {
            let mut header = vec![frame_type];
            header.extend_from_slice(&((limit + 1) as u32).to_be_bytes());
            assert!(matches!(
                TerminalFrameDecoder::default().push(&header),
                Err(HostProtocolError::FrameTooLarge)
            ));
        }
        assert!(matches!(
            decode_terminal_frame(0x03, &[]),
            Err(HostProtocolError::ZeroLength)
        ));
        assert!(matches!(
            decode_terminal_frame(0x06, &[1]),
            Err(HostProtocolError::FrameTooLarge | HostProtocolError::InvalidControlValue)
        ));
    }

    #[test]
    fn resize_is_big_endian_and_hard_bounded() {
        let value = Dimensions {
            cols: 500,
            rows: 300,
            pixel_width: 16_384,
            pixel_height: 0,
        };
        assert_eq!(
            value.encode_resize().unwrap(),
            [0x01, 0xf4, 0x01, 0x2c, 0x40, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            Dimensions::decode_resize(&value.encode_resize().unwrap()).unwrap(),
            value
        );
        assert!(
            Dimensions {
                cols: 1,
                ..dimensions()
            }
            .validate()
            .is_err()
        );
        assert!(
            Dimensions {
                rows: 301,
                ..dimensions()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn frame_direction_and_state_order_fail_closed() {
        let open = TerminalFrame::Open(TerminalOpen {
            v: 1,
            target: "shell".into(),
            session: None,
            tab: None,
            block: None,
            host: None,
            program_id: None,
            dimensions: dimensions(),
        });
        let opened = TerminalFrame::Opened(opened());
        let input = TerminalFrame::Input(vec![1]);
        let output = TerminalFrame::Output(vec![2]);
        let close = TerminalFrame::Close;
        let exit = TerminalFrame::Exit(TerminalExit {
            v: 1,
            terminal_id: TERMINAL_ID.into(),
            kind: "closed".into(),
            code: None,
            signal: None,
        });

        assert!(HostReceiveState::AwaitingOpen.accept(&input).is_err());
        let host = HostReceiveState::AwaitingOpen.accept(&open).unwrap();
        assert_eq!(host.accept(&input).unwrap(), HostReceiveState::Attached);
        assert_eq!(host.accept(&close).unwrap(), HostReceiveState::Finished);
        assert!(host.accept(&output).is_err());

        assert!(ClientReceiveState::AwaitingOpened.accept(&output).is_err());
        let client = ClientReceiveState::AwaitingOpened.accept(&opened).unwrap();
        assert_eq!(
            client.accept(&output).unwrap(),
            ClientReceiveState::Attached
        );
        assert_eq!(client.accept(&exit).unwrap(), ClientReceiveState::Finished);
        assert!(client.accept(&input).is_err());
    }

    #[test]
    fn shared_terminal_and_reset_fixtures_are_golden() {
        #[derive(Deserialize)]
        struct Fixture {
            stream_prefaces_hex: std::collections::BTreeMap<String, String>,
            resize_payload_hex: String,
            frames: Vec<FixtureFrame>,
            reset_codes: std::collections::BTreeMap<String, u32>,
        }
        #[derive(Deserialize)]
        struct FixtureFrame {
            frame_type: u8,
            payload_base64url: String,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase1/terminal-frames-v1.json"
        );
        let fixture: Fixture = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(fixture.stream_prefaces_hex["rpc"], "0101");
        assert_eq!(fixture.stream_prefaces_hex["terminal"], "0102");
        assert_eq!(fixture.resize_payload_hex, "0050001800000000");
        for frame in fixture.frames {
            let payload = URL_SAFE_NO_PAD.decode(frame.payload_base64url).unwrap();
            decode_terminal_frame(frame.frame_type, &payload).unwrap();
        }
        assert_eq!(
            fixture.reset_codes["connection_authorization_denied"],
            CONNECTION_AUTHORIZATION_DENIED
        );
        assert_eq!(
            fixture.reset_codes["connection_protocol_violation"],
            CONNECTION_PROTOCOL_VIOLATION
        );
        assert_eq!(fixture.reset_codes["connection_busy"], CONNECTION_BUSY);
        assert_eq!(
            fixture.reset_codes["connection_server_shutdown"],
            CONNECTION_SERVER_SHUTDOWN
        );
        assert_eq!(fixture.reset_codes["stream_cancelled"], STREAM_CANCELLED);
        assert_eq!(fixture.reset_codes["stream_malformed"], STREAM_MALFORMED);
        assert_eq!(
            fixture.reset_codes["stream_frame_too_large"],
            STREAM_FRAME_TOO_LARGE
        );
        assert_eq!(fixture.reset_codes["stream_unexpected"], STREAM_UNEXPECTED);
        assert_eq!(
            fixture.reset_codes["stream_terminal_limit"],
            STREAM_TERMINAL_LIMIT
        );
        assert_eq!(
            fixture.reset_codes["stream_pty_failure"],
            STREAM_PTY_FAILURE
        );
        assert_eq!(
            fixture.reset_codes["stream_backpressure"],
            STREAM_BACKPRESSURE
        );
        assert_eq!(fixture.reset_codes["stream_internal"], STREAM_INTERNAL);
    }

    #[test]
    fn shared_malformed_fixture_cases_fail_as_declared() {
        #[derive(Deserialize)]
        struct Fixture {
            rpc_bodies: Vec<MalformedBody>,
            terminal_headers_hex: Vec<MalformedHeader>,
        }
        #[derive(Deserialize)]
        struct MalformedBody {
            json: String,
            error: String,
        }
        #[derive(Deserialize)]
        struct MalformedHeader {
            hex: String,
            error: String,
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase1/malformed-v1.json"
        );
        let fixture: Fixture = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        for body in fixture.rpc_bodies {
            let error = decode_rpc_request(body.json.as_bytes()).unwrap_err();
            let actual = match error {
                HostProtocolError::UnsupportedVersion => "unsupported_version",
                HostProtocolError::UnsupportedMethod => "unsupported_method",
                HostProtocolError::InvalidRequestId => "invalid_request_id",
                HostProtocolError::MalformedJson => "malformed_request",
                other => panic!("unexpected malformed fixture result: {other}"),
            };
            assert_eq!(actual, body.error);
        }
        for header in fixture.terminal_headers_hex {
            let bytes = hex_decode(&header.hex);
            let error = TerminalFrameDecoder::default().push(&bytes).unwrap_err();
            let actual = match error {
                HostProtocolError::FrameTooLarge => "frame_too_large",
                HostProtocolError::UnknownFrameType => "unknown_frame_type",
                HostProtocolError::ZeroLength => "zero_length",
                HostProtocolError::InvalidDimensions => "invalid_dimensions",
                other => panic!("unexpected malformed header result: {other}"),
            };
            assert_eq!(actual, header.error);
        }
    }

    #[tokio::test]
    async fn async_readers_accept_partial_reads_without_frame_assumptions() {
        let encoded =
            encode_terminal_frame(&TerminalFrame::Output(vec![0xf0, 0x9f, 0x91, 0x8b])).unwrap();
        let (mut writer, mut reader) = tokio::io::duplex(8);
        let task = tokio::spawn(async move {
            for byte in encoded {
                writer.write_all(&[byte]).await.unwrap();
            }
        });
        assert_eq!(
            read_terminal_frame(&mut reader).await.unwrap(),
            TerminalFrame::Output(vec![0xf0, 0x9f, 0x91, 0x8b])
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn frame_reader_survives_select_style_cancellation_mid_frame() {
        // bridge_terminal drops its read future whenever another select! branch wins — every
        // PTY output event. Deliver frames one byte at a time and drop a freshly polled read
        // future after every byte: the worst-case schedule a fragmented LTE relay path
        // produces. Every frame must still come out intact and in order.
        let frames = vec![
            TerminalFrame::Input(b"hello".to_vec()),
            TerminalFrame::Resize(dimensions()),
            TerminalFrame::Input(b"world".to_vec()),
            TerminalFrame::Close,
        ];
        let bytes: Vec<u8> = frames
            .iter()
            .flat_map(|frame| encode_terminal_frame(frame).unwrap())
            .collect();
        let (mut writer, mut stream) = tokio::io::duplex(8);
        let mut frame_reader = TerminalFrameReader::default();
        let mut received = Vec::new();
        for byte in bytes {
            writer.write_all(&[byte]).await.unwrap();
            let mut read = std::pin::pin!(frame_reader.next(&mut stream));
            let polled =
                std::future::poll_fn(|context| std::task::Poll::Ready(read.as_mut().poll(context)))
                    .await;
            if let std::task::Poll::Ready(result) = polled {
                received.push(result.unwrap());
            }
            // `read` drops here mid-frame, exactly as the select! does. Swapping this reader
            // back to `read_terminal_frame` makes the drain below time out — bytes lost.
        }
        while received.len() < frames.len() {
            let frame = timeout(Duration::from_millis(500), frame_reader.next(&mut stream))
                .await
                .expect("stream desynced: bytes were lost to a cancelled read")
                .unwrap();
            received.push(frame);
        }
        assert_eq!(received, frames);
    }

    #[test]
    fn strict_terminal_control_json_rejects_unknown_duplicate_and_invalid_values() {
        let unknown = json!({
            "v": 1,
            "target": "shell",
            "cols": 80,
            "rows": 24,
            "pixel_width": 0,
            "pixel_height": 0,
            "command": "not allowed"
        });
        assert!(matches!(
            decode_terminal_frame(0x01, &serde_json::to_vec(&unknown).unwrap()),
            Err(HostProtocolError::MalformedJson)
        ));
        let duplicate = br#"{"v":1,"target":"shell","cols":80,"cols":81,"rows":24,"pixel_width":0,"pixel_height":0}"#;
        assert!(matches!(
            decode_terminal_frame(0x01, duplicate),
            Err(HostProtocolError::MalformedJson)
        ));
        let unsupported = TerminalOpen {
            v: 1,
            target: "exec".into(),
            session: None,
            tab: None,
            block: None,
            host: None,
            program_id: None,
            dimensions: dimensions(),
        };
        assert!(matches!(
            encode_terminal_frame(&TerminalFrame::Open(unsupported)),
            Err(HostProtocolError::UnsupportedTarget)
        ));
    }

    fn hex_decode(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
            .collect()
    }

    fn phase2_fixture(name: &str) -> Value {
        let path = format!(
            "{}/../../protocol/fixtures/phase2/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn classify(error: &HostProtocolError) -> &'static str {
        match error {
            HostProtocolError::UnsupportedVersion => "unsupported_version",
            HostProtocolError::UnsupportedMethod => "unsupported_method",
            HostProtocolError::InvalidRequestId => "invalid_request_id",
            HostProtocolError::MalformedJson => "malformed_request",
            HostProtocolError::InvalidControlValue => "invalid_control_value",
            HostProtocolError::InvalidTarget => "invalid_target",
            HostProtocolError::UnsupportedTarget => "unsupported_target",
            other => panic!("unexpected classification: {other}"),
        }
    }

    #[test]
    fn session_name_rule_matches_shared_fixture() {
        let fixture = phase2_fixture("malformed-v1");
        let names = fixture.get("session_names").unwrap();
        for name in names.get("valid").unwrap().as_array().unwrap() {
            let name = name.as_str().unwrap();
            assert!(valid_session_name(name), "expected valid: {name:?}");
        }
        for name in names.get("invalid").unwrap().as_array().unwrap() {
            let name = name.as_str().unwrap();
            assert!(!valid_session_name(name), "expected invalid: {name:?}");
        }
        // Property-style hostile cases beyond the fixture list.
        assert!(!valid_session_name("\u{1f}"));
        assert!(!valid_session_name("a\u{0}b"));
        assert!(!valid_session_name(&"a".repeat(65)));
        assert!(valid_session_name(&"a".repeat(64)));
        assert!(!valid_session_name("=exact"));
        assert!(!valid_session_name("~home"));
    }

    #[test]
    fn a_push_ticket_registration_carries_a_ticket_and_nothing_describing_a_session() {
        let ticket = "T".repeat(140);
        let request = NotificationsRegisterRequest::new(REQUEST_ID.into(), Some(ticket.clone()));
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            decode_rpc_request(&encoded).unwrap(),
            RpcRequest::NotificationsRegister(request)
        );
        // The only field on this method is the ticket. Nothing here can name a session, project,
        // or workspace, which is what keeps the relay unable to learn one (ADR 005).
        let params = serde_json::from_slice::<Value>(&encoded).unwrap()["params"].clone();
        assert_eq!(params, serde_json::json!({ "ticket": ticket }));

        // Revocation is the absent ticket, and it round-trips as such.
        let revoke = NotificationsRegisterRequest::new(REQUEST_ID.into(), None);
        assert_eq!(
            decode_rpc_request(&serde_json::to_vec(&revoke).unwrap()).unwrap(),
            RpcRequest::NotificationsRegister(revoke)
        );

        for hostile in [
            "",
            "short",
            &"T".repeat(513),
            &format!("{}=", "T".repeat(139)),
        ] {
            let mut request = NotificationsRegisterRequest::new(REQUEST_ID.into(), None);
            request.params.ticket = Some(hostile.to_string());
            assert!(
                matches!(
                    decode_rpc_request(&serde_json::to_vec(&request).unwrap()),
                    Err(HostProtocolError::InvalidControlValue)
                ),
                "{hostile}"
            );
        }
        assert!(valid_push_ticket(&ticket));
    }

    #[test]
    fn a_registration_response_says_whether_a_ticket_is_held_without_echoing_it() {
        let ticket = "T".repeat(140);
        for registered in [true, false] {
            let response = NotificationsRegisterResponse::new(REQUEST_ID.into(), registered);
            let encoded = serde_json::to_vec(&response).unwrap();
            assert!(!String::from_utf8_lossy(&encoded).contains(&ticket));
            let NotificationsRpcResponse::Registered(decoded) =
                decode_notifications_response(&encoded).unwrap()
            else {
                panic!("expected a registration response");
            };
            assert_eq!(decoded, response);
            assert_eq!(decoded.result.registered, registered);
        }

        let error = RpcErrorResponse::new(
            Some(REQUEST_ID.into()),
            "authorization_denied",
            "This installation is no longer authorized.",
        );
        assert!(matches!(
            decode_notifications_response(&serde_json::to_vec(&error).unwrap()).unwrap(),
            NotificationsRpcResponse::Error(_)
        ));
    }

    #[test]
    fn live_activity_registration_is_an_opaque_id_mutation_only() {
        let ticket = "T".repeat(140);
        let request = LiveActivityRegisterRequest::new(
            REQUEST_ID.into(),
            Some(ticket.clone()),
            Some(LiveActivitySelectionMutation {
                session_id: "agent-session-1".into(),
                enabled: true,
            }),
        );
        let encoded = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            decode_rpc_request(&encoded).unwrap(),
            RpcRequest::LiveActivityRegister(request)
        );
        let params = serde_json::from_slice::<Value>(&encoded).unwrap()["params"].clone();
        assert_eq!(
            params,
            serde_json::json!({
                "ticket": ticket,
                "selection": { "session_id": "agent-session-1", "enabled": true }
            })
        );
        let text = String::from_utf8(encoded).unwrap();
        for forbidden in ["workspace", "host", "state", "prompt", "title"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }

        // Token rotation carries no mutation; clear carries neither. Both are strict, distinct
        // operations and a mutation without a ticket is never accepted.
        for request in [
            LiveActivityRegisterRequest::new(REQUEST_ID.into(), Some("T".repeat(140)), None),
            LiveActivityRegisterRequest::new(REQUEST_ID.into(), None, None),
        ] {
            assert!(decode_rpc_request(&serde_json::to_vec(&request).unwrap()).is_ok());
        }
        let mutation_without_ticket = LiveActivityRegisterRequest::new(
            REQUEST_ID.into(),
            None,
            Some(LiveActivitySelectionMutation {
                session_id: "agent-session-1".into(),
                enabled: false,
            }),
        );
        assert!(matches!(
            decode_rpc_request(&serde_json::to_vec(&mutation_without_ticket).unwrap()),
            Err(HostProtocolError::InvalidControlValue)
        ));
        for session_id in ["", "../secret", &"a".repeat(65)] {
            let request = LiveActivityRegisterRequest::new(
                REQUEST_ID.into(),
                Some("T".repeat(140)),
                Some(LiveActivitySelectionMutation {
                    session_id: session_id.into(),
                    enabled: true,
                }),
            );
            assert!(matches!(
                decode_rpc_request(&serde_json::to_vec(&request).unwrap()),
                Err(HostProtocolError::InvalidControlValue)
            ));
        }
    }

    #[test]
    fn live_activity_response_bounds_and_correlates_the_selected_count() {
        for selected in 0..=MAX_LIVE_ACTIVITY_SELECTIONS {
            let response = LiveActivityRegisterResponse::new(REQUEST_ID.into(), selected);
            let encoded = serde_json::to_vec(&response).unwrap();
            let LiveActivityRpcResponse::Registered(decoded) =
                decode_live_activity_response(&encoded).unwrap()
            else {
                panic!("expected live activity registration response");
            };
            assert_eq!(decoded.result.selected_sessions, selected as u8);
            assert_eq!(decoded.result.registered, selected > 0);
        }
        let mut invalid = LiveActivityRegisterResponse::new(REQUEST_ID.into(), 2);
        invalid.result.registered = false;
        assert!(matches!(
            decode_live_activity_response(&serde_json::to_vec(&invalid).unwrap()),
            Err(HostProtocolError::InvalidControlValue)
        ));
    }

    #[test]
    fn workspace_snapshot_fixture_is_golden() {
        let fixture = phase2_fixture("workspace-snapshot-v1");
        let request_body = serde_json::to_vec(fixture.get("request").unwrap()).unwrap();
        let decoded = decode_rpc_request(&request_body).unwrap();
        assert_eq!(
            decoded,
            RpcRequest::WorkspaceSnapshot(WorkspaceSnapshotRequest::new(REQUEST_ID.into()))
        );

        let responses = fixture.get("responses").unwrap().as_object().unwrap();
        for (name, response) in responses {
            let body = serde_json::to_vec(response).unwrap();
            let decoded = decode_snapshot_response(&body).unwrap();
            let SnapshotRpcResponse::Snapshot(snapshot) = decoded else {
                panic!("expected snapshot response for {name}");
            };
            match name.as_str() {
                "full" => {
                    let tmux = snapshot.result.providers.tmux;
                    assert_eq!(tmux.state, PROVIDER_STATE_AVAILABLE);
                    assert_eq!(tmux.version.as_deref(), Some("3.6b"));
                    let sessions = tmux.sessions.unwrap();
                    assert_eq!(sessions.len(), 2);
                    assert_eq!(
                        sessions[0],
                        TmuxSessionEntry {
                            name: "api".into(),
                            attached: true,
                            windows: 3,
                            created_unix: 1_789_000_000,
                            tabs: None,
                        }
                    );
                    let herdr = snapshot.result.providers.herdr;
                    assert_eq!(
                        herdr.sessions.unwrap()[0],
                        HerdrSessionEntry {
                            name: "default".into(),
                            running: true,
                            is_default: true,
                            tabs: None,
                        }
                    );
                    assert_eq!(snapshot.result.omitted_sessions, 0);
                }
                "empty" => {
                    assert_eq!(
                        snapshot.result.providers.tmux.sessions.as_deref(),
                        Some(&[][..])
                    );
                }
                "degraded" => {
                    assert_eq!(snapshot.result.providers.tmux.state, PROVIDER_STATE_ERROR);
                    assert!(snapshot.result.providers.tmux.sessions.is_none());
                    assert_eq!(
                        snapshot.result.providers.herdr.state,
                        PROVIDER_STATE_NOT_INSTALLED
                    );
                    assert!(snapshot.result.providers.herdr.version.is_none());
                }
                "unsupported" => {
                    assert_eq!(
                        snapshot.result.providers.tmux.state,
                        PROVIDER_STATE_UNSUPPORTED_VERSION
                    );
                    assert_eq!(snapshot.result.omitted_sessions, 2);
                }
                other => panic!("unexpected fixture response {other}"),
            }
        }

        let errors = fixture.get("errors").unwrap().as_object().unwrap();
        for (name, error) in errors {
            let body = serde_json::to_vec(error).unwrap();
            let SnapshotRpcResponse::Error(decoded) = decode_snapshot_response(&body).unwrap()
            else {
                panic!("expected error response for {name}");
            };
            assert_eq!(&decoded.error.code, name);
        }

        let capabilities: Vec<String> = fixture
            .get("capabilities")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect();
        let hello =
            HostHelloResponse::new(REQUEST_ID.into(), HOST_ID.into(), INSTALLATION_ID.into());
        assert!(
            capabilities
                .iter()
                .all(|capability| hello.result.capabilities.contains(capability))
        );
        assert!(
            hello
                .result
                .capabilities
                .contains(&CAPABILITY_AGENT_SESSION.into())
        );
        assert!(
            hello
                .result
                .capabilities
                .contains(&CAPABILITY_TERMINAL_AGENT_ROUTE.into())
        );
        assert!(
            !hello
                .result
                .capabilities
                .iter()
                .any(|c| c == "agent.session.managed.v1" || c == "agent.session.adopted.v1")
        );
        hello.validate().unwrap();
        validate_capabilities(&capabilities).unwrap();
    }

    #[test]
    fn phase2_malformed_fixture_cases_fail_as_declared() {
        let fixture = phase2_fixture("malformed-v1");
        for case in fixture
            .get("snapshot_requests")
            .unwrap()
            .as_array()
            .unwrap()
        {
            let json = case.get("json").unwrap().as_str().unwrap();
            let expected = case.get("error").unwrap().as_str().unwrap();
            let name = case.get("name").unwrap().as_str().unwrap();
            let error = decode_rpc_request(json.as_bytes()).unwrap_err();
            assert_eq!(classify(&error), expected, "case {name}");
        }
        for case in fixture.get("snapshot_results").unwrap().as_array().unwrap() {
            let json = case.get("json").unwrap().as_str().unwrap();
            let expected = case.get("error").unwrap().as_str().unwrap();
            let name = case.get("name").unwrap().as_str().unwrap();
            let error = decode_snapshot_response(json.as_bytes()).unwrap_err();
            assert_eq!(classify(&error), expected, "case {name}");
        }
        for case in fixture.get("open_frames").unwrap().as_array().unwrap() {
            let json = case.get("json").unwrap().as_str().unwrap();
            let expected = case.get("error").unwrap().as_str().unwrap();
            let name = case.get("name").unwrap().as_str().unwrap();
            let error = decode_terminal_frame(0x01, json.as_bytes()).unwrap_err();
            assert_eq!(classify(&error), expected, "case {name}");
        }
    }

    #[test]
    fn terminal_open_target_fixture_round_trips_with_exact_wire_targets() {
        let fixture = phase2_fixture("terminal-targets-v1");
        let mut seen = Vec::new();
        for case in fixture.get("open_frames").unwrap().as_array().unwrap() {
            let name = case.get("name").unwrap().as_str().unwrap();
            let payload = serde_json::to_vec(case.get("payload").unwrap()).unwrap();
            let frame = decode_terminal_frame(0x01, &payload).unwrap();
            let TerminalFrame::Open(open) = &frame else {
                panic!("expected open frame for {name}");
            };
            let target = open.validated_target().unwrap();
            seen.push(target);
            let (expected_target, expected_session) = match name {
                "shell" => (TerminalTarget::Shell, None),
                "tmux_attach" => (TerminalTarget::TmuxAttach, Some("api")),
                "tmux_create" => (TerminalTarget::TmuxCreate, Some("new-work")),
                "herdr_attach" => (TerminalTarget::HerdrAttach, Some("default")),
                "herdr_create" => (TerminalTarget::HerdrCreate, Some("box_1")),
                other => panic!("unexpected fixture frame {other}"),
            };
            assert_eq!(target, expected_target);
            assert_eq!(open.session.as_deref(), expected_session);
            assert_eq!(open.target, target.wire());
            let encoded = encode_terminal_frame(&frame).unwrap();
            let reparsed = decode_terminal_frame(0x01, &encoded[5..]).unwrap();
            assert_eq!(reparsed, frame);
        }
        assert_eq!(seen.len(), 5);
    }

    fn phase9_fixture() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase9/terminal-commands-v1.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The shared fixture is the wire contract both languages decode. Rows seeded from a live
    /// read of the pinned pair round-trip byte for byte, and an empty list is a legal answer
    /// rather than a degraded one — it is what the host sends for every reason it cannot vouch
    /// for a list.
    #[test]
    fn terminal_commands_fixture_round_trips_including_the_empty_answer() {
        let fixture = phase9_fixture();

        let request: TerminalCommandsRequest =
            serde_json::from_value(fixture["request"].clone()).unwrap();
        assert_eq!(request.validated_provider().unwrap(), ProviderKind::Herdr);
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            fixture["request"],
            "the request re-encodes to the fixture byte for byte"
        );
        // The same request the app builds from its own values must be that frame.
        assert_eq!(
            TerminalCommandsRequest::new(
                request.request_id.clone(),
                TerminalTarget::HerdrAttach,
                "default".into(),
            ),
            request
        );

        let response: TerminalCommandsResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        response.validate().unwrap();
        assert_eq!(response.result.commands.len(), 5);
        assert_eq!(response.result.commands[0].name, "compact");
        // The vendor's own aliases, carried rather than dropped: `/cost` and `/stats` are how a
        // person reaches `/usage`, and discarding them made 59 of 136 commands unfindable.
        assert_eq!(response.result.commands[1].name, "usage");
        assert_eq!(response.result.commands[1].aliases, ["cost", "stats"]);
        assert!(!response.result.commands[1].terminal);
        // The hand-kept row the vendor advertises nowhere. Marked, so a phone can say so.
        assert_eq!(response.result.commands[4].name, "exit");
        assert!(response.result.commands[4].terminal);
        assert_eq!(
            response.result.commands[0].hint,
            "<optional custom summarization instructions>"
        );
        assert_eq!(
            response.result.commands[3],
            crate::slash_commands::SlashCommand {
                name: "context".into(),
                hint: String::new(),
                description: String::new(),
                aliases: Vec::new(),
                terminal: false,
            },
            "absent hint and description decode as empty, and re-encode as absent"
        );
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            fixture["response"]
        );

        let empty: TerminalCommandsResponse =
            serde_json::from_value(fixture["empty_response"].clone()).unwrap();
        empty.validate().unwrap();
        assert!(empty.result.commands.is_empty());
        assert_eq!(
            serde_json::to_value(&empty).unwrap(),
            fixture["empty_response"]
        );
    }

    /// Both directions fail closed on the cases the fixture names, and each one is named there
    /// with the reason it is refused.
    #[test]
    fn terminal_commands_refuses_every_hostile_frame_the_fixture_names() {
        let fixture = phase9_fixture();

        for case in fixture["refused_requests"].as_array().unwrap() {
            let request: TerminalCommandsRequest =
                serde_json::from_value(case["frame"].clone()).unwrap();
            assert!(
                request.validate().is_err(),
                "should be refused: {}",
                case["why"]
            );
            // The dispatcher must refuse it too, not just the type's own validate.
            let body = serde_json::to_vec(&case["frame"]).unwrap();
            assert!(
                decode_rpc_request(&body).is_err(),
                "the decoder should refuse it as well: {}",
                case["why"]
            );
        }

        for case in fixture["refused_responses"].as_array().unwrap() {
            let response: TerminalCommandsResponse =
                serde_json::from_value(case["frame"].clone()).unwrap();
            assert!(
                response.validate().is_err(),
                "should be refused: {}",
                case["why"]
            );
        }
    }

    /// The published list is bounded at the wire as well as where it was built, so neither side
    /// is trusting the other's arithmetic.
    #[test]
    fn terminal_commands_enforces_its_bounds_at_the_wire() {
        use crate::slash_commands::{
            MAX_COMMAND_DESCRIPTION_BYTES, MAX_COMMAND_HINT_BYTES, MAX_COMMAND_NAME_BYTES,
            MAX_SLASH_COMMANDS, SlashCommand,
        };
        let row = |name: &str| SlashCommand {
            name: name.into(),
            hint: String::new(),
            description: String::new(),
            aliases: Vec::new(),
            terminal: false,
        };

        validate_slash_commands(&vec![row("compact"); MAX_SLASH_COMMANDS]).unwrap();
        assert!(validate_slash_commands(&vec![row("compact"); MAX_SLASH_COMMANDS + 1]).is_err());
        assert!(validate_slash_commands(&[row(&"x".repeat(MAX_COMMAND_NAME_BYTES))]).is_ok());
        assert!(validate_slash_commands(&[row(&"x".repeat(MAX_COMMAND_NAME_BYTES + 1))]).is_err());

        let mut over_hint = row("compact");
        over_hint.hint = "h".repeat(MAX_COMMAND_HINT_BYTES + 1);
        assert!(validate_slash_commands(&[over_hint]).is_err());

        let mut over_description = row("compact");
        over_description.description = "d".repeat(MAX_COMMAND_DESCRIPTION_BYTES + 1);
        assert!(validate_slash_commands(&[over_description]).is_err());

        // Namespaced plugin commands are ordinary and must survive.
        validate_slash_commands(&[row("woz:woz-review"), row("cloudflare:build-mcp")]).unwrap();
    }

    /// A real command surface does not fit in one frame, and the count bound never noticed.
    ///
    /// This is the defect that made the picker never appear: the owner's Mac reports 136
    /// commands, they encode to ~18 KB against a 16 KB ceiling, and the send path discarded the
    /// error. Note that `terminal_commands_enforces_its_bounds_at_the_wire` above passes
    /// `MAX_SLASH_COMMANDS` rows happily — because its rows carry no hint and no description.
    /// Bare rows are what made a count-only bound look sufficient, so this one is built the way
    /// the vendor actually answers.
    #[test]
    fn a_real_command_surface_is_trimmed_to_fit_instead_of_being_dropped() {
        use crate::slash_commands::{MAX_SLASH_COMMANDS, SlashCommand};

        // Sized to the real thing: 136 rows encoding to ~18 KB, ~2 KB over the ceiling. Maximal
        // rows would be ~30 KB and would shed *every* description, which hides the property this
        // is really about — that shedding stops as soon as the frame fits.
        let surface: Vec<SlashCommand> = (0..136)
            .map(|index| SlashCommand {
                name: format!("plugin-namespace:command-{index:03}"),
                hint: String::new(),
                description: "d".repeat(80),
                aliases: Vec::new(),
                terminal: false,
            })
            .collect();
        let names: Vec<String> = surface.iter().map(|entry| entry.name.clone()).collect();
        validate_slash_commands(&surface).expect("every row is individually within bounds");

        let response =
            TerminalCommandsResponse::new("AAECAwQFBgcICQoLDA0ODw".to_string(), surface.clone());
        // The bug, stated as an assertion: this is what the send path used to call.
        assert!(
            matches!(encode_rpc(&response), Err(HostProtocolError::FrameTooLarge)),
            "a realistic surface must not fit, or this test is not reproducing the defect"
        );

        let (encoded, bounded) =
            encode_terminal_commands_response_bounded(response).expect("trimming must succeed");
        assert!(
            encoded.len() <= MAX_RPC_BODY,
            "trimmed frame is still {} bytes",
            encoded.len()
        );
        bounded
            .validate()
            .expect("the trimmed frame is still valid");

        // Every command survives: names are what get typed, so nothing is dropped while any
        // garnish remains to shed.
        assert_eq!(
            bounded
                .result
                .commands
                .iter()
                .map(|entry| entry.name.clone())
                .collect::<Vec<_>>(),
            names,
            "no command may be dropped while descriptions could still be shed"
        );
        // Shed from the end, so the vendor's own ordering decides who keeps prose, and shedding
        // stops the moment it fits rather than stripping the whole list.
        assert!(
            !bounded.result.commands[0].description.is_empty(),
            "the first command should keep its description"
        );
        assert!(
            bounded
                .result
                .commands
                .last()
                .unwrap()
                .description
                .is_empty(),
            "the last command should be the one that lost it"
        );
        let kept = bounded
            .result
            .commands
            .iter()
            .filter(|entry| !entry.description.is_empty())
            .count();
        assert!(
            kept > bounded.result.commands.len() / 2,
            "only {kept} of {} descriptions survived; shedding should stop once it fits",
            bounded.result.commands.len()
        );

        // When stripping every description and hint still will not fit, whole rows go — and the
        // result is a short list rather than no answer at all.
        let huge: Vec<SlashCommand> = (0..MAX_SLASH_COMMANDS)
            .map(|index| SlashCommand {
                name: format!("{index:0>60}"),
                hint: String::new(),
                description: String::new(),
                aliases: Vec::new(),
                terminal: false,
            })
            .collect();
        let (encoded, bounded) = encode_terminal_commands_response_bounded(
            TerminalCommandsResponse::new("AAECAwQFBgcICQoLDA0ODw".to_string(), huge),
        )
        .expect("dropping rows must still produce a frame");
        assert!(encoded.len() <= MAX_RPC_BODY);
        assert!(
            !bounded.result.commands.is_empty(),
            "a short list beats none"
        );
        assert!(bounded.result.commands.len() < MAX_SLASH_COMMANDS);
    }

    /// A host that predates the capability answers `unsupported_method`, which is what makes the
    /// app's gate meaningful rather than decorative.
    #[test]
    fn the_capability_is_advertised_and_the_hello_still_fits_its_bound() {
        let hello = HostHelloResponse::new(
            "AAECAwQFBgcICQoLDA0ODw".into(),
            "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6".into(),
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f".into(),
        );
        hello.validate().unwrap();
        assert!(
            hello
                .result
                .capabilities
                .contains(&CAPABILITY_TERMINAL_COMMANDS.to_owned())
        );
        assert!(
            hello.result.capabilities.len() <= MAX_CAPABILITY_ENTRIES,
            "the advertised list has outgrown the bound both sides validate"
        );
    }

    fn phase8_fixture() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase8/workspace-tabs-v1.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// Spec 021 §3.3: the shared fixture is the wire contract both languages decode. The
    /// tab-bearing response round-trips exactly; the legacy response never grows a tab key.
    #[test]
    fn workspace_tabs_fixture_round_trips_and_legacy_stays_tab_free() {
        let fixture = phase8_fixture();
        let response: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture.get("snapshot_response").unwrap().clone()).unwrap();
        response.validate().unwrap();
        let boxes = &response.result.providers.herdr.sessions.as_ref().unwrap()[1];
        let tabs = boxes.tabs.as_ref().unwrap();
        assert_eq!(tabs.len(), 3);
        assert!(tabs[1].focused);
        assert_eq!(tabs[1].status.as_deref(), Some("working"));
        let api = &response.result.providers.tmux.sessions.as_ref().unwrap()[0];
        assert_eq!(api.tabs.as_ref().unwrap()[1].label, "two words here");

        // The agent join, both providers. An annotated tab names its conversation; an
        // unannotated one stays exactly the shape a host without the join would send, which is
        // what lets the field ship without a capability of its own.
        assert_eq!(
            api.tabs.as_ref().unwrap()[1].agent_session_id.as_deref(),
            Some("session-a")
        );
        assert_eq!(api.tabs.as_ref().unwrap()[0].agent_session_id, None);
        assert_eq!(tabs[1].agent_session_id.as_deref(), Some("session-b"));
        assert_eq!(tabs[0].agent_session_id, None);
        assert!(
            !serde_json::to_string(&api.tabs.as_ref().unwrap()[0])
                .unwrap()
                .contains("agent_session_id"),
            "an unannotated tab must not grow the key"
        );

        // The provider's own detection, independent of the join above: a registered agent's
        // tab carries both, an unregistered one only the name, a plain tab neither — and tmux,
        // which detects nothing, never the key.
        assert_eq!(tabs[1].agent.as_deref(), Some("claude"));
        assert_eq!(tabs[2].agent.as_deref(), Some("codex"));
        assert_eq!(tabs[2].agent_session_id, None);
        assert_eq!(tabs[0].agent, None);
        assert!(
            !serde_json::to_string(&tabs[0])
                .unwrap()
                .contains("\"agent\""),
            "a tab with no agent must not grow the key"
        );

        let (encoded, kept) = encode_snapshot_response_bounded(response.clone()).unwrap();
        assert_eq!(kept, response, "nothing was dropped to fit");
        let reparsed = decode_snapshot_response(&encoded[4..]).unwrap();
        assert_eq!(reparsed, SnapshotRpcResponse::Snapshot(Box::new(response)));

        let legacy: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture.get("snapshot_legacy_response").unwrap().clone())
                .unwrap();
        legacy.validate().unwrap();
        let encoded = serde_json::to_string(&legacy).unwrap();
        assert!(
            !encoded.contains("tabs"),
            "a legacy response must stay byte-compatible with strict old-app codecs"
        );
    }

    /// Spec 021 §3.2: `{}` params decode to a tab-free request, the opt-in decodes true, and
    /// the encoded legacy request never carries the key an old host would refuse.
    #[test]
    fn snapshot_params_gate_tabs_without_moving_legacy_bytes() {
        let request = WorkspaceSnapshotRequest::new(REQUEST_ID.into());
        assert!(!request.params.tabs);
        let encoded = encode_rpc(&request).unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("tabs"));

        let empty = format!(
            r#"{{"v":1,"type":"request","request_id":"{REQUEST_ID}","method":"workspace.snapshot","params":{{}}}}"#
        );
        let RpcRequest::WorkspaceSnapshot(decoded) = decode_rpc_request(empty.as_bytes()).unwrap()
        else {
            panic!("expected snapshot request");
        };
        assert!(!decoded.params.tabs);

        let opted = format!(
            r#"{{"v":1,"type":"request","request_id":"{REQUEST_ID}","method":"workspace.snapshot","params":{{"tabs":true}}}}"#
        );
        let RpcRequest::WorkspaceSnapshot(decoded) = decode_rpc_request(opted.as_bytes()).unwrap()
        else {
            panic!("expected snapshot request");
        };
        assert!(decoded.params.tabs);

        let unknown = format!(
            r#"{{"v":1,"type":"request","request_id":"{REQUEST_ID}","method":"workspace.snapshot","params":{{"panes":true}}}}"#
        );
        assert!(decode_rpc_request(unknown.as_bytes()).is_err());
    }

    #[test]
    fn tab_grammar_pins_ids_labels_and_statuses() {
        for id in ["@1", "@1234567890", "wX:t19", "w0:t1", "a.b-c_d", "9"] {
            assert!(valid_tab_id(id), "{id}");
        }
        for id in [
            "",
            "@",
            ":lead",
            "-lead",
            "has space",
            "a;b",
            "=x",
            "tab\u{1f}",
        ] {
            assert!(!valid_tab_id(id), "{id:?}");
        }
        assert!(valid_tab_id(&"a".repeat(MAX_TAB_ID_BYTES)));
        assert!(!valid_tab_id(&"a".repeat(MAX_TAB_ID_BYTES + 1)));

        assert!(valid_tab_label("two words here"));
        assert!(valid_tab_label(&"x".repeat(MAX_TAB_LABEL_BYTES)));
        assert!(!valid_tab_label(&"x".repeat(MAX_TAB_LABEL_BYTES + 1)));
        assert!(!valid_tab_label(""));
        assert!(!valid_tab_label("tab\u{7}bell"));

        for status in ["working", "idle", "unknown", "agent_status"] {
            assert!(valid_tab_status(status), "{status}");
        }
        for status in ["", "Working", "so-so", "with space", "x1"] {
            assert!(!valid_tab_status(status), "{status:?}");
        }
        assert!(!valid_tab_status(&"s".repeat(MAX_TAB_STATUS_BYTES + 1)));

        for agent in ["claude", "codex", "pi", "mimo-code", "open_code", "gpt5"] {
            assert!(valid_tab_agent(agent), "{agent}");
        }
        for agent in [
            "",
            "Claude",
            "claude code",
            "5gpt",
            "-pi",
            "claude;rm",
            "cl\u{e9}",
        ] {
            assert!(!valid_tab_agent(agent), "{agent:?}");
        }
        assert!(valid_tab_agent(&"a".repeat(MAX_TAB_AGENT_BYTES)));
        assert!(!valid_tab_agent(&"a".repeat(MAX_TAB_AGENT_BYTES + 1)));
    }

    #[test]
    fn snapshot_validation_refuses_malformed_tab_shapes() {
        let fixture = phase8_fixture();
        let good: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture.get("snapshot_response").unwrap().clone()).unwrap();
        let mutate = |edit: &dyn Fn(&mut Vec<SessionTabEntry>)| {
            let mut response = good.clone();
            let sessions = response.result.providers.herdr.sessions.as_mut().unwrap();
            edit(sessions[1].tabs.as_mut().unwrap());
            response.result.validate()
        };

        assert!(
            mutate(&|tabs| tabs.clear()).is_err(),
            "empty is spelled by omission"
        );
        assert!(
            mutate(&|tabs| {
                let extra = tabs[0].clone();
                for _ in 0..MAX_TABS_PER_SESSION {
                    tabs.push(extra.clone());
                }
            })
            .is_err()
        );
        assert!(
            mutate(&|tabs| tabs[0].focused = true).is_err(),
            "two focused"
        );
        assert!(mutate(&|tabs| tabs[0].id = "has space".into()).is_err());
        assert!(mutate(&|tabs| tabs[0].label = "\u{7}".into()).is_err());
        assert!(mutate(&|tabs| tabs[0].status = Some("Working".into())).is_err());
        assert!(mutate(&|tabs| tabs[0].agent = Some("Claude Code".into())).is_err());
        good.result.validate().unwrap();
    }

    #[test]
    fn tab_bearing_open_frames_round_trip_and_refusals_hold() {
        let fixture = phase8_fixture();
        for case in fixture.get("open_frames").unwrap().as_array().unwrap() {
            let name = case.get("name").unwrap().as_str().unwrap();
            let payload = serde_json::to_vec(case.get("payload").unwrap()).unwrap();
            let frame = decode_terminal_frame(0x01, &payload).unwrap();
            let TerminalFrame::Open(open) = &frame else {
                panic!("expected open frame for {name}");
            };
            open.validated_target().unwrap();
            assert!(open.tab.is_some(), "{name}");
            let encoded = encode_terminal_frame(&frame).unwrap();
            let reparsed = decode_terminal_frame(0x01, &encoded[5..]).unwrap();
            assert_eq!(reparsed, frame, "{name}");
        }
        for case in fixture
            .get("invalid_open_frames")
            .unwrap()
            .as_array()
            .unwrap()
        {
            let name = case.get("name").unwrap().as_str().unwrap();
            let payload = serde_json::to_vec(case.get("payload").unwrap()).unwrap();
            let refused = decode_terminal_frame(0x01, &payload).and_then(|frame| {
                let TerminalFrame::Open(open) = &frame else {
                    return Ok(());
                };
                open.validated_target().map(|_| ())
            });
            assert!(refused.is_err(), "{name} must be refused");
        }
    }

    /// Spec 021 §6: over the 16KB bound, the longest tab listing is shortened first, then whole
    /// listings go — herdr from the end of the list, tmux oldest-first — and only then do
    /// sessions drop. Every one of those is degradation, so `omitted_sessions` never moves.
    ///
    /// The shortening stage is the one that matters in practice (2026-08-25): the shape that
    /// overruns 16KB is one herdr session carrying a hundred-odd tabs, and nulling its listing
    /// would leave exactly the empty list the workspace level exists to fix.
    #[test]
    fn bounded_encoder_shortens_a_long_listing_before_it_nulls_one() {
        let long_session = HerdrSessionEntry {
            name: "boxes".into(),
            running: true,
            is_default: true,
            tabs: Some(
                (0..MAX_TABS_PER_SESSION)
                    .map(|index| SessionTabEntry {
                        id: format!("w0:t{index}"),
                        label: "l".repeat(MAX_TAB_LABEL_BYTES),
                        focused: index == 0,
                        status: Some("working".into()),
                        agent_session_id: None,
                        agent: Some("a".repeat(MAX_TAB_AGENT_BYTES)),
                        workspace: Some("w".repeat(MAX_TAB_LABEL_BYTES)),
                    })
                    .collect(),
            ),
        };
        let response = WorkspaceSnapshotResponse::new(
            REQUEST_ID.into(),
            WorkspaceSnapshotResult {
                v: 1,
                providers: WorkspaceProviders {
                    orca: None,
                    rex: None,
                    herdr_core: None,
                    tmux: TmuxProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("3.7b".into()),
                        sessions: Some(Vec::new()),
                    },
                    herdr: HerdrProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("0.8.0".into()),
                        sessions: Some(vec![long_session]),
                    },
                },
                omitted_sessions: 0,
                agent_integrations: None,
            },
        );
        let (encoded, kept) = encode_snapshot_response_bounded(response).unwrap();
        assert!(encoded.len() <= 4 + MAX_RPC_BODY);
        let tabs = kept.result.providers.herdr.sessions.as_ref().unwrap()[0]
            .tabs
            .as_ref()
            .expect("a listing too long to send is shortened, never nulled");
        assert!(tabs.len() < MAX_TABS_PER_SESSION, "it really was shortened");
        assert!(tabs.len() > 1, "and not shortened to nothing");
        // The cut comes off the end, so the provider's order survives it.
        assert_eq!(tabs[0].id, "w0:t0");
        assert_eq!(tabs[1].id, "w0:t1");
        assert_eq!(
            kept.result.omitted_sessions, 0,
            "shortening is not omission"
        );
    }

    /// The stages behind the shortening one, reached by giving every session a listing there is
    /// nothing left to shorten.
    #[test]
    fn bounded_encoder_strips_tabs_before_it_drops_sessions() {
        let fat_tabs = || {
            Some(
                (0..1)
                    .map(|index| SessionTabEntry {
                        id: format!("w0:t{index}"),
                        label: "l".repeat(MAX_TAB_LABEL_BYTES),
                        focused: index == 0,
                        status: Some("working".into()),
                        agent_session_id: None,
                        agent: Some("a".repeat(MAX_TAB_AGENT_BYTES)),
                        workspace: Some("w".repeat(MAX_TAB_LABEL_BYTES)),
                    })
                    .collect(),
            )
        };
        // Enough sessions, each already down to a single maxed tab, that the frame overruns
        // with nothing left for the shortening stage to take.
        let herdr_sessions: Vec<HerdrSessionEntry> = (0..MAX_SESSIONS_PER_PROVIDER)
            .map(|index| HerdrSessionEntry {
                name: format!("h{index:0>62}"),
                running: true,
                is_default: index == 0,
                tabs: fat_tabs(),
            })
            .collect();
        let response = WorkspaceSnapshotResponse::new(
            REQUEST_ID.into(),
            WorkspaceSnapshotResult {
                v: 1,
                providers: WorkspaceProviders {
                    orca: None,
                    rex: None,
                    herdr_core: None,
                    tmux: TmuxProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("3.7b".into()),
                        sessions: Some(Vec::new()),
                    },
                    herdr: HerdrProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("0.8.0".into()),
                        sessions: Some(herdr_sessions),
                    },
                },
                omitted_sessions: 0,
                agent_integrations: None,
            },
        );
        let (encoded, kept) = encode_snapshot_response_bounded(response).unwrap();
        assert!(encoded.len() <= 4 + MAX_RPC_BODY);
        let sessions = kept.result.providers.herdr.sessions.as_ref().unwrap();
        assert_eq!(
            sessions.len(),
            MAX_SESSIONS_PER_PROVIDER,
            "no session was dropped"
        );
        assert_eq!(kept.result.omitted_sessions, 0, "stripping is not omission");
        assert!(
            sessions[0].tabs.is_some(),
            "the front of the list keeps its tabs"
        );
        assert!(
            sessions[MAX_SESSIONS_PER_PROVIDER - 1].tabs.is_none(),
            "stripping starts at the end"
        );
        let boundary = sessions
            .iter()
            .position(|session| session.tabs.is_none())
            .unwrap();
        assert!(
            sessions[boundary..]
                .iter()
                .all(|session| session.tabs.is_none()),
            "stripping is contiguous from the end"
        );

        // The tmux side strips by age: the oldest session loses its tabs first.
        let tmux_sessions: Vec<TmuxSessionEntry> = (0..MAX_SESSIONS_PER_PROVIDER as u64)
            .map(|index| TmuxSessionEntry {
                name: format!("s{index:0>62}"),
                attached: false,
                windows: 1,
                created_unix: 2_000_000_000 - index,
                tabs: fat_tabs().map(|tabs: Vec<SessionTabEntry>| {
                    tabs.into_iter()
                        .map(|tab| SessionTabEntry {
                            id: format!("@{index}"),
                            ..tab
                        })
                        .collect()
                }),
            })
            .collect();
        let response = WorkspaceSnapshotResponse::new(
            REQUEST_ID.into(),
            WorkspaceSnapshotResult {
                v: 1,
                providers: WorkspaceProviders {
                    orca: None,
                    rex: None,
                    herdr_core: None,
                    tmux: TmuxProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("3.7b".into()),
                        sessions: Some(tmux_sessions),
                    },
                    herdr: HerdrProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("0.8.0".into()),
                        sessions: Some(Vec::new()),
                    },
                },
                omitted_sessions: 0,
                agent_integrations: None,
            },
        );
        let (_, kept) = encode_snapshot_response_bounded(response).unwrap();
        let sessions = kept.result.providers.tmux.sessions.as_ref().unwrap();
        assert_eq!(sessions.len(), MAX_SESSIONS_PER_PROVIDER);
        assert_eq!(kept.result.omitted_sessions, 0);
        // Index 0 has the NEWEST created_unix in this construction, the last index the oldest.
        assert!(sessions[0].tabs.is_some(), "newest keeps tabs");
        assert!(
            sessions[MAX_SESSIONS_PER_PROVIDER - 1].tabs.is_none(),
            "oldest is stripped first"
        );
    }

    #[test]
    fn capability_entries_are_bounded_and_unknowns_are_tolerated() {
        validate_capabilities(&[
            "terminal.shell".into(),
            "workspace.snapshot".into(),
            "future.unknown".into(),
        ])
        .unwrap();
        assert!(validate_capabilities(&[]).is_err());
        assert!(validate_capabilities(&["workspace.snapshot".into()]).is_err());
        assert!(validate_capabilities(&vec!["terminal.shell".into(); 17]).is_err());
        assert!(validate_capabilities(&["terminal.shell".into(), "x".repeat(65)]).is_err());
        assert!(validate_capabilities(&["terminal.shell".into(), "with space".into()]).is_err());
        validate_capabilities(&vec!["terminal.shell".into(); 16]).unwrap();
    }

    fn herdr_core_fixture() -> Value {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase9/herdr-core-v1.json"
        )))
        .unwrap()
    }

    fn agent_integrations_fixture() -> Value {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/fixtures/phase9/agent-integrations-v1.json"
        )))
        .unwrap()
    }

    /// Spec 029 §2, the contract both languages decode: v3 is accepted beside v2, its result
    /// carries the integrations, an agent or state this build does not know is still a valid
    /// answer, and the field is absent until the host's first probe lands.
    #[test]
    fn agent_integrations_fixture_round_trips_including_unknown_tokens() {
        let fixture = agent_integrations_fixture();
        for (key, method) in [
            ("request", METHOD_WORKSPACE_SNAPSHOT_V3),
            ("v2_request", "workspace.snapshot.v2"),
        ] {
            let RpcRequest::WorkspaceSnapshot(request) =
                decode_rpc_request(&serde_json::to_vec(&fixture[key]).unwrap()).unwrap()
            else {
                panic!("{key} did not decode as a workspace snapshot request");
            };
            assert_eq!(request.method, method);
            assert_eq!(serde_json::to_value(&request).unwrap(), fixture[key]);
        }
        let refusal: RpcErrorResponse =
            serde_json::from_value(fixture["unsupported_response"].clone()).unwrap();
        assert_eq!(refusal.error.code, "method_unknown");

        for key in [
            "response",
            "future_response",
            "pending_response",
            "v2_response",
        ] {
            let response: WorkspaceSnapshotResponse =
                serde_json::from_value(fixture[key].clone()).unwrap();
            response.validate().unwrap();
            assert_eq!(
                serde_json::to_value(&response).unwrap(),
                fixture[key],
                "{key} re-encodes to the fixture"
            );
        }
        let response: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        let entries: Vec<_> = response
            .result
            .agent_integrations
            .unwrap()
            .into_iter()
            .map(|entry| (entry.agent, entry.state))
            .collect();
        assert_eq!(
            entries,
            [
                (IntegrationAgent::Claude, IntegrationState::Missing),
                (IntegrationAgent::Codex, IntegrationState::NeedsApproval),
                (IntegrationAgent::Pi, IntegrationState::Outdated),
                (IntegrationAgent::Agy, IntegrationState::UnsupportedVersion),
                (IntegrationAgent::Opencode, IntegrationState::Outdated),
            ]
        );
        let future: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["future_response"].clone()).unwrap();
        let future = future.result.agent_integrations.unwrap();
        assert!(future.contains(&AgentIntegrationEntry {
            agent: IntegrationAgent::Codex,
            state: IntegrationState::Other("future_state".into()),
        }));
        assert!(
            future
                .iter()
                .any(|entry| entry.agent == IntegrationAgent::Other("future_agent".into()))
        );
        for key in ["pending_response", "v2_response"] {
            let response: WorkspaceSnapshotResponse =
                serde_json::from_value(fixture[key].clone()).unwrap();
            assert_eq!(response.result.agent_integrations, None, "{key}");
        }
    }

    /// Both bounds and the token shape fail closed, each case named in the fixture with why.
    #[test]
    fn agent_integrations_refuses_every_shape_the_fixture_names() {
        let fixture = agent_integrations_fixture();
        let base: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        for case in fixture["refused_integrations"].as_array().unwrap() {
            // A token of the wrong shape is refused as it decodes; a list over the bound decodes
            // and is refused by validation. Either way nothing malformed reaches the wire.
            let Ok(entries) = serde_json::from_value::<Vec<AgentIntegrationEntry>>(
                case["agent_integrations"].clone(),
            ) else {
                continue;
            };
            let mut response = base.clone();
            response.result.agent_integrations = Some(entries);
            assert!(
                response.validate().is_err(),
                "should be refused: {}",
                case["why"]
            );
        }
        let mut full = base;
        full.result.agent_integrations = Some(
            (0..MAX_AGENT_INTEGRATION_ENTRIES)
                .map(|_| AgentIntegrationEntry {
                    agent: IntegrationAgent::Other("a".repeat(MAX_AGENT_INTEGRATION_TOKEN_BYTES)),
                    state: IntegrationState::NeedsApproval,
                })
                .collect(),
        );
        full.validate()
            .expect("exactly the bounds is a valid answer");
    }

    /// `workspace.snapshot` and `v2` keep exactly their old keys: without integrations a result
    /// serializes with no trace of the field, which is what keeps every deployed strict decoder
    /// reading it.
    #[test]
    fn a_result_without_integrations_keeps_the_older_keys_exactly() {
        let fixture = agent_integrations_fixture();
        let mut response: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        response.result.agent_integrations = None;
        let encoded = serde_json::to_value(&response).unwrap();
        let mut keys: Vec<_> = encoded["result"].as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["omitted_sessions", "providers", "v"]);
    }

    #[test]
    fn herdr_core_shared_contract_keeps_provider_namespaces_distinct() {
        let fixture = herdr_core_fixture();
        for key in ["request", "legacy_request", "commands_request"] {
            decode_rpc_request(&serde_json::to_vec(&fixture[key]).unwrap()).unwrap();
        }
        let response: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        response.validate().unwrap();
        let legacy = response.result.providers.herdr.sessions.as_ref().unwrap();
        let core = response
            .result
            .providers
            .herdr_core
            .as_ref()
            .unwrap()
            .sessions
            .as_ref()
            .unwrap();
        assert_eq!(legacy[0].name, core[0].name);
        assert_ne!(ProviderKind::Herdr, ProviderKind::HerdrCore);
        assert_ne!(
            legacy[0].tabs.as_ref().unwrap()[0].id,
            core[0].tabs.as_ref().unwrap()[0].id
        );
        let open: TerminalOpen = serde_json::from_value(fixture["open"].clone()).unwrap();
        assert_eq!(
            open.validated_target().unwrap(),
            TerminalTarget::HerdrCoreAttach
        );
        let mut missing = open.clone();
        missing.tab = None;
        assert!(
            missing.validate().is_err(),
            "Core has no implicit active terminal"
        );
        for id in fixture["invalid_core_tabs"].as_array().unwrap() {
            let mut invalid = open.clone();
            invalid.tab = Some(id.as_str().unwrap().into());
            assert!(invalid.validate().is_err(), "{id}");
        }
        for id in fixture["valid_core_tabs"].as_array().unwrap() {
            assert!(valid_herdr_core_tab_id(id.as_str().unwrap()), "{id}");
        }
        let mut legacy_response = response;
        legacy_response.result.providers.herdr_core = None;
        assert_eq!(
            serde_json::to_value(legacy_response).unwrap()["result"]["providers"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        let hello =
            HostHelloResponse::new(REQUEST_ID.into(), HOST_ID.into(), INSTALLATION_ID.into());
        hello.validate().unwrap();
        assert_eq!(hello.result.capabilities.len(), 14);
        for retired in ["agent.session.managed.v1", "agent.session.adopted.v1"] {
            assert!(
                !hello
                    .result
                    .capabilities
                    .iter()
                    .any(|capability| capability == retired)
            );
        }
    }

    #[test]
    fn herdr_core_bounds_preserve_an_openable_identity_or_count_the_missing_session() {
        let fixture = herdr_core_fixture();
        let mut response: WorkspaceSnapshotResponse =
            serde_json::from_value(fixture["response"].clone()).unwrap();
        let core = response.result.providers.herdr_core.as_mut().unwrap();
        let template = core.sessions.as_ref().unwrap()[0].clone();
        core.sessions = Some(
            (0..MAX_SESSIONS_PER_PROVIDER)
                .map(|index| {
                    let mut session = template.clone();
                    session.name = format!("core{index}");
                    session.tabs = Some(
                        (1..=MAX_TABS_PER_SESSION)
                            .map(|index| SessionTabEntry {
                                id: format!("0123456789abcdef0123456789abcdef:t{index}"),
                                label: "x".repeat(MAX_TAB_LABEL_BYTES),
                                focused: false,
                                status: None,
                                agent_session_id: None,
                                agent: None,
                                workspace: None,
                            })
                            .collect(),
                    );
                    session
                })
                .collect(),
        );
        response.validate().unwrap();
        assert!(matches!(
            encode_rpc(&response),
            Err(HostProtocolError::FrameTooLarge)
        ));
        let (bytes, kept) = encode_snapshot_response_bounded(response.clone()).unwrap();
        assert!(bytes.len() <= MAX_RPC_BODY + 4);
        kept.validate().unwrap();
        let core = kept
            .result
            .providers
            .herdr_core
            .as_ref()
            .unwrap()
            .sessions
            .as_ref()
            .unwrap();
        assert!(!core.is_empty());
        assert!(
            core.iter()
                .all(|session| session.tabs.as_ref().is_some_and(|tabs| !tabs.is_empty()))
        );
        assert_eq!(
            kept.result.omitted_sessions as usize,
            MAX_SESSIONS_PER_PROVIDER - core.len()
        );
        assert_eq!(bytes, encode_snapshot_response_bounded(response).unwrap().0);
    }

    #[test]
    fn snapshot_truncation_is_deterministic_and_counts_omitted_sessions() {
        let tmux_sessions: Vec<TmuxSessionEntry> = (0..64_u64)
            .map(|index| TmuxSessionEntry {
                name: format!("t{index:0>62}"),
                attached: false,
                windows: u32::MAX,
                created_unix: 18_446_744_073_709_000_000 + index,
                tabs: None,
            })
            .collect();
        let herdr_sessions: Vec<HerdrSessionEntry> = (0..64)
            .map(|index| HerdrSessionEntry {
                name: format!("h{index:0>62}"),
                running: false,
                is_default: false,
                tabs: None,
            })
            .collect();
        let response = WorkspaceSnapshotResponse::new(
            REQUEST_ID.into(),
            WorkspaceSnapshotResult {
                v: 1,
                providers: WorkspaceProviders {
                    orca: None,
                    rex: None,
                    herdr_core: None,
                    tmux: TmuxProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("3.6b".into()),
                        sessions: Some(tmux_sessions.clone()),
                    },
                    herdr: HerdrProviderSnapshot {
                        state: PROVIDER_STATE_AVAILABLE.into(),
                        version: Some("0.7.4".into()),
                        sessions: Some(herdr_sessions.clone()),
                    },
                },
                omitted_sessions: 0,
                agent_integrations: None,
            },
        );
        assert!(matches!(
            encode_rpc(&response),
            Err(HostProtocolError::FrameTooLarge)
        ));
        let (encoded, bounded) = encode_snapshot_response_bounded(response.clone()).unwrap();
        assert!(encoded.len() <= MAX_RPC_BODY + 4);
        let kept_tmux = bounded.result.providers.tmux.sessions.clone().unwrap();
        let kept_herdr = bounded.result.providers.herdr.sessions.clone().unwrap();
        let dropped = 128 - kept_tmux.len() - kept_herdr.len();
        assert!(dropped > 0);
        assert_eq!(bounded.result.omitted_sessions as usize, dropped);
        // herdr sessions are dropped from the end of the list before any tmux session.
        assert_eq!(kept_tmux, tmux_sessions);
        assert_eq!(kept_herdr, herdr_sessions[..kept_herdr.len()]);
        // Deterministic: a second run produces byte-identical output.
        let (encoded_again, _) = encode_snapshot_response_bounded(response).unwrap();
        assert_eq!(encoded, encoded_again);
        decode_snapshot_response(&encoded[4..]).unwrap();
    }

    #[test]
    fn unknown_rpc_method_classification_is_stable() {
        let body = br#"{"v":1,"type":"request","request_id":"AAECAwQFBgcICQoLDA0ODw","method":"shell.exec","params":{"min_protocol":1,"max_protocol":1}}"#;
        assert!(matches!(
            decode_rpc_request(body),
            Err(HostProtocolError::UnsupportedMethod)
        ));
        let no_method =
            br#"{"v":1,"type":"request","request_id":"AAECAwQFBgcICQoLDA0ODw","params":{}}"#;
        assert!(matches!(
            decode_rpc_request(no_method),
            Err(HostProtocolError::MalformedJson)
        ));
    }

    #[test]
    fn terminal_preview_v1_shared_fixture_roundtrip_and_bounds() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/terminal-preview-v1.json"
        ))
        .unwrap();

        for key in [
            "tmux_request",
            "agent_route_request",
            "orca_request",
            "core_request",
            "rex_request",
            "rex_program_request",
        ] {
            let raw = &fixture[key];
            let bytes = serde_json::to_vec(raw).unwrap();
            let RpcRequest::TerminalPreview(decoded) = decode_rpc_request(&bytes).unwrap() else {
                panic!("expected TerminalPreview for {key}");
            };
            decoded.validate().unwrap();
            assert_eq!(serde_json::to_value(&decoded).unwrap(), *raw, "{key}");
        }

        for invalid in [Value::Null, json!(42), json!("invalid")] {
            let mut target = fixture["rex_program_request"]["params"]["target"].clone();
            target["program_id"] = invalid;
            assert!(
                !serde_json::from_value::<TerminalPreviewTarget>(target)
                    .is_ok_and(|t| t.validate().is_ok())
            );
        }

        for key in [
            "live_response",
            "empty_live_response",
            "unavailable_response",
        ] {
            let raw = &fixture[key];
            let bytes = serde_json::to_vec(raw).unwrap();
            let TerminalPreviewRpcResponse::Preview(decoded) =
                decode_terminal_preview_response(&bytes).unwrap()
            else {
                panic!("expected Preview response for {key}");
            };
            assert_eq!(serde_json::to_value(&decoded).unwrap(), *raw, "{key}");
            let framed = encode_rpc(&decoded).unwrap();
            assert!(framed.len() <= MAX_RPC_BODY + 4);
        }

        for invalid in fixture["invalid_params"].as_array().unwrap() {
            let envelope = serde_json::json!({
                "v": 1,
                "type": "request",
                "request_id": REQUEST_ID,
                "method": METHOD_TERMINAL_PREVIEW,
                "params": invalid,
            });
            let bytes = serde_json::to_vec(&envelope).unwrap();
            assert!(
                matches!(
                    decode_rpc_request(&bytes),
                    Err(HostProtocolError::InvalidParams)
                ),
                "expected InvalidParams for {invalid}"
            );
        }

        // Worst-case live response (max 64-byte id + 10_240-byte screen) strictly fits MAX_RPC_BODY.
        let max_result = TerminalPreviewResult::live(
            "p".repeat(MAX_PREVIEW_ID_BYTES),
            MAX_PREVIEW_COLS,
            MAX_PREVIEW_ROWS,
            &vec![b'X'; MAX_PREVIEW_SCREEN_BYTES],
        );
        let max_response = TerminalPreviewResponse::new(REQUEST_ID.into(), max_result);
        max_response.validate().unwrap();
        let encoded = encode_rpc(&max_response).unwrap();
        assert!(encoded.len() <= MAX_RPC_BODY + 4);

        // 10_241 bytes is rejected by result validation.
        let mut over = max_response;
        over.result.screen_b64 = Some(crate::protocol::base64url(&vec![
            b'X';
            MAX_PREVIEW_SCREEN_BYTES
                + 1
        ]));
        assert!(over.validate().is_err());
    }

    #[test]
    fn rex_v1_shared_fixture_roundtrip_and_strict_validation() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/rex-v1.json"
        ))
        .unwrap();

        let req_bytes = serde_json::to_vec(&fixture["snapshot_request"]).unwrap();
        let RpcRequest::WorkspaceSnapshot(snap_req) = decode_rpc_request(&req_bytes).unwrap()
        else {
            panic!("expected WorkspaceSnapshot for v6");
        };
        assert_eq!(snap_req.method, METHOD_WORKSPACE_SNAPSHOT_V6);

        let resp_bytes = serde_json::to_vec(&fixture["snapshot_response"]).unwrap();
        let SnapshotRpcResponse::Snapshot(snap_resp) =
            decode_snapshot_response(&resp_bytes).unwrap()
        else {
            panic!("expected Snapshot response");
        };
        snap_resp.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&*snap_resp).unwrap(),
            fixture["snapshot_response"]
        );

        let v7_req_bytes = serde_json::to_vec(&fixture["snapshot_v7_request"]).unwrap();
        let RpcRequest::WorkspaceSnapshot(v7_req) = decode_rpc_request(&v7_req_bytes).unwrap()
        else {
            panic!("expected WorkspaceSnapshot for v7");
        };
        assert_eq!(v7_req.method, METHOD_WORKSPACE_SNAPSHOT_V7);

        let v7_resp_bytes = serde_json::to_vec(&fixture["snapshot_v7_response"]).unwrap();
        let SnapshotRpcResponse::Snapshot(mut v7_resp) =
            decode_snapshot_response(&v7_resp_bytes).unwrap()
        else {
            panic!("expected Snapshot response for v7");
        };
        v7_resp.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&*v7_resp).unwrap(),
            fixture["snapshot_v7_response"]
        );

        let RpcRequest::WorkspaceSnapshot(v8) =
            decode_rpc_request(&serde_json::to_vec(&fixture["snapshot_v8_request"]).unwrap())
                .unwrap()
        else {
            panic!("expected v8 request")
        };
        assert_eq!(v8.method, METHOD_WORKSPACE_SNAPSHOT_V8);
        let SnapshotRpcResponse::Snapshot(response) = decode_snapshot_response(
            &serde_json::to_vec(&fixture["snapshot_v8_response"]).unwrap(),
        )
        .unwrap() else {
            panic!("expected v8 response")
        };
        response.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&*response).unwrap(),
            fixture["snapshot_v8_response"]
        );
        let mut selected: TerminalOpen =
            serde_json::from_value(fixture["selected_attach"].clone()).unwrap();
        assert_eq!(
            selected.validated_target().unwrap(),
            TerminalTarget::RexAttach
        );
        assert!(selected.program_id.is_some());
        let mut null_guard = fixture["selected_attach"].clone();
        null_guard["program_id"] = Value::Null;
        assert!(serde_json::from_value::<TerminalOpen>(null_guard).is_err());
        selected.program_id = Some("invalid".into());
        assert!(selected.validate().is_err());
        let mut bad_id = fixture["snapshot_v8_response"].clone();
        bad_id["result"]["providers"]["rex"]["sessions"][0]["windows"][1]["blocks"][0]["program_id"] =
            serde_json::json!("invalid");
        assert!(decode_snapshot_response(&serde_json::to_vec(&bad_id).unwrap()).is_err());

        // Reject invalid status or agent tokens on RexBlock.
        let mut bad_status = v7_resp.clone();
        if let Some(rex_protocol::RexSnapshot::Available { sessions, .. }) =
            bad_status.result.providers.rex.as_deref_mut()
        {
            sessions[0].windows[1].blocks[1].status = Some("Working!".into());
        }
        assert!(bad_status.validate().is_err());

        if let Some(rex_protocol::RexSnapshot::Available { sessions, .. }) =
            v7_resp.result.providers.rex.as_deref_mut()
        {
            sessions[0].windows[1].blocks[1].agent = Some("Bad Agent".into());
        }
        assert!(v7_resp.validate().is_err());

        for state_key in ["not_running", "unsupported", "unavailable"] {
            let state: rex_protocol::RexSnapshot =
                serde_json::from_value(fixture["rex_states"][state_key].clone()).unwrap();
            state.validate().unwrap();
            assert_eq!(
                serde_json::to_value(&state).unwrap(),
                fixture["rex_states"][state_key]
            );
        }

        let open_bytes = serde_json::to_vec(&fixture["attach"]).unwrap();
        let TerminalFrame::Open(open) = decode_terminal_frame(0x01, &open_bytes).unwrap() else {
            panic!("expected TerminalOpen");
        };
        assert_eq!(open.validated_target().unwrap(), TerminalTarget::RexAttach);

        // Rex fields must not leak onto non-Rex targets, and Rex forbids `tab`.
        let mut bad_open = open.clone();
        bad_open.tab = Some("window:00000000-0000-7000-8000-000000000002".into());
        assert!(bad_open.validated_target().is_err());
        let bad_shell = TerminalOpen {
            v: 1,
            target: "shell".into(),
            session: None,
            tab: None,
            block: open.block.clone(),
            host: None,
            program_id: None,
            dimensions: dimensions(),
        };
        assert!(bad_shell.validated_target().is_err());

        let cmd_bytes = serde_json::to_vec(&fixture["commands_request"]).unwrap();
        let RpcRequest::TerminalCommands(cmd) = decode_rpc_request(&cmd_bytes).unwrap() else {
            panic!("expected TerminalCommands for rex.attach");
        };
        assert_eq!(cmd.validated_provider().unwrap(), ProviderKind::Rex);

        let err_bytes = serde_json::to_vec(&fixture["target_changed_error"]).unwrap();
        let err: RpcErrorResponse = serde_json::from_slice(&err_bytes).unwrap();
        err.validate().unwrap();
        assert_eq!(err.error.code, "rex_target_changed");
    }
}
