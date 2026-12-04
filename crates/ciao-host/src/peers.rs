//! Destination-owned delegation policy. Peers never enter the phone/shell allowlist.
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Result, bail};
use iroh::EndpointId;
use parking_lot::Mutex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    agent_protocol::{AgentCommand, AgentCommandKind},
    storage::{atomic_write_private, validate_private_file},
};

/// `ciao/peer/1`: one request per connection (Spec 026).
pub(crate) const ALPN: &[u8] = b"ciao/peer/1";
/// `ciao/peer/2`: one request per stream on a kept connection (Spec 026, 2026-11-23).
pub(crate) const ALPN_STREAMS: &[u8] = b"ciao/peer/2";
pub(crate) const MAX_PEERS: usize = 16;
/// Requests one source endpoint may have running at once on `ciao/peer/2`, across its current
/// and superseded connections.
pub(crate) const MAX_SOURCE_REQUESTS: usize = 4;
/// Watches one source endpoint may have waiting at once, so they never hold all its slots.
pub(crate) const MAX_SOURCE_WATCHES: usize = 2;
/// The longest a `watch` waits for a change before replying with the unchanged snapshot.
pub(crate) const MAX_WATCH_WAIT_MS: u32 = 15_000;
/// A destination closes a `ciao/peer/2` connection after this long with no request in flight.
pub(crate) const INBOUND_IDLE: std::time::Duration = std::time::Duration::from_secs(30);
/// A source stops using a kept connection after this long without a request. It is shorter
/// than [`INBOUND_IDLE`], so a source never sends on a connection its destination is closing.
pub(crate) const OUTBOUND_IDLE: std::time::Duration = std::time::Duration::from_secs(20);
pub(crate) const MAX_WORKSPACES: usize = 32;
pub(crate) const MAX_STARTS: usize = 256;
pub(crate) const MAX_LIVE: usize = 2;
pub(crate) const MAX_REPLY_BYTES: usize = crate::agent_protocol::MAX_AGENT_FRAME_BYTES + 1024;
const MAX_STORE_BYTES: u64 = 512 * 1024;
/// Programs one full-access source may run on this host at once (Spec 035 §3.1, D4).
pub(crate) const MAX_SHELL_STREAMS_PER_SOURCE: usize = 8;
/// Programs all full-access sources together may run on this host at once.
pub(crate) const MAX_SHELL_STREAMS: usize = 32;

/// The peer protocol a connection negotiated by ALPN. The TLS server picks, in the order of
/// [`PeerProtocol::ACCEPTED`]; a source offers both in one handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerProtocol {
    /// One request per connection; the destination closes once its reply is acknowledged.
    SingleRequest,
    /// One request per stream; the connection is kept for later requests.
    Streams,
}

impl PeerProtocol {
    /// Most preferred first. The destination's endpoint lists them in this order.
    pub const ACCEPTED: [Self; 2] = [Self::Streams, Self::SingleRequest];

    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::SingleRequest => ALPN,
            Self::Streams => ALPN_STREAMS,
        }
    }

    pub fn negotiated(alpn: &[u8]) -> Option<Self> {
        Self::ACCEPTED.into_iter().find(|p| p.alpn() == alpn)
    }
}

/// What one source endpoint may run at once on a destination. A superseding connection
/// inherits it, so reconnecting cannot multiply a source's running requests.
#[derive(Debug, Clone)]
pub(crate) struct SourceBudget {
    pub requests: std::sync::Arc<tokio::sync::Semaphore>,
    pub watches: std::sync::Arc<tokio::sync::Semaphore>,
}

impl SourceBudget {
    fn new() -> Self {
        Self {
            requests: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_SOURCE_REQUESTS)),
            watches: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_SOURCE_WATCHES)),
        }
    }
}

/// The version of a session snapshot a source already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotVersion {
    pub snapshot_epoch: u64,
    pub process_generation: u64,
    pub revision: u64,
}

impl SnapshotVersion {
    pub fn of(snapshot: &crate::agent_protocol::AgentSessionSnapshot) -> Self {
        Self {
            snapshot_epoch: snapshot.snapshot_epoch,
            process_generation: snapshot.process_generation,
            revision: snapshot.revision,
        }
    }

    pub fn of_value(snapshot: &serde_json::Value) -> Option<Self> {
        Some(Self {
            snapshot_epoch: snapshot.get("snapshot_epoch")?.as_u64()?,
            process_generation: snapshot.get("process_generation")?.as_u64()?,
            revision: snapshot.get("revision")?.as_u64()?,
        })
    }
}

/// How a follow reply came, which sets when the source asks again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FollowMode {
    /// The destination replied on a change or after the requested wait.
    Pushed,
    /// A plain snapshot from a destination that cannot wait for changes.
    Polled,
}

/// A source connection a destination admitted. At most one per source endpoint.
#[derive(Debug)]
pub(crate) struct Admitted {
    pub connection: iroh::endpoint::Connection,
    pub budget: std::sync::Arc<SourceBudget>,
}

/// Why a destination refused to admit a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionRefused {
    Busy,
}

/// When a kept connection last finished a request, on both clocks.
#[derive(Debug, Clone, Copy)]
struct IdleSince {
    monotonic: std::time::Instant,
    wall: std::time::SystemTime,
}

impl IdleSince {
    fn now() -> Self {
        Self {
            monotonic: std::time::Instant::now(),
            wall: std::time::SystemTime::now(),
        }
    }

    /// A suspended computer stops the monotonic clock but not the wall clock, while the
    /// destination keeps counting. Either clock reaching [`OUTBOUND_IDLE`] ends reuse, and so
    /// does a wall clock that went backwards.
    fn expired(&self, now: Self) -> bool {
        now.monotonic.saturating_duration_since(self.monotonic) >= OUTBOUND_IDLE
            || now
                .wall
                .duration_since(self.wall)
                .is_ok_and(|idle| idle >= OUTBOUND_IDLE)
            || now.wall < self.wall
    }
}

/// A destination's kept connection on the source, with its use. The source owns these; they
/// are separate from the connections it admits as a destination.
#[derive(Debug)]
struct Kept {
    connection: iroh::endpoint::Connection,
    in_flight: usize,
    idle_since: IdleSince,
}

type KeptMap = std::sync::Arc<Mutex<std::collections::HashMap<EndpointId, Kept>>>;

/// The source's kept `ciao/peer/2` connections, one per destination.
#[derive(Debug, Default)]
pub(crate) struct OutboundConnections {
    kept: KeptMap,
}

type LaneMap = std::collections::HashMap<EndpointId, std::sync::Weak<tokio::sync::Mutex<()>>>;

fn lane(lanes: &mut LaneMap, id: EndpointId) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    if let Some(lane) = lanes.get(&id).and_then(std::sync::Weak::upgrade) {
        return lane;
    }
    lanes.retain(|_, lane| lane.strong_count() > 0);
    let lane = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    lanes.insert(id, std::sync::Arc::downgrade(&lane));
    lane
}

/// The `ciao/peer-shell/1` connections this host admitted as a destination, and the programs
/// running on them (Spec 035 §3.1).
#[derive(Debug, Default)]
pub(crate) struct ShellConnections {
    inner: std::sync::Arc<Mutex<ShellState>>,
}

#[derive(Debug, Default)]
struct ShellState {
    connections: std::collections::HashMap<String, Vec<iroh::endpoint::Connection>>,
    streams: std::collections::HashMap<String, usize>,
}

/// One running program's place within the limits. Dropping it frees the place.
#[derive(Debug)]
pub(crate) struct ShellStream {
    inner: std::sync::Arc<Mutex<ShellState>>,
    endpoint: String,
}

impl Drop for ShellStream {
    fn drop(&mut self) {
        let mut state = self.inner.lock();
        if let Some(count) = state.streams.get_mut(&self.endpoint) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.streams.remove(&self.endpoint);
            }
        }
    }
}

impl ShellConnections {
    /// Track a connection from `endpoint`. The caller holds the effects gate and has checked
    /// full access. A source may hold no more connections than it may run programs.
    pub fn admit(&self, endpoint: &str, connection: &iroh::endpoint::Connection) -> bool {
        let mut state = self.inner.lock();
        for held in state.connections.values_mut() {
            held.retain(|c| c.close_reason().is_none());
        }
        state.connections.retain(|_, held| !held.is_empty());
        let total: usize = state.connections.values().map(Vec::len).sum();
        let held = state.connections.get(endpoint).map_or(0, Vec::len);
        if held >= MAX_SHELL_STREAMS_PER_SOURCE || total >= MAX_SHELL_STREAMS {
            return false;
        }
        state
            .connections
            .entry(endpoint.into())
            .or_default()
            .push(connection.clone());
        true
    }

    /// Forget `connection` once it is done, unless a removal already did.
    pub fn release(&self, endpoint: &str, connection: &iroh::endpoint::Connection) {
        let mut state = self.inner.lock();
        if let Some(held) = state.connections.get_mut(endpoint) {
            held.retain(|c| c.stable_id() != connection.stable_id());
            if held.is_empty() {
                state.connections.remove(endpoint);
            }
        }
    }

    /// Close every connection from `endpoint`, whose full access was removed. Each program on
    /// them is hung up by its stream.
    pub fn close(&self, endpoint: &str) {
        let held = self.inner.lock().connections.remove(endpoint);
        for connection in held.unwrap_or_default() {
            connection.close(
                iroh::endpoint::VarInt::from_u32(
                    crate::host_protocol::CONNECTION_AUTHORIZATION_DENIED,
                ),
                b"peer access revoked",
            );
        }
    }

    /// A place for one more program from `endpoint`, within both limits.
    pub fn open_stream(&self, endpoint: &str) -> Option<ShellStream> {
        let mut state = self.inner.lock();
        let total: usize = state.streams.values().sum();
        let held = state.streams.get(endpoint).copied().unwrap_or(0);
        if held >= MAX_SHELL_STREAMS_PER_SOURCE || total >= MAX_SHELL_STREAMS {
            return None;
        }
        *state.streams.entry(endpoint.into()).or_default() += 1;
        Some(ShellStream {
            inner: self.inner.clone(),
            endpoint: endpoint.into(),
        })
    }

    /// The source endpoint of each running program, once per program.
    pub fn running(&self) -> Vec<String> {
        self.inner
            .lock()
            .streams
            .iter()
            .flat_map(|(endpoint, count)| std::iter::repeat_n(endpoint.clone(), *count))
            .collect()
    }
}

/// One request's use of a kept connection. Dropping it ends the use.
#[derive(Debug)]
pub(crate) struct KeptUse {
    kept: KeptMap,
    destination: EndpointId,
    pub connection: iroh::endpoint::Connection,
}

impl Drop for KeptUse {
    fn drop(&mut self) {
        if let Some(entry) = self.kept.lock().get_mut(&self.destination)
            && entry.connection.stable_id() == self.connection.stable_id()
        {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.in_flight == 0 {
                entry.idle_since = IdleSince::now();
            }
        }
    }
}

impl OutboundConnections {
    /// The kept connection to `destination`, unless it has closed or gone idle. Nothing has
    /// been sent on a connection this returns `None` for, so dialing again is always safe.
    pub fn reuse(&self, destination: EndpointId) -> Option<KeptUse> {
        let mut kept = self.kept.lock();
        let entry = kept.get_mut(&destination)?;
        if entry.connection.close_reason().is_some()
            || (entry.in_flight == 0 && entry.idle_since.expired(IdleSince::now()))
        {
            let stale = kept.remove(&destination)?;
            stale
                .connection
                .close(iroh::endpoint::VarInt::from_u32(0), b"peer idle");
            return None;
        }
        entry.in_flight += 1;
        Some(KeptUse {
            kept: self.kept.clone(),
            destination,
            connection: entry.connection.clone(),
        })
    }

    /// Keep a newly dialed `ciao/peer/2` connection, replacing any older one.
    pub fn adopt(
        &self,
        destination: EndpointId,
        connection: iroh::endpoint::Connection,
    ) -> KeptUse {
        let replaced = self.kept.lock().insert(
            destination,
            Kept {
                connection: connection.clone(),
                in_flight: 1,
                idle_since: IdleSince::now(),
            },
        );
        if let Some(replaced) = replaced {
            replaced
                .connection
                .close(iroh::endpoint::VarInt::from_u32(0), b"peer replaced");
        }
        KeptUse {
            kept: self.kept.clone(),
            destination,
            connection,
        }
    }

    /// Close the kept connection to `destination`, if any. Its requests in flight fail.
    pub fn discard(&self, destination: &str) {
        let Ok(destination) = destination.parse::<EndpointId>() else {
            return;
        };
        if let Some(kept) = self.kept.lock().remove(&destination) {
            kept.connection
                .close(iroh::endpoint::VarInt::from_u32(0), b"peer link changed");
        }
    }

    #[cfg(test)]
    pub fn kept(&self, destination: EndpointId) -> Option<iroh::endpoint::Connection> {
        self.kept
            .lock()
            .get(&destination)
            .map(|k| k.connection.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Descriptor {
    pub endpoint_id: String,
    pub name: String,
}

impl Descriptor {
    pub fn validate(&self) -> Result<()> {
        let id = EndpointId::from_str(&self.endpoint_id)?;
        if id.to_string() != self.endpoint_id
            || self.name.is_empty()
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
        {
            bail!("invalid_peer");
        }
        Ok(())
    }
}

pub(crate) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The reserved `workspace_ids` entry that encodes [`GrantScope::All`].
///
/// Encoded inside the existing list, not as a new field, so a store or description holding an
/// all-projects grant still parses under 0.1.61 and older apps: there it is one unknown workspace
/// ID that admits nothing (fail closed), and an older app still sees a grant it can revoke. Real
/// workspace IDs are 32 hex characters, so this never collides with one.
pub(crate) const ALL_WORKSPACES: &str = "all";

/// Which destination workspaces a grant admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrantScope {
    /// Every workspace this host resolves by ID at request time, including ones that appear
    /// later: managed-session records plus discovered checkouts. Never a peer-supplied path.
    All,
    /// Exactly these workspace IDs.
    Selected(Vec<String>),
}

impl GrantScope {
    pub fn covers(&self, workspace_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Selected(ids) => ids.iter().any(|id| id == workspace_id),
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let Self::Selected(ids) = self else {
            return Ok(());
        };
        if ids.is_empty()
            || ids.len() > MAX_WORKSPACES
            || ids.iter().any(|id| !valid_id(id) || id == ALL_WORKSPACES)
            || ids.iter().collect::<HashSet<_>>().len() != ids.len()
        {
            return Err("invalid_scope");
        }
        Ok(())
    }
}

impl Serialize for GrantScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => [ALL_WORKSPACES].serialize(serializer),
            Self::Selected(ids) => ids.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for GrantScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ids = Vec::<String>::deserialize(deserializer)?;
        Ok(match ids.as_slice() {
            [only] if only == ALL_WORKSPACES => Self::All,
            _ => Self::Selected(ids),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Incoming {
    pub peer: Descriptor,
    pub grant_id: String,
    pub issuer: String,
    #[serde(rename = "workspace_ids")]
    pub scope: GrantScope,
}

/// What an incoming grant allows (ADR 017, Spec 035 §2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeerAccess {
    /// Spec 026's agent operations, in the grant's workspaces. Every grant starts here.
    #[default]
    Agents,
    /// Start agents, plus running any program as this host's user over `ciao/peer-shell/1`.
    Full,
}

/// An incoming grant as `describe` reports it from admin revision 3: the stored grant and its
/// access level, which is stored apart from it.
#[derive(Debug, Serialize)]
pub(crate) struct GrantView<'a> {
    #[serde(flatten)]
    pub grant: &'a Incoming,
    pub access: PeerAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Outgoing {
    pub peer: Descriptor,
    pub grant_id: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeerAgent {
    #[default]
    Claude,
    Codex,
}

impl PeerAgent {
    fn is_default(&self) -> bool {
        *self == Self::Claude
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartRecord {
    pub grant_id: String,
    pub request_id: String,
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "PeerAgent::is_default")]
    pub agent: PeerAgent,
    pub outcome: Option<crate::agent_protocol::LifecycleOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_request: Option<String>,
}

impl StartRecord {
    // A legacy daemon can read and replay this refusal. It never receives a Codex session ID.
    fn legacy_reservation(&self) -> Self {
        Self {
            agent: PeerAgent::Claude,
            stop_request: None,
            outcome: Some(crate::agent_protocol::LifecycleOutcome {
                v: crate::agent_protocol::AGENT_PROTOCOL_VERSION,
                command_id: command_id(&self.grant_id, &format!("start/{}", self.request_id)),
                state: "refused".into(),
                reason_code: Some("native_codex_required".into()),
                session_id: None,
                process_generation: None,
                deduplicated: None,
            }),
            ..self.clone()
        }
    }

    fn is_codex_reservation(&self) -> bool {
        self.outcome.as_ref().and_then(|o| o.reason_code.as_deref())
            == Some("native_codex_required")
    }

    // A human can later pick up the same Codex thread under its stable Ciao session ID.
    pub fn includes_generation(&self, generation: u64) -> bool {
        self.agent == PeerAgent::Claude
            || self
                .outcome
                .as_ref()
                .and_then(|outcome| outcome.process_generation)
                == Some(generation)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Store {
    pub incoming: Vec<Incoming>,
    pub outgoing: Vec<Outgoing>,
    pub starts: Vec<StartRecord>,
    /// The incoming grant IDs with full access. Kept in `peer-access.json`, never in
    /// `peers.json`: that file denies unknown fields, and a daemon that cannot load it does not
    /// start, so a rolled-back daemon must find nothing new there (Spec 035 §2).
    #[serde(skip)]
    pub full: BTreeSet<String>,
}

impl Store {
    pub fn access(&self, grant: &Incoming) -> PeerAccess {
        if self.full.contains(&grant.grant_id) {
            PeerAccess::Full
        } else {
            PeerAccess::Agents
        }
    }

    pub fn grant_views(&self) -> Vec<GrantView<'_>> {
        self.incoming
            .iter()
            .map(|grant| GrantView {
                grant,
                access: self.access(grant),
            })
            .collect()
    }

    /// Full access survives only on a grant that still exists. A new grant has a new ID, so it
    /// never inherits an entry left by an older one.
    fn prune_access(&mut self) {
        let live: HashSet<&str> = self.incoming.iter().map(|g| g.grant_id.as_str()).collect();
        self.full.retain(|id| live.contains(id.as_str()));
    }

    /// Endpoints whose grant had full access here and has none in `next`.
    fn lost_full_access(&self, next: &Self) -> Vec<String> {
        self.incoming
            .iter()
            .filter(|g| self.full.contains(&g.grant_id) && !next.full.contains(&g.grant_id))
            .map(|g| g.peer.endpoint_id.clone())
            .collect()
    }

    fn disk_records(&self) -> (Self, Vec<StartRecord>) {
        let mut authority = self.clone();
        authority.full.clear();
        let mut codex_receipts = Vec::new();
        for record in &mut authority.starts {
            if record.agent == PeerAgent::Codex {
                if record.outcome.is_some() {
                    codex_receipts.push(record.clone());
                }
                *record = record.legacy_reservation();
            }
        }
        (authority, codex_receipts)
    }

    fn validate(&self) -> Result<()> {
        if self.incoming.len() > MAX_PEERS
            || self.outgoing.len() > MAX_PEERS
            || self.starts.len() > MAX_STARTS
        {
            bail!("peer_limit");
        }
        let mut endpoints = HashSet::new();
        let mut grants = HashSet::new();
        for grant in &self.incoming {
            grant.peer.validate()?;
            EndpointId::from_str(&grant.issuer)?;
            if !valid_id(&grant.grant_id)
                || !endpoints.insert(&grant.peer.endpoint_id)
                || !grants.insert(&grant.grant_id)
                || grant.scope.validate().is_err()
            {
                bail!("invalid_grant");
            }
        }
        endpoints.clear();
        for link in &self.outgoing {
            link.peer.validate()?;
            if !valid_id(&link.grant_id) || !endpoints.insert(&link.peer.endpoint_id) {
                bail!("invalid_link");
            }
        }
        let mut claims = HashSet::new();
        for claim in &self.starts {
            if !grants.contains(&claim.grant_id)
                || !valid_id(&claim.request_id)
                || !valid_id(&claim.workspace_id)
                || !claims.insert((&claim.grant_id, &claim.request_id))
            {
                bail!("invalid_claim");
            }
            if let Some(stop) = &claim.stop_request
                && (!valid_id(stop)
                    || claim.agent != PeerAgent::Codex
                    || !claim
                        .outcome
                        .as_ref()
                        .is_some_and(|o| o.state == "accepted"))
            {
                bail!("invalid_stop_claim");
            }
            if claim.agent == PeerAgent::Codex
                && claim.outcome.as_ref().is_some_and(|o| {
                    o.state == "accepted"
                        && (o.session_id.is_none() || o.process_generation.unwrap_or_default() == 0)
                })
            {
                bail!("invalid_codex_claim");
            }
            if let Some(outcome) = &claim.outcome {
                outcome
                    .validate()
                    .map_err(|_| anyhow::anyhow!("invalid_outcome"))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct Peers {
    path: PathBuf,
    store: Mutex<Store>,
    /// Serializes policy changes and short state reservations/commits. Long async spawns/stops
    /// run outside this lock so revocation, description, watches, and unrelated grants are never
    /// stalled behind a 10–75s worker launch.
    pub effects: tokio::sync::Mutex<()>,
    /// Starts actively executing inside this daemon boot, keyed by `(grant_id, request_id)`.
    /// Persisted `StartRecord { outcome: None }` entries from an earlier daemon crash still fence
    /// replay (`outcome_unknown`) without permanently consuming `MAX_LIVE` slots after restart.
    in_flight_starts: Mutex<HashSet<(String, String)>>,
    lanes: Mutex<LaneMap>,
    /// Per-source budgets kept alive while any admitted connection or in-flight request still
    /// holds a permit, so supersede-then-close-reconnect cannot mint a fresh budget.
    budgets: Mutex<std::collections::HashMap<String, std::sync::Weak<SourceBudget>>>,
    /// Source connections this host admitted as a destination, by source endpoint ID.
    pub connections: Mutex<std::collections::HashMap<String, Admitted>>,
    /// Connections this host keeps to its destinations as a source.
    pub outbound: OutboundConnections,
    /// `ciao/peer-shell/1` connections this host admitted as a destination, and their streams.
    pub shells: ShellConnections,
    /// `ciao/peer-shell/1` connections this host keeps to its destinations as a source.
    pub shell_outbound: OutboundConnections,
    /// Programs this host's own CLI may run on destinations at once. A running program holds
    /// its local socket open, so these are counted apart from the socket's request slots.
    pub outbound_shells: std::sync::Arc<tokio::sync::Semaphore>,
    shell_lanes: Mutex<LaneMap>,
}

pub(crate) fn codex_receipts_path(authority: &Path) -> PathBuf {
    authority.with_file_name("peer-codex-receipts.json")
}

/// Where the full-access grant IDs live, beside `peers.json` (Spec 035 §2).
pub(crate) fn access_path(authority: &Path) -> PathBuf {
    authority.with_file_name("peer-access.json")
}

const ACCESS_RECORD_VERSION: u8 = 1;

/// `peer-access.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessRecord {
    v: u8,
    full: Vec<String>,
}

/// The full-access grant IDs on disk that still name a grant. A file that cannot be read gives
/// none: losing full access is safe, granting it by mistake is not.
fn load_access(authority: &Path, store: &Store) -> BTreeSet<String> {
    let record = match load_private::<AccessRecord>(&access_path(authority)) {
        Ok(record) if record.v == ACCESS_RECORD_VERSION || record.full.is_empty() => record,
        _ => {
            tracing::warn!(
                category = "peer_access",
                "peer access levels unreadable; every grant is Start agents"
            );
            return BTreeSet::new();
        }
    };
    let mut store = store.clone();
    store.full = record.full.into_iter().collect();
    store.prune_access();
    store.full
}

fn write_access(authority: &Path, full: &BTreeSet<String>) -> Result<(), &'static str> {
    write_private(
        &access_path(authority),
        &AccessRecord {
            v: ACCESS_RECORD_VERSION,
            full: full.iter().cloned().collect(),
        },
    )
}

fn load_private<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        result => result?,
    };
    validate_private_file(path)?;
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        bail!("peer_store_too_large");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn write_private<T: Serialize>(path: &Path, value: &T) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(value).map_err(|_| "storage_failed")?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err("peer_limit");
    }
    atomic_write_private(path, &bytes).map_err(|_| "storage_failed")
}

impl Peers {
    pub fn load(path: &Path) -> Result<Self> {
        let mut store: Store = load_private(path)?;
        store.validate()?;
        if store.starts.iter().any(StartRecord::is_codex_reservation) {
            let receipts: Vec<StartRecord> = load_private(&codex_receipts_path(path))?;
            if receipts.len() > MAX_STARTS {
                bail!("peer_limit");
            }
            for claim in store.starts.iter_mut().filter(|r| r.is_codex_reservation()) {
                let receipt = receipts.iter().find(|r| {
                    r.agent == PeerAgent::Codex
                        && r.grant_id == claim.grant_id
                        && r.request_id == claim.request_id
                        && r.workspace_id == claim.workspace_id
                });
                if let Some(receipt) = receipt {
                    *claim = receipt.clone();
                } else {
                    claim.agent = PeerAgent::Codex;
                    claim.outcome = None;
                }
            }
            store.validate()?;
        }
        store.full = load_access(path, &store);
        Ok(Self {
            path: path.into(),
            store: Mutex::new(store),
            effects: tokio::sync::Mutex::new(()),
            in_flight_starts: Mutex::default(),
            lanes: Mutex::default(),
            budgets: Mutex::default(),
            connections: Mutex::new(Default::default()),
            outbound: OutboundConnections::default(),
            shells: ShellConnections::default(),
            shell_outbound: OutboundConnections::default(),
            outbound_shells: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_SHELL_STREAMS)),
            shell_lanes: Mutex::default(),
        })
    }

    pub fn begin_start(&self, grant_id: &str, request_id: &str) {
        self.in_flight_starts
            .lock()
            .insert((grant_id.to_owned(), request_id.to_owned()));
    }

    pub fn finish_start(&self, grant_id: &str, request_id: &str) {
        self.in_flight_starts
            .lock()
            .remove(&(grant_id.to_owned(), request_id.to_owned()));
    }

    pub fn in_flight_start_count(&self, grant_id: &str) -> usize {
        self.in_flight_starts
            .lock()
            .iter()
            .filter(|(grant, _)| grant == grant_id)
            .count()
    }

    /// A destination admits one connection from our endpoint. Dialing it is single-flight, and
    /// a `ciao/peer/1` call holds the lane until the destination closes, so concurrent local
    /// CLI requests queue for that destination while requests to a different host proceed.
    pub fn outbound_lane(&self, id: EndpointId) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        lane(&mut self.lanes.lock(), id)
    }

    /// Dialing a destination's `ciao/peer-shell/1` connection is single-flight too, apart from
    /// the agent requests' lane so a long request never delays a shell.
    pub fn shell_lane(&self, id: EndpointId) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        lane(&mut self.shell_lanes.lock(), id)
    }

    pub fn snapshot(&self) -> Store {
        self.store.lock().clone()
    }

    pub fn change<T>(
        &self,
        change: impl FnOnce(&mut Store) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let mut guard = self.store.lock();
        let mut next = guard.clone();
        let value = change(&mut next)?;
        next.prune_access();
        next.validate().map_err(|_| "invalid_peer_state")?;
        // Full access taken from a grant that remains is written before anything else, so no
        // crash or failed write can leave a level on disk that the owner has already removed.
        let lost = guard.lost_full_access(&next);
        let narrowed = next
            .incoming
            .iter()
            .any(|g| guard.full.contains(&g.grant_id) && !next.full.contains(&g.grant_id));
        if narrowed {
            write_access(&self.path, &next.full)?;
        }
        // The legacy-readable grant and reservation are authoritative. Write them first. A
        // missing receipt leaves an ambiguous claim, and a receipt without a grant grants nothing.
        let (authority, receipts) = next.disk_records();
        let (old_authority, old_receipts) = guard.disk_records();
        if old_authority != authority {
            write_private(&self.path, &authority)?;
        }
        if receipts != old_receipts
            && let Err(error) = write_private(&codex_receipts_path(&self.path), &receipts)
        {
            // Once the authoritative grant is gone, its old receipts cannot grant access.
            // Finish revocation (including closing the connection) if only pruning failed.
            if old_authority != authority && receipts.iter().all(|r| old_receipts.contains(r)) {
                tracing::warn!(%error, "could not prune revoked Codex peer receipts");
            } else {
                return Err(error);
            }
        }
        // Widening is written after the grant it names, which must exist on disk first.
        if !narrowed
            && next.full != guard.full
            && let Err(error) = write_access(&self.path, &next.full)
        {
            // Only removed grants lost their entries, and an entry without its grant grants
            // nothing; the next write prunes it.
            if next.full.is_subset(&guard.full) {
                tracing::warn!(%error, "could not prune revoked peer access levels");
            } else {
                return Err(error);
            }
        }
        *guard = next;
        drop(guard);
        // Removal hangs up like SSH (ADR 017 §6). Every path that removes full access passes here.
        for endpoint in lost {
            self.shells.close(&endpoint);
        }
        Ok(value)
    }

    /// The grant that admits `endpoint` to `ciao/peer-shell/1`: its current grant, when that
    /// has full access. Admission and every stream open ask this, and only this.
    pub fn full_access(&self, endpoint: EndpointId) -> Option<Incoming> {
        let store = self.store.lock();
        store
            .incoming
            .iter()
            .find(|g| g.peer.endpoint_id == endpoint.to_string())
            .filter(|g| store.access(g) == PeerAccess::Full)
            .cloned()
    }

    pub fn incoming(&self, endpoint: EndpointId, grant_id: Option<&str>) -> Option<Incoming> {
        self.store
            .lock()
            .incoming
            .iter()
            .find(|g| {
                g.peer.endpoint_id == endpoint.to_string()
                    && grant_id.is_none_or(|id| id == g.grant_id)
            })
            .cloned()
    }

    /// The workspace in which `grant_id` started `session`, if it did.
    fn started(&self, grant_id: &str, session: &str) -> Option<StartRecord> {
        self.store
            .lock()
            .starts
            .iter()
            .find(|r| {
                r.grant_id == grant_id
                    && r.outcome.as_ref().is_some_and(|o| {
                        o.state == "accepted" && o.session_id.as_deref() == Some(session)
                    })
            })
            .cloned()
    }

    /// Whether `grant` started `session` in a workspace it still covers. Narrowing a grant's
    /// scope fences its sessions outside the new scope the way revocation fences all of them:
    /// the worker keeps running under the person's control, and the peer loses its handle.
    pub fn owned_start(&self, grant: &Incoming, session: &str) -> Option<StartRecord> {
        self.started(&grant.grant_id, session)
            .filter(|record| grant.scope.covers(&record.workspace_id))
    }

    /// Whether `grant` started `session` at all, whatever its scope is now. The live-worker
    /// limit counts these, so narrowing and widening again cannot reset it.
    pub fn launched(&self, grant: &Incoming, session: &str) -> bool {
        self.started(&grant.grant_id, session).is_some()
    }

    /// Admit `connection` from source `endpoint`. The caller holds the effects gate and has
    /// checked the grant. One connection per endpoint: a `ciao/peer/2` connection supersedes
    /// the endpoint's older one and inherits its budget; `ciao/peer/1` is refused instead.
    pub fn admit(
        &self,
        endpoint: &str,
        connection: &iroh::endpoint::Connection,
        protocol: PeerProtocol,
    ) -> Result<std::sync::Arc<SourceBudget>, AdmissionRefused> {
        let mut connections = self.connections.lock();
        let mut budgets = self.budgets.lock();
        let budget = match connections.get(endpoint) {
            Some(_) if protocol == PeerProtocol::SingleRequest => {
                return Err(AdmissionRefused::Busy);
            }
            Some(older) => {
                older.connection.close(
                    iroh::endpoint::VarInt::from_u32(crate::host_protocol::CONNECTION_SUPERSEDED),
                    b"peer superseded",
                );
                older.budget.clone()
            }
            None if connections.len() >= MAX_PEERS => return Err(AdmissionRefused::Busy),
            None => {
                if let Some(live) = budgets.get(endpoint).and_then(std::sync::Weak::upgrade) {
                    live
                } else {
                    budgets.retain(|_, weak| weak.strong_count() > 0);
                    let fresh = std::sync::Arc::new(SourceBudget::new());
                    budgets.insert(endpoint.into(), std::sync::Arc::downgrade(&fresh));
                    fresh
                }
            }
        };
        connections.insert(
            endpoint.into(),
            Admitted {
                connection: connection.clone(),
                budget: budget.clone(),
            },
        );
        Ok(budget)
    }

    /// Forget `connection` once it is done, unless a newer one has replaced it or a revoke
    /// already removed it.
    pub fn release(&self, endpoint: &str, connection: &iroh::endpoint::Connection) {
        let mut connections = self.connections.lock();
        if connections
            .get(endpoint)
            .is_some_and(|held| held.connection.stable_id() == connection.stable_id())
        {
            connections.remove(endpoint);
        }
    }

    pub fn close(&self, endpoint: &str) {
        if let Some(Admitted { connection, .. }) = self.connections.lock().remove(endpoint) {
            connection.close(
                iroh::endpoint::VarInt::from_u32(
                    crate::host_protocol::CONNECTION_AUTHORIZATION_DENIED,
                ),
                b"peer access revoked",
            );
        }
    }

    /// Remove `endpoint`'s permission to use this host. This host's own link to that endpoint
    /// is the other direction and is untouched (see [`Self::forget`]).
    pub fn revoke(&self, endpoint: &str) -> Result<(), &'static str> {
        self.change(|s| {
            let revoked: HashSet<_> = s
                .incoming
                .iter()
                .filter(|g| g.peer.endpoint_id == endpoint)
                .map(|g| g.grant_id.clone())
                .collect();
            s.incoming.retain(|g| g.peer.endpoint_id != endpoint);
            s.starts.retain(|r| !revoked.contains(&r.grant_id));
            Ok(())
        })?;
        self.close(endpoint);
        Ok(())
    }

    /// Drop this host's remembered link to `endpoint`. It grants and revokes nothing: the
    /// destination owns that permission.
    pub fn forget(&self, endpoint: &str) -> Result<(), &'static str> {
        self.change(|s| {
            s.outgoing.retain(|g| g.peer.endpoint_id != endpoint);
            Ok(())
        })?;
        self.outbound.discard(endpoint);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Admin {
    Describe {},
    Grant {
        peer: Descriptor,
        #[serde(rename = "workspace_ids")]
        scope: GrantScope,
        /// Revision 3. Absent means Start agents.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<PeerAccess>,
    },
    /// Change an existing grant's scope in place. The grant ID, its issuer and the source's
    /// remembered link are kept, so nothing has to be introduced again.
    Update {
        endpoint_id: String,
        #[serde(rename = "workspace_ids")]
        scope: GrantScope,
        /// Revision 3. Absent keeps the grant's level, so an older app's scope edit never
        /// changes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<PeerAccess>,
    },
    /// Store (or replace) this host's link to a destination.
    Remember {
        link: Outgoing,
    },
    /// Remove an incoming grant.
    Revoke {
        endpoint_id: String,
    },
    /// Remove this host's outgoing link.
    Forget {
        endpoint_id: String,
    },
}

/// Bumped when the phone-facing administration surface gains something an app must not offer to
/// an older host. 2: `update`, `forget`, all-projects scope, upserting `remember`, and a
/// one-direction `revoke`. 3: an `access` level on each grant (Spec 035 §2). Absent means 1.
pub(crate) const ADMIN_REVISION: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub v: u8,
    pub grant_id: String,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Workspaces {},
    Start {
        #[serde(default, skip_serializing_if = "PeerAgent::is_default")]
        agent: PeerAgent,
        request_id: String,
        workspace_id: String,
    },
    Snapshot {
        session_id: String,
    },
    Command {
        command: AgentCommand,
    },
    StopReceipt {
        session_id: String,
        request_id: String,
    },
    Stop {
        session_id: String,
        request_id: String,
        expected_generation: u64,
    },
    /// `ciao/peer/2` only: the session's snapshot once it no longer matches `after`, or after
    /// `wait_ms`, whichever comes first.
    Watch {
        session_id: String,
        after: SnapshotVersion,
        wait_ms: u32,
    },
}

impl Action {
    /// Whether the destination may have changed something when the reply is lost.
    pub fn has_effect(&self) -> bool {
        match self {
            Self::Start { .. } | Self::Command { .. } | Self::Stop { .. } => true,
            Self::Workspaces {}
            | Self::Snapshot { .. }
            | Self::StopReceipt { .. }
            | Self::Watch { .. } => false,
        }
    }
}

impl Request {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.v != 1 || !valid_id(&self.grant_id) {
            return Err("invalid_request");
        }
        match &self.action {
            Action::Workspaces {} => {}
            Action::Start {
                request_id,
                workspace_id,
                ..
            } if valid_id(request_id) && valid_id(workspace_id) => {}
            Action::Snapshot { session_id } if valid_id(session_id) => {}
            Action::Watch {
                session_id,
                wait_ms,
                ..
            } if valid_id(session_id) && (1..=MAX_WATCH_WAIT_MS).contains(wait_ms) => {}
            Action::StopReceipt {
                session_id,
                request_id,
            } if valid_id(session_id) && valid_id(request_id) => {}
            Action::Stop {
                session_id,
                request_id,
                expected_generation,
            } if valid_id(session_id) && valid_id(request_id) && *expected_generation > 0 => {}
            Action::Command { command }
                if command.validate().is_ok()
                    && matches!(
                        command.kind,
                        AgentCommandKind::Prompt { .. } | AgentCommandKind::Interrupt
                    ) => {}
            _ => return Err("invalid_request"),
        }
        Ok(())
    }
}

/// Prevent a peer's chosen IDs colliding with phone or other peers' lifecycle/command receipts.
pub(crate) fn command_id(grant: &str, id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ciao-peer-command-v1\0");
    h.update(grant.as_bytes());
    h.update(b"\0");
    h.update(id.as_bytes());
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_kept_connection_expires_by_either_clock() {
        use std::time::{Duration, Instant, SystemTime};
        let since = IdleSince::now();
        let at = |monotonic: Duration, wall: Duration| IdleSince {
            monotonic: since.monotonic + monotonic,
            wall: since.wall + wall,
        };
        let short = OUTBOUND_IDLE - Duration::from_secs(1);
        assert!(!since.expired(at(short, short)));
        assert!(since.expired(at(OUTBOUND_IDLE, short)));
        // A sleeping computer: the monotonic clock stood still, the wall clock moved on.
        assert!(since.expired(at(Duration::ZERO, Duration::from_secs(3600))));
        let backwards = IdleSince {
            monotonic: Instant::now(),
            wall: SystemTime::UNIX_EPOCH,
        };
        assert!(since.expired(backwards));
        assert!(!since.expired(since));
        assert!(OUTBOUND_IDLE < INBOUND_IDLE);
    }

    #[test]
    fn peer_protocols_are_offered_and_accepted_newest_first() {
        assert_eq!(PeerProtocol::ACCEPTED[0], PeerProtocol::Streams);
        for protocol in PeerProtocol::ACCEPTED {
            assert_eq!(PeerProtocol::negotiated(protocol.alpn()), Some(protocol));
        }
        assert_eq!(
            PeerProtocol::negotiated(b"ciao/peer/1"),
            Some(PeerProtocol::SingleRequest)
        );
        assert_eq!(PeerProtocol::negotiated(b"ciao/peer/3"), None);
        assert_eq!(
            PeerProtocol::negotiated(crate::host_protocol::HOST_ALPN),
            None
        );
    }

    #[test]
    fn peer_agent_selection_keeps_the_original_claude_wire_shape() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase1/peer-admin-v1.json"
        ))
        .unwrap();
        let cases = &fixture["agent_starts"];
        for (name, expected) in [("default", PeerAgent::Claude), ("codex", PeerAgent::Codex)] {
            let request: Request = serde_json::from_value(cases[name].clone()).unwrap();
            assert!(matches!(request.action, Action::Start {agent, ..} if agent == expected));
            assert_eq!(serde_json::to_value(request).unwrap(), cases[name]);
        }
        assert!(serde_json::from_value::<Request>(cases["unknown"].clone()).is_err());
    }

    #[test]
    fn peer_shared_fixture_rejects_shell_paths_unknown_operations_and_invalid_ids() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase1/peer-admin-v1.json"
        ))
        .unwrap();
        assert_eq!(
            fixture["request"]["action"],
            serde_json::to_value(Admin::Describe {}).unwrap()
        );
        let descriptor: Descriptor =
            serde_json::from_value(fixture["response"]["result"]["peer"].clone()).unwrap();
        descriptor.validate().unwrap();
        assert_eq!(fixture["limits"]["peers"], MAX_PEERS);
        assert_eq!(fixture["limits"]["workspaces"], MAX_WORKSPACES);
        assert_eq!(fixture["limits"]["reply_bytes"], MAX_REPLY_BYTES);
        assert_eq!(
            fixture["limits"]["workspace_label_bytes"],
            crate::agent_protocol::MAX_WORKSPACE_LABEL_BYTES
        );
        for value in fixture["malformed_requests"].as_array().unwrap() {
            let result = serde_json::from_value::<Request>(value.clone());
            assert!(
                result.is_err() || result.unwrap().validate().is_err(),
                "must reject {value}"
            );
        }
    }

    #[test]
    fn peer_shared_fixture_carries_scopes_edits_and_one_direction_removal() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            v: u8,
            action: Admin,
        }
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase1/peer-admin-v1.json"
        ))
        .unwrap();
        assert_eq!(fixture["admin_revision"], ADMIN_REVISION);
        let revision = &fixture["revision_2"];
        for (name, request) in revision["requests"].as_object().unwrap() {
            let envelope: Envelope = serde_json::from_value(request.clone()).unwrap();
            assert_eq!(envelope.v, 1);
            // Byte-for-byte the shape this host would itself send (CLI) and accept (phone).
            assert_eq!(
                serde_json::to_value(&envelope.action).unwrap(),
                request["action"],
                "{name}"
            );
            match (name.as_str(), envelope.action) {
                ("grant_all", Admin::Grant { scope, .. })
                | ("update_all", Admin::Update { scope, .. }) => {
                    assert_eq!(scope, GrantScope::All)
                }
                ("grant_selected", Admin::Grant { scope, .. })
                | ("update_selected", Admin::Update { scope, .. }) => {
                    assert_eq!(scope, GrantScope::Selected(vec!["workspace-alpha".into()]))
                }
                ("revoke", Admin::Revoke { .. }) | ("forget", Admin::Forget { .. }) => {}
                (name, action) => panic!("{name} decoded as {action:?}"),
            }
        }
        let result = &revision["response"]["result"];
        let incoming: Vec<Incoming> = serde_json::from_value(result["incoming"].clone()).unwrap();
        assert_eq!(
            incoming[0].scope,
            GrantScope::Selected(vec!["workspace-alpha".into()])
        );
        assert_eq!(incoming[1].scope, GrantScope::All);
        Store {
            incoming,
            outgoing: serde_json::from_value(result["outgoing"].clone()).unwrap(),
            starts: vec![],
            full: BTreeSet::new(),
        }
        .validate()
        .unwrap();
        // The revision 2 example as such a host described itself.
        assert_eq!(result["admin_revision"], 2);
        for ids in revision["invalid_scopes"].as_array().unwrap() {
            let scope: GrantScope = serde_json::from_value(ids.clone()).unwrap();
            assert!(scope.validate().is_err(), "must reject {ids}");
        }
    }

    #[test]
    fn peer_shared_fixture_carries_access_levels_from_revision_3() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            v: u8,
            action: Admin,
        }
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase1/peer-admin-v1.json"
        ))
        .unwrap();
        let revision = &fixture["revision_3"];
        for (name, request) in revision["requests"].as_object().unwrap() {
            let envelope: Envelope = serde_json::from_value(request.clone()).unwrap();
            assert_eq!(envelope.v, 1);
            assert_eq!(
                serde_json::to_value(&envelope.action).unwrap(),
                request["action"],
                "{name}"
            );
            let expected = if name.ends_with("full") {
                PeerAccess::Full
            } else {
                PeerAccess::Agents
            };
            match envelope.action {
                Admin::Grant { access, .. } | Admin::Update { access, .. } => {
                    assert_eq!(access, Some(expected), "{name}");
                }
                action => panic!("{name} decoded as {action:?}"),
            }
        }
        // A revision 2 request carries no level, and keeps one.
        for request in fixture["revision_2"]["requests"]
            .as_object()
            .unwrap()
            .values()
        {
            if let Ok(Envelope {
                action: Admin::Update { access, .. } | Admin::Grant { access, .. },
                ..
            }) = serde_json::from_value(request.clone())
            {
                assert_eq!(access, None);
            }
        }
        for request in revision["invalid_access"].as_array().unwrap() {
            assert!(
                serde_json::from_value::<Envelope>(request.clone()).is_err(),
                "{request}"
            );
        }
        // Each described grant is the stored grant plus its level, nothing else.
        let result = &revision["response"]["result"];
        assert_eq!(result["admin_revision"], ADMIN_REVISION);
        let mut store = Store::default();
        for described in result["incoming"].as_array().unwrap() {
            let mut grant = described.clone();
            let access: PeerAccess =
                serde_json::from_value(grant.as_object_mut().unwrap().remove("access").unwrap())
                    .unwrap();
            let grant: Incoming = serde_json::from_value(grant).unwrap();
            if access == PeerAccess::Full {
                store.full.insert(grant.grant_id.clone());
            }
            store.incoming.push(grant);
        }
        store.validate().unwrap();
        assert_eq!(
            serde_json::to_value(store.grant_views()).unwrap(),
            result["incoming"]
        );
    }

    fn incoming(grant_id: &str, endpoint: EndpointId) -> Incoming {
        Incoming {
            peer: Descriptor {
                endpoint_id: endpoint.to_string(),
                name: "Laptop".into(),
            },
            grant_id: grant_id.into(),
            issuer: iroh::SecretKey::generate().public().to_string(),
            scope: GrantScope::All,
        }
    }

    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn peer_full_access_is_stored_beside_the_grants_where_a_rollback_never_reads_it() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("peers.json");
        let (a, b) = (
            iroh::SecretKey::generate().public(),
            iroh::SecretKey::generate().public(),
        );
        let peers = Peers::load(&path).unwrap();
        peers
            .change(|s| {
                s.incoming.push(incoming("grant-a", a));
                s.incoming.push(incoming("grant-b", b));
                s.full.insert("grant-a".into());
                Ok(())
            })
            .unwrap();
        // `peers.json` keeps exactly the shape every earlier daemon loads.
        let authority = read_json(&path);
        let keys: Vec<_> = authority.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["incoming", "outgoing", "starts"]);
        assert!(
            authority["incoming"]
                .as_array()
                .unwrap()
                .iter()
                .all(|g| g.as_object().unwrap().len() == 4)
        );
        assert_eq!(
            read_json(&access_path(&path)),
            serde_json::json!({"v":1,"full":["grant-a"]})
        );
        let reloaded = Peers::load(&path).unwrap();
        assert_eq!(reloaded.full_access(a).unwrap().grant_id, "grant-a");
        assert!(reloaded.full_access(b).is_none());
        // Revoking prunes the entry, and a new grant to the same endpoint starts as Start agents.
        reloaded.revoke(&a.to_string()).unwrap();
        assert_eq!(
            read_json(&access_path(&path)),
            serde_json::json!({"v":1,"full":[]})
        );
        reloaded
            .change(|s| {
                s.incoming.push(incoming("grant-a2", a));
                Ok(())
            })
            .unwrap();
        assert!(reloaded.full_access(a).is_none());
        // Narrowing a grant that stays removes its level on disk too.
        reloaded
            .change(|s| {
                s.full.insert("grant-b".into());
                Ok(())
            })
            .unwrap();
        reloaded
            .change(|s| {
                s.full.remove("grant-b");
                Ok(())
            })
            .unwrap();
        assert!(Peers::load(&path).unwrap().full_access(b).is_none());
    }

    #[test]
    fn peer_access_that_cannot_be_read_or_names_no_grant_grants_nothing() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("peers.json");
        let a = iroh::SecretKey::generate().public();
        Peers::load(&path)
            .unwrap()
            .change(|s| {
                s.incoming.push(incoming("grant-a", a));
                s.full.insert("grant-a".into());
                Ok(())
            })
            .unwrap();
        for contents in [
            &b"not json"[..],
            br#"{"v":2,"full":["grant-a"]}"#,
            br#"{"v":1,"full":["grant-a"],"more":true}"#,
            br#"{"v":1,"full":["grant-gone"]}"#,
        ] {
            crate::storage::atomic_write_private(&access_path(&path), contents).unwrap();
            // The daemon still starts, with every grant at Start agents.
            let peers = Peers::load(&path).unwrap();
            assert!(
                peers.full_access(a).is_none(),
                "{}",
                String::from_utf8_lossy(contents)
            );
            assert_eq!(peers.snapshot().incoming.len(), 1);
        }
    }

    #[test]
    fn peer_protocol_rejects_permission_mode_and_approval_controls() {
        for kind in [
            serde_json::json!({"type":"set_permission_mode","mode":"bypassPermissions"}),
            serde_json::json!({"type":"set_model","model":"other"}),
            serde_json::json!({"type":"interaction_response","interaction_id":"i","interaction_revision":1,"answer":{"type":"permission","decision":"allow"}}),
        ] {
            let request = serde_json::json!({"v":1,"grant_id":"grant","action":{"op":"command","command":{"v":1,"command_id":"cmd","session_id":"s","snapshot_epoch":1,"expected_generation":1,"kind":kind}}});
            let parsed = serde_json::from_value::<Request>(request);
            assert!(parsed.is_err() || parsed.unwrap().validate().is_err());
        }
        let request = Request {
            v: 1,
            grant_id: "g".into(),
            action: Action::Command {
                command: AgentCommand {
                    v: 1,
                    command_id: "cmd".into(),
                    session_id: "s".into(),
                    snapshot_epoch: 1,
                    expected_generation: 1,
                    expected_revision: None,
                    kind: AgentCommandKind::Prompt {
                        text: "x".repeat(crate::agent_protocol::MAX_PROMPT_BYTES + 1),
                    },
                },
            },
        };
        assert_eq!(request.validate(), Err("invalid_request"));
    }

    #[test]
    fn peer_missing_or_leftover_codex_receipts_never_restore_authority() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("peers.json");
        let peers = Peers::load(&path).unwrap();
        let id = iroh::SecretKey::generate().public();
        let grant = Incoming {
            peer: Descriptor {
                endpoint_id: id.to_string(),
                name: "Source".into(),
            },
            grant_id: "grant".into(),
            issuer: id.to_string(),
            scope: GrantScope::All,
        };
        peers
            .change(|s| {
                s.incoming.push(grant.clone());
                s.starts.push(StartRecord {
                    grant_id: grant.grant_id.clone(),
                    request_id: "start".into(),
                    workspace_id: "workspace".into(),
                    agent: PeerAgent::Codex,
                    stop_request: None,
                    outcome: Some(
                        serde_json::from_value(serde_json::json!({
                            "v":1, "command_id":"start", "state":"accepted",
                            "session_id":"session", "process_generation":1
                        }))
                        .unwrap(),
                    ),
                });
                Ok(())
            })
            .unwrap();
        let receipts = codex_receipts_path(&path);
        let saved = temp.path().join("saved");
        fs::rename(&receipts, &saved).unwrap();
        let pending = Peers::load(&path).unwrap().snapshot().starts.remove(0);
        assert_eq!(pending.agent, PeerAgent::Codex);
        assert!(pending.outcome.is_none());

        // A failed cleanup must still finish the revocation that already reached disk.
        fs::create_dir(&receipts).unwrap();
        peers.revoke(&id.to_string()).unwrap();
        assert!(peers.incoming(id, None).is_none());
        fs::remove_dir(&receipts).unwrap();
        fs::rename(saved, receipts).unwrap();
        let cold = Peers::load(&path).unwrap();
        assert!(cold.incoming(id, None).is_none());
        assert!(cold.snapshot().starts.is_empty());
    }

    #[test]
    fn peer_store_is_private_bounded_and_preserves_last_good_state() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("peers.json");
        let peers = Peers::load(&path).unwrap();
        let descriptor = Descriptor {
            endpoint_id: iroh::SecretKey::generate().public().to_string(),
            name: "Source".into(),
        };
        peers
            .change(|s| {
                s.outgoing.push(Outgoing {
                    peer: descriptor.clone(),
                    grant_id: "grant".into(),
                });
                Ok(())
            })
            .unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            peers
                .change(|s| {
                    s.outgoing.push(s.outgoing[0].clone());
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(Peers::load(&path).unwrap().snapshot().outgoing.len(), 1);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Peers::load(&path).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(temp.path().join("missing"), &path).unwrap();
        assert!(
            Peers::load(&path).is_err(),
            "dangling symlinks must fail closed too"
        );
    }
}
