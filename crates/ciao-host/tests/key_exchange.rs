//! The TLS key exchange group a Ciao QUIC connection negotiates.
//!
//! Traffic recorded today stays confidential against a later break of X25519 only when the
//! handshake used a post-quantum hybrid group, so the group is asserted on a real loopback
//! handshake rather than inferred from feature flags. Every phone build and host release so far
//! uses ring, which offers classical groups only; the compatibility cases stand in for them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ciao_host::key_exchange::KeyExchange;
use ciao_host::relay::{QUIC_PORT, RELAY_URLS};
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode};
use iroh_relay::RelayQuicConfig;
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use tokio::time::timeout;

const ALPN: &[u8] = b"ciao/test/key-exchange";

/// What one side of a finished handshake agreed on.
fn negotiated_group(connection: &Connection) -> NamedGroup {
    KeyExchange::negotiated(connection)
        .expect("a finished rustls handshake records its group")
        .group()
}

/// The provider a ring-built peer uses: every released phone and host.
fn classical_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn bind(provider: Option<Arc<CryptoProvider>>, alpns: Vec<Vec<u8>>) -> Endpoint {
    let mut builder = Endpoint::builder(presets::N0DisableRelay).alpns(alpns);
    if let Some(provider) = provider {
        builder = builder.crypto_provider(provider);
    }
    builder.bind().await.expect("bind")
}

struct Handshake {
    server: NamedGroup,
    client: NamedGroup,
    client_datagrams: u64,
    client_bytes: u64,
}

/// One loopback handshake. `None` uses whatever provider this build of iroh selects.
async fn handshake(
    server_provider: Option<Arc<CryptoProvider>>,
    client_provider: Option<Arc<CryptoProvider>>,
) -> Handshake {
    let server = bind(server_provider, vec![ALPN.to_vec()]).await;
    let client = bind(client_provider, Vec::new()).await;
    let accepted = tokio::spawn({
        let server = server.clone();
        async move {
            let connection = server
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("server handshake");
            negotiated_group(&connection)
        }
    });
    let connection = client.connect(server.addr(), ALPN).await.expect("connect");
    let client_group = negotiated_group(&connection);
    let stats = connection.stats();
    let server_group = accepted.await.expect("server task");
    client.close().await;
    server.close().await;
    Handshake {
        server: server_group,
        client: client_group,
        client_datagrams: stats.udp_tx.datagrams,
        client_bytes: stats.udp_tx.bytes,
    }
}

/// Prints the group and the client's handshake datagrams, the cost a hybrid share adds.
fn report(label: &str, result: &Handshake) {
    eprintln!(
        "{label}: client {:?}, server {:?}, client sent {} datagrams, {} bytes",
        result.client, result.server, result.client_datagrams, result.client_bytes
    );
}

#[tokio::test]
async fn ciao_endpoints_negotiate_a_post_quantum_hybrid_group() {
    let result = handshake(None, None).await;
    report("this build to this build", &result);
    assert_eq!(result.client, NamedGroup::X25519MLKEM768);
    assert_eq!(result.server, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn a_classical_phone_still_reaches_this_host() {
    let result = handshake(None, Some(classical_provider())).await;
    report("classical client to this build", &result);
    assert_eq!(result.client, NamedGroup::X25519);
    assert_eq!(result.server, NamedGroup::X25519);
}

#[tokio::test]
async fn this_host_still_reaches_a_classical_peer() {
    let result = handshake(Some(classical_provider()), None).await;
    report("this build to classical server", &result);
    assert_eq!(result.client, NamedGroup::X25519);
    assert_eq!(result.server, NamedGroup::X25519);
}

fn deployed_relay_map(token: &str) -> RelayMap {
    let url = RELAY_URLS[0].parse().expect("parse relay URL");
    [RelayConfig::new(url, Some(RelayQuicConfig::new(QUIC_PORT))).with_auth_token(token)]
        .into_iter()
        .collect()
}

async fn bind_forced_relay(
    token: &str,
    provider: Option<Arc<CryptoProvider>>,
    alpns: Vec<Vec<u8>>,
) -> Endpoint {
    let mut builder = Endpoint::builder(presets::N0)
        .relay_mode(RelayMode::Custom(deployed_relay_map(token)))
        .clear_ip_transports()
        .alpns(alpns);
    if let Some(provider) = provider {
        builder = builder.crypto_provider(provider);
    }
    let endpoint = builder.bind().await.expect("bind forced-relay endpoint");
    timeout(Duration::from_secs(30), endpoint.online())
        .await
        .expect("forced-relay endpoint never came online");
    endpoint
}

/// ADR 016 validation item 6: measures forced-relay handshakes against the deployed Ciao relay
/// (`clear_ip_transports`), verifying both post-quantum negotiation and classical compatibility.
#[tokio::test]
#[ignore = "dials the deployed relay; needs CIAO_RELAY_TOKEN"]
async fn forced_relay_handshakes_negotiate_post_quantum_and_stay_compatible() {
    let token = std::env::var("CIAO_RELAY_TOKEN")
        .expect("CIAO_RELAY_TOKEN must be set to measure forced-relay handshakes");
    for (label, server_provider, client_provider, expected) in [
        ("relayed pq to pq", None, None, NamedGroup::X25519MLKEM768),
        (
            "relayed classical to pq",
            None,
            Some(classical_provider()),
            NamedGroup::X25519,
        ),
        (
            "relayed pq to classical",
            Some(classical_provider()),
            None,
            NamedGroup::X25519,
        ),
    ] {
        let server = bind_forced_relay(&token, server_provider, vec![ALPN.to_vec()]).await;
        let client = bind_forced_relay(&token, client_provider, Vec::new()).await;
        let addr = server.addr();
        assert_eq!(addr.ip_addrs().count(), 0, "forced relay advertised an IP");
        assert_eq!(
            addr.relay_urls().count(),
            1,
            "forced relay did not advertise one relay URL"
        );

        let accepted = tokio::spawn({
            let server = server.clone();
            async move {
                let connection = timeout(Duration::from_secs(20), server.accept())
                    .await
                    .expect("server accept timed out")
                    .expect("server endpoint closed")
                    .await
                    .expect("server handshake");
                let group = negotiated_group(&connection);
                let (mut send, mut recv) = connection.accept_bi().await.expect("accept bi");
                let request = recv.read_to_end(32).await.expect("read ping");
                assert_eq!(request.as_slice(), b"ping");
                send.write_all(b"pong").await.expect("write pong");
                send.finish().expect("finish pong");
                connection.closed().await;
                group
            }
        });

        let began = Instant::now();
        let connection = timeout(Duration::from_secs(20), client.connect(addr, ALPN))
            .await
            .expect("client connect timed out")
            .expect("client connect");
        let handshake_ms = began.elapsed().as_millis();
        let client_group = negotiated_group(&connection);
        let stats = connection.stats();
        let (mut send, mut recv) = connection.open_bi().await.expect("open bi");
        send.write_all(b"ping").await.expect("write ping");
        send.finish().expect("finish ping");
        let response = recv.read_to_end(32).await.expect("read pong");
        assert_eq!(response.as_slice(), b"pong");
        let total_ms = began.elapsed().as_millis();

        client.close().await;
        let server_group = accepted.await.expect("server task");
        server.close().await;

        eprintln!(
            "{label}: client {client_group:?}, server {server_group:?}, hs {handshake_ms}ms, total {total_ms}ms, client sent {} datagrams, {} bytes",
            stats.udp_tx.datagrams, stats.udp_tx.bytes
        );
        assert_eq!(client_group, expected);
        assert_eq!(server_group, expected);
    }
}
