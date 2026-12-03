//! The TLS key exchange group a Ciao QUIC connection negotiates.
//!
//! Traffic recorded today stays confidential against a later break of X25519 only when the
//! handshake used a post-quantum hybrid group, so the group is asserted on a real loopback
//! handshake rather than inferred from feature flags. Every phone build and host release so far
//! uses ring, which offers classical groups only; the compatibility cases stand in for them.

use std::sync::Arc;

use iroh::Endpoint;
use iroh::endpoint::{Connection, presets};
use noq::crypto::rustls::HandshakeData;
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;

const ALPN: &[u8] = b"ciao/test/key-exchange";

/// What one side of a finished handshake agreed on.
fn negotiated_group(connection: &Connection) -> NamedGroup {
    let data = connection.handshake_data().expect("handshake finished");
    let data = data
        .downcast::<HandshakeData>()
        .unwrap_or_else(|_| panic!("not a rustls session"));
    data.negotiated_key_exchange_group.expect("group recorded")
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
