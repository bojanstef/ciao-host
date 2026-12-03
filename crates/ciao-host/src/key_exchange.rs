//! Which TLS key exchange group an Iroh connection negotiated.
//!
//! Recorded traffic stays confidential against a later break of X25519 only when the handshake
//! used a post-quantum hybrid group. The workspace builds iroh on aws-lc-rs with rustls's
//! `prefer-post-quantum`, so two current Ciao ends agree on X25519MLKEM768, while older
//! ring-built peers still agree on X25519. `tests/key_exchange.rs` holds that to real handshakes.

use std::fmt;

use iroh::endpoint::Connection;
use noq::crypto::rustls::HandshakeData;
use rustls::NamedGroup;

/// The group both sides agreed on in a finished handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyExchange(NamedGroup);

impl KeyExchange {
    /// `None` until the handshake has finished, or for a session that is not rustls.
    pub fn negotiated(connection: &Connection) -> Option<Self> {
        let data = connection
            .handshake_data()?
            .downcast::<HandshakeData>()
            .ok()?;
        data.negotiated_key_exchange_group.map(Self)
    }

    pub fn group(self) -> NamedGroup {
        self.0
    }
}

/// The IANA name rustls gives the group, such as `X25519MLKEM768` or `X25519`.
impl fmt::Display for KeyExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}", self.0)
    }
}

/// The `kex` field of a connection log line: the group's name, or `unknown` without one.
pub(crate) fn log_field(connection: &Connection) -> impl fmt::Display + use<> {
    struct Field(Option<KeyExchange>);
    impl fmt::Display for Field {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {
                Some(key_exchange) => key_exchange.fmt(formatter),
                None => formatter.write_str("unknown"),
            }
        }
    }
    Field(KeyExchange::negotiated(connection))
}
