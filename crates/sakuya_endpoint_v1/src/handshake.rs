//! Inputs selected by the host when starting a connection.
//!
//! A configuration declares how much CRYPTO input its handshakes need, and
//! makes the engine of each. The endpoint never calls for an engine: the
//! application makes one, or its own inputs of another workflow, when it
//! begins a connection's handshake.

use kasen_handshake::message::MessageLimits;
use sakuya_connection::v1::{
    common_choices::{ClientHandshakeTypes, ServerHandshakeTypes},
    crypto::{HandshakeWindow, InitialWindow, OneRttWindow},
};

use crate::config::{ClientCryptoReceiveCapacities, ServerCryptoReceiveCapacities};

/// What makes the start state of a server connection's handshake engine.
pub trait ServerHandshakeConfig: Clone {
    /// The start state it makes.
    type Start: ServerHandshakeTypes<AlertError: 'static, Target: 'static> + 'static;

    /// The start state of one connection's handshake, which the application
    /// makes to run it.
    fn start(&self) -> Self::Start;

    /// Minimum CRYPTO bytes needed by the reader at each receive level,
    /// including any framing. QUIC enforces its own minimum separately.
    /// A custom reader can supply its requirements directly.
    fn crypto_requirements(&self) -> ServerCryptoReceiveCapacities {
        let limits = self.limits();
        ServerCryptoReceiveCapacities {
            initial: InitialWindow::server_message_requirement(&limits),
            handshake: HandshakeWindow::server_message_requirement(
                &limits,
                self.requests_client_certificate(),
            ),
        }
    }

    /// Limits for kasen and for reading the first ClientHello. When using
    /// prereading, the Initial requirement must cover its framing and body.
    fn limits(&self) -> MessageLimits {
        MessageLimits::default()
    }

    /// Whether kasen may ask for a client certificate on any target.
    /// The default reserves room for a certificate and its verification.
    /// Only the default [`Self::crypto_requirements`] consults this setting.
    fn requests_client_certificate(&self) -> bool {
        true
    }
}

/// What makes the start state of a client connection's handshake engine.
pub trait ClientHandshakeConfig: Clone {
    /// The name of the server a connection is made to, which the
    /// application gives each time it connects; it is also the key the
    /// client keeps the server's address validation tokens under, which
    /// each token is put into the store with.
    type ServerName: Clone + 'static;
    /// The start state it makes.
    type Start: ClientHandshakeTypes<AlertError: 'static> + 'static;

    /// The start state of one connection's handshake to `server_name`,
    /// which the application makes to run it.
    fn start(&self, server_name: &Self::ServerName) -> Self::Start;

    /// Minimum CRYPTO bytes needed by the reader at each receive level,
    /// including any framing. QUIC enforces its own minimum separately.
    /// A custom reader can supply its requirements directly.
    fn crypto_requirements(&self) -> ClientCryptoReceiveCapacities {
        let limits = self.limits();
        ClientCryptoReceiveCapacities {
            initial: InitialWindow::client_message_requirement(&limits),
            handshake: HandshakeWindow::client_message_requirement(&limits),
            one_rtt: OneRttWindow::client_message_requirement(&limits),
        }
    }

    /// The kasen message limits used by the default [`Self::crypto_requirements`].
    fn limits(&self) -> MessageLimits {
        MessageLimits::default()
    }
}
