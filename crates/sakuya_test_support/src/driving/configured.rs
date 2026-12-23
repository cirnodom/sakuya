//! What a test makes a connection with and what it runs the connection's
//! handshake with, kept together.

use std::ops::{Deref, DerefMut};

use kasen_handshake::message::MessageLimits;

/// Makes the engines of a test's server connections.
pub trait ServerHandshakeConfig {
    /// The engine.
    type Start;

    /// The engine of one connection.
    fn start(&self) -> Self::Start;

    /// The limits the engine reads messages within.
    fn limits(&self) -> MessageLimits {
        MessageLimits::default()
    }
}

/// Makes the engines of a test's client connections.
pub trait ClientHandshakeConfig {
    /// The name of the server a connection is made to.
    type ServerName;
    /// The engine.
    type Start;

    /// The engine of one connection to `server_name`.
    fn start(&self, server_name: &Self::ServerName) -> Self::Start;

    /// The limits the engine reads messages within.
    fn limits(&self) -> MessageLimits {
        MessageLimits::default()
    }
}

/// The endpoint's configuration `C` of a connection with `H`, which makes
/// the engine of its handshake. The endpoint takes `C` alone.
///
/// It reads as a `C`, and is not `Clone` itself, so `clone` gives a `C`
/// for the endpoint while the test keeps `H` to run the handshake.
#[derive(Debug)]
pub struct Configured<C, H> {
    /// What the endpoint makes the connection with.
    pub config: C,
    handshake: H,
}

impl<C, H> Configured<C, H> {
    /// `config`, with handshakes from `handshake`.
    pub fn new(handshake: H, config: C) -> Self {
        Self { config, handshake }
    }

    /// What makes the engines.
    pub fn handshake(&self) -> &H {
        &self.handshake
    }
}

impl<C, H> Deref for Configured<C, H> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.config
    }
}

impl<C, H> DerefMut for Configured<C, H> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.config
    }
}

/// Names the types of the handshakes of the connections whose host is
/// `$host`: those of the kasen engines the test runs them with.
#[macro_export]
macro_rules! engine_handshake_types {
    ($host:ty $(, server $server:ty)? $(, client $client:ty)?) => {
        $(
            impl ::sakuya_connection::v1::common_choices::ServerHandshakeTypes for $host {
                type Exporter = ::kasen_handshake::schedule::Exporter<
                    <$server as ::kasen_handshake::server::engine::ServerHandshakeSteps>::Crypto,
                >;
                type AlertError =
                    <$server as ::kasen_handshake::server::engine::ServerHandshakeSteps>::AlertError;
                type Target =
                    <$server as ::kasen_handshake::server::engine::ServerHandshakeSteps>::Target;
            }
        )?
        $(
            impl ::sakuya_connection::v1::common_choices::ClientHandshakeTypes for $host {
                type Exporter = ::kasen_handshake::schedule::Exporter<
                    <$client as ::kasen_handshake::client::engine::ClientHandshakeSteps>::Crypto,
                >;
                type AlertError =
                    <$client as ::kasen_handshake::client::engine::ClientHandshakeSteps>::AlertError;
            }
        )?
    };
}
