//! Drive kasen on the client, keeping the engine between short accesses to QUIC.

use alloc::boxed::Box;
use core::pin::Pin;

use kasen_handshake::{
    client::engine::{
        ClientHandshakeCapability, ClientHandshakeSteps, ClientTransport, EarlyDataOffered,
        EarlyDataOutcome, EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead,
        ServerHelloReadOutcome,
    },
    engine::HandshakeError,
};
use nitori_call::LentAccess;
use nitori_crypto::AeadAlgorithm;

type Failure<E, W> =
    HandshakeError<<E as ClientHandshakeSteps>::AlertError, <W as ClientTransport>::Error>;

/// Apply what the client has learned since its last interaction with QUIC.
/// Each operation returns the loan before the next engine step can run.
pub trait ClientConnection<E: ClientHandshakeSteps>: ClientHandshakeCapability {
    /// Apply the offer made in this ClientHello, including the case in
    /// which the client did not offer early data.
    fn early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Stop sending 0-RTT on a TLS retry or explicit rejection.
    fn stop_early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Enable Handshake packets with the secrets from the ServerHello.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloRead,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Apply the negotiated parameters and 1-RTT keys and publish the
    /// handshake result after writing the client's Finished.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<E::Crypto>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;
}

pub use operations::{Handshake, Tickets};

#[expect(
    missing_docs,
    reason = "the call macro generates fields, constructors and helper traits from the documented operations"
)]
mod operations;
