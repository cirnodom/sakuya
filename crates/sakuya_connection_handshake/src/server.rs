//! Drive kasen on the server, starting with the client's first flight.

use core::pin::Pin;

use kasen_handshake::{
    engine::HandshakeError,
    message::MessageLimits,
    schedule::OneRttSendTrafficSecret,
    server::engine::{
        FirstClientHello, ServerHandshakeCapability, ServerHandshakeCompleted,
        ServerHandshakeSteps, ServerHelloWriteOutcome, ServerHelloWritten, ServerTransport,
        TicketWriteOutcome, read_first_client_hello,
    },
};
use nitori_call::LentAccess;
use nitori_crypto::AeadAlgorithm;

type TransportError<E, W> = <W as ServerTransport<<E as ServerHandshakeSteps>::Target>>::Error;
type Failure<E, W> = HandshakeError<<E as ServerHandshakeSteps>::AlertError, TransportError<E, W>>;

/// The server can send 1-RTT data before it can receive it. Handshake
/// completion and the start of 1-RTT reception belong to one operation.
pub trait ServerConnection<E: ServerHandshakeSteps>: ServerHandshakeCapability<E::Target> {
    /// Apply the selected target and enable the negotiated Handshake
    /// and optional 0-RTT keys after writing the ServerHello.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloWritten<E::Target>,
    ) -> Result<(), TransportError<E, Self>>
    where
        Self: 'v;

    /// Allow 1-RTT sending after the server's Finished.
    fn one_rtt_send<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        send: OneRttSendTrafficSecret,
    ) -> Result<(), TransportError<E, Self>>
    where
        Self: 'v;

    /// Publish the authenticated result and enable 1-RTT reception.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
    ) -> Result<(), TransportError<E, Self>>
    where
        Self: 'v;

    /// Report a ticket issuance failure without undoing the handshake.
    fn ticket_failed<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        error: &E::TicketIssueError,
    ) -> Result<(), TransportError<E, Self>>
    where
        Self: 'v;
}

pub use operations::{Handshake, Tickets};

#[expect(
    missing_docs,
    reason = "the call macro generates fields, constructors and helper traits from the documented operations"
)]
mod operations;
