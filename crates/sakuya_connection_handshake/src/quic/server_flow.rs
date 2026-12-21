//! Server negotiation, traffic keys and ticket issuance.

use kasen_handshake::{
    schedule::OneRttSendTrafficSecret,
    server::{
        engine::{
            Negotiated, ServerHandshakeCompleted, ServerHandshakeSteps, ServerHelloWritten,
            ServerTransport,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    application_handles::connection::ServerHandshakeFacts,
    handshake::transport::{ServerEarlyLayer, ServerTransport as ServerQuic},
};

use super::*;
use crate::server;

struct Windows {
    initial: InitialWindow,
    handshake: HandshakeWindow,
    early: ServerEarlyLayer,
}

struct ServerData {
    scope: ResumptionScope,
    handshake: HandshakeWindow,
    early: ServerEarlyLayer,
}

type ServerPhase<C, S> =
    Phase<Engine<C>, Option<Windows>, ServerData, ServerCall<C, S>, TicketCall<C, S>>;
type ServerCall<C, S> = Call<C, S, ServerData, server::Handshake<Engine<C>>>;
type TicketCall<C, S> = Call<C, S, ServerData, server::Tickets<Engine<C>>>;
type Crypto<C> = <Engine<C> as ServerHandshakeSteps>::Crypto;
type Service<C> = <Engine<C> as ServerHandshakeSteps>::Target;

/// The movable server handshake. This work ends after issuing tickets or
/// when the connection stops. The transport driver runs independently.
#[must_use = "dropping the unfinished server handshake requests connection closure"]
pub struct ServerHandshake<C, S = Rc<RefCell<ConnectionDriver<C>>>>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Engine<C>: ServerHandshakeSteps<AlertError = Alert<C>, TicketIssueError: core::error::Error + 'static>
        + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = Service<C>, Exporter = Exporter<Crypto<C>>>,
{
    handshake: Handshake<C>,
    phase: ServerPhase<C, S>,
}

impl<C, S> ServerHandshake<C, S>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Engine<C>: ServerHandshakeSteps<AlertError = Alert<C>, TicketIssueError: core::error::Error + 'static>
        + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = Service<C>, Exporter = Exporter<Crypto<C>>>,
{
    /// Use the receiver's open windows and enable the early application
    /// layer even when the client did not send early data.
    pub fn new(handshake: Handshake<C>) -> Self {
        Self::start(handshake, None)
    }

    /// Supply checked windows and a policy for opening the early layer.
    /// Accepted early data always enables that layer.
    ///
    /// The first poll checks the later grants against the live connection
    /// before growing Initial or advancing TLS. Correct a preparation error
    /// with [`Self::set_windows`] and retry on the same connection.
    pub fn with_windows(
        handshake: Handshake<C>,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        early: ServerEarlyLayer,
    ) -> Self {
        Self::start(
            handshake,
            Some(Windows {
                initial,
                handshake: handshake_window,
                early,
            }),
        )
    }

    /// Replace the settings before the first successful preparation.
    /// This also works if a flow built by [`Self::new`] lacks a window. The next
    /// poll checks the replacement against the same connection.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeAlreadyStartedError`] if the original input is
    /// unavailable, the engine has begun work or this flow has ended.
    pub fn set_windows(
        &mut self,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        early: ServerEarlyLayer,
    ) -> Result<(), HandshakeAlreadyStartedError> {
        let Phase::Start {
            settings,
            input: Some(_),
        } = &mut self.phase
        else {
            return Err(HandshakeAlreadyStartedError);
        };
        *settings = Some(Windows {
            initial,
            handshake: handshake_window,
            early,
        });
        Ok(())
    }

    fn start(mut handshake: Handshake<C>, settings: Option<Windows>) -> Self {
        let input = handshake.take_input();
        Self {
            handshake,
            phase: Phase::Start { settings, input },
        }
    }

    fn prepare(
        transport: &mut C::Interaction<'_, '_>,
        settings: &Option<Windows>,
    ) -> Result<ServerData, Failure<C>> {
        let (handshake, early) = match settings {
            Some(w) => (w.handshake, w.early),
            None => (
                HandshakeWindow::check(capacity(transport, CryptoLevel::Handshake)?, 0)
                    .context(run_error::CapacitySnafu)?,
                ServerEarlyLayer::Enable,
            ),
        };
        transport
            .check_handshake_window(handshake)
            .map_err(window_error)?;
        initial(transport, settings.as_ref().map(|w| w.initial))?;
        Ok(ServerData {
            handshake,
            early,
            scope: transport.resumption_scope(),
        })
    }

    fn begin(input: HandshakeInput<Engine<C>>) -> ServerCall<C, S> {
        Box::pin(LentCall::new(server::Handshake::new(
            input.start,
            input.first,
            input.limits,
        )))
    }

    drive!(server);
}

type ServerView<'a, 'v, C, S> = Pin<&'a mut View<'v, C, S, ServerData>>;

impl<C, S, T> ServerTransport<T> for Host<C, S, ServerData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    for<'a, 'v> C::Interaction<'a, 'v>: ServerQuic<Target = T>,
{
    type Error = Failure<C>;

    fn resumption_scope<'v>(view: ServerView<'_, 'v, C, S>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.data.scope.clone()
    }

    fn negotiate<'v>(
        view: ServerView<'_, 'v, C, S>,
        peer: &[u8],
        selected: &SelectedTarget<T>,
        resumed: Option<&TicketState<T>>,
    ) -> Result<Negotiated, Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            transport.negotiate(
                peer,
                selected.application_protocol.as_ref(),
                resumed.map(|ticket| &ticket.resumable.transport_parameters),
            )
        })
    }
}

impl<C, S, E> server::ServerConnection<E> for Host<C, S, ServerData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    E: ServerHandshakeSteps<TicketIssueError: core::error::Error + 'static>,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = E::Target, Exporter = Exporter<E::Crypto>>,
{
    fn handshake_keys<'v>(
        view: ServerView<'_, 'v, C, S>,
        hello: ServerHelloWritten<E::Target>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let data = view.data;
        view.get_mut().apply(|transport| {
            transport.enable_handshake(
                data.handshake,
                hello.aead,
                &hello.secrets,
                hello.selected,
                hello.zero_rtt,
                data.early,
            )
        })
    }

    fn one_rtt_send<'v>(
        view: ServerView<'_, 'v, C, S>,
        _: AeadAlgorithm,
        send: OneRttSendTrafficSecret,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.enable_one_rtt_send(send))
    }

    fn complete<'v>(
        view: ServerView<'_, 'v, C, S>,
        completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let facts = ServerHandshakeFacts {
            selected: completed.selected,
            resumed: completed.resumed,
        };
        view.get_mut().apply(|transport| {
            transport.complete_server(completed.one_rtt_receive, completed.exporter, facts)
        })
    }

    fn ticket_failed<'v>(
        view: ServerView<'_, 'v, C, S>,
        error: &E::TicketIssueError,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            transport.ticket_failed(error);
            Ok(())
        })
    }
}
