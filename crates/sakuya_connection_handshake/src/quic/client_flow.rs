//! Client transport parameter exchange, traffic keys and ticket reading.

use bytes::Bytes;
use kasen_handshake::{
    client::engine::{
        ClientHandshakeSteps, ClientTransport, EarlyDataOffered, EncryptedExtensionsRead,
        ServerFinishedRead, ServerHelloRead,
    },
    extension::OpaqueData,
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    application_handles::connection::ClientHandshakeFacts,
    handshake::transport::ClientTransport as ClientQuic,
};

use super::*;
use crate::client;

struct Windows {
    initial: InitialWindow,
    handshake: HandshakeWindow,
    tickets: OneRttWindow,
}

struct ClientData {
    local: OpaqueData<Bytes>,
    scope: ResumptionScope,
    handshake: HandshakeWindow,
    tickets: OneRttWindow,
}

type ClientPhase<C, S> =
    Phase<Engine<C>, Option<Windows>, ClientData, ClientCall<C, S>, TicketCall<C, S>>;
type ClientCall<C, S> = Call<C, S, ClientData, client::Handshake<Engine<C>>>;
type TicketCall<C, S> = Call<C, S, ClientData, client::Tickets<Engine<C>>>;
type Crypto<C> = <Engine<C> as ClientHandshakeSteps>::Crypto;

/// The movable client handshake and subsequent reader of server tickets.
/// The shared wrapper type selects the kind of handle accepted by
/// [`Self::poll_shared`]. No driver or handle is stored in the flow.
#[must_use = "dropping the client handshake also abandons post-handshake reading"]
pub struct ClientHandshake<C, S = Rc<RefCell<ConnectionDriver<C>>>>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Engine<C>: ClientHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<Crypto<C>>>,
{
    handshake: Handshake<C>,
    phase: ClientPhase<C, S>,
}

impl<C, S> ClientHandshake<C, S>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Engine<C>: ClientHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<Crypto<C>>>,
{
    /// Use the checked windows already open in the receiver.
    pub fn new(handshake: Handshake<C>) -> Self {
        Self::start(handshake, None)
    }

    /// Provide checked budgets for this engine. Extend Initial on the
    /// first poll and enable later windows with the corresponding keys.
    ///
    /// The first poll checks the later grants against the live connection
    /// before growing Initial or advancing TLS. Correct a preparation error
    /// with [`Self::set_windows`] and retry on the same connection.
    pub fn with_windows(
        handshake: Handshake<C>,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        tickets: OneRttWindow,
    ) -> Self {
        Self::start(
            handshake,
            Some(Windows {
                initial,
                handshake: handshake_window,
                tickets,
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
        tickets: OneRttWindow,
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
            tickets,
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
    ) -> Result<ClientData, Failure<C>> {
        let (handshake, tickets) = match settings {
            Some(w) => (w.handshake, w.tickets),
            None => (
                HandshakeWindow::check(capacity(transport, CryptoLevel::Handshake)?, 0)
                    .context(run_error::CapacitySnafu)?,
                OneRttWindow::check(capacity(transport, CryptoLevel::OneRtt)?, 0)
                    .context(run_error::CapacitySnafu)?,
            ),
        };
        transport
            .check_handshake_window(handshake)
            .map_err(window_error)?;
        transport
            .check_one_rtt_window(tickets)
            .map_err(window_error)?;
        initial(transport, settings.as_ref().map(|w| w.initial))?;
        Ok(ClientData {
            handshake,
            tickets,
            local: transport
                .client_parameters()
                .context(run_error::OperationSnafu)?,
            scope: transport.resumption_scope(),
        })
    }

    fn begin(input: HandshakeInput<Engine<C>>) -> ClientCall<C, S> {
        Box::pin(LentCall::new(client::Handshake::new(input.start)))
    }

    drive!(client);
}

type ClientView<'a, 'v, C, S> = Pin<&'a mut View<'v, C, S, ClientData>>;

impl<C, S> ClientTransport for Host<C, S, ClientData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic,
{
    type Error = Failure<C>;

    fn local<'v>(view: ClientView<'_, 'v, C, S>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        view.data.local.clone()
    }

    fn resumption_scope<'v>(view: ClientView<'_, 'v, C, S>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.data.scope.clone()
    }

    fn peer<'v>(view: ClientView<'_, 'v, C, S>, peer: &[u8]) -> Result<ResumptionScope, Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.server_parameters(peer))
    }
}

impl<C, S, E> client::ClientConnection<E> for Host<C, S, ClientData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    E: ClientHandshakeSteps,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<E::Crypto>>,
{
    fn early_data<'v>(
        view: ClientView<'_, 'v, C, S>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.early_data(offered))
    }

    fn stop_early_data<'v>(view: ClientView<'_, 'v, C, S>) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.stop_early_data())
    }

    fn handshake_keys<'v>(
        view: ClientView<'_, 'v, C, S>,
        hello: ServerHelloRead,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let window = view.data.handshake;
        view.get_mut()
            .apply(|transport| transport.enable_handshake(window, hello.aead, &hello.secrets))
    }

    fn complete<'v>(
        view: ClientView<'_, 'v, C, S>,
        _: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<E::Crypto>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let window = view.data.tickets;
        let facts = ClientHandshakeFacts {
            identity: finished.identity,
            application_protocol: extensions.application_protocol,
            early_data: extensions.early_data,
        };
        view.get_mut().apply(|transport| {
            transport.complete_client(window, finished.secrets, finished.exporter, facts)
        })
    }
}
