//! The endpoint: one routing domain, its bindings, and its two roles.

mod receipt;

use alloc::sync::Arc;
use core::fmt;

use nitori_hetero::sum::Alternative;
use sakuya_datagram_routing_v1::{
    claim::queue::MAX_QUEUE_BYTE_CAPACITY,
    route::{
        acceptance::InitialAcceptance, index::RouteIndex, reset::StatelessResetTokens,
        router::DatagramRouter,
    },
};
use sakuya_link::{AcceptingLinkBinding, ConnectingLinkBinding, Link, LinkBinding};
use snafu::{ResultExt as _, Snafu};

use crate::{
    binding::{Accepting, BindingDriver, ConnectOnly, driving::AcceptMode, shared::BindingShared},
    choices::{EndpointChoices, LinkOf, LocalOf, ResetTokensOf, RouteIndexOf, ZeroLengthLocalsOf},
    config::{
        BindingDeclarations, EndpointConfig, FullyDeployedVersionsError,
        FullyDeployedVersionsSnafu, InvalidEndpointConfigError, OfferedVersionsError,
        OfferedVersionsSnafu, check_fully_deployed_versions, check_offered_versions,
    },
    domain::{
        BindingVersionService, BirthFactory, Births, Domain, DomainParts, PeerGroupedResetDetector,
    },
    dropped_input::DroppedInputCounts,
    handshake::ClientHandshakeConfig,
    incoming::IncomingStream,
    outgoing::{Outgoing, OutgoingLink},
    reflow::{ReflowDriver, ReflowQueues, UnclaimedWorkQueue},
    role::{AcceptingServerRole, ClientRole, ConnectingClientRole, ServerRole},
    version_negotiation::NegotiatingVersionService,
    zero_length::{ZeroLengthLocalRecognizer, ZeroLengthLocals},
};

/// The shared state of a binding `B` of an endpoint of the choices `E`.
type BindingSharedOf<B, E> =
    BindingShared<B, <E as EndpointChoices>::Links, <E as EndpointChoices>::Synchronization>;

/// An endpoint: the owner of one datagram routing domain, with the server
/// role `S` and the client role `C`, composed with the choices `E`.
///
/// Each binding gives the host a [`BindingHandle`] and a [`BindingDriver`].
/// [`Endpoint::new`] also returns a [`ReflowDriver`]. With [`Endpoint::listen`]
/// the host receives unmatched input directly and can still open outgoing
/// links. The host spawns the drivers. Dropping the endpoint does nothing
/// to its drivers or connections.
pub struct Endpoint<
    E: EndpointChoices,
    S: ServerRole<E> = crate::role::NoServer,
    C: ClientRole<E> = crate::role::NoClient,
> {
    domain: Arc<Domain<E>>,
    server: S::Kept,
    client: C::Kept,
}

/// The binding driver of a binding `B` of an endpoint of the choices `E`,
/// which runs the binding's accept loop when `A` is [`Accepting`].
pub type EndpointBindingDriver<E, B, A> = BindingDriver<
    B,
    <E as EndpointChoices>::Links,
    Arc<Domain<E>>,
    Arc<Domain<E>>,
    A,
    <E as EndpointChoices>::Synchronization,
>;

impl<E: EndpointChoices, S: ServerRole<E>, C: ClientRole<E>> Endpoint<E, S, C> {
    /// An endpoint made with `config`, and its reflow driver, which the host
    /// spawns.
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError`] when values of the configuration do
    /// not agree: the versions the server offers, or the thresholds of loss
    /// detection and the clock.
    pub fn new(
        config: EndpointConfig<E, S, C>,
    ) -> Result<(Self, ReflowDriver<E, S>), InvalidEndpointConfigError> {
        let settings = S::domain_settings(&config.server);
        let version_recognizer = E::VersionRecognizer::default();
        check_offered_versions(&version_recognizer, &settings.offered_versions)
            .context(OfferedVersionsSnafu)?;
        if let Some(deployed) = &settings.fully_deployed_versions {
            check_fully_deployed_versions(deployed).context(FullyDeployedVersionsSnafu)?;
        }
        let (versions, version_negotiation) =
            NegotiatingVersionService::new(settings.version_negotiation_queue_capacity);
        let births = Arc::new(Births::new(
            receive_area_capacity(settings.receive_queue_byte_capacity),
            settings.incoming_byte_capacity,
            settings.unclaimed_byte_capacity,
            settings.offered_versions.clone(),
            settings.fully_deployed_versions.clone(),
        ));
        let unclaimed = UnclaimedWorkQueue::new(Arc::clone(births.accounts().unclaimed()));
        let zero_length = ZeroLengthLocalsOf::<E>::new();
        let reset_tokens = ResetTokensOf::<E>::new();
        let router = DatagramRouter::with_recognizer(
            RouteIndexOf::<E>::new(),
            ZeroLengthLocalRecognizer::new(config.recognizer, zero_length.clone()),
            version_recognizer,
        )
        .with_stateless_reset(PeerGroupedResetDetector::new(reset_tokens.clone()))
        .with_version_service(BindingVersionService::Queued {
            births: Arc::clone(&births),
            versions,
        })
        .with_initial_acceptance(InitialAcceptance::new(
            BirthFactory::new(Arc::clone(&births)),
            Arc::new(unclaimed.poster()),
        ));
        let domain = Arc::new(Domain::new(
            router,
            births,
            DomainParts {
                reset_tokens,
                zero_length,
                connection_ids: config.connection_ids,
                crypto: config.crypto,
                random: config.random,
                clock: config.clock,
                wall_clock: config.wall_clock,
            },
        ));
        let (server, steps) = S::start(
            config.server,
            &domain,
            ReflowQueues {
                unclaimed,
                version_negotiation,
            },
        )?;
        let client = C::start(config.client, &domain)?;
        let reflow = ReflowDriver::new(Arc::clone(&domain), steps);
        Ok((
            Self {
                domain,
                server,
                client,
            },
            reflow,
        ))
    }

    /// Closes the endpoint; it does nothing more when called again.
    ///
    /// From now on the endpoint offers no new connection: incoming streams
    /// end and the incoming connections not taken yet are dropped,
    /// `accept`, `start`, adding a binding and a binding handle's `connect`
    /// fail with [`EndpointClosedError`]. Connections already made go on
    /// and end by themselves; the drivers end once they all have.
    pub fn close(&self) {
        self.domain.close();
        S::close(&self.server);
    }

    /// How many inputs the endpoint dropped, by the bound that was reached.
    pub fn dropped_input_counts(&self) -> DroppedInputCounts {
        DroppedInputCounts {
            connection_receive_area_full: self.domain.births.accounts().receive_area_full(),
            ..S::dropped_input_counts(&self.server)
        }
    }

    /// Bytes currently reserved in the endpoint's reflow and incoming quotas,
    /// for tests to verify that counters return to zero.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn quota_used_bytes(&self) -> QuotaUsedBytes {
        let accounts = self.domain.births.accounts();
        QuotaUsedBytes {
            unclaimed: accounts.unclaimed().used(),
            incoming: accounts.incoming().used(),
        }
    }

    /// How many registrations the endpoint's routing holds now: the
    /// connection IDs of its connections, and of the incoming connections
    /// and those handed off for passthrough forwarding.
    ///
    /// It is an observation, for the experiment of passthrough forwarding:
    /// registrations can be made or revoked right after it is read.
    #[cfg(feature = "passthrough_experiment")]
    pub fn registration_count(&self) -> usize {
        self.domain.router.index().registration_count()
    }

    #[cfg(test)]
    pub(crate) fn domain(&self) -> &Arc<Domain<E>> {
        &self.domain
    }

    /// Adds `binding`, whose new links the endpoint takes, with what the
    /// host declares about it; gives its handle, and its driver, which the
    /// host spawns. The binding's link type must be a member of
    /// [`EndpointChoices::Links`].
    ///
    /// # Errors
    ///
    /// [`AddBindingError`] when the declarations offer versions they should
    /// not, or once the endpoint has been closed.
    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    pub fn add_accepting_binding<B, I>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<
        (
            BindingHandle<B, E, C>,
            EndpointBindingDriver<E, B, Accepting>,
        ),
        AddBindingError,
    >
    where
        B: AcceptingLinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        self.add_binding::<B, I, _>(binding, declarations)
    }

    /// Adds `binding`, on which the endpoint only connects: its driver takes
    /// no new links from peers, though a peer can still start a connection
    /// on a link the endpoint connected. The binding's link type must be a
    /// member of [`EndpointChoices::Links`].
    ///
    /// # Errors
    ///
    /// [`AddBindingError`] when the declarations offer versions they should
    /// not, or once the endpoint has been closed.
    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    pub fn add_connect_only_binding<B, I>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<
        (
            BindingHandle<B, E, C>,
            EndpointBindingDriver<E, B, ConnectOnly>,
        ),
        AddBindingError,
    >
    where
        B: ConnectingLinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        self.add_binding::<B, I, _>(binding, declarations)
    }

    #[expect(clippy::type_complexity, reason = "the driver's type names its parts")]
    fn add_binding<B, I, A>(
        &self,
        binding: B,
        declarations: BindingDeclarations,
    ) -> Result<(BindingHandle<B, E, C>, EndpointBindingDriver<E, B, A>), AddBindingError>
    where
        A: AcceptMode<B, E::Links, Arc<Domain<E>>, E::Synchronization>,
        B: LinkBinding,
        E::Links: Alternative<B::Link, I>,
        LocalOf<E>: Alternative<<B::Link as Link>::Local, I>,
    {
        if self.domain.is_closed() {
            return Err(EndpointClosedError).context(AddBindingClosedSnafu);
        }
        if let Some(offered) = &declarations.offered_versions {
            check_offered_versions(&E::VersionRecognizer::default(), offered)
                .context(BindingOfferedVersionsSnafu)?;
        }
        if let Some(deployed) = &declarations.fully_deployed_versions {
            check_fully_deployed_versions(deployed).context(BindingFullyDeployedVersionsSnafu)?;
        }
        let registration = self.domain.next_registration(binding.id().clone());
        let shared = Arc::new(BindingShared::registered::<I>(
            binding,
            registration,
            self.domain.closed_flag(),
        ));
        let driver = BindingDriver::new(
            Arc::clone(&shared),
            Arc::clone(&self.domain),
            Arc::clone(&self.domain),
        )
        .registered(|domain, registration| domain.release_binding(registration));
        self.domain
            .declare(shared.registration.clone(), declarations);
        let handle = BindingHandle {
            shared,
            domain: Arc::clone(&self.domain),
            client: self.client.clone(),
        };
        Ok((handle, driver))
    }
}

#[cfg(test)]
impl<B: LinkBinding, E: EndpointChoices, C: ClientRole<E>> BindingHandle<B, E, C> {
    pub(crate) fn shared(&self) -> &BindingSharedOf<B, E> {
        &self.shared
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>, C: ClientRole<E>> Endpoint<E, S, C> {
    /// The incoming connections, for one receiver: each call registers one
    /// more.
    ///
    /// While no receiver exists, the endpoint offers no new connection, and
    /// when the last receiver is dropped any queued incoming connections not
    /// taken yet are dropped.
    pub fn incoming(&self) -> IncomingStream<E, S> {
        IncomingStream::new(Arc::clone(&self.server))
    }
}

impl<E: EndpointChoices, S: ServerRole<E>, C: ClientRole<E>> fmt::Debug for Endpoint<E, S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// The byte capacity of a receive area the endpoint makes, within what a
/// receive area can have.
pub(crate) fn receive_area_capacity(bytes: usize) -> usize {
    bytes.min(MAX_QUEUE_BYTE_CAPACITY)
}

/// What the endpoint gives for each binding the host adds: where
/// connections on the binding are started.
pub struct BindingHandle<
    B: LinkBinding,
    E: EndpointChoices,
    C: ClientRole<E> = crate::role::NoClient,
> {
    shared: Arc<BindingSharedOf<B, E>>,
    domain: Arc<Domain<E>>,
    client: C::Kept,
}

impl<B, E, C> BindingHandle<B, E, C>
where
    B: LinkBinding,
    E: EndpointChoices,
    C: ConnectingClientRole<E, Kept = Arc<<C as ClientRole<E>>::Config>>,
    C::Config: Clone,
{
    /// Takes a link to `remote` on the binding and gives the outgoing
    /// connection over it to the server `server_name`, with a clone of the
    /// client configuration; the connection starts with
    /// [`Outgoing::start`].
    ///
    /// The link is taken here, on the caller's task. Dropping the future
    /// cancels it.
    ///
    /// The connection takes the links it migrates to, to a server's
    /// preferred address, beside the link given, as that link's
    /// [`connect_beside`](sakuya_link::Link::connect_beside) says.
    ///
    /// # Errors
    ///
    /// Before asking the binding for a link, this checks for
    /// [`BindingHandleConnectError::EndpointClosed`] and then for
    /// [`BindingHandleConnectError::BindingStopped`]. If the driver stops
    /// while the binding sets up the link, this releases the link and
    /// returns one of the same errors, in the same order of precedence.
    /// If only the endpoint closes during setup, [`Outgoing::start`] reports
    /// it. A failure of setup itself is [`BindingHandleConnectError::Binding`].
    pub async fn connect(
        &self,
        remote: B::Remote,
        server_name: <C::Handshake as ClientHandshakeConfig>::ServerName,
    ) -> Result<Outgoing<E, C>, BindingHandleConnectError<B::ConnectError>>
    where
        B: ConnectingLinkBinding,
    {
        let link = self.connect_link(remote).await?;
        Ok(link.configure::<C>((*self.client).clone(), server_name))
    }

    /// Gives the outgoing connection to the server `server_name` over the
    /// link `id` of this binding, which another connection uses: it takes no
    /// new link.
    ///
    /// # Errors
    ///
    /// [`LinkNotDispatchedError`] when the link is not one the binding
    /// receives on now: it ended, or nobody used it any more.
    pub fn connect_on(
        &self,
        id: &sakuya_link::LinkId<crate::choices::LocalOf<E>, crate::choices::PeerOf<E>>,
        server_name: <C::Handshake as ClientHandshakeConfig>::ServerName,
    ) -> Result<Outgoing<E, C>, LinkNotDispatchedError> {
        let link = self.dispatched_link(id)?;
        Ok(link.configure::<C>((*self.client).clone(), server_name))
    }
}

impl<B: LinkBinding, E: EndpointChoices, C: ClientRole<E>> BindingHandle<B, E, C> {
    /// Takes a link to `remote` without choosing a connection configuration
    /// or server name. The binding's driver receives on the link. Dropping
    /// this future cancels the request. On success, use
    /// [`OutgoingLink::configure`] to choose the client role and configuration.
    ///
    /// # Errors
    ///
    /// Before setup, endpoint closure takes precedence over a stopped
    /// driver. A setup error is returned as [`BindingHandleConnectError::Binding`].
    /// If the driver stops before the link is admitted, the link is released
    /// and the same precedence applies. If only the endpoint closes during
    /// setup, [`Outgoing::start`] reports it.
    pub async fn connect_link(
        &self,
        remote: B::Remote,
    ) -> Result<OutgoingLink<E>, BindingHandleConnectError<B::ConnectError>>
    where
        B: ConnectingLinkBinding,
    {
        let refusal = || {
            if self.domain.is_closed() {
                BindingHandleConnectError::EndpointClosed(EndpointClosedError)
            } else {
                BindingHandleConnectError::BindingStopped
            }
        };
        if self.domain.is_closed() || self.shared.driver_ended() {
            return Err(refusal());
        }
        let member = self
            .shared
            .binding()
            .connect(remote)
            .await
            .map_err(BindingHandleConnectError::Binding)?;
        let link = self.shared.admit_connected(member).map_err(|_| refusal())?;
        Ok(OutgoingLink::new(Arc::clone(&self.domain), link))
    }

    /// Takes another use of a link this binding already dispatches,
    /// without asking the transport to connect or choosing a client role.
    ///
    /// # Errors
    ///
    /// [`LinkNotDispatchedError`] if this binding has no such link now.
    pub fn dispatched_link(
        &self,
        id: &sakuya_link::LinkId<LocalOf<E>, crate::choices::PeerOf<E>>,
    ) -> Result<OutgoingLink<E>, LinkNotDispatchedError> {
        let link: LinkOf<E> = self
            .shared
            .dispatched_link(id)
            .ok_or(LinkNotDispatchedError)?;
        Ok(OutgoingLink::new(Arc::clone(&self.domain), link))
    }

    /// Ends the binding ([`LinkBinding::end`]): every link it gave ends,
    /// and the binding's driver ends with the binding as its output says
    /// ([`BindingStopReason::BindingEnded`](crate::binding::BindingStopReason::BindingEnded)).
    ///
    /// Dropping the binding's driver does not end the binding: the endpoint
    /// only uses it no more, and the links it gave end when the transport
    /// finds they can go on no longer.
    pub fn end(&self) {
        self.shared.binding().end();
    }
}

impl<B: LinkBinding, E: EndpointChoices, C: ClientRole<E>> fmt::Debug for BindingHandle<B, E, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindingHandle")
            .field("binding", &self.shared)
            .finish_non_exhaustive()
    }
}

/// Bytes currently held in each of an endpoint's reflow and incoming quotas.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaUsedBytes {
    /// Bytes reserved in the unclaimed datagram quota.
    pub unclaimed: usize,
    /// Bytes reserved in the incoming connection quota.
    pub incoming: usize,
}

/// The endpoint has been closed: it makes no new connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the endpoint is closed"))]
pub struct EndpointClosedError;

/// The receive driver of the original binding has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the original binding driver stopped"))]
pub struct BindingStoppedError;

/// A binding could not be added.
#[derive(Debug, Snafu)]
pub enum AddBindingError {
    /// The binding's declarations offer versions they should not.
    #[snafu(
        display("versions the binding offers"),
        context(name(BindingOfferedVersionsSnafu))
    )]
    OfferedVersions {
        /// Which version does not belong.
        source: OfferedVersionsError,
    },
    /// The binding's declarations contain invalid fully deployed versions.
    #[snafu(
        display("binding fully deployed versions"),
        context(name(BindingFullyDeployedVersionsSnafu))
    )]
    FullyDeployedVersions {
        /// Which version does not belong.
        source: FullyDeployedVersionsError,
    },
    /// The endpoint has been closed.
    #[snafu(display("adding a binding"), context(name(AddBindingClosedSnafu)))]
    EndpointClosed {
        /// The endpoint is closed.
        source: EndpointClosedError,
    },
}

/// A binding handle could not obtain an outgoing link.
#[derive(Debug)]
pub enum BindingHandleConnectError<B> {
    /// The endpoint has been closed.
    EndpointClosed(EndpointClosedError),
    /// The binding's driver has ended or been dropped while the endpoint
    /// is still open.
    BindingStopped,
    /// The binding could not set up the link, for its own reason.
    Binding(B),
}

impl<B> fmt::Display for BindingHandleConnectError<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointClosed(_) => f.write_str("connecting on a closed endpoint"),
            Self::BindingStopped => f.write_str("connecting after the binding driver stopped"),
            Self::Binding(_) => f.write_str("the binding did not set up the link"),
        }
    }
}

impl<B: core::error::Error + 'static> core::error::Error for BindingHandleConnectError<B> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::EndpointClosed(source) => Some(source),
            Self::BindingStopped => None,
            Self::Binding(source) => Some(source),
        }
    }
}

/// The link to connect on is not one the binding receives on now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the link is not dispatched by the binding"))]
pub struct LinkNotDispatchedError;
