//! The outgoing connections a client endpoint gives the application.
//!
//! A binding handle's `connect` takes a link and gives an [`Outgoing`]: the
//! link, the name of the server, and a clone of the client configuration,
//! which the application may change. [`Outgoing::start`] then registers the
//! connection's first local connection ID, takes the address validation
//! token the connection starts with from the store in the configuration,
//! and makes the connection.

use crate::connection::RegisterFirstLocalError;
use alloc::sync::Arc;
use core::fmt;
use nitori_clock::MonotonicClock as _;
use nitori_crypto::{Random as _, RandomError};
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
use sakuya_connection::v1::application_handles::connection::ConnectionHandleRemainsOf;
use sakuya_connection::{
    connection_driver::{BasePartRetained, ConnectionDriver, NativeComposition},
    error::ConnectionErrorsOf,
    start::PartStarts,
    v1::{
        address_token::fits_initial_packet, advancing::HandshakeStart,
        amplification::AddressValidation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, input::InitialPathReceiver, link::LinkFacts,
    },
};
use sakuya_link::Link as _;
use sakuya_recovery_v1::loss::GranularityBelowClockError;
use sakuya_wire_v1::connection_id::ConnectionId;
#[cfg(any(test, feature = "test-util"))]
use snafu::Snafu;

use crate::{
    choices::{
        ConnectionDatagramReceiver, EndpointChoices, LinkOf, SharedBindingOf, ZeroLengthOccupancyOf,
    },
    client_token::{AddressTokenStore as _, KeyedAddressTokenSink},
    config::thresholds_against_clock,
    connection::{make_connection, register_first_local},
    domain::Domain,
    endpoint::{EndpointClosedError, receive_area_capacity},
    handshake::ClientHandshakeConfig,
    part::{ConnectionPartsOf, CoreFacts, EndpointRootConfig},
    role::ConnectingClientRole,
    socket_link_connector::EndpointSocketLinkConnector,
    zero_length::{ZeroLengthLocalCidInUseError, ZeroLengthLocals as _},
};

/// The length of the destination connection ID a client chooses for its
/// first Initial: the shortest QUIC version 1 allows (RFC 9000 §7.2).
const INITIAL_DCID_LEN: usize = 8;

/// A connection a client is about to start, over a link it took, before
/// the application starts it or drops it.
pub struct Outgoing<E: EndpointChoices, C: ConnectingClientRole<E>> {
    domain: Arc<Domain<E>>,
    config: C::Config,
    /// The binding the link is of, on which the connection takes the links
    /// it migrates to.
    binding: Arc<SharedBindingOf<E>>,
    link: LinkOf<E>,
    server_name: <C::Handshake as ClientHandshakeConfig>::ServerName,
    zero_length: Option<ZeroLengthOccupancyOf<E>>,
    initial_dcid: Option<ConnectionId>,
}

impl<E: EndpointChoices, C: ConnectingClientRole<E>> Outgoing<E, C> {
    pub(crate) fn new(
        domain: Arc<Domain<E>>,
        config: C::Config,
        binding: Arc<SharedBindingOf<E>>,
        link: LinkOf<E>,
        server_name: <C::Handshake as ClientHandshakeConfig>::ServerName,
    ) -> Self {
        Self {
            domain,
            config,
            binding,
            link,
            server_name,
            zero_length: None,
            initial_dcid: None,
        }
    }

    /// The link the connection will start over.
    pub fn link(&self) -> &LinkOf<E> {
        &self.link
    }

    /// The configuration the connection will be made with: a clone of the
    /// client configuration, which the application may change.
    pub fn config(&self) -> &C::Config {
        &self.config
    }

    /// The configuration the connection will be made with, to change.
    pub fn config_mut(&mut self) -> &mut C::Config {
        &mut self.config
    }

    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// outgoing connection is dropped.
    ///
    /// # Errors
    ///
    /// [`ZeroLengthLocalCidInUseError`] when another connection occupies
    /// that local end.
    pub fn use_zero_length_local_cid(&mut self) -> Result<(), ZeroLengthLocalCidInUseError> {
        if self.zero_length.is_none() {
            let local = self.link.id().local.clone();
            self.zero_length = Some(self.domain.zero_length.occupy(local)?);
        }
        Ok(())
    }

    /// Replaces the destination connection ID of the client's first Initial,
    /// which the endpoint otherwise draws at random when the connection
    /// starts. Only for tests: a deployment must not choose a predictable
    /// one (RFC 9000 §7.2).
    ///
    /// # Errors
    ///
    /// [`InitialDcidLengthError`] when `dcid` is not 8 to 20 bytes long.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_initial_dcid(&mut self, dcid: ConnectionId) -> Result<(), InitialDcidLengthError> {
        let length = dcid.as_bytes().len();
        snafu::ensure!(
            (INITIAL_DCID_LEN..=20).contains(&length),
            InitialDcidLengthSnafu { length }
        );
        self.initial_dcid = Some(dcid);
        Ok(())
    }

    /// Starts the connection: chooses the destination connection ID of its
    /// first Initial, generates and registers its first local connection
    /// ID, takes a token for the server name from the configuration's store
    /// of address validation tokens, then returns the [`ConnectionDriver`] of
    /// the role's composition. The host can wrap it to drive it and
    /// take the application's handles from it
    /// ([`SharedConnection`](sakuya_connection::shared::SharedConnection)).
    /// The connection sends its first Initial when first polled.
    ///
    /// The token, which every Initial packet of the connection carries, is
    /// not put back into the store whatever becomes of the connection
    /// (RFC 9000 §8.1.3); one too long to leave room in an Initial packet is
    /// dropped. The tokens the server gives go into a clone of the store,
    /// under the same server name.
    ///
    /// # Errors
    ///
    /// [`StartOutgoingError`] ends the attempt if the first local ID cannot
    /// be generated. A closed endpoint, a timer granularity finer than its
    /// clock, or failure to draw the initial destination ID returns the
    /// outgoing connection with nothing registered.
    #[expect(
        clippy::type_complexity,
        reason = "the endpoint returns the concrete driver of the role's composition"
    )]
    pub fn start(
        mut self,
    ) -> Result<
        ConnectionDriver<
            <C::Composition as NativeComposition<C::Choices, ConnectionPartsOf<C::Parts>>>::Composition,
        >,
        StartOutgoingError<Self>,
    >
    where
        ConnectionPartsOf<C::Parts>: ConnectionErrorsOf
        + PartStarts<C::Choices, ConnectionPartsOf<C::Parts>>
        + BasePartRetained<
            C::Choices,
            ConnectionPartsOf<C::Parts>,
            Remains = ConnectionHandleRemainsOf<C::Choices, ConnectionPartsOf<C::Parts>>,
        >,
{
        if self.domain.is_closed() {
            return Err(StartOutgoingError::EndpointClosed {
                half: self,
                source: EndpointClosedError,
            });
        }
        let loss_thresholds = match thresholds_against_clock(
            self.config.loss_thresholds(),
            self.domain.clock.timer_granularity(),
        ) {
            Ok(thresholds) => thresholds,
            Err(source) => return Err(StartOutgoingError::TimerGranularity { half: self, source }),
        };
        let client_dcid = match self.initial_dcid {
            Some(dcid) => dcid,
            None => match random_initial_dcid(&self.domain) {
                Ok(dcid) => dcid,
                Err(source) => return Err(StartOutgoingError::Random { half: self, source }),
            },
        };
        let receiver = ConnectionDatagramReceiver::<E>::new(receive_area_capacity(
            self.config.receive_queue_byte_capacity,
        ));
        // invariant: the capacity is within the bound a queue can have.
        let mut receiver = receiver.expect("the capacity is within the bound");
        let original_version = C::Parts::original_version(&self.config.parts);
        let route_versions = C::Parts::route_versions(&self.config.parts);
        let first_local = match register_first_local(
            &self.domain,
            &mut receiver,
            &self.link,
            &mut self.zero_length,
            None,
            route_versions,
        ) {
            Ok(first_local) => first_local,
            Err(RegisterFirstLocalError::Closed { source }) => {
                return Err(StartOutgoingError::EndpointClosed { half: self, source });
            }
            Err(RegisterFirstLocalError::Generation { source }) => {
                return Err(StartOutgoingError::FirstLocalConnectionId { source });
            }
        };
        let Self {
            domain,
            config,
            binding,
            link,
            server_name,
            zero_length: _,
            initial_dcid: _,
        } = self;
        let handshake = config.handshake();
        let handshake = HandshakeStart::new(handshake.start(&server_name), handshake.limits());
        let token = config
            .address_tokens
            .take(&server_name, original_version)
            .filter(|token| {
                fits_initial_packet(token.len(), client_dcid.len(), first_local.id.id().len())
            })
            .unwrap_or_default();
        let sink = KeyedAddressTokenSink::new(config.address_tokens.clone(), server_name);
        let core = CoreFacts {
            crypto: domain.crypto.clone(),
            handshake,
            side: ClientOnlyStart::new(token, sink, config.retry_policy.clone()),
            socket_link_connector: EndpointSocketLinkConnector::new(
                Some(binding),
                domain.closed_flag(),
            ),
            client_dcid,
            original_destination_connection_id: None,
            original_version: None,
            fully_deployed_versions: None,
            first_link: LinkFacts {
                validation: AddressValidation::Validated,
            },
            crypto_receive: config.checked_crypto_receive(),
            loss_thresholds,
            first_flight: FirstFlight::Datagrams(Vec::new()),
            initial_receiver: InitialPathReceiver::new(receiver),
            reset_token_registry: domain.reset_tokens.clone(),
            first_local_connection_id: first_local.id,
            local_connection_id_issuer: first_local.issuer,
        };
        Ok(make_connection::<C::Choices, C::Parts, C::Composition>(
            domain.clock.clone(),
            config.parts,
            core,
            link,
        ))
    }
}

/// A destination connection ID for a client's first Initial, from the
/// endpoint's random source.
fn random_initial_dcid<E: EndpointChoices>(
    domain: &Domain<E>,
) -> Result<ConnectionId, RandomError> {
    let bytes = domain.random.random::<INITIAL_DCID_LEN>()?;
    // invariant: eight bytes are within the length of a connection ID.
    Ok(ConnectionId::try_from(&bytes[..]).expect("eight bytes make a connection ID"))
}

/// An outgoing connection could not be started. Failure to generate its
/// first local ID ends the attempt. Other errors return the outgoing connection.
pub enum StartOutgoingError<H> {
    /// The attempt ended before a first non-empty local ID could be registered.
    FirstLocalConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The endpoint has been closed.
    EndpointClosed {
        /// The outgoing connection, as it was.
        half: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The timer granularity of the loss detection thresholds in the
    /// configuration is finer than the endpoint's clock (RFC 9002 §6.1.2).
    TimerGranularity {
        /// The outgoing connection, as it was.
        half: H,
        /// The granularity and the clock's.
        source: GranularityBelowClockError,
    },
    /// The endpoint's random source gave no destination connection ID for
    /// the first Initial.
    Random {
        /// The outgoing connection, as it was.
        half: H,
        /// The random source's failure.
        source: RandomError,
    },
}

impl<H> fmt::Debug for StartOutgoingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, source): (_, &dyn fmt::Debug) = match self {
            Self::FirstLocalConnectionId { source } => ("FirstLocalConnectionId", source),
            Self::EndpointClosed { source, .. } => ("EndpointClosed", source),
            Self::TimerGranularity { source, .. } => ("TimerGranularity", source),
            Self::Random { source, .. } => ("Random", source),
        };
        f.debug_struct(name)
            .field("source", source)
            .finish_non_exhaustive()
    }
}

impl<H> fmt::Display for StartOutgoingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the outgoing connection was not started")
    }
}

impl<H> core::error::Error for StartOutgoingError<H> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::FirstLocalConnectionId { source } => Some(source),
            Self::EndpointClosed { source, .. } => Some(source),
            Self::TimerGranularity { source, .. } => Some(source),
            Self::Random { source, .. } => Some(source),
        }
    }
}

impl<E: EndpointChoices, C: ConnectingClientRole<E>> fmt::Debug for Outgoing<E, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing")
            .field("link", &self.link)
            .field("zero_length", &self.zero_length.is_some())
            .finish_non_exhaustive()
    }
}

/// The destination connection ID of a client's first Initial is not 8 to
/// 20 bytes long (RFC 9000 §7.2, §17.2).
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("an initial destination connection ID of {length} bytes is not 8 to 20 bytes"))]
pub struct InitialDcidLengthError {
    /// The length given.
    pub length: usize,
}
