//! Server startup on a receiver already registered with the routing domain.
//!
//! [`registered::RegisteredInput`] keeps the published receiver without a
//! connection configuration. Once an Initial has been admitted,
//! [`registered::ReadyInput`] can be configured for a direct start. To
//! read the first message before choosing the remaining configuration,
//! use [`registered::ReadyInput::receive`] with [`InitialReceiveSettings`].
//! No server connection ID or acknowledgment is issued during this read.
//!
//! After registration, the receiver queues later datagrams of this
//! attempt. The host waits for an Initial before attaching a configuration.
//! Dropping the input releases its registration.

use crate::connection::RegisterFirstLocalError;
use core::fmt;
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
use sakuya_connection::protocol::StreamResetsOf;
use std::sync::Arc;

use kasen_handshake::server::engine::FirstClientHello;
use sakuya_connection::{
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    v1::handshake::Started,
    v1::{
        CryptoReceiveBufferOf,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        error::V1ConnectionErrorOf,
        first_flight::{FirstFlight, FirstFlightReadState, ReadFirstFlightError},
        input::{HeldInput, InitialPathReceiver},
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_link::Link;
use sakuya_link::byte_quota::ByteCharge;
use sakuya_recovery_v1::loss::GranularityBelowClockError;
use sakuya_wire::{parts::Alternative, version::Version};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::frame::{FrameRun, set::FrameSet};
use sakuya_wire_v1::header::VersionRecognizer as _;

use crate::{
    address_token::{AddressTokens as _, DatedNewTokenIssuer, NewTokenAddress},
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, LinkOf, PeerOf,
        ZeroLengthOccupancyOf,
    },
    config::{
        BindingDeclarations, PreferredAddressConfig, ServerConnectionConfig,
        thresholds_against_clock,
    },
    connection::{make_connection, register_first_local},
    domain::Domain,
    endpoint::{BindingStoppedError, EndpointClosedError},
    handshake::ServerHandshakeConfig as _,
    part::{ConnectionFacts, ConnectionPartsOf, CoreFacts, EndpointRootConfig},
    passthrough::{PassthroughHandoff, PassthroughReceiver},
    role::AcceptingServerRole,
    stateless_check::ReturnedToken,
    zero_length::{ZeroLengthLocalCidInUseError, ZeroLengthLocals as _},
};

mod initial_arrival;
mod receiving;
pub use receiving::{
    InitialRead, InitialReceiveSettings, MessageRead, Reading, ReceivingConnection,
};
pub mod registered;
mod reply;
pub use reply::{RefuseError, RetryError};

pub use initial_arrival::{InitialArrivedError, InitialInputError};

/// Facts from the first packet and any later Initial for this attempt.
/// They do not authenticate the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingFacts<Peer> {
    /// The peer's end of the link the datagram arrived on.
    pub peer: Peer,
    /// The version of the datagram's first packet.
    pub version: Version,
    /// The address validation token the client's Initial returned.
    pub token: ReturnedToken,
    /// Whether the attempt had no Initial yet when it was registered: its
    /// first datagram carried 0-RTT and no Initial, or one ignored because
    /// the datagram is smaller than 1200 bytes.
    pub born_from_zero_rtt: bool,
}

/// An admitted Initial or receive-only connection paired with its chosen
/// configuration. Calling [`start`](Self::start) enables normal server I/O.
///
/// Its registration under the client's first destination connection ID is
/// published already: the client's later datagrams for it queue in its
/// receiver without creating another registration.
pub struct IncomingStart<E: EndpointChoices, S: AcceptingServerRole<E>> {
    route: RegisteredRoute<E, S::Tokens>,
    config: ServerConnectionConfig<S::Choices, S::Parts, S::Handshake>,
    zero_length: Option<ZeroLengthOccupancyOf<E>>,
    /// The first flight so far.
    flight: IncomingFlight<E, S>,
    /// The connection ID generator the connection is made with, instead of
    /// one made from the endpoint's configuration.
    connection_ids: Option<E::ConnectionIds>,
}

/// A checked tag is sufficient for replies and key setup. Parsing more
/// headers uses the recognizer that admitted the original datagram.
pub(crate) struct AdmittedVersion<E: EndpointChoices> {
    pub(crate) tag: <E::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version,
    pub(crate) recognizer: E::VersionRecognizer,
}

/// The original binding and its admitted inputs stay attached to the
/// receiver while the application chooses how to handle this attempt.
struct RegisteredRoute<E: EndpointChoices, Tk> {
    domain: Arc<Domain<E>>,
    receiver: ConnectionDatagramReceiver<E>,
    link: LinkOf<E>,
    facts: IncomingFacts<PeerOf<E>>,
    version: AdmittedVersion<E>,
    client_dcid: ConnectionId,
    client_scid: ConnectionId,
    declarations: Option<Arc<BindingDeclarations>>,
    tokens: Arc<Tk>,
}

/// The first flight of an incoming connection.
enum IncomingFlight<E: EndpointChoices, S: AcceptingServerRole<E>> {
    /// The datagrams taken, the first first: they come first in the first
    /// flight, before what the receiver delivers. Each counts in the
    /// endpoint's quota of the datagrams that incoming connections hold,
    /// until the connection takes them up or the first flight is read.
    Taken(Vec<TakenDatagram<E>>),
    /// The receive state and any first ClientHello recorded by the reader;
    /// boxed, as it is much larger than the datagrams.
    Read(
        Box<
            FirstFlightReadState<
                S::Choices,
                <E::VersionRecognizer as sakuya_wire_v1::header::VersionRecognizer>::Version,
            >,
        >,
    ),
}

/// A datagram of the first flight, and what it counts for in the quota of
/// the datagrams that incoming connections hold.
struct TakenDatagram<E: EndpointChoices> {
    datagram: DatagramOf<E>,
    /// Released when the datagram goes on to the connection.
    _charge: ByteCharge,
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> IncomingStart<E, S> {
    /// What the incoming connection is known by.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.route.facts
    }

    /// Returns the effective `fully_deployed_versions` of the binding on which
    /// this incoming connection arrived.
    pub fn fully_deployed_versions(&self) -> &[Version] {
        self.route
            .domain
            .births
            .fully_deployed_versions(self.route.declarations.as_deref())
    }

    /// The configuration chosen for this incoming connection.
    pub fn config(&self) -> &ServerConnectionConfig<S::Choices, S::Parts, S::Handshake> {
        &self.config
    }

    /// Enlarge the receive area before enabling ordinary I/O. Future paths
    /// inherit this budget, while existing records and charges remain.
    ///
    /// # Errors
    ///
    /// An unsupported byte capacity leaves the receiver unchanged.
    pub fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, sakuya_datagram_routing_v1::claim::queue::QueueByteCapacityError> {
        self.route.receiver.ensure_byte_capacity(bytes)
    }

    /// The configuration the connection will be made with, to change.
    pub fn config_mut(
        &mut self,
    ) -> &mut ServerConnectionConfig<S::Choices, S::Parts, S::Handshake> {
        &mut self.config
    }

    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// startup input is dropped.
    ///
    /// # Errors
    ///
    /// [`ZeroLengthLocalCidInUseError`] when another connection occupies
    /// that local end.
    pub fn use_zero_length_local_cid(&mut self) -> Result<(), ZeroLengthLocalCidInUseError> {
        if self.zero_length.is_none() {
            let local = self.route.link.id().local.clone();
            self.zero_length = Some(self.route.domain.zero_length.occupy(local)?);
        }
        Ok(())
    }

    /// Makes the connection generate its connection IDs with `generator`
    /// instead of one made from the endpoint's configuration: its first
    /// local connection ID at startup, and those it issues later.
    ///
    /// It is an experiment, for a server behind a Relay that forwards
    /// without encapsulation: the Relay must know each connection ID before
    /// the server issues it.
    #[cfg(feature = "passthrough_experiment")]
    pub fn use_connection_ids(&mut self, generator: E::ConnectionIds) {
        self.connection_ids = Some(generator);
    }

    /// Enable ordinary I/O by registering the server's first local
    /// connection ID. Returns the driver and unique handshake authority
    /// together in [`Started`]. Drive the handshake alongside the transport.
    /// A [shared driver](sakuya_connection::shared::SharedConnection)
    /// also gives the application access through handles.
    ///
    /// # Errors
    ///
    /// [`StartIncomingError`] ends the attempt if the handshake ID or an
    /// ID for a required preferred address cannot be generated. A closed
    /// endpoint, a stopped original binding driver, a timer granularity
    /// finer than its clock, or a required
    /// address with a zero-length ID returns the incoming connection with
    /// its existing registration. The application can still refuse it.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub fn start(mut self) -> Result<Started<S::Composition>, StartIncomingError<Self>> {
        let stopped = self.route.link.binding_stopped();
        if self.route.domain.is_closed() {
            return Err(StartIncomingError::EndpointClosed {
                input: self,
                source: EndpointClosedError,
            });
        }
        if stopped {
            return Err(StartIncomingError::BindingStopped {
                input: self,
                source: BindingStoppedError,
            });
        }
        let loss_thresholds =
            match thresholds_against_clock(self.config.loss_thresholds(), &self.route.domain.clock)
            {
                Ok(thresholds) => thresholds,
                Err(source) => {
                    return Err(StartIncomingError::TimerGranularity {
                        input: self,
                        source,
                    });
                }
            };
        let link = self.route.link.clone();
        let recognizer = E::VersionRecognizer::default();
        let mut route_versions = S::Parts::route_versions(&self.config.parts);
        let mut push_version = |version: Version| {
            if !route_versions.contains(&version) {
                route_versions.push(version);
            }
        };
        push_version(self.route.facts.version);
        for &version in self
            .route
            .domain
            .births
            .offered_versions(self.route.declarations.as_deref())
        {
            if recognizer.recognize(version).is_some() {
                push_version(version);
            }
        }
        for version in self.fully_deployed_versions() {
            if recognizer.recognize(*version).is_some() {
                push_version(*version);
            }
        }
        let preferred = match (self.zero_length.is_some(), self.config.preferred_address) {
            (true, Some(PreferredAddressConfig::Required(_))) => {
                return Err(StartIncomingError::RequiredAddressWithZeroLength {
                    input: self,
                    source: RequiredAddressWithZeroLengthError,
                });
            }
            (true, _) => None,
            (false, configured) => configured,
        };
        let mut first_local = match register_first_local(
            &self.route.domain,
            &mut self.route.receiver,
            &link,
            &mut self.zero_length,
            &mut self.connection_ids,
            route_versions,
        ) {
            Ok(first_local) => first_local,
            Err(RegisterFirstLocalError::Closed { source }) => {
                return Err(StartIncomingError::EndpointClosed {
                    input: self,
                    source,
                });
            }
            Err(RegisterFirstLocalError::BindingStopped { source }) => {
                return Err(StartIncomingError::BindingStopped {
                    input: self,
                    source,
                });
            }
            Err(RegisterFirstLocalError::Generation { source }) => {
                return Err(StartIncomingError::FirstLocalConnectionId { source });
            }
        };
        if let Some(preferred) = preferred {
            let addresses = match preferred {
                PreferredAddressConfig::Required(addresses)
                | PreferredAddressConfig::BestEffort(addresses) => addresses,
            };
            if let Err(source) = first_local.issuer.prepare_preferred_address(addresses)
                && matches!(preferred, PreferredAddressConfig::Required(_))
            {
                // Drop both the incoming registration and the new handshake ID.
                return Err(StartIncomingError::PreferredAddressConnectionId { source });
            }
        }
        // From here the receiver is the connection's, which judges what it
        // reads: the client may now change its address. The registration it
        // was found by stays in place and goes to the connection by itself.
        let initial_destination_registration = self.route.receiver.leave_incoming();
        let Self {
            config,
            route:
                RegisteredRoute {
                    domain,
                    receiver,
                    facts,
                    version,
                    client_dcid,
                    client_scid,
                    declarations,
                    tokens,
                    ..
                },
            flight,
            ..
        } = self;
        let (validation, original_destination_connection_id) = match facts.token {
            ReturnedToken::Retry { original_dcid, .. } => {
                (AddressValidation::Validated, Some(original_dcid))
            }
            ReturnedToken::NewToken(NewTokenAddress::Validated) => {
                (AddressValidation::Validated, None)
            }
            _ if declarations.as_ref().is_some_and(|d| d.transport_validated) => {
                (AddressValidation::Validated, None)
            }
            _ => (AddressValidation::NotValidated, None),
        };
        let handshake = config.handshake();
        let core = CoreFacts {
            side: ServerOnlyStart::new(DatedNewTokenIssuer::new(
                tokens.new_token_issuer(),
                Arc::clone(&domain.wall_clock),
            )),
            crypto: domain.crypto.clone(),
            handshake: HandshakeStart::new(handshake.start(), handshake.limits()),
            client_dcid,
            original_destination_connection_id,
            first_link: LinkFacts { validation },
            crypto_receive: config.checked_crypto_receive(),
            loss_thresholds,
            first_flight: match flight {
                // the datagrams go to the connection, and stop counting in
                // the quota of the incoming connections
                IncomingFlight::Taken(taken) => {
                    FirstFlight::Datagrams(taken.into_iter().map(|taken| taken.datagram).collect())
                }
                IncomingFlight::Read(state) => FirstFlight::Read(*state),
            },
            initial_receiver: InitialPathReceiver::new(receiver),
            initial_destination_registration,
            reset_token_registry: domain.reset_tokens.clone(),
            first_local_connection_id: first_local.id,
            local_connection_id_issuer: first_local.issuer,
        };
        Ok(make_connection::<S::Parts, S::Composition>(
            domain.clock.clone(),
            config.parts,
            ConnectionFacts::incoming(
                core,
                link.id(),
                client_scid,
                version.tag,
                domain
                    .births
                    .fully_deployed_versions(declarations.as_deref())
                    .to_vec(),
            ),
            link,
        ))
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> fmt::Debug for IncomingStart<E, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingStart")
            .field("version", &self.route.facts.version)
            .field("token", &self.route.facts.token)
            .field("born_from_zero_rtt", &self.route.facts.born_from_zero_rtt)
            .finish_non_exhaustive()
    }
}

/// A server cannot advertise a preferred address with a zero-length ID
/// (RFC 9000 §18.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, snafu::Snafu)]
#[snafu(display("a required preferred address needs a non-empty local connection ID"))]
pub struct RequiredAddressWithZeroLengthError;

/// Server I/O could not start. Configuration and endpoint errors return the
/// original input. Connection ID generation failures release it.
pub enum StartIncomingError<H> {
    /// The address is required but this connection uses a zero-length ID.
    RequiredAddressWithZeroLength {
        /// The configured input, before local ID generation or registration.
        input: H,
        /// Why the two settings are incompatible.
        source: RequiredAddressWithZeroLengthError,
    },
    /// The handshake ID was released because the required address lacked an ID.
    PreferredAddressConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The attempt ended before a first non-empty local ID could be registered.
    FirstLocalConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The endpoint has been closed. The connection can still be refused.
    EndpointClosed {
        /// The original input with its registration.
        input: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The original binding driver stopped before the connection started.
    BindingStopped {
        /// The configured input with its original link.
        input: H,
        /// Why the link no longer receives.
        source: BindingStoppedError,
    },
    /// The timer granularity of the loss detection thresholds in the
    /// configuration is finer than the endpoint's clock (RFC 9002 §6.1.2).
    TimerGranularity {
        /// The original input with its registration.
        input: H,
        /// The granularity and the clock's.
        source: GranularityBelowClockError,
    },
}

impl<H> fmt::Debug for StartIncomingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequiredAddressWithZeroLength { source, .. } => f
                .debug_struct("RequiredAddressWithZeroLength")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::PreferredAddressConnectionId { source } => f
                .debug_struct("PreferredAddressConnectionId")
                .field("source", source)
                .finish(),
            Self::FirstLocalConnectionId { source } => f
                .debug_struct("FirstLocalConnectionId")
                .field("source", source)
                .finish(),
            Self::EndpointClosed { source, .. } => f
                .debug_struct("EndpointClosed")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::BindingStopped { source, .. } => f
                .debug_struct("BindingStopped")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::TimerGranularity { source, .. } => f
                .debug_struct("TimerGranularity")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H> fmt::Display for StartIncomingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server could not start normal I/O")
    }
}

impl<H> core::error::Error for StartIncomingError<H> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::RequiredAddressWithZeroLength { source, .. } => Some(source),
            Self::FirstLocalConnectionId { source }
            | Self::PreferredAddressConnectionId { source } => Some(source),
            Self::EndpointClosed { source, .. } => Some(source),
            Self::BindingStopped { source, .. } => Some(source),
            Self::TimerGranularity { source, .. } => Some(source),
        }
    }
}

/// Reading the first message failed. The host gets its input `H` back.
/// `C` is the connection error type. Nothing was sent.
pub enum ReadClientHelloError<H, C, L> {
    /// The default parser needs more Initial bytes than the host supplied.
    Capacity {
        /// The untouched input.
        input: H,
        /// The supplied and required capacities.
        source: sakuya_connection::v1::crypto::CryptoCapacityError,
    },
    /// The endpoint closed or the binding stopped before enough input arrived.
    InitialInput {
        /// The input with all progress up to the interruption.
        input: H,
        /// The reason, with the response if one is needed.
        source: InitialInputError<L>,
    },
    /// Reading the first flight failed.
    FirstFlight {
        /// The input with its read progress.
        input: H,
        /// The failure.
        source: ReadFirstFlightError<C>,
    },
}

impl<H, C, L> ReadClientHelloError<H, C, L> {
    fn map_input<U>(self, map: impl FnOnce(H) -> U) -> ReadClientHelloError<U, C, L> {
        match self {
            Self::Capacity { input, source } => ReadClientHelloError::Capacity {
                input: map(input),
                source,
            },
            Self::InitialInput { input, source } => ReadClientHelloError::InitialInput {
                input: map(input),
                source,
            },
            Self::FirstFlight { input, source } => ReadClientHelloError::FirstFlight {
                input: map(input),
                source,
            },
        }
    }
}

impl<H, C: fmt::Debug, L> fmt::Debug for ReadClientHelloError<H, C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity { source, .. } => f
                .debug_struct("Capacity")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::InitialInput { source, .. } => f
                .debug_struct("InitialInput")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::FirstFlight { source, .. } => f
                .debug_struct("FirstFlight")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H, C, L> fmt::Display for ReadClientHelloError<H, C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the first ClientHello of the incoming connection could not be read")
    }
}

impl<H, C: core::error::Error + 'static, L: 'static> core::error::Error
    for ReadClientHelloError<H, C, L>
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Capacity { source, .. } => Some(source),
            Self::InitialInput { source, .. } => Some(source),
            Self::FirstFlight { source, .. } => Some(source),
        }
    }
}

/// Passthrough forwarding could not start. The host gets its input `H` back.
pub enum PassthroughHandoffError<H> {
    /// Its first ClientHello was not read.
    NotRead(H),
    /// Its first ClientHello was read without a layout of the first flight
    /// kept.
    NoLayout(H),
}

impl<H> fmt::Debug for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead(_) => f.write_str("NotRead"),
            Self::NoLayout(_) => f.write_str("NoLayout"),
        }
    }
}

impl<H> fmt::Display for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotRead(_) => "the first ClientHello of the incoming connection was not read",
            Self::NoLayout(_) => {
                "the first flight of the incoming connection was read without a layout"
            }
        })
    }
}

impl<H> core::error::Error for PassthroughHandoffError<H> {}
