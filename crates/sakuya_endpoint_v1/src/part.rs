//! The parts of an endpoint, the configuration of each, and how a
//! connection's start values are made from it.
//!
//! An endpoint takes its own list of parts, each standing for a part of
//! the connections it makes ([`EndpointMarker`]); the list of parts of the
//! connections follows from it ([`ConnectionPartsOf`]). A connection is
//! built from what each of its parts declares it needs in the connection
//! node, a list in the order of the list of parts
//! ([`ConnectionArgsOf`](sakuya_connection::start::ConnectionArgsOf)). The
//! configuration of a role holds one value for each part of the endpoint,
//! found from its list, which the application may replace in an incoming
//! or outgoing connection; when the connection is made, each part makes
//! the start values of its part of the connection from its configuration
//! and from the facts the endpoint knows about the connection. A part of a
//! connection configured with its start values as they are needs no part
//! of the endpoint of its own ([`PassThroughPart`]).

use core::{fmt, marker::PhantomData};

use nitori_hetero::list::{At, FullList, List0, NonEmpty, for_list_shapes};
use nitori_hetero::position::In;
use sakuya_connection::{
    protocol::{ProtocolList, VersionOf},
    start::PartStart,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        input::InitialPathReceiver,
        link::LinkFacts,
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};
use smallvec::SmallVec;

/// A part of an endpoint: the part of a connection it stands for
/// ([`Connection`](Self::Connection)).
///
/// An endpoint takes a list of its own parts and makes connections of the
/// list of the parts they stand for ([`ConnectionPartsOf`]). A part of a
/// connection that the endpoint configures with what it gives the
/// connection node, as it is, is one through [`PassThroughPart`]; version
/// 1, which takes the facts the endpoint knows about the connection, is
/// its own.
pub trait EndpointMarker {
    /// The part of the connection.
    type Connection;
}

/// A part of an endpoint, as it configures its part of a connection.
///
/// `T` is the connection's choices and `L` its whole list of parts. Every
/// part of a list an endpoint makes connections of implements it.
pub trait EndpointPart<T: v1::Choices, L: ProtocolList>:
    EndpointMarker<Connection: PartStart<T, L>>
where
    VersionOf<L>: VersionProtection<T::Crypto>,
{
    /// The part's configuration, one in the configuration of each role and
    /// one in each incoming or outgoing connection.
    type Config: Clone;

    /// What the part of the connection needs given when the connection
    /// node is built, from the configuration and the facts of the
    /// connection.
    fn connection_args(
        config: Self::Config,
        facts: &mut ConnectionFacts<T, VersionOf<L>>,
    ) -> PartConnectionArgsOf<Self, T, L>;
}

/// Version queries on the root part of an endpoint's part list, implemented
/// by [`sakuya_connection::v1::Part`] and
/// [`VersionNegotiationPart`](crate::version_negotiation_part::VersionNegotiationPart).
pub trait EndpointBasePart<T: v1::Choices, L: ProtocolList>: EndpointPart<T, L>
where
    VersionOf<L>: VersionProtection<T::Crypto>,
{
    /// The wire version used as the original version for a client connection
    /// configured with `config` (used for NEW_TOKEN scoping and initial version).
    fn original_version(config: &Self::Config) -> Version;

    /// The wire versions registered in `RouteMatcher::for_versions` for a
    /// connection configured with `config`.
    fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]>;

    /// Returns `(max_ack_ranges, max_held_inputs, max_held_input_bytes)` used
    /// to pre-read an incoming connection's first flight.
    fn first_flight_limits(config: &Self::Config) -> (MaxAckRanges, usize, usize);
}

/// What the part of the connection that the endpoint's part `P` stands
/// for needs given when the connection node is built.
pub type PartConnectionArgsOf<P, T, L> =
    <<P as EndpointMarker>::Connection as PartStart<T, L>>::Input;

/// The part of the endpoint for the part of a connection `P` that is
/// configured with what it is given when the connection node is built, as
/// it is: the DATAGRAM extension, the reliable stream reset extension.
pub struct PassThroughPart<P>(PhantomData<fn() -> P>);

impl<P> fmt::Debug for PassThroughPart<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassThroughPart")
    }
}

impl<P> EndpointMarker for PassThroughPart<P> {
    type Connection = P;
}

/// The part's configuration is what its part of the connection is given.
impl<T, L, P> EndpointPart<T, L> for PassThroughPart<P>
where
    T: v1::Choices,
    L: ProtocolList,
    VersionOf<L>: VersionProtection<T::Crypto>,
    P: PartStart<T, L, Input: Clone>,
{
    type Config = P::Input;

    fn connection_args(config: Self::Config, _: &mut ConnectionFacts<T, VersionOf<L>>) -> P::Input {
        config
    }
}

/// The parts of a connection that a list of parts of an endpoint stand
/// for, in the order of the list.
pub trait EndpointMarkers {
    /// The list of parts of the connection.
    type Connection;
}

/// The list of parts of the connections an endpoint with the list of parts
/// `EL` makes.
pub type ConnectionPartsOf<EL> = <EL as EndpointMarkers>::Connection;

/// The configurations of a list of parts of an endpoint, and the start
/// values of the parts of the connection made from them; `Whole` is the
/// connection's whole list of parts.
pub trait PartConfigs<T: v1::Choices, Whole: ProtocolList>
where
    VersionOf<Whole>: VersionProtection<T::Crypto>,
{
    /// One configuration for each part, in the order of the list.
    type Configs: Clone;
    /// The start values of each part of the connection, in the order of
    /// the list.
    type Args;

    /// Each part's start values.
    fn connection_args(
        configs: Self::Configs,
        facts: &mut ConnectionFacts<T, VersionOf<Whole>>,
    ) -> Self::Args;
}

/// Queries the root part's original and route versions from a list's
/// configuration tuple.
pub trait EndpointRootConfig<T: v1::Choices, Whole: ProtocolList>: PartConfigs<T, Whole>
where
    VersionOf<Whole>: VersionProtection<T::Crypto>,
{
    /// The original version of a connection configured with `configs`.
    fn original_version(configs: &Self::Configs) -> Version;

    /// The route versions of a connection configured with `configs`.
    fn route_versions(configs: &Self::Configs) -> SmallVec<[Version; 2]>;

    /// Returns `(max_ack_ranges, max_held_inputs, max_held_input_bytes)` from
    /// the root part's configuration.
    fn first_flight_limits(configs: &Self::Configs) -> (MaxAckRanges, usize, usize);
}

macro_rules! endpoint_parts {
    (empty $empty:path) => {
        impl EndpointMarkers for $empty {
            type Connection = List0;
        }

        impl<T: v1::Choices, Whole: ProtocolList> PartConfigs<T, Whole> for $empty
        where
            VersionOf<Whole>: VersionProtection<T::Crypto>,
        {
            type Configs = List0;
            type Args = List0;

            fn connection_args(
                _: List0,
                _: &mut ConnectionFacts<T, VersionOf<Whole>>,
            ) -> List0 {
                List0
            }
        }
    };
    (segment $krate:ident::list::$segment:ident; $rest:ident $tail:ident; $(($part:ident $config:ident))+) => {
        impl<$($part: EndpointMarker,)+ $rest> EndpointMarkers for $krate::list::$segment<$($part,)+ $rest>
        where
            $rest: FullList + EndpointMarkers<Connection: FullList>,
        {
            type Connection = $krate::list::$segment<$($part::Connection,)+ $rest::Connection>;
        }

        impl<T, Whole, $($part,)+ $rest> PartConfigs<T, Whole> for $krate::list::$segment<$($part,)+ $rest>
        where
            T: v1::Choices,
            Whole: ProtocolList,
            VersionOf<Whole>: VersionProtection<T::Crypto>,
            $($part: EndpointPart<T, Whole>,)+
            $rest: FullList + PartConfigs<T, Whole, Configs: FullList, Args: FullList>,
        {
            type Configs = $krate::list::$segment<$($part::Config,)+ $rest::Configs>;
            type Args = $krate::list::$segment<$(PartConnectionArgsOf<$part, T, Whole>,)+ $rest::Args>;

            fn connection_args(
                configs: Self::Configs,
                facts: &mut ConnectionFacts<T, VersionOf<Whole>>,
            ) -> Self::Args {
                let $krate::list::$segment($($config,)+ $tail) = configs;
                $krate::list::$segment(
                    $($part::connection_args($config, facts),)+
                    $rest::connection_args($tail, facts),
                )
            }
        }

        impl<T, Whole, $($part,)+ $rest> EndpointRootConfig<T, Whole> for $krate::list::$segment<$($part,)+ $rest>
        where
            T: v1::Choices,
            Whole: ProtocolList,
            VersionOf<Whole>: VersionProtection<T::Crypto>,
            $rest: FullList,
            Self: PartConfigs<T, Whole> + NonEmpty<Head: EndpointBasePart<T, Whole>>,
            <Self as PartConfigs<T, Whole>>::Configs:
                At<In<0>, Item = <<Self as NonEmpty>::Head as EndpointPart<T, Whole>>::Config>,
        {
            fn original_version(configs: &Self::Configs) -> Version {
                <<Self as NonEmpty>::Head as EndpointBasePart<T, Whole>>::original_version(
                    configs.at(),
                )
            }

            fn route_versions(configs: &Self::Configs) -> SmallVec<[Version; 2]> {
                <<Self as NonEmpty>::Head as EndpointBasePart<T, Whole>>::route_versions(
                    configs.at(),
                )
            }

            fn first_flight_limits(configs: &Self::Configs) -> (MaxAckRanges, usize, usize) {
                <<Self as NonEmpty>::Head as EndpointBasePart<T, Whole>>::first_flight_limits(
                    configs.at(),
                )
            }
        }
    };
}

for_list_shapes!(endpoint_parts);

/// What the endpoint knows about a connection it makes, for the parts to
/// make their start values from. Incoming version information remains
/// available to every part after the root has taken its one-time inputs.
pub struct ConnectionFacts<T: v1::Choices, V: VersionProtection<T::Crypto> = V1> {
    pub(crate) core: Option<CoreFacts<T, V>>,
    incoming: Option<IncomingVersions>,
}

struct IncomingVersions {
    original: Version,
    fully_deployed: Vec<Version>,
}

/// The facts of a connection that the root part takes.
pub(crate) struct CoreFacts<T: v1::Choices, V: VersionProtection<T::Crypto> = V1> {
    pub(crate) crypto: T::Crypto,
    pub(crate) handshake: HandshakeStart<<T::Side as Side>::Tls>,
    pub(crate) side: <T::Side as Side>::Start,
    pub(crate) client_dcid: ConnectionId,
    pub(crate) original_destination_connection_id: Option<ConnectionId>,
    pub(crate) first_link: LinkFacts,
    pub(crate) crypto_receive: CryptoReceiveCapacities,
    pub(crate) loss_thresholds: LossThresholds,
    pub(crate) first_flight: FirstFlight<T, V>,
    pub(crate) initial_receiver: InitialPathReceiver<T::Receiver>,
    pub(crate) reset_token_registry: T::ResetTokenRegistry,
    pub(crate) first_local_connection_id: FirstLocalConnectionId,
    pub(crate) local_connection_id_issuer: LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
}

impl<T: v1::Choices, V: VersionProtection<T::Crypto>> ConnectionFacts<T, V> {
    pub(crate) fn incoming(
        core: CoreFacts<T, V>,
        original: Version,
        fully_deployed: Vec<Version>,
    ) -> Self {
        Self {
            core: Some(core),
            incoming: Some(IncomingVersions {
                original,
                fully_deployed,
            }),
        }
    }

    pub(crate) fn outgoing(core: CoreFacts<T, V>) -> Self {
        Self {
            core: Some(core),
            incoming: None,
        }
    }

    /// The wire version of the client's first Initial packet, for an incoming
    /// server connection.
    pub fn original_version(&self) -> Option<Version> {
        self.incoming.as_ref().map(|versions| versions.original)
    }

    /// The effective `fully_deployed_versions` of the binding on which an
    /// incoming server connection arrived.
    pub fn fully_deployed_versions(&self) -> Option<&[Version]> {
        self.incoming
            .as_ref()
            .map(|versions| versions.fully_deployed.as_slice())
    }
}

impl<T: v1::Choices, V: VersionProtection<T::Crypto>> fmt::Debug for ConnectionFacts<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionFacts")
            .field("taken", &self.core.is_none())
            .finish_non_exhaustive()
    }
}
