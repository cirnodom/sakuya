//! The configuration and one-time values that version 1 gives the driver.

use core::num::NonZeroUsize;

use kasen_handshake::server::engine::FirstClientHello;
use nitori_driver::{call::Composition, driver::Driver};
use nitori_hetero::list::{At, FullList, NonEmpty};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::for_list_shapes;
use sakuya_wire_v1::header::V1;

use crate::{
    connection_driver::{PartKeeps, RetainPart},
    protocol::{InitialKeysOf, Protocol, ProtocolList, ProtocolOf, VersionOf},
    share::LogicalPathKeys,
    start::{IntoDriverInputs, PartStart, PartStarts},
};

use super::{
    Choices, ConnectionArgs, ImmediateClosePolicyOf, Part, Side,
    advancing::{HandshakeStart, cancel_driver::HandshakeCancellationStart},
    common_args::CommonConnectionArgs,
    first_flight::FirstFlightStart,
    input::InitialPathReceiver,
    state_args::{StateConnectionArgs, StateConnectionConfig, StateConnectionStart},
};

/// Version 1's portion of the driver's connection start.
pub struct ConnectionStart<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    /// What the state components take.
    pub state: StateConnectionStart<T, V>,
    /// What the advancing call starts its handshake with.
    pub handshake: HandshakeStart<<T::Side as Side>::Tls>,
    pub(super) handshake_cancellation: HandshakeCancellationStart,
    /// What the components specific to this side start with.
    pub side: <T::Side as Side>::Start,
    /// The first ClientHello if it was read before the connection was made.
    pub first_client_hello: Option<FirstClientHello>,
    pub(super) first_flight: Option<FirstFlightStart<T, V>>,
    pub(super) initial_receiver: InitialPathReceiver<T::Receiver>,
}

impl<T: Choices, P: LogicalPathKeys> PartStart<T, P> for Part {
    type Input = ConnectionArgs<T, P>;
    type Start = ConnectionStart<T>;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

/// Version 1 keeps nothing outside the tree of its own: the connection's
/// driver holds the connection handle's records itself.
impl<T, P> PartKeeps<T, P> for Part {
    type Kept = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) {}
}

/// The version 1 construction arguments that the driver keeps.
pub struct DriverConnectionArgs<T: Choices, P: LogicalPathKeys> {
    /// Configuration shared by version 1's components.
    pub common: CommonConnectionArgs<T, P>,
    /// Configuration of the connection's state and recovery.
    pub state: StateConnectionConfig<T, P>,
    /// The maximum number of inputs handled in one receiving poll.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// The maximum number of inputs held until their keys arrive.
    pub max_held_inputs: usize,
    /// The maximum number of bytes of inputs held until their keys arrive.
    pub max_held_input_bytes: usize,
    /// The maximum number of datagrams in one send to a link.
    pub max_datagrams_per_send: NonZeroUsize,
    /// What adjusts the close the connection sends at each encryption level.
    pub immediate_close_policy: ImmediateClosePolicyOf<T>,
}

impl<T: Choices, P: LogicalPathKeys, V: VersionProtection<T::Crypto>> ConnectionArgs<T, P, V> {
    /// Divide the connection inputs between the root's start and the
    /// arguments kept by the driver.
    pub fn into_driver_inputs(self) -> (ConnectionStart<T, V>, DriverConnectionArgs<T, P>) {
        let Self {
            common,
            state,
            handshake,
            side,
            mut first_flight,
            initial_receiver,
            max_datagrams_per_poll,
            max_held_inputs,
            max_held_input_bytes,
            max_datagrams_per_send,
            immediate_close_policy,
        } = self;
        let StateConnectionArgs {
            crypto,
            recovery,
            loss_thresholds,
            max_ack_ranges,
            key_update,
            crypto_receive,
            destination_connection_ids,
            reset_token_registry,
            first_local_connection_id,
            local_connection_id_issuer,
        } = state;
        let dcid_len = common.client_dcid.length();
        let start = ConnectionStart {
            state: StateConnectionStart {
                initial_keys: first_flight.take_initial_keys(),
                crypto_receiver: first_flight.take_crypto_receiver(),
                local_connection_id_issuer,
            },
            handshake,
            handshake_cancellation: HandshakeCancellationStart::new(),
            side,
            first_client_hello: first_flight.take_first_client_hello(),
            first_flight: Some(first_flight.take_start(dcid_len)),
            initial_receiver,
        };
        let args = DriverConnectionArgs {
            common,
            state: StateConnectionConfig {
                crypto,
                recovery,
                loss_thresholds,
                max_ack_ranges,
                key_update,
                crypto_receive,
                destination_connection_ids,
                reset_token_registry,
                first_local_connection_id,
            },
            max_datagrams_per_poll,
            max_held_inputs,
            max_held_input_bytes,
            max_datagrams_per_send,
            immediate_close_policy,
        };
        (start, args)
    }
}

impl<T: Choices, P: LogicalPathKeys, V: VersionProtection<T::Crypto>>
    IntoDriverInputs<ConnectionStart<T, V>, DriverConnectionArgs<T, P>>
    for ConnectionArgs<T, P, V>
{
    fn into_driver_inputs(self) -> (ConnectionStart<T, V>, DriverConnectionArgs<T, P>) {
        Self::into_driver_inputs(self)
    }
}

/// A base protocol part whose [`PartStart::Start`] embeds [`ConnectionStart<T, VersionOf<P>>`]
/// and constructs [`InitialKeysOf<T::Crypto, P>`].
pub trait HasBaseStart<T: Choices, P: ProtocolList>: PartStart<T, P>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    /// Borrow the embedded [`ConnectionStart<T, VersionOf<P>>`] from this base part's start.
    fn base_start_mut(start: &mut Self::Start) -> &mut ConnectionStart<T, VersionOf<P>>;

    /// Construct the connection's Initial key store from `start` and `own`.
    fn build_initial_keys(
        start: &mut Self::Start,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P>;
}

/// A protocol list whose first part implements [`HasBaseStart<T, P>`],
/// lending [`ConnectionStart<T, VersionOf<P>>`] and constructing [`InitialKeysOf<T::Crypto, P>`].
pub trait BaseConnectionStart<T: Choices, P: ProtocolList>: PartStarts<T, P>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    /// Borrow the base [`ConnectionStart<T, VersionOf<P>>`] from `start`.
    fn base_start_mut(start: &mut Self::Starts) -> &mut ConnectionStart<T, VersionOf<P>>;

    /// Construct the connection's Initial key store from `start` and `own`.
    fn build_initial_keys(
        start: &mut Self::Starts,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P>;
}

impl<T, P> HasBaseStart<T, P> for Part
where
    T: Choices,
    P: ProtocolList,
    ProtocolOf<P>: Protocol<Version = super::V1VersionSpec>,
{
    fn base_start_mut(start: &mut ConnectionStart<T>) -> &mut ConnectionStart<T> {
        start
    }

    fn build_initial_keys(
        start: &mut ConnectionStart<T>,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P> {
        start.state.initial_keys.take().unwrap_or_else(|| {
            super::keys::initial_keys::<T>(&own.state.crypto, &own.common.client_dcid)
        })
    }
}

macro_rules! base_connection_start {
    (empty $empty:path) => {};
    (segment $klist:ident::list::$list:ident; $r:ident $tail:ident; $(($ty:ident $slot:ident))+) => {
        impl<T, P, $($ty,)+ $r: FullList> BaseConnectionStart<T, P>
            for $klist::list::$list<$($ty,)+ $r>
        where
            T: Choices,
            P: ProtocolList,
            VersionOf<P>: VersionProtection<T::Crypto>,
            Self: PartStarts<T, P> + NonEmpty<Head: HasBaseStart<T, P>>,
            Self::Starts: At<
                    nitori_hetero::position::In<0>,
                    Item = <<Self as NonEmpty>::Head as PartStart<T, P>>::Start,
                >,
        {
            fn base_start_mut(start: &mut Self::Starts) -> &mut ConnectionStart<T, VersionOf<P>> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::base_start_mut(start.at_mut())
            }

            fn build_initial_keys(
                start: &mut Self::Starts,
                own: &DriverConnectionArgs<T, P>,
            ) -> InitialKeysOf<T::Crypto, P> {
                <<Self as NonEmpty>::Head as HasBaseStart<T, P>>::build_initial_keys(
                    start.at_mut(),
                    own,
                )
            }
        }
    };
}

for_list_shapes!(base_connection_start);
