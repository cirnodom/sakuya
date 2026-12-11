//! Compile-time and construction smoke tests for `sakuya_connection::composition!`
//! using [`Part<OnlyV1>`].

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

use core::{num::NonZeroUsize, time::Duration};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::{Bytes, BytesMut};
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::NativeComposition,
    connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig,
    send_strategy::{SendStrategyTypes, ranked::RankedSendStrategy},
    share::{LogicalPathKeys, SoleLogicalPath},
    v1::{
        self, Choices,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close_request::CloseRequestCell,
        common_choices::{CommonHostChoices, V1Choices},
        connection_ids::FirstLocalConnectionId,
        crypto::{CryptoReceiveCapacities, send::OffsetMapCryptoSendBuffer},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::{InitialPathReceiver, LogicalPathDatagramReceiver},
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
        streams::owned::OwnedStreamSetFamily,
    },
};
use sakuya_connection_version_negotiation::{
    self as vn, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs, VnConnectionArgs,
};
use sakuya_datagram_routing_v1::{
    claim::{finish::ReleaseUnclaimed, queue::DatagramDeliveryQueueState},
    route::reset::{PeerStatelessResetTokens, StatelessResetTokens},
};
use sakuya_link::{BindingId, LinkId, ReceivedDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::common::{
    self, PendingClientEngine, PendingServerEngine, TestClock, TestLink,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    header::V1,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

pub struct SendReceiver(
    Mutex<
        DatagramDeliveryQueueState<
            ReceivedDatagram<BytesMut, TestLink>,
            TestLink,
            ReleaseUnclaimed,
        >,
    >,
);

impl SendReceiver {
    fn new() -> Self {
        Self(Mutex::new(
            DatagramDeliveryQueueState::new(64 * 1024).expect("valid queue capacity"),
        ))
    }
}

impl LogicalPathDatagramReceiver<TestLink> for SendReceiver {
    type Handoff = ReleaseUnclaimed;
    type Locked<'a>
        = MutexGuard<
        'a,
        DatagramDeliveryQueueState<
            ReceivedDatagram<BytesMut, TestLink>,
            TestLink,
            ReleaseUnclaimed,
        >,
    >
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Clone, Debug)]
pub struct SendResetTokenRegistry;

impl<Peer, Target> StatelessResetTokens<Peer, Target> for SendResetTokenRegistry {
    type Registration = ();

    fn new() -> Self {
        Self
    }

    fn read<R>(
        &self,
        _peer: &Peer,
        _read: impl FnOnce(&PeerStatelessResetTokens<Target>) -> R,
    ) -> Option<R> {
        None
    }

    fn update<R>(
        &self,
        _peer: &Peer,
        update: impl FnOnce(&mut PeerStatelessResetTokens<Target>) -> R,
    ) -> R {
        let mut group = PeerStatelessResetTokens::new();
        update(&mut group)
    }

    fn hold(&self, _peer: Peer, _target: Arc<Target>) -> Self::Registration {}
}

macro_rules! send_choices {
    ($name:ident, $side:ty) => {
        pub struct $name;

        impl ConnectionChoices for $name {
            type Clock = TestClock;
            type Link = TestLink;
        }

        impl V1Choices for $name {
            type Side = $side;
            type Host = Self;
        }

        impl StateMakerChoices for $name {
            type Crypto = AwsLcBackend;
            type ResetTokenRegistry = SendResetTokenRegistry;
            type ConnectionIdIssuer = common::TestConnectionIdIssuer;
        }

        impl v1::MakerChoices for $name {
            type Receiver = SendReceiver;
        }

        impl CommonHostChoices<$name> for $name {
            type ApplicationError = common::AppClose;
            type SendStrategy<I: SendStrategyTypes> = RankedSendStrategy<I>;
            type ImmediateClosePolicy = common::TestImmediateClosePolicy;
            type Events<L> = common::events::RecordingEvents;
            type Streams = OwnedStreamSetFamily;
        }

        impl StateHostChoices<$name> for $name {
            type CryptoSendBuffer = OffsetMapCryptoSendBuffer;
            type DestinationConnectionIds =
                sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategy<
                    sakuya_connection::clock::LinkIdOf<Self>,
                    sakuya_connection::v1::connection_ids::ResetTokenRegistrarOf<Self>,
                >;
            type LocalConnectionIds = common::TestLocalConnectionIds;
            type MigrationPolicy = common::TestMigrationPolicy;
        }
    };
}

send_choices!(
    SendClientChoices,
    v1::Client<PendingClientEngine, common::TestTokenSink, ContinueOnRetry, ()>
);
send_choices!(
    SendServerChoices,
    v1::Server<PendingServerEngine, common::TestNewTokenIssuer>
);

fn cid(bytes: &[u8; 8]) -> ConnectionId {
    ConnectionId::new(bytes).expect("eight bytes")
}

fn first_local(bytes: &[u8; 8], token: u8) -> FirstLocalConnectionId {
    FirstLocalConnectionId::Issued {
        id: NonEmptyCid::new(cid(bytes)).expect("not empty"),
        reset_token: StatelessResetToken::from([token; 16]),
    }
}

fn base_args<T, P, V>(
    handshake: HandshakeStart<<T::Side as v1::Side>::Tls>,
    side: <T::Side as v1::Side>::Start,
    crypto_receive: CryptoReceiveCapacities,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P, V>
where
    T: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = SendReceiver,
            ResetTokenRegistry = SendResetTokenRegistry,
            ConnectionIdIssuer = common::TestConnectionIdIssuer,
            Host: v1::HostChoices<
                T,
                DestinationConnectionIds = sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategy<
                    sakuya_connection::clock::LinkIdOf<T>,
                    sakuya_connection::v1::connection_ids::ResetTokenRegistrarOf<T>,
                >,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
    P: LogicalPathKeys,
    V: VersionProtection<AwsLcBackend>,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("a stream count"),
    ));
    parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"));

    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts {
                validation: AddressValidation::NotValidated,
            },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            close_request: CloseRequestCell::new(),
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(Duration::from_millis(1)).unwrap(),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            destination_connection_ids: SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: SendResetTokenRegistry,
            local_connection_id_issuer: common::local_connection_id_issuer(
                &first_local_connection_id,
            ),
            first_local_connection_id,
        },
        handshake,
        side,
        first_flight: FirstFlight::Datagrams(Vec::new()),
        initial_receiver: InitialPathReceiver::new(SendReceiver::new()),
        max_datagrams_per_poll: NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

pub struct OnlyV1Host;

sakuya_connection::composition!(impl Send for OnlyV1Host: server SendServerChoices, [vn::Part<OnlyV1>]);
sakuya_connection::composition!(impl Send for OnlyV1Host: client SendClientChoices, [vn::Part<OnlyV1>]);

#[test]
fn part_only_v1_composition_compiles_and_constructs() {
    type Parts = List![vn::Part<OnlyV1>];

    let link_id = LinkId::new::<()>((), (), &BindingId::new());
    let server_base = base_args::<SendServerChoices, Parts, V1>(
        HandshakeStart::new(PendingServerEngine, MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
            .unwrap(),
        first_local(&[0x5e, 0x5e, 0x5e, 0x5e, 0x01, 0x02, 0x03, 0x04], 0x5e),
    );
    let _server = <OnlyV1Host as NativeComposition<SendServerChoices, Parts>>::connection(
        TestClock,
        nitori_hetero::list![VnConnectionArgs::server(server_base, V1, OnlyV1ServerArgs)],
        SoleLogicalPath,
        TestLink(link_id.clone()),
    );

    let client_base = base_args::<SendClientChoices, Parts, V1>(
        HandshakeStart::new(PendingClientEngine, MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        CryptoReceiveCapacities::client(
            MessageLimits::default(),
            16 * 1024 + 4,
            64 * 1024 + 4,
            16 * 1024 + 4,
        )
        .unwrap(),
        first_local(&[0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04], 0xc1),
    );
    let _client = <OnlyV1Host as NativeComposition<SendClientChoices, Parts>>::connection(
        TestClock,
        nitori_hetero::list![VnConnectionArgs::client(
            client_base,
            OnlyV1ClientArgs::default()
        )],
        SoleLogicalPath,
        TestLink(link_id),
    );
}
