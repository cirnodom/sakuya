use core::num::NonZeroUsize;

use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig,
    v1::{
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake::version::{VersionExchange, VersionExchangeError},
        input::InitialPathReceiver,
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_datagram_routing_v1::{
    claim::queue::{DatagramDeliveryPoster, DatagramDeliveryQueue},
    route::reset::StatelessResetTokens,
};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_test_support::common::{self, Mine, PendingServerEngine, TestReceiver};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{V1, VERSION},
    transport_parameters::TransportParameters,
};

use super::*;
use crate::{OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs};

#[test]
fn client_initial_versions_track_whether_the_attempt_reacted_to_vn() {
    for reacted_to_vn in [false, true] {
        let args = VnNegotiationArgs::<OnlyV1>::Client(if reacted_to_vn {
            OnlyV1ClientArgs::reacting_to_version_negotiation(vec![VERSION]).unwrap()
        } else {
            OnlyV1ClientArgs::new()
        });
        let InitialVersions::Client {
            original,
            targets,
            reacted,
        } = args.initial_versions()
        else {
            panic!("expected the client's Initial versions");
        };
        assert_eq!(original, V1);
        assert_eq!(targets.as_slice(), &[V1]);
        assert_eq!(reacted, reacted_to_vn);
    }
}

#[test]
fn server_splits_initial_versions_from_handshake_and_path_receiver() {
    type Parts = List![Part<OnlyV1>];
    let receiver = TestReceiver::new(64 * 1024).unwrap();
    let poster = receiver.poster();
    let first_local_connection_id = FirstLocalConnectionId::ZeroLength;
    let base = ConnectionArgs::<Mine, Parts> {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: ConnectionId::new(&[1; 8]).unwrap(),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).unwrap(),
            transport_parameters: TransportParameters::<Vec<u8>>::new().known,
            first_link: LinkFacts {
                validation: AddressValidation::NotValidated,
            },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(common::ms(1)).unwrap(),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive: CryptoReceiveCapacities::server(
                MessageLimits::default(),
                false,
                16 * 1024 + 4,
                4096,
            )
            .unwrap(),
            connection_id_factory: SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: common::TestResetTokenRegistry::new(),
            local_connection_id_issuer: common::local_connection_id_issuer(
                &first_local_connection_id,
            ),
            first_local_connection_id,
        },
        handshake: HandshakeStart::new(PendingServerEngine, MessageLimits::default()),
        side: ServerOnlyStart::new(common::TestNewTokenIssuer),
        first_flight: FirstFlight::Datagrams(Vec::new()),
        initial_receiver: InitialPathReceiver::new(receiver),
        initial_destination_registration: None,
        max_datagrams_per_poll: NonZeroUsize::MIN,
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: NonZeroUsize::MIN,
        immediate_close_policy: common::TestImmediateClosePolicy,
    };
    let args = VnConnectionArgs::<Mine, Parts, OnlyV1>::server(base, V1, OnlyV1ServerArgs);
    let (starts, _) = <Parts as PartStarts<Mine, Parts>>::split_inputs(list![args]);
    let nodes = <Parts as PartStarts<Mine, Parts>>::split_starts(starts);
    let list_pat![root] = nodes.root;
    let list_pat![mut open] = nodes.open;

    assert!(matches!(
        root.initial,
        InitialVersions::Server { original: V1 }
    ));
    assert!(root.base.initial_keys.is_none());
    assert!(!poster.is_closed());
    drop(nodes.initial_path);
    assert!(poster.is_closed());

    let settings = <Part<OnlyV1> as HasBaseStart<Mine, Parts>>::handshake_parameters(&mut open);
    assert!(Arc::ptr_eq(&settings.0, &open.negotiation.0));
    assert!(matches!(
        settings.0.as_ref(),
        VnNegotiationArgs::Server {
            original: V1,
            args: OnlyV1ServerArgs,
        }
    ));
    assert!(open.base.handshake.take().is_some());
    drop(open);
    let mut parameters = TransportParameters::<Vec<u8>, Parts>::new();
    assert!(matches!(
        <Negotiation<OnlyV1> as VersionExchange<Mine, Parts>>::client_local(
            &settings,
            &mut parameters.known,
        ),
        Err(VersionExchangeError::WrongRole)
    ));
    let reply = OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, None)
        .unwrap()
        .local_info;
    <Negotiation<OnlyV1> as VersionExchange<Mine, Parts>>::server_local(
        reply.clone(),
        &mut parameters.known,
    );
    assert_eq!(parameters.get::<VersionInformation, _>(), reply.as_ref());
    <Negotiation<OnlyV1> as VersionExchange<Mine, Parts>>::server_local(
        None,
        &mut parameters.known,
    );
    assert!(parameters.get::<VersionInformation, _>().is_none());
}
