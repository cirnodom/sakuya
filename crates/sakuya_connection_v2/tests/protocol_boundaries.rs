#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "in-memory routing domains run on the test thread"
)]

mod common;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    connection_driver::NativeComposition,
    share::{LogicalPathKeys, SoleLogicalPath},
    v1,
};
use sakuya_connection_v2::{
    CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs, OnlyV2,
    OnlyV2ClientArgs, OnlyV2Part, OnlyV2ServerArgs,
};
use sakuya_connection_version_negotiation::{
    self as vn, ServerNegotiation, VersionNegotiationError, VersionSuite, VnConnectionArgs,
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer, V2};
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, header::VERSION as V1_VERSION,
    parameters::ParameterSpace as _, role::Role, transport_parameters::TransportParameterSpace,
};
use sakuya_wire_v2::VERSION as V2_VERSION;
use sakuya_wire_version_negotiation::{VERSION_NEGOTIATION_ERROR, VersionInformation};
use smallvec::{SmallVec, smallvec};

use common::{
    CLIENT_CID, CLIENT_DCID, ClientChoices, DEADLINE_MILLIS, Endpoint, RETRY_SCID, Routing,
    SERVER_CID, ServerChoices, WirePacketKind, assert_transport_close,
    build_dummy_handshake_packet, build_retry_packet, build_sealed_initial_packet,
    build_version_negotiation, cid, client_base_args, client_engine, inspect_datagram, link,
    reset_test_env, server_base_args, server_engine, step_pair, test_common, tls_clock,
};

struct V1Host;
struct OnlyV2Host;
struct CompatibleHost;

sakuya_connection::composition!(impl for V1Host: server ServerChoices, [v1::Part]);
sakuya_connection::composition!(impl for OnlyV2Host: client ClientChoices, [OnlyV2Part]);
sakuya_connection::composition!(impl for OnlyV2Host: server ServerChoices, [OnlyV2Part]);
sakuya_connection::composition!(impl for CompatibleHost: client ClientChoices, [CompatibleV1V2Part]);
sakuya_connection::composition!(impl for CompatibleHost: server ServerChoices, [CompatibleV1V2Part]);

// Custom VersionSuites to test malformed or mismatched peer `version_information` on real wire handshakes.
struct NoViV2Server;
struct WrongChosenV2Server;
struct BadClientViV2;

impl VersionSuite for NoViV2Server {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = ();
    type ClientArgs = ();
    type Error = VersionNegotiationError;

    fn original_version(_: &()) -> V2 {
        V2
    }
    fn compatible_targets(original: V2, _: &()) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }
    fn reacted_to_vn(_: &()) -> bool {
        false
    }
    fn local_client(_: &()) -> Option<VersionInformation> {
        None
    }
    fn negotiate_server(
        _: &(),
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        Ok(ServerNegotiation {
            negotiated: V2,
            local_info: None,
        })
    }
    fn validate_client(
        _: &(),
        _: V2,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

impl VersionSuite for WrongChosenV2Server {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = ();
    type ClientArgs = ();
    type Error = VersionNegotiationError;

    fn original_version(_: &()) -> V2 {
        V2
    }
    fn compatible_targets(original: V2, _: &()) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }
    fn reacted_to_vn(_: &()) -> bool {
        false
    }
    fn local_client(_: &()) -> Option<VersionInformation> {
        None
    }
    fn negotiate_server(
        _: &(),
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        Ok(ServerNegotiation {
            negotiated: V2,
            local_info: Some(VersionInformation::new(V1_VERSION, vec![V2_VERSION]).unwrap()),
        })
    }
    fn validate_client(
        _: &(),
        _: V2,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

impl VersionSuite for BadClientViV2 {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = ();
    type ClientArgs = ();
    type Error = VersionNegotiationError;

    fn original_version(_: &()) -> V2 {
        V2
    }
    fn compatible_targets(original: V2, _: &()) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }
    fn reacted_to_vn(_: &()) -> bool {
        false
    }
    fn local_client(_: &()) -> Option<VersionInformation> {
        // RFC 9368 §4 violation: client omits chosen_version (V2) from available_versions.
        Some(VersionInformation::new(V2_VERSION, vec![V1_VERSION]).unwrap())
    }
    fn negotiate_server(
        _: &(),
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        unreachable!()
    }
    fn validate_client(
        _: &(),
        _: V2,
        _: V2,
        _: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        Ok(())
    }
}

struct BadPeerHost;
sakuya_connection::composition!(impl for BadPeerHost: server ServerChoices, [vn::Part<NoViV2Server>]);
struct WrongChosenHost;
sakuya_connection::composition!(impl for WrongChosenHost: server ServerChoices, [vn::Part<WrongChosenV2Server>]);
struct BadClientHost;
sakuya_connection::composition!(impl for BadClientHost: client ClientChoices, [vn::Part<BadClientViV2>]);

type V1Protocol = List![v1::Part];
type OnlyV2Protocol = List![OnlyV2Part];
type CompatibleProtocol = List![CompatibleV1V2Part];

type VnClientEndpoint<CH, VS> =
    Endpoint<<CH as NativeComposition<ClientChoices, List![vn::Part<VS>]>>::Composition>;
type VnServerEndpoint<SH, VS> =
    Endpoint<<SH as NativeComposition<ServerChoices, List![vn::Part<VS>]>>::Composition>;
type VnPair<CH, SH, VS> = (
    VnClientEndpoint<CH, VS>,
    VnServerEndpoint<SH, VS>,
    Vec<Bytes>,
);

fn spawn_vn_pair<CH, SH, VS>(
    client_args: VS::ClientArgs,
    original_server: VS::Version,
    server_args: VS::ServerArgs,
) -> VnPair<CH, SH, VS>
where
    VS: VersionSuite,
    VS::Version: sakuya_packet_protection_v1::version::VersionProtection<AwsLcBackend>,
    List![vn::Part<VS>]: LogicalPathKeys<Key = SoleLogicalPath>,
    CH: NativeComposition<ClientChoices, List![vn::Part<VS>]>,
    SH: NativeComposition<ServerChoices, List![vn::Part<VS>]>,
    v1::recovery::RecoveryConfigOf<ClientChoices, List![vn::Part<VS>]>: Default,
    v1::recovery::RecoveryConfigOf<ServerChoices, List![vn::Part<VS>]>: Default,
{
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, List![vn::Part<VS>], VS::Version>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_driver = CH::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, client_args)],
        SoleLogicalPath,
        test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());

    let s_base = server_base_args::<ServerChoices, List![vn::Part<VS>], VS::Version>(
        server_engine(&clock),
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_driver = SH::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            original_server,
            server_args,
        )],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    let server = Endpoint::new(server_driver, server_routing, server_link);
    (client, server, first_flight)
}

#[test]
fn server_retains_dual_initial_keys_until_v2_handshake_then_discards_both() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let (mut client, mut server, first_flight) = spawn_vn_pair::<
        CompatibleHost,
        CompatibleHost,
        CompatibleV1V2,
    >(client_args, V1OrV2::V1, server_args);

    // Hold the server's V2 reply while triggering two client V1 Initial PTO retransmissions.
    let held_server_reply = server.poll_outbound();
    assert!(!held_server_reply.is_empty());

    let mut v1_retransmits = Vec::new();
    for _ in 0..300 {
        test_common::advance_to(test_common::now() + test_common::ms(25));
        for d in client.poll_outbound() {
            let headers = inspect_datagram(&d, V1OrV2Recognizer);
            assert!(
                headers
                    .iter()
                    .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
            );
            v1_retransmits.push(d);
        }
        if v1_retransmits.len() >= 2 {
            break;
        }
    }
    assert!(
        v1_retransmits.len() >= 2,
        "expected at least 2 V1 Initial PTO retransmissions"
    );

    // Before server receives any V2 Handshake packet, V1 Initial PN=1 must still open and process.
    server.deliver(v1_retransmits[0].clone());
    let _ = server.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Server)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Received {
                    level: EncryptionLevel::Initial,
                    number: 1,
                    ..
                }
            )),
        "server did not open V1 Initial retransmission while in NegotiatedDual: {:?}",
        test_common::events::recorded(Role::Server)
    );

    // Now deliver the server's V2 reply and let the handshake complete (server receives V2 Handshake).
    let mut c2s = first_flight;
    let mut s2c = held_server_reply.clone();
    for d in held_server_reply {
        client.deliver(d);
    }
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );

    let drops_before = test_common::events::recorded(Role::Server)
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Initial),
                    reason,
                } if reason == "NoReceiveKeys"
            )
        })
        .count();

    // After receiving V2 Handshake, both V1 Initial and V2 Initial must be dropped with NoReceiveKeys.
    server.deliver(v1_retransmits[1].clone());
    let v2_initial_pn3 = build_sealed_initial_packet(
        V1OrV2::V2,
        cid(&CLIENT_DCID),
        cid(&CLIENT_CID),
        3,
        Role::Client,
    );
    server.deliver(v2_initial_pn3);
    let _ = server.poll_outbound();

    let drops_after = test_common::events::recorded(Role::Server)
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Initial),
                    reason,
                } if reason == "NoReceiveKeys"
            )
        })
        .count();
    assert_eq!(
        drops_after - drops_before,
        2,
        "expected both V1 and V2 Initial packets to be dropped after V2 Handshake: {:?}",
        test_common::events::recorded(Role::Server)
    );
}

#[test]
fn retry_uses_original_version_keys_and_drops_wrong_version_tag() {
    // 1) Pure V2 Retry: wrong-version tag (V1) dropped; valid V2 Retry accepted and completes handshake.
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&RETRY_SCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, OnlyV2Protocol, V2>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_driver =
        <OnlyV2Host as NativeComposition<ClientChoices, OnlyV2Protocol>>::connection(
            test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::client(c_base, OnlyV2ClientArgs::new())],
            SoleLogicalPath,
            test_common::TestLink(client_link.clone()),
        );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first = client.poll_outbound();
    assert_eq!(first.len(), 1);

    let bad_v2_retry = build_retry_packet(
        V2,
        sakuya_wire_v1::header::V1,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"bad-tag",
    );
    client.deliver(bad_v2_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    assert!(
        client.poll_outbound().is_empty(),
        "invalid Retry must not trigger retransmission"
    );
    assert!(close_reason_of!(client, ClientChoices, OnlyV2Protocol).is_none());

    let valid_v2_retry = build_retry_packet(
        V2,
        V2,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"v2-retry-tok",
    );
    client.deliver(valid_v2_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let retried_flight = client.poll_outbound();
    assert!(
        !retried_flight.is_empty(),
        "valid Retry triggers new V2 Initial"
    );
    assert!(
        inspect_datagram(&retried_flight[0], V2)
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );

    let s_base = server_base_args::<ServerChoices, OnlyV2Protocol, V2>(
        server_engine(&clock),
        retried_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&RETRY_SCID),
        Some(cid(&CLIENT_DCID)),
    );
    let server_driver =
        <OnlyV2Host as NativeComposition<ServerChoices, OnlyV2Protocol>>::connection(
            test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::server(s_base, V2, OnlyV2ServerArgs)],
            SoleLogicalPath,
            test_common::TestLink(server_link.clone()),
        );
    let mut server = Endpoint::new(server_driver, server_routing, server_link);
    let mut c2s = retried_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        OnlyV2Protocol,
        OnlyV2Protocol
    );

    // 2) Compatible V1 -> V2 Retry: original=V1 Retry accepted while V2-tagged V1 Retry is dropped.
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&RETRY_SCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let client_driver =
        <CompatibleHost as NativeComposition<ClientChoices, CompatibleProtocol>>::connection(
            test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
            SoleLogicalPath,
            test_common::TestLink(client_link.clone()),
        );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let _ = client.poll_outbound();

    let wrong_tag_retry = build_retry_packet(
        V1OrV2::V1,
        V2,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"wrong-ver-tag",
    );
    client.deliver(wrong_tag_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    assert!(client.poll_outbound().is_empty());

    let valid_v1_retry = build_retry_packet(
        V1OrV2::V1,
        V1OrV2::V1,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"v1-retry-tok",
    );
    client.deliver(valid_v1_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let retried_flight = client.poll_outbound();
    assert!(!retried_flight.is_empty());

    let s_base = server_base_args::<ServerChoices, CompatibleProtocol, V1OrV2>(
        server_engine(&clock),
        retried_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&RETRY_SCID),
        Some(cid(&CLIENT_DCID)),
    );
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_driver =
        <CompatibleHost as NativeComposition<ServerChoices, CompatibleProtocol>>::connection(
            test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::server(s_base, V1OrV2::V1, s_args)],
            SoleLogicalPath,
            test_common::TestLink(server_link.clone()),
        );
    let mut server = Endpoint::new(server_driver, server_routing, server_link);
    let mut c2s = retried_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn wrong_version_handshake_packet_is_dropped_before_aead_and_handshake_finishes() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let (mut client, mut server, mut c2s) = spawn_vn_pair::<
        CompatibleHost,
        CompatibleHost,
        CompatibleV1V2,
    >(client_args, V1OrV2::V1, server_args);

    // Server already installed V2 Handshake receive keys; inject a V1 Handshake packet to server.
    let v1_hs_to_server =
        build_dummy_handshake_packet(V1OrV2::V1, cid(&SERVER_CID), cid(&CLIENT_CID));
    server.deliver(v1_hs_to_server);
    let mut s2c = server.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Server)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Handshake),
                    reason,
                } if reason == "NoReceiveKeys"
            )),
        "expected server to drop V1 Handshake with NoReceiveKeys: {:?}",
        test_common::events::recorded(Role::Server)
    );

    // Deliver server's V2 Initial + Handshake to client so client installs V2 Handshake keys.
    for d in s2c.clone() {
        client.deliver(d);
    }
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let c_reply = client.poll_outbound();

    // Before delivering client's Finished to server (so client still holds Handshake keys),
    // inject a V1 Handshake packet to client.
    let v1_hs_to_client =
        build_dummy_handshake_packet(V1OrV2::V1, cid(&CLIENT_CID), cid(&SERVER_CID));
    client.deliver(v1_hs_to_client);
    let _ = client.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Handshake),
                    reason,
                } if reason == "NoReceiveKeys"
            )),
        "expected client to drop V1 Handshake with NoReceiveKeys: {:?}",
        test_common::events::recorded(Role::Client)
    );

    // Deliver client reply and complete handshake normally.
    for d in c_reply {
        c2s.push(d.clone());
        server.deliver(d);
    }
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn rfc9368_downgrade_check_pure_v1_exemption_and_second_vn_drop() {
    // 1) reacted_to_vn=true, original=V1, acceptable=[V2, V1] vs downgrade server (chosen=V1, available=[V2, V1])
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
        .unwrap()
        .with_reacted_to_vn(true);
    let s_args = CompatibleV1V2ServerArgs::with_fully_deployed(
        vec![V1OrV2::V1],
        vec![V2_VERSION, V1_VERSION],
    )
    .unwrap();
    let (mut client, mut server, mut c2s) =
        spawn_vn_pair::<CompatibleHost, CompatibleHost, CompatibleV1V2>(c_args, V1OrV2::V1, s_args);
    let mut s2c = Vec::new();
    let mut closed = false;
    for _ in 0..DEADLINE_MILLIS {
        step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
        if let Some(reason) = close_reason_of!(client, ClientChoices, CompatibleProtocol) {
            assert_transport_close(&reason, VERSION_NEGOTIATION_ERROR);
            closed = true;
            break;
        }
    }
    assert!(closed, "client did not close on VN downgrade");

    // 2) RFC 9368 §8: reacted_to_vn=true, original=V1, acceptable=[V2, V1] vs pure RFC 9000 v1::Part server
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
        .unwrap()
        .with_reacted_to_vn(true);
    let client_driver =
        <CompatibleHost as NativeComposition<ClientChoices, CompatibleProtocol>>::connection(
            test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
            SoleLogicalPath,
            test_common::TestLink(client_link.clone()),
        );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();

    let s_base = server_base_args::<ServerChoices, V1Protocol, sakuya_wire_v1::header::V1>(
        server_engine(&clock),
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_driver = <V1Host as NativeComposition<ServerChoices, V1Protocol>>::connection(
        test_common::TestClock,
        nitori_hetero::list![s_base],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(server_driver, server_routing, server_link);
    let mut c2s = first_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        V1Protocol
    );

    // 3) Second Version Negotiation packet when reacted_to_vn=true is silently dropped; handshake completes.
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
        .unwrap()
        .with_reacted_to_vn(true);
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let (mut client, mut server, mut c2s) =
        spawn_vn_pair::<CompatibleHost, CompatibleHost, CompatibleV1V2>(c_args, V1OrV2::V1, s_args);
    let vn_pkt = build_version_negotiation(cid(&CLIENT_CID), cid(&CLIENT_DCID), &[V2_VERSION]);
    client.deliver(vn_pkt);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let _ = client.poll_outbound();
    assert!(close_reason_of!(client, ClientChoices, CompatibleProtocol).is_none());

    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn only_v2_and_server_validate_version_information_errors() {
    macro_rules! run_to_close {
        ($ch:ty, $sh:ty, $csuite:ty, $ssuite:ty, $c_args:expr, $s_args:expr, $check_client:expr, $expected:expr) => {{
            reset_test_env();
            let clock = tls_clock();
            let client_link = link();
            let server_link = link();
            let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
            let (server_routing, server_receiver) =
                Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

            let c_base = client_base_args::<ClientChoices, List![vn::Part<$csuite>], V2>(
                client_engine(&clock),
                client_receiver,
                &client_routing,
            );
            let client_driver =
                <$ch as NativeComposition<ClientChoices, List![vn::Part<$csuite>]>>::connection(
                    test_common::TestClock,
                    nitori_hetero::list![VnConnectionArgs::client(c_base, $c_args)],
                    SoleLogicalPath,
                    test_common::TestLink(client_link.clone()),
                );
            let mut client = Endpoint::new(client_driver, client_routing, client_link);
            let first_flight = client.poll_outbound();

            let s_base = server_base_args::<ServerChoices, List![vn::Part<$ssuite>], V2>(
                server_engine(&clock),
                first_flight.clone(),
                server_receiver,
                &server_routing,
                &server_link,
                cid(&CLIENT_DCID),
                None,
            );
            let server_driver =
                <$sh as NativeComposition<ServerChoices, List![vn::Part<$ssuite>]>>::connection(
                    test_common::TestClock,
                    nitori_hetero::list![VnConnectionArgs::server(s_base, V2, $s_args)],
                    SoleLogicalPath,
                    test_common::TestLink(server_link.clone()),
                );
            let mut server = Endpoint::new(server_driver, server_routing, server_link);
            let mut c2s = first_flight;
            let mut s2c = Vec::new();
            let mut closed = false;
            for _ in 0..DEADLINE_MILLIS {
                step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
                if $check_client {
                    if let Some(reason) =
                        close_reason_of!(client, ClientChoices, List![vn::Part<$csuite>])
                    {
                        assert_transport_close(&reason, $expected);
                        closed = true;
                        break;
                    }
                } else if let Some(reason) =
                    close_reason_of!(server, ServerChoices, List![vn::Part<$ssuite>])
                {
                    assert_transport_close(&reason, $expected);
                    closed = true;
                    break;
                }
            }
            assert!(closed, "expected close with {:?} did not occur", $expected);
        }};
    }

    // 1) OnlyV2Part client vs server omitting version_information -> VERSION_NEGOTIATION_ERROR (0x11)
    run_to_close!(
        OnlyV2Host,
        BadPeerHost,
        OnlyV2,
        NoViV2Server,
        OnlyV2ClientArgs::new(),
        (),
        true,
        VERSION_NEGOTIATION_ERROR
    );

    // 2) OnlyV2Part client vs server sending mismatched chosen_version -> VERSION_NEGOTIATION_ERROR (0x11)
    run_to_close!(
        OnlyV2Host,
        WrongChosenHost,
        OnlyV2,
        WrongChosenV2Server,
        OnlyV2ClientArgs::new(),
        (),
        true,
        VERSION_NEGOTIATION_ERROR
    );

    // 3) Server receiving client version_information missing chosen_version in available_versions -> TRANSPORT_PARAMETER_ERROR
    run_to_close!(
        BadClientHost,
        OnlyV2Host,
        BadClientViV2,
        OnlyV2,
        (),
        OnlyV2ServerArgs,
        false,
        TransportParameterSpace::ERROR_CODE
    );
}
