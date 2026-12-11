#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "2048"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "in-memory routing domains run on the test thread"
)]

mod common;

use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    connection_driver::NativeComposition,
    share::{LogicalPathKeys, SoleLogicalPath},
    v1::{
        self,
        application_handles::{
            established_layer::{AcceptStreams as _, OpenStreams as _},
            stream::StreamWrite as _,
        },
    },
};
use sakuya_connection_datagram::{DatagramConnectionArgs, application::Datagrams as _};
use sakuya_connection_v2::{
    CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs, OnlyV2,
    OnlyV2ClientArgs, OnlyV2Part, OnlyV2ServerArgs,
};
use sakuya_connection_version_negotiation::{
    self as vn, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs, VnConnectionArgs,
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer, V2};
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    header::{V1, VERSION as V1_VERSION},
    role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;

use common::{
    CLIENT_DCID, ClientChoices, DEADLINE_MILLIS, DatagramClientChoices, DatagramServerChoices,
    Endpoint, Routing, SERVER_CID, ServerChoices, WirePacketKind, build_sealed_initial_with_frames,
    cid, client_base_args, client_engine, handle_for, inspect_datagram, link, poll_now,
    reset_test_env, server_base_args, server_engine, step_rc_pair, tls_clock,
};

struct V1Host;
struct OnlyV1Host;
struct OnlyV2Host;
struct CompatibleHost;
struct CompatibleDatagramHost;

sakuya_connection::composition!(impl for V1Host: client ClientChoices, [v1::Part]);
sakuya_connection::composition!(impl for V1Host: server ServerChoices, [v1::Part]);

sakuya_connection::composition!(impl for OnlyV1Host: client ClientChoices, [vn::Part<OnlyV1>]);
sakuya_connection::composition!(impl for OnlyV1Host: server ServerChoices, [vn::Part<OnlyV1>]);

sakuya_connection::composition!(impl for OnlyV2Host: client ClientChoices, [OnlyV2Part]);
sakuya_connection::composition!(impl for OnlyV2Host: server ServerChoices, [OnlyV2Part]);

sakuya_connection::composition!(impl for CompatibleHost: client ClientChoices, [CompatibleV1V2Part]);
sakuya_connection::composition!(impl for CompatibleHost: server ServerChoices, [CompatibleV1V2Part]);

sakuya_connection::composition!(
    impl for CompatibleDatagramHost: client DatagramClientChoices,
    [CompatibleV1V2Part, sakuya_connection_datagram::Part]
);
sakuya_connection::composition!(
    impl for CompatibleDatagramHost: server DatagramServerChoices,
    [CompatibleV1V2Part, sakuya_connection_datagram::Part]
);

type V1Protocol = List![v1::Part];
type OnlyV1Protocol = List![vn::Part<OnlyV1>];
type OnlyV2Protocol = List![OnlyV2Part];
type CompatibleProtocol = List![CompatibleV1V2Part];
type CompatibleDatagramProtocol = List![CompatibleV1V2Part, sakuya_connection_datagram::Part];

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
    VS: sakuya_connection_version_negotiation::VersionSuite,
    VS::Version:
        sakuya_packet_protection_v1::version::VersionProtection<nitori_crypto_aws_lc::AwsLcBackend>,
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
    let (client_routing, client_receiver) = Routing::new(&[cid(&common::CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, List![vn::Part<VS>], VS::Version>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_driver = CH::connection(
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, client_args)],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty(), "client sent first flight");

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
        common::test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            original_server,
            server_args,
        )],
        SoleLogicalPath,
        common::test_common::TestLink(server_link.clone()),
    );
    let server = Endpoint::new(server_driver, server_routing, server_link);
    (client, server, first_flight)
}

macro_rules! exchange_bidi_streams {
    ($client:expr, $server:expr, $c2s_log:expr, $s2c_log:expr, $cc:ty, $sc:ty, $cp:ty, $sp:ty) => {{
        let client = Rc::new(RefCell::new($client));
        let server = Rc::new(RefCell::new($server));

        let client_handle = handle_for::<$cc, $cp, _>(&client);
        let server_handle = handle_for::<$sc, $sp, _>(&server);

        let Poll::Ready(Ok(client_layer)) = poll_now(client_handle.established()) else {
            panic!("client handshake must be established");
        };
        let Poll::Ready(Ok(server_layer)) = poll_now(server_handle.established()) else {
            panic!("server handshake must be established");
        };

        let Poll::Ready(Ok((mut cw, mut cr))) = poll_now(client_layer.open_bi()) else {
            panic!("client open_bi");
        };
        assert!(matches!(
            poll_now(cw.write_all_unpin(Bytes::from_static(b"ping-from-client"), ())),
            Poll::Ready(Ok(()))
        ));
        cw.close().unwrap();

        let mut accepted = None;
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            if let Poll::Ready(Ok(pair)) = poll_now(server_layer.accept_bi()) {
                accepted = Some(pair);
                break;
            }
        }
        let (mut sw, mut sr) = accepted.expect("server accepted client bi stream");

        let mut got_at_server = Vec::new();
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            match poll_now(sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
                Poll::Ready(Ok(Some(segment))) => {
                    got_at_server.extend_from_slice(segment.chunk.as_ref())
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Pending => {}
                Poll::Ready(Err(err)) => panic!("server read failed: {err:?}"),
            }
        }
        assert_eq!(got_at_server, b"ping-from-client");

        assert!(matches!(
            poll_now(sw.write_all_unpin(Bytes::from_static(b"pong-from-server"), ())),
            Poll::Ready(Ok(()))
        ));
        sw.close().unwrap();

        let mut got_at_client = Vec::new();
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            match poll_now(cr.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
                Poll::Ready(Ok(Some(segment))) => {
                    got_at_client.extend_from_slice(segment.chunk.as_ref())
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Pending => {}
                Poll::Ready(Err(err)) => panic!("client read failed: {err:?}"),
            }
        }
        assert_eq!(got_at_client, b"pong-from-server");
    }};
}

#[test]
fn pure_v1_part_interoperates_with_only_v1_part() {
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&common::CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, V1Protocol, V1>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_driver = <V1Host as NativeComposition<ClientChoices, V1Protocol>>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![c_base],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());

    let s_base = server_base_args::<ServerChoices, OnlyV1Protocol, V1>(
        server_engine(&clock),
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_driver =
        <OnlyV1Host as NativeComposition<ServerChoices, OnlyV1Protocol>>::connection(
            common::test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::server(s_base, V1, OnlyV1ServerArgs,)],
            SoleLogicalPath,
            common::test_common::TestLink(server_link.clone()),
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
        V1Protocol,
        OnlyV1Protocol
    );
    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        V1Protocol,
        OnlyV1Protocol
    );

    // Reverse: Part<OnlyV1> client <-> v1::Part server
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&common::CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, OnlyV1Protocol, V1>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_driver =
        <OnlyV1Host as NativeComposition<ClientChoices, OnlyV1Protocol>>::connection(
            common::test_common::TestClock,
            nitori_hetero::list![VnConnectionArgs::client(c_base, OnlyV1ClientArgs::new())],
            SoleLogicalPath,
            common::test_common::TestLink(client_link.clone()),
        );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();

    let s_base = server_base_args::<ServerChoices, V1Protocol, V1>(
        server_engine(&clock),
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_driver = <V1Host as NativeComposition<ServerChoices, V1Protocol>>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![s_base],
        SoleLogicalPath,
        common::test_common::TestLink(server_link.clone()),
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
        OnlyV1Protocol,
        V1Protocol
    );
    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        OnlyV1Protocol,
        V1Protocol
    );
}

#[test]
fn pure_v2_handshake_uses_v2_wire_version_and_exchanges_streams() {
    let (mut client, mut server, first_flight) = spawn_vn_pair::<OnlyV2Host, OnlyV2Host, OnlyV2>(
        OnlyV2ClientArgs::new(),
        V2,
        OnlyV2ServerArgs,
    );

    let mut c2s = first_flight;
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

    let c_headers: Vec<_> = c2s.iter().flat_map(|d| inspect_datagram(d, V2)).collect();
    let s_headers: Vec<_> = s2c.iter().flat_map(|d| inspect_datagram(d, V2)).collect();

    assert!(c_headers.iter().any(|h| h.kind == WirePacketKind::Initial));
    assert!(
        c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake)
    );
    assert!(s_headers.iter().any(|h| h.kind == WirePacketKind::Initial));
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake)
    );

    for info in c_headers.iter().chain(s_headers.iter()) {
        if matches!(
            info.kind,
            WirePacketKind::Initial | WirePacketKind::Handshake
        ) {
            assert_eq!(info.version, Some(V2_VERSION));
        }
    }

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        OnlyV2Protocol,
        OnlyV2Protocol
    );
}

#[test]
fn compatible_v1_to_v2_upgrades_without_extra_rtt_and_exchanges_streams() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let (mut client, mut server, first_flight) = spawn_vn_pair::<
        CompatibleHost,
        CompatibleHost,
        CompatibleV1V2,
    >(client_args, V1OrV2::V1, server_args);

    let first_headers = inspect_datagram(&first_flight[0], V1OrV2Recognizer);
    assert!(
        first_headers
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
    );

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
        CompatibleProtocol
    );

    let s_headers: Vec<_> = s2c
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V2_VERSION))
    );
    for h in &s_headers {
        if matches!(h.kind, WirePacketKind::Initial | WirePacketKind::Handshake) {
            assert_eq!(h.version, Some(V2_VERSION));
        }
    }

    // After the client's first flight (index 0), client Initial/Handshake must be V2.
    let later_c_headers: Vec<_> = c2s[1..]
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        later_c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V2_VERSION))
    );
    for h in &later_c_headers {
        if matches!(h.kind, WirePacketKind::Initial | WirePacketKind::Handshake) {
            assert_eq!(h.version, Some(V2_VERSION));
        }
    }

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn compatible_v1_to_v2_client_handles_server_v1_initial_ack_before_v2_initial() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let (mut client, mut server, mut c2s) = spawn_vn_pair::<
        CompatibleHost,
        CompatibleHost,
        CompatibleV1V2,
    >(client_args, V1OrV2::V1, server_args);

    // Poll server to produce its V2 Initial + Handshake reply, but hold it briefly.
    let held_server_reply = server.poll_outbound();
    assert!(!held_server_reply.is_empty());

    // Inject a genuine server V1 Initial packet carrying an ACK for PN=0 (RFC 9368 §2.3)
    // before the server's V2 Initial arrives.
    let ack_frame = [0x02, 0x00, 0x00, 0x00, 0x00];
    let v1_ack_initial = build_sealed_initial_with_frames(
        V1,
        cid(&CLIENT_DCID),
        cid(&SERVER_CID),
        99,
        Role::Server,
        &ack_frame,
    );
    client.deliver(v1_ack_initial);
    for _ in 0..3 {
        common::test_common::advance_to(common::test_common::now() + common::test_common::ms(1));
        for d in client.poll_outbound() {
            c2s.push(d.clone());
            server.deliver(d);
        }
    }

    // Now deliver the server's V2 Initial + Handshake; the client must still switch to V2.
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
    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn compatible_v2_to_v1_downgrades_gracefully_and_exchanges_streams() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap();
    let (mut client, mut server, first_flight) = spawn_vn_pair::<
        CompatibleHost,
        CompatibleHost,
        CompatibleV1V2,
    >(client_args, V1OrV2::V2, server_args);

    let first_headers = inspect_datagram(&first_flight[0], V1OrV2Recognizer);
    assert!(
        first_headers
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );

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
        CompatibleProtocol
    );

    let s_headers: Vec<_> = s2c
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
    );
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V1_VERSION))
    );

    let later_c_headers: Vec<_> = c2s[1..]
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        later_c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V1_VERSION))
    );

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn compatible_v1_to_v2_works_with_datagram_extension() {
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&common::CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<DatagramClientChoices, CompatibleDatagramProtocol, V1OrV2>(
        client_engine(&clock),
        client_receiver,
        &client_routing,
    );
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let client_driver = <CompatibleDatagramHost as NativeComposition<
        DatagramClientChoices,
        CompatibleDatagramProtocol,
    >>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![
            VnConnectionArgs::client(c_base, client_args),
            DatagramConnectionArgs::default(),
        ],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(client_driver, client_routing, client_link);
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());

    let s_base = server_base_args::<DatagramServerChoices, CompatibleDatagramProtocol, V1OrV2>(
        server_engine(&clock),
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_driver = <CompatibleDatagramHost as NativeComposition<
        DatagramServerChoices,
        CompatibleDatagramProtocol,
    >>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![
            VnConnectionArgs::server(s_base, V1OrV2::V1, server_args),
            DatagramConnectionArgs::default(),
        ],
        SoleLogicalPath,
        common::test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(server_driver, server_routing, server_link);

    let mut c2s = first_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        DatagramClientChoices,
        DatagramServerChoices,
        CompatibleDatagramProtocol,
        CompatibleDatagramProtocol
    );

    let client = Rc::new(RefCell::new(client));
    let server = Rc::new(RefCell::new(server));
    let c_handle = handle_for::<DatagramClientChoices, CompatibleDatagramProtocol, _>(&client);
    let s_handle = handle_for::<DatagramServerChoices, CompatibleDatagramProtocol, _>(&server);

    let Poll::Ready(Ok(c_layer)) = poll_now(c_handle.established()) else {
        panic!("client established");
    };
    let Poll::Ready(Ok(s_layer)) = poll_now(s_handle.established()) else {
        panic!("server established");
    };

    let _ticket_c = c_layer
        .datagram_writer()
        .send(Bytes::from_static(b"v2-dgram-c2s"))
        .unwrap();
    let _ticket_s = s_layer
        .datagram_writer()
        .send(Bytes::from_static(b"v2-dgram-s2c"))
        .unwrap();

    let mut got_at_server = None;
    let mut got_at_client = None;
    for _ in 0..DEADLINE_MILLIS {
        step_rc_pair(&client, &server, &mut c2s, &mut s2c);
        if got_at_server.is_none()
            && let Poll::Ready(Ok(d)) = poll_now(s_layer.recv_datagram())
        {
            got_at_server = Some(d.into_bytes());
        }
        if got_at_client.is_none()
            && let Poll::Ready(Ok(d)) = poll_now(c_layer.recv_datagram())
        {
            got_at_client = Some(d);
        }
        if got_at_server.is_some() && got_at_client.is_some() {
            break;
        }
    }
    assert_eq!(got_at_server.as_deref(), Some(b"v2-dgram-c2s".as_slice()));
    assert_eq!(got_at_client.as_deref(), Some(b"v2-dgram-s2c".as_slice()));
}
