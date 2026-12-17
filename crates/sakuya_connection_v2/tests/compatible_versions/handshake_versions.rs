use sakuya_connection_v2::{CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_wire_v1::{
    header::{V1, VERSION as V1_VERSION},
    role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;

use crate::common::{
    self, CLIENT_DCID, ClientChoices, SERVER_CID, ServerChoices, WirePacketKind,
    build_sealed_initial_with_frames, cid, inspect_datagram,
};
use crate::vn_pair::{VnPair, exchange_bidi_streams, spawn_vn_pair};
use crate::{CompatibleClientHost, CompatibleProtocol, CompatibleServerHost, complete_pair_with};

#[test]
fn compatible_v1_to_v2_upgrades_without_extra_rtt_and_exchanges_streams() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V1,
        server_args,
    );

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
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V1,
        server_args,
    );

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
    let VnPair {
        mut client,
        mut server,
        first_flight,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V2,
        server_args,
    );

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
