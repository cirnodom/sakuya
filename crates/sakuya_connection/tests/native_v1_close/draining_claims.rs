use std::sync::Arc;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::{
    amplification::AddressValidation::Validated, connection_ids::PeerHandshakeConnectionId,
};
use sakuya_datagram_routing_v1::{
    claim::queue::DatagramDeliveryQueue as _,
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::RouteIndex as _,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid},
    encryption_level::EncryptionLevel,
    header::VERSION,
    packet_number::PacketNumber,
};

use crate::{
    common::{self, advance_to, events, ms},
    fixtures::{ObservedLinkPathRole, Server, ServerRoot, reset},
    handshake::{CLIENT_CID, CLIENT_DCID, Posting, Routing, SERVER_CID, Target, cid, link},
};

const PING: &[u8] = &[0x01];
const TRANSPORT_NO_ERROR: &[u8] = &[0x1c, 0x00, 0x00, 0x00];

fn client_initial_keys() -> sakuya_connection::v1::keys::DirectionKeys<AwsLcBackend> {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    sakuya_connection::v1::keys::DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client)
}

fn initial_packet(dcid: &[u8; 8], scid: &[u8; 8], number: u32, content: &[u8]) -> Bytes {
    let keys = client_initial_keys();
    let mut packet = vec![0xc3];
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend_from_slice(dcid);
    packet.push(u8::try_from(scid.len()).unwrap());
    packet.extend_from_slice(scid);
    packet.push(0);
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - size_of::<u16>()).unwrap();
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let number_at = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let payload_at = packet.len();
    packet.extend_from_slice(content);
    packet.resize(MIN_DATAGRAM_SIZE.max(packet.len() + 16), 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut packet, number_at).unwrap();
    Bytes::from(packet)
}

fn short_packet(dcid: &[u8; 8]) -> Bytes {
    let mut packet = vec![0x40];
    packet.extend_from_slice(dcid);
    packet.resize(MIN_DATAGRAM_SIZE, 0);
    Bytes::from(packet)
}

fn server_with_initial_dcid_route(first_flight: &[Bytes]) -> Server {
    reset();
    let link = link();
    let (mut routing, receiver) = Routing::new(&[cid(&SERVER_CID)]);
    let initial_reg = routing.router.index().register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(NonEmptyCid::new(cid(&CLIENT_DCID)).expect("not empty")),
            PacketForms::ALL,
            VERSION,
        ),
        Arc::new(Posting(receiver.poster())) as Arc<Target>,
    );
    routing._registrations.push(initial_reg);
    Server::with_routing(Validated, first_flight, link, routing, receiver)
}

fn peer_handshake_id(server: &Server) -> Option<ConnectionId> {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<PeerHandshakeConnectionId>::field(&view).get()
        })
        .unwrap()
        .unwrap()
}

fn draining_drop_count(level: EncryptionLevel) -> usize {
    events::recorded(sakuya_wire_v1::role::Role::Server)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::Dropped {
                    level: Some(event_level),
                    reason,
                } if *event_level == level && reason == "Draining"
            )
        })
        .count()
}

#[test]
fn a_draining_server_claims_same_scid_and_local_cid_but_discards_foreign_scid_initials() {
    let mut server =
        server_with_initial_dcid_route(&[initial_packet(&CLIENT_DCID, &CLIENT_CID, 0, PING)]);
    advance_to(ms(5));
    assert!(server.poll().is_pending());
    let _ = common::take_sent();
    assert_eq!(peer_handshake_id(&server), Some(cid(&CLIENT_CID)));

    advance_to(ms(7));
    server.routing.deliver(
        initial_packet(&CLIENT_DCID, &CLIENT_CID, 1, TRANSPORT_NO_ERROR),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(_))
    ));
    assert!(common::take_sent().is_empty());
    // PeerHandshakeConnectionId remains at the root through draining.
    assert_eq!(peer_handshake_id(&server), Some(cid(&CLIENT_CID)));

    let initial_draining_drops = draining_drop_count(EncryptionLevel::Initial);
    let one_rtt_draining_drops = draining_drop_count(EncryptionLevel::OneRtt);

    // (a) Late Initial hitting InitialDcid with the client's handshake SCID:
    // claimed by the draining connection and dropped in draining without replying.
    advance_to(ms(8));
    server.routing.deliver(
        initial_packet(&CLIENT_DCID, &CLIENT_CID, 2, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert_eq!(
        draining_drop_count(EncryptionLevel::Initial),
        initial_draining_drops + 1
    );
    assert!(common::take_sent().is_empty());

    // (b) New Initial hitting the same InitialDcid with a foreign SCID:
    // not claimed by the draining connection (dropped at judgment before receiving).
    advance_to(ms(9));
    let before_foreign = events::recorded(sakuya_wire_v1::role::Role::Server).len();
    server.routing.deliver(
        initial_packet(&CLIENT_DCID, &[0xbb; 8], 0, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert_eq!(
        events::recorded(sakuya_wire_v1::role::Role::Server).len(),
        before_foreign,
        "an unclaimed foreign-SCID Initial must not enter receiving"
    );
    assert!(common::take_sent().is_empty());

    // (c) Short header and long header targeting the server's LocalCid:
    // both are claimed and dropped in draining without replying.
    advance_to(ms(10));
    server
        .routing
        .deliver(short_packet(&SERVER_CID), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(
        draining_drop_count(EncryptionLevel::OneRtt),
        one_rtt_draining_drops + 1
    );
    assert!(common::take_sent().is_empty());

    advance_to(ms(11));
    server.routing.deliver(
        initial_packet(&SERVER_CID, &[0xbb; 8], 3, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert_eq!(
        draining_drop_count(EncryptionLevel::Initial),
        initial_draining_drops + 2
    );
    assert!(common::take_sent().is_empty());
}
