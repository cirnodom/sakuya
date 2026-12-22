//! Packets with only an ACK frame, to a client whose connection ID is
//! zero-length: with the shortest ACK frame they would be shorter than a
//! datagram with content may be. That least length keeps the peer's stateless
//! resets from being taken for packets (RFC 9000 §10.3).

use sakuya_wire_v1::frame::Frame;

use super::{
    admission::{path_challenge, ping},
    connection::Peer,
};
use crate::common::{self, advance_to, ms};

/// The client sends and is only acknowledged, so it never acknowledges: what
/// the server sent must not use up its congestion window.
#[test]
fn acknowledging_many_packets_leaves_the_server_able_to_send() {
    let mut peer = Peer::connected_to_a_zero_length_client_id();
    let original = peer.original.clone();
    peer.sent();
    let mut acks = 0;
    for _ in 0..2_000 {
        advance_to(common::now() + ms(1));
        peer.receive(&original, &ping());
        acks += peer
            .sent()
            .iter()
            // the server's connection IDs have 8 bytes
            .inspect(|packet| assert!(packet.size >= 30, "a datagram of {} bytes", packet.size))
            .filter(|packet| {
                packet
                    .frames
                    .iter()
                    .all(|frame| matches!(frame, Frame::Ack(_) | Frame::Padding(_)))
            })
            .count();
    }
    assert!(acks >= 900, "{acks} packets with only an ACK frame");

    advance_to(common::now() + ms(1));
    peer.receive(&original, &path_challenge());
    assert!(
        peer.sent().iter().any(|packet| packet
            .frames
            .iter()
            .any(|frame| matches!(frame, Frame::PathResponse(_)))),
        "the server answered the challenge"
    );
}
