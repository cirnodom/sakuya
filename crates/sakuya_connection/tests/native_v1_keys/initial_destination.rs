//! How long a server keeps its registration under the client's first
//! destination connection ID.

use std::time::Duration;

use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::keys::{
    DirectionKeys, InitialKeySlot, InitialKeys, ZeroRttReceiveKeys, ZeroRttReceiving,
};
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;

use crate::{
    common::{advance_to, ms},
    fixtures::{Server, ServerRoot},
    peer::{self, PING},
};

type EarlyKeys = ZeroRttReceiving<AwsLcBackend, Duration>;

fn accept_early_data(server: &Server) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &peer::secret(0xe1));
            assert!(
                ViewField::<EarlyKeys>::into_field(view)
                    .open(keys)
                    .is_some()
            );
        })
        .unwrap()
        .unwrap();
}

/// Whether the server holds keys to read Initial, and 0-RTT packets.
fn reads(server: &Server) -> (bool, bool) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let initial = ViewField::<InitialKeySlot<InitialKeys<AwsLcBackend>>>::field(&view);
            let early = ViewField::<EarlyKeys>::field(&view);
            (
                initial.has_receive_keys(),
                matches!(early.receive_keys(), ZeroRttReceiveKeys::Ready(_)),
            )
        })
        .unwrap()
        .unwrap()
}

#[test]
fn the_first_registration_goes_once_neither_initial_nor_zero_rtt_packets_are_read() {
    let mut server = peer::server();
    accept_early_data(&server);
    assert_eq!(reads(&server), (true, true));
    assert!(server.keeps_initial_destination());

    peer::install_handshake(&server);
    server
        .routing
        .deliver(peer::client_handshake(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(reads(&server), (false, true));
    assert!(server.keeps_initial_destination());

    peer::install_one_rtt(&server);
    peer::receive(&mut server, 0, 0, PING);
    assert_eq!(reads(&server), (false, true), "the 0-RTT keys retire later");
    assert!(server.keeps_initial_destination());

    let mut at = ms(4);
    while reads(&server).1 {
        assert!(server.keeps_initial_destination());
        at += ms(50);
        assert!(at < ms(20_000), "the 0-RTT keys never went");
        advance_to(at);
        assert!(server.poll().is_pending());
    }
    assert!(!server.keeps_initial_destination());
}
