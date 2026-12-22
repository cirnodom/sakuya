//! The permit to send one datagram past the window that a congestion event
//! an ACK frame shows gives.

use std::time::Duration;

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::recovery::LinkPathCongestionState;

use super::{
    admission::path_challenge,
    connection::{Peer, recovery_at},
    ecn::{acknowledge, send_marked_response},
};
use crate::common::{self, TestLinkId, advance_to, ms};

fn permits(peer: &mut Peer, link: &TestLinkId) -> u8 {
    peer.server
        .operate(&recovery_at(link), |view| {
            ViewField::<LinkPathCongestionState<Duration>>::field(&view).probe_permits()
        })
        .unwrap()
        .expect("the link path has a recovery layer")
}

#[test]
fn a_loss_an_ack_shows_lets_one_datagram_go_past_the_window() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let mut numbers = Vec::new();
    // the last two go together, so that no loss timer runs out between them
    for wait in [1, 1, 1, 1, 0] {
        advance_to(common::now() + ms(wait));
        peer.receive(&original, &path_challenge());
        numbers.extend(peer.sent().into_iter().map(|packet| packet.number));
    }
    let [.., before, last] = numbers[..] else {
        panic!("the server answered each challenge: {numbers:?}");
    };
    advance_to(common::now() + ms(1));
    acknowledge(&mut peer, &original, last, 0, 0);
    assert_eq!(permits(&mut peer, &original), 1);

    // an ACK that shows no further congestion takes back the permits left
    acknowledge(&mut peer, &original, before, 0, 0);
    assert_eq!(permits(&mut peer, &original), 0);
}

#[test]
fn an_increase_of_the_ce_count_lets_one_datagram_go_past_the_window() {
    for (ce, expected) in [(0, 0), (1, 1)] {
        let mut peer = Peer::connected();
        let original = peer.original.clone();
        let marked = send_marked_response(&mut peer, &original);
        advance_to(common::now() + ms(2));
        acknowledge(&mut peer, &original, marked, 1, ce);
        assert_eq!(permits(&mut peer, &original), expected, "CE {ce}");
    }
}
