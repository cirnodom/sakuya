//! A connection that closes while a link path pauses after its link refused
//! what it had.

use std::time::Duration;

use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::recovery::RecoveryPeerLimits;

use super::{
    admission::path_challenge,
    connection::{Peer, ServerRoot},
    moved_recovery::Acknowledging,
};
use crate::common::{self, SendOutcome, advance_to, ms};

/// The link refuses the only datagram, and the server closes the connection
/// during the pause that follows, for a closing period shorter than the pause.
#[test]
fn a_close_during_the_pause_is_sent_although_the_closing_period_is_shorter() {
    let mut peer = Peer::connected();
    let original = peer.original.clone();
    let mut client = Acknowledging::default();
    peer.receive(&original, &path_challenge());
    client.settle(&mut peer, &original);
    peer.server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |mut view| {
            ViewField::<RecoveryPeerLimits>::field_mut(&mut view).max_ack_delay =
                Some(Duration::ZERO);
        })
        .unwrap()
        .unwrap();
    let rtt = peer.rtt(&original);
    let probe_timeout = rtt.smoothed + (rtt.variation * 4).max(ms(1));
    assert!(probe_timeout * 3 < ms(25), "{probe_timeout:?}");

    common::plan_sends([SendOutcome::GiveUp]);
    peer.receive(&original, &path_challenge());
    assert!(peer.sent().is_empty(), "the link refused the only datagram");

    // a server that receives HANDSHAKE_DONE closes the connection
    let start = common::now();
    advance_to(start + ms(1));
    peer.receive(&original, &[0x1e]);
    for after in 2..=60 {
        if peer.poll().is_ready() {
            break;
        }
        advance_to(start + ms(after));
    }
    assert!(!common::take_sent().is_empty(), "no CONNECTION_CLOSE");
}
