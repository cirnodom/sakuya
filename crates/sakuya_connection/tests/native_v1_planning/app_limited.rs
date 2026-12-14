//! Sending limited by the application (RFC 9002 §7.8): the packets sealed
//! say so once the planner has nothing to send although the window and
//! pacing leave room for a datagram, and do not say so while the window or
//! pacing holds sending back.

use super::*;
use crate::congestion;

fn limits(path: usize) -> sakuya_connection::send_strategy::DatagramLimits {
    strategy::observed_limits(path).expect("the planner was told the datagram limits")
}

fn server() -> Server {
    Server::new(
        AddressValidation::Validated,
        MIN_DATAGRAM_SIZE,
        Some(initial(0, PING)),
    )
}

/// An ACK of the packets 0 and 1 of the server.
const ACK_ONE: &[u8] = &[0x02, 1, 0, 0, 1];

#[test]
fn packets_sealed_after_the_planner_ran_out_of_content_say_sending_was_limited() {
    let mut server = server();
    server.write_crypto(Bytes::from_static(&[0x42; 100]));
    assert!(server.poll(ms(1)).is_pending());
    assert_eq!(common::take_sent().len(), 1);
    // The datagram is sealed before the planner is found to have nothing
    // for the next one.
    assert_eq!(congestion::take_sealed(), [false]);
    let left = limits(0);
    assert!(left.congestion_window_left >= MIN_DATAGRAM_SIZE, "{left:?}");
    assert!(left.pacing_allowance >= MIN_DATAGRAM_SIZE, "{left:?}");
    server.write_crypto(Bytes::from_static(&[0x42; 100]));
    assert!(server.poll(ms(5)).is_pending());
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(congestion::take_sealed(), [true]);
}

#[test]
fn a_window_used_up_is_not_sending_limited_by_the_application() {
    let mut server = server();
    server.write_crypto(Bytes::from_static(&[0x42; 60_000]));
    assert!(server.poll(ms(1)).is_pending());
    let sent = common::take_sent().len();
    assert!(sent > 1, "{sent}");
    let sealed = congestion::take_sealed();
    assert_eq!(sealed.len(), sent);
    assert!(sealed.iter().all(|limited| !limited), "{sealed:?}");
    // The planner still has content: the window or pacing holds it back,
    // and the next poll does not find sending limited by the application
    // either.
    let held = limits(0);
    assert!(
        held.congestion_window_left < MIN_DATAGRAM_SIZE
            || held.pacing_allowance < MIN_DATAGRAM_SIZE,
        "{held:?}"
    );
    // An acknowledgment frees room: the packets sealed in it are not
    // marked either.
    server.receive(ms(45), initial(1, ACK_ONE));
    let sealed = congestion::take_sealed();
    assert!(!sealed.is_empty(), "the acknowledgment freed room");
    assert!(sealed.iter().all(|limited| !limited), "{sealed:?}");
}

#[test]
fn using_up_the_window_ends_the_limit_by_the_application() {
    let mut server = server();
    assert!(server.poll(ms(1)).is_pending());
    common::take_sent();
    // The planner had nothing: sending is limited by the application, and
    // stays so for the datagrams that use the window up.
    server.write_crypto(Bytes::from_static(&[0x42; 60_000]));
    assert!(server.poll(ms(5)).is_pending());
    let sealed = congestion::take_sealed();
    assert!(sealed.len() > 1, "{sealed:?}");
    assert!(sealed.iter().all(|limited| *limited), "{sealed:?}");
    // An acknowledgment frees room for a datagram, and grows the window by
    // one more: the packet it acknowledges was marked, but the window was
    // used up after it was sealed (RFC 9002 Appendix B.5). Neither packet
    // sealed then is marked, as the window had been used up.
    server.receive(ms(45), initial(1, ACK_ONE));
    let sealed = congestion::take_sealed();
    assert_eq!(sealed, [false, false]);
}
