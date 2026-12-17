//! The receive state of a path the peer abandoned is retained for three
//! probe timeouts (RFC 10069 §3.4, SHOULD), then ends with its logical
//! path.

use super::*;

// The server abandons prepared path one, which has no link path. Its
// logical path keeps receiving for three probe timeouts from the frame's
// arrival, not less, and ends once they have passed.
#[test]
fn the_retention_lasts_three_probe_timeouts() {
    use sakuya_connection::v1::driver_declarations::IdleTimeout;

    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    let pto = pair
        .client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| ViewField::<IdleTimeout<Duration>>::field(&view).probe_timeout(),
        )
        .unwrap()
        .unwrap();
    payload.clear();
    abandon(&mut payload);
    let arrival = common::now();
    deliver(&mut pair, 1002, &payload);
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    let end = arrival + pto * 3;
    let mut at = arrival;
    while at + ms(1) < end {
        at += ms(1);
        advance_to(at);
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
        assert!(
            nodes(&mut pair, ADDITIONAL_PATH).2,
            "the logical path ended {:?} after the abandonment, before {:?}",
            at - arrival,
            pto * 3
        );
    }
    advance_to(end);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert!(!nodes(&mut pair, ADDITIONAL_PATH).2);
    assert_open(&mut pair);
}
