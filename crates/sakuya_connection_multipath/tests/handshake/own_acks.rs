//! Path zero's own PATH_ACK frames report no frame write event to version
//! 1's filling, so their writes wake no other planner (`sending/targets.rs`
//! in the crate). Nothing waits on that wake: the write rearms the ACK
//! timer itself.

use super::*;

// Once confirmed, the server sends one PING packet every 100 ms for four
// seconds, and the client sends nothing else. Path zero acknowledges each
// on its ACK timer, in a PATH_ACK, without stalling.
#[test]
fn path_zero_keeps_acknowledging_when_only_acks_flow() {
    let mut pair = pair();
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
    for round in 0..40 {
        let number = 1000 + round;
        let from = sent_count();
        let at = common::now();
        deliver(&mut pair, number, &PING);
        let acknowledged = |from| {
            forms_from(from).iter().any(|packet| {
                packet
                    .path_acks
                    .contains(&(PathId::ZERO, u64::from(number)))
            })
        };
        let mut tick = 0;
        while !acknowledged(from) {
            tick += 1;
            assert!(
                tick <= 100,
                "packet {number} was not acknowledged in 100 ms"
            );
            advance_to(at + ms(tick));
            assert!(pair.client_outer.poll(&mut pair.client).is_pending());
        }
        let sent = forms_from(from);
        assert!(
            sent.iter().all(|packet| !packet.has_v1_frames()),
            "{sent:?}"
        );
        advance_to(at + ms(100));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    assert_open(&mut pair.client);
}
