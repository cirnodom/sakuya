//! The answer to the peer's abandonment of an unused path ID: it names no
//! path ID above the peer's limit (RFC 10069 §4), and its entry holds the
//! ID's slot until it ends (CD「两层路径的生命周期」).

use super::*;

// The path IDs of the MAX_PATH_ID and PATH_ABANDON frames in the client's
// 1-RTT packets from its `from`th sent packet on.
fn sent_limits_and_abandons(from: usize) -> (Vec<PathId>, Vec<PathId>) {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_multipath::frame::Frame;
    use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames};

    let mut limits = Vec::new();
    let mut abandons = Vec::new();
    for (level, _, _, payload) in common::events::sent_details(Role::Client)
        .into_iter()
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            match frame.unwrap() {
                Sum2::V1(Frame::MaxPathId(frame)) => limits.push(frame.maximum_path_id().get()),
                Sum2::V1(Frame::PathAbandon(frame)) => abandons.push(frame.path_id().get()),
                _ => {}
            }
        }
    }
    (limits, abandons)
}

// The server, its own limit still at path zero, abandons path one, whose
// ID it never used and the client never prepared. The client's answer
// waits for the server's MAX_PATH_ID to cover path one, then goes out; its
// entry keeps path one's slot until the answer is acknowledged, though the
// preparation passed path one meanwhile.
#[test]
fn an_answer_above_the_peers_limit_waits_for_its_max_path_id() {
    let mut pair = pair();
    let from = sent_count();
    let mut payload = Vec::new();
    abandon(&mut payload);
    deliver(&mut pair, 1000, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, false));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), Some(Answering::Pending));
    // A repeated abandonment is not answered again.
    deliver(&mut pair, 1001, &payload);
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), Some(Answering::Pending));
    let start = common::now();
    for tick in 1..=100 {
        advance_to(start + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    assert_eq!(sent_limits_and_abandons(from), (vec![], vec![]));

    let from = sent_count();
    payload.clear();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1002, &payload);
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    // The preparation passed path one, which still holds its slot.
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert!(!prepared(&mut pair));
    assert_eq!(
        sent_limits_and_abandons(from),
        (vec![], vec![ADDITIONAL_PATH])
    );

    let from = sent_count();
    acknowledge_path_zero(&mut pair, 1003);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    // The entry's end released the slot.
    assert_eq!(
        sent_limits_and_abandons(from),
        (vec![PathId::new(2)], vec![])
    );
    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1004, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_open(&mut pair);
}
