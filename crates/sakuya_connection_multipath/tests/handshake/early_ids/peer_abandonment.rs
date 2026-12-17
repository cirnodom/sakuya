//! The peer abandons a path whose IDs it disclosed early: what remains of the
//! entry, its send side and its retention, and the frames and packets ignored.

use super::*;

#[test]
fn early_ids_create_the_entry_and_send_side_before_the_logical_path() {
    let mut pair = with_reservation();
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, false));
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));
    assert_eq!(
        offers(&mut pair, ADDITIONAL_PATH).unwrap(),
        [(0, cid(&[0x51; 8]))]
    );
}

#[test]
fn abandonment_after_preparation_ends_the_send_side_and_ignores_its_id_frames() {
    use sakuya_wire_multipath::frame::path_connection_id::{
        PathRetireConnectionIdFrame, codec::write_path_retire_connection_id_frame,
    };

    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1002, &payload);
    // The receiver stays for late packets while nothing can be sent.
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));

    payload.clear();
    disclose(&mut payload, 1, 0x52);
    write_path_retire_connection_id_frame(
        &mut payload,
        PathRetireConnectionIdFrame::new(target(), VarIntField::shortest(VarInt::ZERO)),
    );
    deliver(&mut pair, 1003, &payload);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
    assert_open(&mut pair);
}

#[test]
fn abandonment_removes_an_installed_reservation_and_ignores_late_ids() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    abandon(&mut payload);
    deliver(&mut pair, 1001, &payload);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    payload.clear();
    disclose(&mut payload, 1, 0x52);
    abandon(&mut payload);
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1002, &payload);
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
}

#[test]
fn abandonment_overtaking_a_queued_preparation_releases_the_reservation() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    abandon(&mut payload);
    deliver(&mut pair, 1001, &payload);
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert!(!prepared(&mut pair));
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
}

#[test]
fn path_ack_after_cancelling_preparation_is_ignored_in_the_same_packet() {
    let mut pair = connect(multipath_args(Some(PathId::new(2))), initially_limited());
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    abandon(&mut payload);
    check_ignored_ack(&mut pair, 1000, payload);
}

#[test]
fn path_ack_after_cancelling_preparation_is_ignored_in_a_later_packet() {
    let mut pair = connect(multipath_args(Some(PathId::new(2))), initially_limited());
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    deliver(&mut pair, 1000, &payload);
    assert!(offers(&mut pair, ADDITIONAL_PATH).is_some());
    payload.clear();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    abandon(&mut payload);
    deliver(&mut pair, 1001, &payload);
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    check_ignored_ack(&mut pair, 1002, Vec::new());
}

fn check_ignored_ack(pair: &mut Connected, number: u32, mut payload: Vec<u8>) {
    acknowledge_zero(&mut payload);
    // Only the grant after PATH_ACK can raise the preparation limit to two.
    let next = PathId::new(2);
    write_max_path_id_frame(
        &mut payload,
        MaxPathIdFrame::new(VarIntField::shortest(next)),
    );
    deliver(pair, number, &payload);
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
    check_limit(pair, next);
    assert!(!prepared(pair));
    assert_eq!(offers(pair, ADDITIONAL_PATH), None);
    assert!(
        pair.client
            .operate(&Path::at(next), |_| ())
            .unwrap()
            .is_some()
    );
}

#[test]
fn path_ack_still_checks_the_retained_packet_number_space() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    payload.clear();
    abandon(&mut payload);
    let frame_type = acknowledge_zero(&mut payload);
    deliver(&mut pair, 1002, &payload);
    assert_frame_error(
        &mut pair,
        TransportErrorCode::PROTOCOL_VIOLATION,
        frame_type,
    );
}

#[test]
fn abandonment_after_preparation_keeps_the_receiver_for_late_packets() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1002, &payload);
    assert!(prepared(&mut pair));
    pair.client
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |view| {
                let PathTable::Negotiated { paths, .. } =
                    ViewField::<PathTableOf<ClientChoices>>::field(&view)
                else {
                    panic!("multipath was negotiated")
                };
                assert_eq!(paths.state(ADDITIONAL_PATH), None);
            },
        )
        .unwrap()
        .unwrap();
    assert!(retained(&mut pair, ADDITIONAL_PATH));
}

// The peer abandons path one, which never had a link path. Once the
// retention interval has passed, the logical path ends, and the entry with
// it; its slot lets the client advertise a higher limit.
#[test]
fn the_retention_ends_the_path_and_its_entry_and_frees_its_slot() {
    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    // The peer would allow path two, but the client's budget is spent.
    let next = PathId::new(2);
    payload.clear();
    write_max_path_id_frame(
        &mut payload,
        MaxPathIdFrame::new(VarIntField::shortest(next)),
    );
    abandon(&mut payload);
    deliver(&mut pair, 1002, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );

    let start = common::now();
    let mut tick = 0;
    while nodes(&mut pair, ADDITIONAL_PATH) != (true, false, false) {
        tick += 1;
        assert!(tick <= 2000, "the retention did not end within 2 s");
        advance_to(start + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    // The entry keeps its slot for the unacknowledged answer.
    check_limit(&mut pair, ADDITIONAL_PATH);
    acknowledge_path_zero(&mut pair, 1003);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    assert_open(&mut pair);
    // The released slot raised the limit the client sent, so the peer's
    // grant now lets it prepare path two.
    check_limit(&mut pair, next);
    assert!(
        pair.client
            .operate(&Path::at(next), |_| ())
            .unwrap()
            .is_some()
    );

    // A late disclosure for the ended path builds nothing.
    payload.clear();
    disclose(&mut payload, 1, 0x52);
    deliver(&mut pair, 1004, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_open(&mut pair);
}
