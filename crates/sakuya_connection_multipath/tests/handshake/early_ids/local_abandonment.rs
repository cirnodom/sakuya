//! This endpoint abandons a path: its PATH_ABANDON, the send side that ends with
//! it, and the datagrams sealed, handed to the link or lost around it.

use super::*;

// The client abandons prepared path one itself. The frame goes out on path
// zero, path one's send side ends with it, and the logical path waits for
// the peer's answer, which starts its retention and is not answered again.
#[test]
fn a_local_abandonment_ends_the_send_side_and_waits_for_the_answer() {
    use nitori_driver::{nitori_hetero::list_pat, request::NodeRequest};
    use sakuya_connection::kind::{ConnectionRequest, StartInitialPath};
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let mut pair = with_reservation();
    let mut payload = Vec::new();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, true, true));

    let root = KeyAddress::<Root, Root>::here();
    pair.client
        .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(&root, |list_pat![requests, _]| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AbandonPath {
                    path: ADDITIONAL_PATH,
                    error: APPLICATION_ABANDON_PATH,
                },
            ));
        })
        .unwrap()
        .unwrap();
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));
    assert!(!retained(&mut pair, ADDITIONAL_PATH));
    acknowledge_path_zero(&mut pair, 1002);
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, true));

    payload.clear();
    abandon(&mut payload);
    deliver(&mut pair, 1003, &payload);
    assert!(retained(&mut pair, ADDITIONAL_PATH));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    let start = common::now();
    let mut tick = 0;
    while nodes(&mut pair, ADDITIONAL_PATH) != (false, false, false) {
        tick += 1;
        assert!(tick <= 2000, "the retention did not end within 2 s");
        advance_to(start + ms(tick));
        assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    }
    assert_open(&mut pair);
}

// Path zero's congestion window is full, so path one carries its own
// PATH_ABANDON. That datagram goes to the link and is the path's last,
// though the streams still have data for it.
#[test]
fn a_path_sends_nothing_after_the_datagram_carrying_its_own_abandonment() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _first) = TwoLinks::path_zero_full();
    let _second = links.queue_stream(16_000);
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sent = sent_from(from);
    let on_one = on_path_one(sent.clone());
    let (last, before) = on_one.split_last().expect("path one sent");
    assert_eq!(last.abandons, Some(APPLICATION_ABANDON_PATH), "{sent:?}");
    assert!(before.iter().all(|packet| packet.abandons.is_none()));
    assert!(
        sent.iter()
            .all(|packet| packet.abandons.is_none() || packet.on_path_one)
    );
    assert_eq!(links.accepted_on_extra(), on_one.len());
    assert!(!links.has_send_side());

    links.check_silent_while_path_zero_sends_the_stream();
}

// With both paths open, path zero carries path one's PATH_ABANDON. Path
// one sends nothing after it, though the stream has data left.
#[test]
fn a_path_sends_nothing_after_another_path_carries_its_abandonment() {
    let mut links = TwoLinks::new();
    let _stream = links.queue_stream(16_000);
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sealed = sent_from(from);
    let carrier = sealed
        .iter()
        .position(|packet| packet.abandons.is_some())
        .expect("a path carried the abandonment");
    assert!(!sealed[carrier].on_path_one, "{sealed:?}");
    assert!(
        sealed[carrier..].iter().all(|packet| !packet.on_path_one),
        "{sealed:?}"
    );
    assert!(!links.has_send_side());
    common::take_sent_markings();

    links.check_silent_while_path_zero_sends_the_stream();
}

// The link keeps path one's batch while the client abandons the path,
// then takes one datagram at a time. The datagrams sealed up to the one
// carrying the abandonment all reach the link, after the send side ended.
#[test]
fn a_local_abandonment_hands_the_sealed_datagrams_to_the_link() {
    use common::SendOutcome::Hold;
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (links, _first) = TwoLinks::path_zero_full();
    links.drain_path_one();
    let from = sent_count();
    common::plan_sends([Hold(1), Hold(1)]);
    let _stream = links.queue_stream(2_000);
    links.poll();
    assert_eq!(
        common::take_batch_sizes(),
        [2],
        "two datagrams wait on the link"
    );
    // Path one's sender wakes before path zero's, so path one carries the
    // abandonment.
    common::release_held_send();
    links.abandon_path_one();
    links.poll();
    // The link took the first datagram. The second waits again with the
    // one carrying the abandonment, and the send side has ended.
    assert_eq!(links.accepted_on_extra(), 1);
    assert_eq!(common::take_batch_sizes(), [2]);
    assert!(!links.has_send_side());
    common::release_held_send();
    links.poll();
    assert_eq!(links.accepted_on_extra(), 2);
    assert_eq!(common::take_batch_sizes(), [1]);
    let sealed = on_path_one(sent_from(from));
    assert_eq!(sealed.len(), 3, "{sealed:?}");
    assert_eq!(sealed[2].abandons, Some(APPLICATION_ABANDON_PATH));
    assert!(
        sealed[..2]
            .iter()
            .all(|packet| packet.stream && packet.abandons.is_none())
    );
}

// The same, but the peer abandons path one while the link keeps the
// batch: what the link did not take is dropped.
#[test]
fn a_peer_abandonment_drops_the_sealed_datagrams_the_link_did_not_take() {
    use common::SendOutcome::Hold;

    let (mut links, _first) = TwoLinks::path_zero_full();
    links.drain_path_one();
    let from = sent_count();
    common::plan_sends([Hold(1)]);
    let _stream = links.queue_stream(2_000);
    links.poll();
    assert_eq!(
        common::take_batch_sizes(),
        [2],
        "two datagrams wait on the link"
    );
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(1002, &payload);
    assert!(!links.has_send_side());
    common::release_held_send();
    links.poll();
    assert_eq!(links.accepted_on_extra(), 1);
    let start = common::now();
    for tick in 1..=100 {
        advance_to(start + ms(tick));
        links.poll();
    }
    assert_eq!(links.accepted_on_extra(), 0);
    assert_eq!(on_path_one(sent_from(from)).len(), 1);
}

// Path one's own datagram carried the abandonment and was never
// acknowledged. Once lost, the frame goes again on path zero with the
// same error code.
#[test]
fn a_lost_abandonment_is_sent_again_on_another_path() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let (mut links, _first) = TwoLinks::path_zero_full();
    let from = sent_count();
    links.abandon_path_one();
    links.poll();
    let sealed = on_path_one(sent_from(from));
    assert_eq!(
        sealed.last().map(|packet| packet.abandons),
        Some(Some(APPLICATION_ABANDON_PATH)),
        "{sealed:?}"
    );
    let payload = path_zero_ack(&mut links.client.borrow_mut());
    let from = sent_count();
    links.deliver(2000, &payload);
    let start = common::now();
    for tick in 1..=10_000 {
        advance_to(start + ms(tick));
        links.poll();
        let again = sent_from(from);
        if let Some(packet) = again.iter().find(|packet| packet.abandons.is_some()) {
            assert!(!packet.on_path_one, "{again:?}");
            assert_eq!(packet.abandons, Some(APPLICATION_ABANDON_PATH));
            assert!(again.iter().all(|packet| !packet.on_path_one));
            return;
        }
    }
    panic!("the abandonment was not sent again within 10 s");
}
