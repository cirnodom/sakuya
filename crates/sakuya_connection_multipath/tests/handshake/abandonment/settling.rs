//! What becomes of the stream data an abandoned path carried: acknowledged
//! by a later PATH_ACK, or returned as lost when its link path settles.

use super::*;
use core::ops::Range;

// The stream data in each of the client's 1-RTT packets from its `from`th
// sent packet on, with whether the packet went on path one.
fn stream_ranges(from: usize) -> Vec<(bool, Range<u64>)> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    let mut ranges = Vec::new();
    for ((level, _, _, payload), header) in common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        let on_path_one = header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8];
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            if let Sum2::V0(FrameRun::Stream(stream)) = frame.unwrap() {
                let start = stream.data_offset().get();
                let end = start + stream.data().len() as u64;
                if start < end {
                    ranges.push((on_path_one, start..end));
                }
            }
        }
    }
    ranges
}

// The stream data path one sent while path zero's window was full.
fn sent_on_path_one(links: &TwoLinks) -> Vec<Range<u64>> {
    let from = sent_count();
    links.drain_path_one();
    let ranges: Vec<_> = stream_ranges(from)
        .into_iter()
        .filter_map(|(on_path_one, range)| on_path_one.then_some(range))
        .collect();
    assert!(!ranges.is_empty(), "path one carried stream data");
    ranges
}

// Stream data sent from the `from`th packet on that path one had sent.
fn resent(from: usize, on_one: &[Range<u64>]) -> Vec<(bool, Range<u64>)> {
    stream_ranges(from)
        .into_iter()
        .filter(|(_, range)| {
            on_one
                .iter()
                .any(|sent| range.start < sent.end && sent.start < range.end)
        })
        .collect()
}

// A PATH_ACK for every packet the client has sent on `path`.
fn path_ack(links: &TwoLinks, path: PathId) -> Vec<u8> {
    use sakuya_connection::v1::driver_declarations::PathSendJournalsOf;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::ApplicationData,
        send_journals::SendJournals as _,
    };
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let next = links
        .client
        .borrow_mut()
        .operate(&Path::at(path), |view| {
            ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                .journals_mut()
                .get(ApplicationData)
                .unwrap()
                .next_packet_number()
        })
        .unwrap()
        .expect("the logical path is still there");
    let last = next.checked_sub(1).expect("the client sent on the path");
    let mut payload = Vec::new();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(path),
            [PacketNumber::ZERO..=last],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    payload
}

#[test]
fn a_path_ack_arriving_on_zero_updates_only_the_active_sender_on_one() {
    use sakuya_connection::{kind::LinkPath, v1::migration::rules::LinkPathMigrationOf};

    let (mut links, _stream) = TwoLinks::path_zero_full();
    sent_on_path_one(&links);
    let last_ack = |links: &TwoLinks, path, link: &TestLinkId| {
        let at = Path::below(
            path,
            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(link.clone()),
        );
        links
            .client
            .borrow_mut()
            .operate(&at, |view| {
                ViewField::<LinkPathMigrationOf<ClientChoices>>::field(&view).last_new_ack_at()
            })
            .unwrap()
            .unwrap()
    };
    let on_zero = last_ack(&links, PathId::ZERO, &links.path_zero);
    assert_eq!(last_ack(&links, ADDITIONAL_PATH, &links.extra), None);
    let payload = path_ack(&links, ADDITIONAL_PATH);
    let received = common::now() + ms(1);
    advance_to(received);
    links.deliver(2000, &payload);
    assert_eq!(
        last_ack(&links, ADDITIONAL_PATH, &links.extra),
        Some(received)
    );
    assert_eq!(last_ack(&links, PathId::ZERO, &links.path_zero), on_zero);

    advance_to(received + ms(1));
    links.deliver(2001, &payload);
    assert_eq!(
        last_ack(&links, ADDITIONAL_PATH, &links.extra),
        Some(received)
    );
    assert_eq!(last_ack(&links, PathId::ZERO, &links.path_zero), on_zero);
}

// Poll each millisecond for five seconds, past the three probe timeouts
// path one's link path settles for, which then has ended. The connection
// stays open.
fn run_past_settling(links: &TwoLinks) {
    use sakuya_connection::kind::LinkPath;

    let start = common::now();
    for tick in 1..=5000 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let mut client = links.client.borrow_mut();
    assert!(confirmed!(client, ClientChoices, Role::Client));
    let link = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(links.extra.clone()),
    );
    assert!(client.operate(&link, |_| ()).unwrap().is_none());
}

// The client abandons path one, then the peer acknowledges every packet on
// both paths. What path one carried counts as delivered: nothing of it is
// sent again, though its link path settles and ends meanwhile.
#[test]
fn a_path_ack_after_a_local_abandonment_settles_the_paths_data() {
    let (mut links, _stream) = TwoLinks::path_zero_full();
    let on_one = sent_on_path_one(&links);
    links.abandon_path_one();
    links.poll();
    assert!(!links.has_send_side());
    let mut payload = path_zero_ack(&mut links.client.borrow_mut());
    payload.extend(path_ack(&links, ADDITIONAL_PATH));
    let from = sent_count();
    links.deliver(2000, &payload);
    run_past_settling(&links);
    assert_eq!(resent(from, &on_one), []);
}

// The same when the peer abandons path one first.
#[test]
fn a_path_ack_after_a_peer_abandonment_settles_the_paths_data() {
    let (mut links, _stream) = TwoLinks::path_zero_full();
    let on_one = sent_on_path_one(&links);
    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(2000, &payload);
    assert!(!links.has_send_side());
    let mut payload = path_zero_ack(&mut links.client.borrow_mut());
    payload.extend(path_ack(&links, ADDITIONAL_PATH));
    let from = sent_count();
    links.deliver(2001, &payload);
    run_past_settling(&links);
    assert_eq!(resent(from, &on_one), []);
}

// The peer abandons path one and never acknowledges what it carried. When
// path one's link path stops settling, that data is lost and path zero
// sends it again; the connection stays open.
#[test]
fn an_abandoned_paths_unacknowledged_data_is_sent_again_on_another_path() {
    let (mut links, _stream) = TwoLinks::path_zero_full();
    let on_one = sent_on_path_one(&links);
    let mut payload = path_zero_ack(&mut links.client.borrow_mut());
    abandon(&mut payload);
    let from = sent_count();
    links.deliver(2000, &payload);
    assert!(!links.has_send_side());
    run_past_settling(&links);
    let again = resent(from, &on_one);
    assert!(
        !again.is_empty(),
        "nothing of path one's data was sent again"
    );
    assert!(
        again.iter().all(|(on_path_one, _)| !on_path_one),
        "{again:?}"
    );
}

// Path one's 1-RTT packets with stream data from the client's `from`th
// sent packet on: the packet number and the data ranges.
fn path_one_packets(from: usize) -> Vec<(u64, Vec<Range<u64>>)> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    let mut packets = Vec::new();
    for ((level, number, _, payload), header) in common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
    {
        let on_path_one = header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8];
        if level != EncryptionLevel::OneRtt || !on_path_one {
            continue;
        }
        let mut ranges = Vec::new();
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            if let Sum2::V0(FrameRun::Stream(stream)) = frame.unwrap() {
                let start = stream.data_offset().get();
                ranges.push(start..start + stream.data().len() as u64);
            }
        }
        if !ranges.is_empty() {
            packets.push((number, ranges));
        }
    }
    packets
}

// How many of `ranges` cover each byte of `of`.
fn coverage(of: &Range<u64>, ranges: &[Range<u64>]) -> Vec<usize> {
    of.clone()
        .map(|byte| ranges.iter().filter(|range| range.contains(&byte)).count())
        .collect()
}

// The peer abandons path one, then acknowledges only the first of its
// packets with stream data. The abandonment hands back what path one had
// in flight at once, the packet acknowledged just after included: path
// zero sends each of those bytes again exactly once. Neither the late
// acknowledgment nor the end of path one's settling, when its other
// packets are lost, sends any of them a second time. Path zero's packets
// are acknowledged as they go, so that only path one's content is sent
// again.
#[test]
fn an_abandoned_paths_packets_are_settled_once() {
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let (mut links, _stream) = TwoLinks::path_zero_full();
    let from = sent_count();
    links.drain_path_one();
    let packets = path_one_packets(from);
    let [(acknowledged, kept), lost @ ..] = &packets[..] else {
        panic!("{packets:?}")
    };
    assert!(!lost.is_empty(), "{packets:?}");
    let mut payload = path_zero_ack(&mut links.client.borrow_mut());
    abandon(&mut payload);
    let from = sent_count();
    links.deliver(2000, &payload);
    assert!(!links.has_send_side());
    let mut payload = Vec::new();
    let number = PacketNumber::new(*acknowledged).unwrap();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(ADDITIONAL_PATH),
            [number..=number],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    links.deliver(2001, &payload);

    let start = common::now();
    let mut next = 2002;
    // what path zero sent on the abandonment is acknowledged at the first
    // tick, before its own probe timeout sends any of it again
    let mut seen = from;
    for tick in 1..=5000 {
        advance_to(start + ms(tick));
        links.poll();
        if sent_count() > seen {
            seen = sent_count();
            let payload = path_zero_ack(&mut links.client.borrow_mut());
            links.deliver(next, &payload);
            next += 1;
        }
    }
    let again: Vec<_> = stream_ranges(from)
        .into_iter()
        .map(|(on_path_one, range)| {
            assert!(
                !on_path_one,
                "path one sent {range:?} after its abandonment"
            );
            range
        })
        .collect();
    for range in kept
        .iter()
        .chain(lost.iter().flat_map(|(_, ranges)| ranges))
    {
        assert!(
            coverage(range, &again).iter().all(|count| *count == 1),
            "{range:?} was not sent again exactly once: {again:?}"
        );
    }
}
