//! A peer may disclose IDs before increasing its own path limit.

use super::*;
use bytes::Bytes;
use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    protocol::{OneRttKeyOf, VersionOf},
    v1::{
        close::{LocalCloseCause, TransportClose},
        connection_ids::ConnectionIdsOf,
        keys::{OneRttKeys, OneRttProtection},
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::frame::{
    path_abandon::{PathAbandonFrame, codec::write_path_abandon_frame},
    path_connection_id::{PathNewConnectionIdFrame, codec::write_path_new_connection_id_frame},
    path_limits::{MaxPathIdFrame, codec::write_max_path_id_frame},
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    packet_number::PacketNumber,
    transport_error::TransportErrorCode,
};
use std::time::Duration;

type Root = Connection<ClientChoices, Parts>;
type Entry = PathEntry<ClientChoices, Parts>;
type Side = SendSide<ClientChoices, Parts>;
type Path = LogicalPath<ClientChoices, Parts>;
type Kept = Retention<ClientChoices, Parts>;
type Answer = LocalAbandon<ClientChoices, Parts>;
type Keys = OneRttKeys<AwsLcBackend, Duration, VersionOf<Parts>, OneRttKeyOf<AwsLcBackend, Parts>>;

fn pair() -> Connected {
    let mut pair = connect(multipath_args(Some(ADDITIONAL_PATH)), initially_limited());
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
    pair
}

fn prepared(pair: &mut Connected) -> bool {
    pair.client
        .operate(&Path::at(ADDITIONAL_PATH), |_| ())
        .unwrap()
        .is_some()
}

fn offers(pair: &mut Connected, path: PathId) -> Option<Vec<(u64, ConnectionId)>> {
    pair.client
        .operate(&Side::at(path), |view| {
            let ids = ViewField::<ConnectionIdsOf<ClientChoices>>::field(&view);
            DestinationConnectionIdStrategy::<
                TestLinkId,
                Duration,
                common::TestResetTokenRegistrar,
            >::offer(ids.destination(), &pair.client_link)
            .map(|offer| (offer.sequence, offer.id))
            .collect()
        })
        .unwrap()
}

fn target() -> VarIntField<PathId> {
    VarIntField::shortest(ADDITIONAL_PATH)
}

fn disclose(payload: &mut Vec<u8>, sequence: u8, byte: u8) {
    disclose_retiring_before(payload, sequence, byte, 0);
}

fn disclose_retiring_before(payload: &mut Vec<u8>, sequence: u8, byte: u8, floor: u8) {
    write_path_new_connection_id_frame(
        payload,
        PathNewConnectionIdFrame::new(
            target(),
            VarIntField::shortest(VarInt::from(sequence)),
            VarIntField::shortest(VarInt::from(floor)),
            NonEmptyCid::new(cid(&[byte; 8])).unwrap(),
            StatelessResetToken::new([byte; 16]),
        )
        .unwrap(),
    );
}

// Supply exactly one server packet on path zero via the in-memory router.
// These tests control frame order independently of the server's send plan.
fn deliver(pair: &mut Connected, number: u32, payload: &[u8]) {
    use sakuya_wire_v1::{
        header::{ShortPacketHeader, codec::write_short_packet_header},
        packet_number::PacketNumberLength,
    };
    type Server = Connection<ServerChoices, Parts>;
    let packet = pair
        .server
        .operate(&KeyAddress::<Server, _>::here(), |view| {
            let keys = ViewField::<Keys>::field(&view).send().unwrap();
            let mut packet = Vec::new();
            write_short_packet_header(
                &mut packet,
                ShortPacketHeader::new(
                    false,
                    keys.key_phase(),
                    PacketNumberLength::Four,
                    cid(&CLIENT_CID),
                ),
            );
            let offset = packet.len();
            packet.extend_from_slice(&number.to_be_bytes());
            let header_len = packet.len();
            packet.extend_from_slice(payload);
            packet.resize(packet.len() + 16, 0);
            keys.packet()
                .seal(
                    &PathId::ZERO,
                    PacketNumber::new(u64::from(number)).unwrap(),
                    &mut packet,
                    header_len,
                )
                .unwrap();
            keys.header().apply(&mut packet, offset).unwrap();
            Bytes::from(packet)
        })
        .unwrap()
        .unwrap();
    pair.client_routing.deliver(packet, &pair.client_link);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
}

fn local_state(pair: &mut Connected, path: PathId) -> (VarInt, Option<Duration>) {
    use sakuya_connection::{
        connection_id::local::LocalConnectionIdStrategy, v1::connection_ids::PathLocalIdsOf,
    };

    pair.client
        .operate(&Path::at(path), |view| {
            let local = ViewField::<PathLocalIdsOf<ClientChoices>>::field(&view).local_strategy();
            (
                local.next_sequence_number().unwrap(),
                LocalConnectionIdStrategy::<TestLinkId, Duration, ()>::next_deadline(local),
            )
        })
        .unwrap()
        .unwrap()
}

#[test]
fn duplicate_retirement_neither_extends_the_deadline_nor_reissues_after_it() {
    use sakuya_wire_multipath::frame::path_connection_id::{
        PathRetireConnectionIdFrame, codec::write_path_retire_connection_id_frame,
    };

    let mut pair = with_reservation();
    let mut grant = Vec::new();
    write_max_path_id_frame(&mut grant, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &grant);
    // This fixture registers only the initial receiver. Exercise its
    // deadline on a spare ID, leaving the packet's destination in use.
    let extra = local_state(&mut pair, ADDITIONAL_PATH);
    assert_eq!(extra, (VarInt::ZERO, None));
    let (next, deadline) = local_state(&mut pair, PathId::ZERO);
    assert!(next > VarInt::from_u32(1));
    assert_eq!(deadline, None);
    let mut retire = Vec::new();
    write_path_retire_connection_id_frame(
        &mut retire,
        PathRetireConnectionIdFrame::new(
            VarIntField::shortest(PathId::ZERO),
            VarIntField::shortest(VarInt::from_u32(1)),
        ),
    );
    let at = common::now();
    deliver(&mut pair, 1002, &retire);
    let (after, deadline) = local_state(&mut pair, PathId::ZERO);
    assert_eq!(after.get(), next.get() + 1);
    let until = deadline.expect("the path keeps the retired ID for late packets");
    assert!(until > at);

    // A later disclosure in each packet witnesses processing after the
    // repeated retirement, even when that retirement has no visible effect.
    advance_to(at + (until - at) / 2);
    let mut duplicate = retire.clone();
    disclose(&mut duplicate, 1, 0x52);
    deliver(&mut pair, 1003, &duplicate);
    assert!(
        offers(&mut pair, ADDITIONAL_PATH)
            .unwrap()
            .contains(&(1, cid(&[0x52; 8])))
    );
    assert_eq!(local_state(&mut pair, PathId::ZERO), (after, Some(until)));
    advance_to(until - Duration::from_nanos(1));
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_eq!(local_state(&mut pair, PathId::ZERO), (after, Some(until)));
    advance_to(until);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    assert_eq!(local_state(&mut pair, PathId::ZERO), (after, None));

    disclose(&mut retire, 2, 0x53);
    deliver(&mut pair, 1004, &retire);
    assert!(
        offers(&mut pair, ADDITIONAL_PATH)
            .unwrap()
            .contains(&(2, cid(&[0x53; 8])))
    );
    assert_eq!(local_state(&mut pair, PathId::ZERO), (after, None));
    assert_eq!(local_state(&mut pair, ADDITIONAL_PATH), extra);
}

fn check_limit(pair: &mut Connected, expected: PathId) {
    pair.client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let PathTable::Negotiated {
                prepare_through, ..
            } = ViewField::<PathTableOf<ClientChoices>>::field(&view)
            else {
                panic!("multipath was negotiated")
            };
            assert_eq!(*prepare_through, expected);
        })
        .unwrap()
        .unwrap();
}

fn largest_acknowledged(pair: &mut Connected) -> Option<PacketNumber> {
    use sakuya_connection::v1::spaces::PacketNumbers;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;

    pair.client
        .operate(&Path::at(PathId::ZERO), |view| {
            ViewField::<PacketNumbers>::field(&view)
                .0
                .get(ApplicationData)
                .unwrap()
                .largest_acked()
        })
        .unwrap()
        .unwrap()
}

fn check_fallback(mut pair: Connected) {
    use core::marker::PhantomData;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{
            FrameRun,
            ack::{AckFrame, codec::write_ack_frame},
            new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
            set::Frames,
        },
    };

    let replacement = cid(&[0x51; 8]);
    let sequence = VarIntField::shortest(VarInt::from_u32(4));
    let mut payload = Vec::new();
    write_new_connection_id_frame(
        &mut payload,
        NewConnectionIdFrame::new(
            sequence,
            sequence,
            NonEmptyCid::new(replacement).unwrap(),
            StatelessResetToken::new([0x51; 16]),
        )
        .unwrap(),
    );
    deliver(&mut pair, 1000, &payload);
    assert_eq!(offers(&mut pair, PathId::ZERO).unwrap(), [(4, replacement)]);

    // Decode the client's actual 1-RTT packets with just the v1 frame set.
    // A retirement of the old server ID must follow its replacement.
    let mut retired = None;
    let mut disclosed = false;
    let mut acknowledged = false;
    for (level, number, _, bytes) in common::events::sent_details(Role::Client) {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&bytes[..], PhantomData::<List![v1::Part]>) {
            match frame.unwrap().extract() {
                FrameRun::RetireConnectionId(frame)
                    if frame.sequence_number().get() == VarInt::ZERO =>
                {
                    retired = Some(PacketNumber::new(number).unwrap());
                }
                FrameRun::NewConnectionId(_) => disclosed = true,
                FrameRun::Ack(_) => acknowledged = true,
                _ => {}
            }
        }
    }
    assert!(disclosed && acknowledged);
    let sent = retired.expect("the client retired the initial server ID");
    assert!(largest_acknowledged(&mut pair).is_none_or(|n| n < sent));
    payload.clear();
    write_ack_frame(
        &mut payload,
        AckFrame::from_packet_ranges([sent..=sent], VarIntField::shortest(VarInt::ZERO), None)
            .unwrap(),
    );
    deliver(&mut pair, 1001, &payload);
    assert_eq!(largest_acknowledged(&mut pair), Some(sent));
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));

    // MAX_PATH_ID cannot enable multipath after the handshake.
    payload.clear();
    let grant = MaxPathIdFrame::new(target());
    write_max_path_id_frame(&mut payload, grant);
    deliver(&mut pair, 1002, &payload);
    assert_frame_error(
        &mut pair,
        TransportErrorCode::PROTOCOL_VIOLATION,
        grant.type_value(),
    );
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
}

#[test]
fn fallback_when_the_client_omits_the_parameter_uses_v1_frames() {
    check_fallback(connect(
        multipath_args(None),
        multipath_args(Some(ADDITIONAL_PATH)),
    ));
}

#[test]
fn fallback_when_the_server_omits_the_parameter_uses_v1_frames() {
    check_fallback(connect(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(None),
    ));
}

#[test]
fn the_first_packet_reserves_ids_and_a_later_grant_keeps_them() {
    let mut pair = pair();
    let initial = offers(&mut pair, PathId::ZERO).unwrap();
    let mut payload = Vec::new();
    disclose(&mut payload, 1, 0x52);
    disclose(&mut payload, 0, 0x51);
    disclose(&mut payload, 1, 0x52);
    deliver(&mut pair, 1000, &payload);
    check_limit(&mut pair, PathId::ZERO);
    assert_eq!(offers(&mut pair, PathId::ZERO).unwrap(), initial);
    let reserved = vec![(0, cid(&[0x51; 8])), (1, cid(&[0x52; 8]))];
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH).unwrap(), reserved);
    assert!(!prepared(&mut pair));

    payload.clear();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert!(prepared(&mut pair));
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH).unwrap(), reserved);
}

#[test]
fn a_grant_and_disclosures_in_either_order_share_a_single_destination() {
    let mut grant = Vec::new();
    write_max_path_id_frame(&mut grant, MaxPathIdFrame::new(target()));
    let mut first = Vec::new();
    disclose(&mut first, 0, 0x51);
    let mut second = Vec::new();
    disclose(&mut second, 1, 0x52);
    for frames in [
        [&grant, &first, &second],
        [&first, &grant, &second],
        [&first, &second, &grant],
    ] {
        let mut pair = pair();
        let payload = frames.map(Vec::as_slice).concat();
        deliver(&mut pair, 1000, &payload);
        check_limit(&mut pair, ADDITIONAL_PATH);
        assert!(prepared(&mut pair));
        assert_eq!(
            offers(&mut pair, ADDITIONAL_PATH).unwrap(),
            [(0, cid(&[0x51; 8])), (1, cid(&[0x52; 8]))]
        );
    }
}

#[test]
fn a_conflicting_second_disclosure_fails_before_the_following_grant() {
    let mut pair = pair();
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    disclose(&mut payload, 0, 0x52);
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1000, &payload);
    check_limit(&mut pair, PathId::ZERO);
    assert!(!prepared(&mut pair));
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert_frame_error(
        &mut pair,
        TransportErrorCode::PROTOCOL_VIOLATION,
        VarInt::from_u32(0x3e78),
    );
}

#[test]
fn retiring_before_installation_frees_capacity_and_the_floor_survives_preparation() {
    let mut pair = pair();
    let mut payload = Vec::new();
    for sequence in 0..4 {
        disclose(&mut payload, sequence, 0x51 + sequence);
    }
    disclose_retiring_before(&mut payload, 4, 0x55, 1);
    deliver(&mut pair, 1000, &payload);
    let retained = [
        (1, cid(&[0x52; 8])),
        (2, cid(&[0x53; 8])),
        (3, cid(&[0x54; 8])),
        (4, cid(&[0x55; 8])),
    ];
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH).unwrap(), retained);
    assert!(!prepared(&mut pair));
    payload.clear();
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1001, &payload);
    assert!(prepared(&mut pair));
    payload.clear();
    disclose(&mut payload, 0, 0x51);
    deliver(&mut pair, 1002, &payload);
    let client = &mut pair.client;
    assert!(confirmed!(client, ClientChoices, Role::Client));
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH).unwrap(), retained);
}

#[test]
fn the_active_id_limit_applies_before_the_first_installation() {
    let mut pair = pair();
    let mut payload = Vec::new();
    // The handshake fixture advertises an active connection ID limit of four.
    for sequence in 0..5 {
        disclose(&mut payload, sequence, 0x51 + sequence);
    }
    deliver(&mut pair, 1000, &payload);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
    assert_frame_error(
        &mut pair,
        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
        VarInt::from_u32(0x3e78),
    );
}

fn acknowledge_zero(payload: &mut Vec<u8>) -> VarInt {
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let ack = PathAckFrame::from_packet_ranges(
        target(),
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    let ack_type = ack.type_value();
    write_path_ack_frame(payload, ack);
    ack_type
}

#[test]
fn a_later_frame_error_revokes_both_installation_and_preparation() {
    use sakuya_wire_multipath::frame::path_connection_id::{
        PathRetireConnectionIdFrame, codec::write_path_retire_connection_id_frame,
    };

    // Neither the peer's disclosure nor its grant means that we have
    // already sent a packet or issued a local ID on the reserved path.
    let mut start = Vec::new();
    disclose(&mut start, 0, 0x51);
    write_max_path_id_frame(&mut start, MaxPathIdFrame::new(target()));
    let zero = VarIntField::shortest(VarInt::ZERO);
    let mut acknowledges = start.clone();
    let ack_type = acknowledge_zero(&mut acknowledges);
    let mut retires = start;
    let retirement = PathRetireConnectionIdFrame::new(target(), zero);
    write_path_retire_connection_id_frame(&mut retires, retirement);
    for (payload, frame_type) in [(acknowledges, ack_type), (retires, retirement.type_value())] {
        let mut pair = pair();
        deliver(&mut pair, 1000, &payload);
        check_limit(&mut pair, ADDITIONAL_PATH);
        assert_frame_error(
            &mut pair,
            TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type,
        );
        assert!(!prepared(&mut pair));
        assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    }
}

fn assert_frame_error(pair: &mut Connected, code: TransportErrorCode, frame_type: VarInt) {
    pair.client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            let Some(CloseReason::Local(cause)) = close.reason() else {
                panic!("{:?}", close.reason())
            };
            let LocalCloseCause::Connection(error) = cause.as_ref() else {
                panic!("{cause:?}")
            };
            assert_eq!(error.code(), code);
            assert_eq!(error.frame_type(), Some(frame_type));
        })
        .unwrap()
        .unwrap();
}

fn assert_open(pair: &mut Connected) {
    pair.client
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let close =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(
                    &view,
                );
            assert!(close.reason().is_none(), "{:?}", close.reason());
        })
        .unwrap()
        .unwrap();
}

fn abandon(payload: &mut Vec<u8>) {
    write_path_abandon_frame(
        payload,
        PathAbandonFrame::new(
            target(),
            VarIntField::shortest(TransportErrorCode::NO_ERROR),
        ),
    );
}

#[test]
fn same_packet_abandonment_cancels_installation_and_prevents_reuse() {
    let mut pair = pair();
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    abandon(&mut payload);
    disclose(&mut payload, 1, 0x52);
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver(&mut pair, 1000, &payload);
    check_limit(&mut pair, ADDITIONAL_PATH);
    assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    assert!(!prepared(&mut pair));
}

fn with_reservation() -> Connected {
    let mut pair = pair();
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    deliver(&mut pair, 1000, &payload);
    assert_eq!(
        offers(&mut pair, ADDITIONAL_PATH).unwrap(),
        [(0, cid(&[0x51; 8]))]
    );
    assert!(!prepared(&mut pair));
    pair
}

// Whether the entry, its send side, and its logical path exist.
fn nodes(pair: &mut Connected, path: PathId) -> (bool, bool, bool) {
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(path);
    (
        pair.client.operate(&entry, |_| ()).unwrap().is_some(),
        pair.client
            .operate(&Side::at(path), |_| ())
            .unwrap()
            .is_some(),
        pair.client
            .operate(&Path::at(path), |_| ())
            .unwrap()
            .is_some(),
    )
}

// Whether the logical path has a retention.
fn retained(pair: &mut Connected, path: PathId) -> bool {
    pair.client
        .operate(&Kept::at(path), |_| ())
        .unwrap()
        .is_some()
}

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
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let PathTable::Negotiated { paths, .. } =
                ViewField::<PathTableOf<ClientChoices>>::field(&view)
            else {
                panic!("multipath was negotiated")
            };
            assert_eq!(paths.state(ADDITIONAL_PATH), None);
        })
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answering {
    Pending,
    InFlight,
}

// The state of the client's own PATH_ABANDON for the path, if it has one.
fn answer(pair: &mut Connected, path: PathId) -> Option<Answering> {
    use multipath::driver_declarations::LocalAbandonFrame;

    pair.client
        .operate(&Answer::at(path), |view| {
            let frame = ViewField::<LocalAbandonFrame>::field(&view);
            assert_eq!(frame.path(), path);
            if frame.in_flight() {
                Answering::InFlight
            } else {
                assert!(frame.pending().is_some(), "acknowledged frames end at once");
                Answering::Pending
            }
        })
        .unwrap()
}

// Acknowledge every packet the client has sent on path zero.
fn acknowledge_path_zero(pair: &mut Connected, number: u32) {
    use sakuya_connection::v1::driver_declarations::PathSendJournalsOf;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::ApplicationData,
        send_journals::SendJournals as _,
    };
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let next = pair
        .client
        .operate(&Path::at(PathId::ZERO), |view| {
            ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                .journals_mut()
                .get(ApplicationData)
                .unwrap()
                .next_packet_number()
        })
        .unwrap()
        .unwrap();
    let last = next.checked_sub(1).expect("the client sent on path zero");
    let mut payload = Vec::new();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(PathId::ZERO),
            [PacketNumber::ZERO..=last],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    deliver(pair, number, &payload);
}

// The peer abandons path one, whose ID it never used and the client never
// prepared. The client answers, keeping an entry for the answer alone,
// which ends with the acknowledgment.
#[test]
fn an_abandoned_unused_id_is_answered_until_the_answer_is_acknowledged() {
    let mut pair = pair();
    let mut payload = Vec::new();
    abandon(&mut payload);
    deliver(&mut pair, 1000, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (true, false, false));
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    // A repeated abandonment is not answered again.
    deliver(&mut pair, 1001, &payload);
    assert_eq!(
        answer(&mut pair, ADDITIONAL_PATH),
        Some(Answering::InFlight)
    );
    acknowledge_path_zero(&mut pair, 1002);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_eq!(answer(&mut pair, ADDITIONAL_PATH), None);
    deliver(&mut pair, 1003, &payload);
    assert_eq!(nodes(&mut pair, ADDITIONAL_PATH), (false, false, false));
    assert_open(&mut pair);
}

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
