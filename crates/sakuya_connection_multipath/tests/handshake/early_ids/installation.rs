//! IDs disclosed before the path is installed or prepared: the reservation,
//! the active ID limit, the fall back to v1 frames, and frame errors that revoke it.

use super::*;

fn local_state(pair: &mut Connected, path: PathId) -> (VarInt, Option<Duration>) {
    use sakuya_connection::{
        connection_id::local::LocalConnectionIdStrategy,
        v1::connection_ids::PathLocalConnectionIdsOf,
    };

    pair.client
        .operate(&Path::at(path), |view| {
            let local =
                ViewField::<PathLocalConnectionIdsOf<ClientChoices>>::field(&view).local_strategy();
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

// A frame error ends the open node with its table. Observe the factory
// while dispatching this packet to distinguish a processed grant from
// one after the error. In both cases no pending construction may survive.
fn deliver_failing_packet(pair: &mut Connected, payload: &[u8], grant: Option<PathId>) {
    check_limit(pair, PathId::ZERO);
    LAST_PREPARATION.set(None);
    deliver(pair, 1000, payload);
    assert_eq!(LAST_PREPARATION.take(), grant);
    let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
    assert_eq!(pair.client.operate(&open, |_| ()), Ok(None));
}

#[test]
fn a_conflicting_second_disclosure_fails_before_the_following_grant() {
    let mut pair = pair();
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    disclose(&mut payload, 0, 0x52);
    write_max_path_id_frame(&mut payload, MaxPathIdFrame::new(target()));
    deliver_failing_packet(&mut pair, &payload, None);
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
        deliver_failing_packet(&mut pair, &payload, Some(ADDITIONAL_PATH));
        assert_frame_error(
            &mut pair,
            TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type,
        );
        assert!(!prepared(&mut pair));
        assert_eq!(offers(&mut pair, ADDITIONAL_PATH), None);
    }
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
