//! Which link paths carry the content of any active link path: regular
//! ones before those on standby, and those not stalled before those
//! stalled, and the link paths that begin to carry woken.
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;

use super::*;

/// A MAX_DATA intent: a frame of the v1 part that goes where it is planned.
pub(super) fn max_data() -> StreamIntent<Urgency> {
    StreamIntent::MaxData { len: 2 }
}

/// A STREAM intent of `number` that needs `as_last` bytes in the last
/// position.
fn stream_needing(number: u32, as_last: usize) -> StreamIntent<Urgency> {
    StreamIntent::Stream {
        stream_id: StreamId::from(VarInt::from_u32(number)),
        parameters: Urgency::default(),
        ready_len: 0,
        min: MinimumLengths {
            with_length: as_last + 1,
            as_last,
        },
    }
}

pub(super) fn publish(published: &mut Publisher, intent: StreamIntent<Urgency>) -> KeyIntentTicket {
    published.publish_to(intent, AnyActiveLinkPath)
}

/// `limits(window)` of a link path whose probe timeout expired `backoff`
/// times in a row.
pub(super) fn backed_off(window: usize, backoff: u32) -> DatagramLimits {
    DatagramLimits {
        probe_timeout_backoff: backoff,
        ..limits(window)
    }
}

/// The driver's content of a link path on standby.
pub(super) fn on_standby(intents: impl IntoIterator<Item = Intents>) -> DriverContent<Intents> {
    DriverContent {
        preference: LinkPathPreference::Standby,
        ..driver(intents)
    }
}

/// The planner of an active link path of `id`, told `limits` and the
/// overheads.
fn active_link_path(core: &mut Core, id: u8, limits: DatagramLimits) -> Planner {
    let mut planner = core.add_link_path(id, LinkPathRoleKind::Active);
    let _ = planner.observe(limits);
    let _ = planner.observe(overheads());
    planner
}

/// A core with keys and the planners of two active link paths, 1 and 2,
/// that have `window` bytes, with the intake asked for, so that they wait
/// in its zone as well.
pub(super) fn two_link_paths(window: usize) -> (Core, Planner, Planner, Publisher) {
    let mut core = Core::new();
    for level in ALL {
        let _ = core.send_keys_available(level);
    }
    let _ = core.intake();
    let first = active_link_path(&mut core, 1, limits(window));
    let second = active_link_path(&mut core, 2, limits(window));
    (core, first, second, Publisher::default())
}

/// What `planner` plans now: the frame sources of the items of its
/// packets, each written; `None` when it plans nothing.
pub(super) fn plans(
    planner: &mut Planner,
    core: &mut Core,
    published: &mut Publisher,
    content: &DriverContent<Intents>,
    waker: &Waker,
) -> Option<Vec<FrameSourceId>> {
    match planner.poll_plan(core, published, content, &mut Context::from_waker(waker)) {
        Poll::Ready(PlannedDatagram::Fill(mut plan)) => Some(
            walk(&mut plan, 10)
                .into_iter()
                .flat_map(|(_, items)| items)
                .collect(),
        ),
        Poll::Ready(PlannedDatagram::ResendClose) => panic!("no close packet is planned"),
        Poll::Pending => None,
    }
}

fn wakes(count: &CountingWaker) -> usize {
    count.0.load(Ordering::SeqCst)
}

#[test]
fn content_for_any_active_link_path_goes_to_the_regular_link_path_and_not_to_the_standby_one() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, waker) = waker();
    let _ticket = publish(&mut published, max_data());
    // the standby link path plans what the driver has for it, and nothing
    // of what was published
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([ack(ApplicationData)]),
            &waker
        ),
        Some(vec![FrameSourceId::Ack(ApplicationData)])
    );
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    // the regular one takes it, with what the driver has for it
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &driver([ack(ApplicationData)]),
            &waker
        ),
        Some(vec![
            FrameSourceId::Ack(ApplicationData),
            FrameSourceId::MaxData
        ])
    );
}

#[test]
fn a_standby_link_path_that_waits_is_not_woken_by_new_content() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let handle = core.intake().handle::<StreamIntent<Urgency>, _>();
    let (regular_wakes, regular_waker) = waker();
    let (standby_wakes, standby_waker) = waker();
    let none = DriverContent::new();
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None
    );
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &none,
            &regular_waker
        ),
        None
    );
    // published through the publisher
    let _ticket = publish(&mut published, max_data());
    assert_eq!(published.take_plan_change(), PlanChange::Possible);
    assert_eq!(standby.intents_changed(&mut published), PlanChange::None);
    assert_eq!(
        regular.intents_changed(&mut published),
        PlanChange::Possible
    );
    // and through the intake
    let _ticket = handle.publish_to(max_data(), AnyActiveLinkPath);
    assert_eq!(wakes(&standby_wakes), 0);
    assert_eq!(wakes(&regular_wakes), 1);
}

/// A link path with no window left is not stalled: it stays what it was,
/// and the one on standby does not take its place.
#[test]
fn a_regular_link_path_with_no_window_left_does_not_let_the_standby_one_carry() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, waker) = waker();
    let _ = regular.observe(limits(0));
    let ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        None,
        "no window"
    );
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    // it waits for the regular link path's window
    let _ = regular.observe(limits(12_000));
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        Some(vec![FrameSourceId::MaxData])
    );
    published.release_written(ticket);
}

#[test]
fn a_standby_link_path_carries_once_the_regular_one_leaves_the_active_role() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (standby_wakes, standby_waker) = waker();
    let generation = core.datagram_room_generation();
    let _ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None,
        "while the regular one is active, it carries"
    );
    assert_eq!(wakes(&standby_wakes), 0);
    let _ = regular.role_changed(&mut core, LinkPathRoleKind::Candidate, &mut Vec::new());
    assert_ne!(core.datagram_room_generation(), generation);
    assert_eq!(wakes(&standby_wakes), 1, "the zone woke it");
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
}

#[test]
fn a_standby_link_path_carries_once_the_regular_one_ends() {
    let (mut core, regular, mut standby, mut published) = two_link_paths(12_000);
    let (standby_wakes, standby_waker) = waker();
    let generation = core.datagram_room_generation();
    let _ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None
    );
    regular.ended(&mut core, &mut Vec::new());
    assert_ne!(core.datagram_room_generation(), generation);
    assert_eq!(wakes(&standby_wakes), 1);
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
}

/// With one more link path that is regular, the one on standby that
/// carried gives way, and nobody is woken.
#[test]
fn a_regular_link_path_that_begins_takes_the_content_from_a_standby_one() {
    let mut core = Core::new();
    for level in ALL {
        let _ = core.send_keys_available(level);
    }
    let _ = core.intake();
    let mut standby = active_link_path(&mut core, 1, limits(12_000));
    let (standby_wakes, standby_waker) = waker();
    let mut published = Publisher::default();
    let none = on_standby([]);
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &none,
            &standby_waker
        ),
        None
    );
    let _ticket = publish(&mut published, max_data());
    // alone, it carries whatever it prefers
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &none,
            &standby_waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
    let _regular = active_link_path(&mut core, 2, limits(12_000));
    let _ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &none,
            &standby_waker
        ),
        None
    );
    assert_eq!(wakes(&standby_wakes), 0);
}

/// A link path that is added counts as regular and not stalled until its
/// planner first plans and tells the core what the driver gathered: it
/// keeps the others back until then, as `add_link_path` documents. A
/// standby link path that carried alone is not carrying while a link path
/// is added that is on standby too, and carries again, woken, once the
/// new one tells it.
#[test]
fn a_link_path_that_begins_counts_as_regular_until_its_planner_tells_it_is_on_standby() {
    let mut core = Core::new();
    for level in ALL {
        let _ = core.send_keys_available(level);
    }
    let _ = core.intake();
    let mut published = Publisher::default();
    let mut first = active_link_path(&mut core, 1, limits(12_000));
    let (first_wakes, first_waker) = waker();
    let (_, second_waker) = waker();
    assert_eq!(
        plans(
            &mut first,
            &mut core,
            &mut published,
            &on_standby([]),
            &first_waker
        ),
        None
    );
    assert_eq!(
        core.carrying_serials().as_slice(),
        [first.serial],
        "alone, a link path on standby carries"
    );

    // Added on standby, but not told yet: the first one is kept back, and
    // content that arrives does not wake it.
    let mut second = active_link_path(&mut core, 2, limits(12_000));
    assert_eq!(core.carrying_serials().as_slice(), [second.serial]);
    let _ticket = publish(&mut published, max_data());
    assert_eq!(wakes(&first_wakes), 0, "kept back, so not woken for it");

    // Its first plan tells it is on standby: the first one carries again,
    // and the zone wakes it for the content it waits for.
    assert_eq!(
        plans(
            &mut second,
            &mut core,
            &mut published,
            &on_standby([]),
            &second_waker
        ),
        Some(vec![FrameSourceId::MaxData]),
        "carrying, it plans the content"
    );
    assert_eq!(
        core.carrying_serials().as_slice(),
        [first.serial, second.serial]
    );
    assert_eq!(wakes(&first_wakes), 1, "the zone woke the one given way");
}

#[test]
fn a_stalled_regular_link_path_hands_the_content_to_the_standby_one_until_it_recovers() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, regular_waker) = waker();
    let (standby_wakes, standby_waker) = waker();
    let none = DriverContent::new();
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None
    );
    let generation = core.datagram_room_generation();

    // one probe timeout expired: a lost tail, not a stall
    assert_eq!(regular.observe(backed_off(12_000, 1)), PlanChange::None);
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &none,
            &regular_waker
        ),
        None
    );
    assert_eq!(wakes(&standby_wakes), 0);
    assert_eq!(published.take_plan_change(), PlanChange::None);
    assert_eq!(core.datagram_room_generation(), generation);

    // two: it plans its own content, and the standby one is woken
    assert_eq!(
        regular.observe(backed_off(12_000, 2)),
        PlanChange::Possible,
        "the planner may carry no more"
    );
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &driver([ack(ApplicationData)]),
            &regular_waker
        ),
        Some(vec![FrameSourceId::Ack(ApplicationData)])
    );
    assert_ne!(core.datagram_room_generation(), generation);
    assert_eq!(wakes(&standby_wakes), 1, "the zone woke it");
    assert_eq!(published.take_plan_change(), PlanChange::Possible);
    assert_eq!(
        standby.intents_changed(&mut published),
        PlanChange::Possible
    );
    let ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &none,
            &regular_waker
        ),
        None,
        "it carries nothing of what was published"
    );
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
    published.release_written(ticket);

    // an acknowledgment: the backoff is back to nothing, and it carries again
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None
    );
    assert_eq!(regular.observe(limits(12_000)), PlanChange::Possible);
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &none,
            &regular_waker
        ),
        None
    );
    assert_eq!(wakes(&standby_wakes), 1, "the standby one is not woken");
    let _ticket = publish(&mut published, max_data());
    assert_eq!(published.take_plan_change(), PlanChange::Possible);
    assert_eq!(standby.intents_changed(&mut published), PlanChange::None);
    assert_eq!(
        regular.intents_changed(&mut published),
        PlanChange::Possible
    );
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &none,
            &regular_waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
}

/// The preference the driver gathers moves the link paths that carry as the
/// stall does: the one that waits and begins to carry is woken.
#[test]
fn a_link_path_that_turns_to_standby_lets_the_other_standby_one_carry() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, regular_waker) = waker();
    let (standby_wakes, standby_waker) = waker();
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &standby_waker
        ),
        None
    );
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &driver([]),
            &regular_waker
        ),
        None
    );
    assert_eq!(wakes(&standby_wakes), 0);
    let _ticket = publish(&mut published, max_data());
    // it prefers to give way too: both carry
    assert_eq!(
        plans(
            &mut regular,
            &mut core,
            &mut published,
            &on_standby([]),
            &regular_waker
        ),
        Some(vec![FrameSourceId::MaxData]),
        "alone of the regular ones until it turns"
    );
    assert_eq!(wakes(&standby_wakes), 1, "the zone woke it");
    assert_eq!(published.take_plan_change(), PlanChange::Possible);
    assert_eq!(
        standby.intents_changed(&mut published),
        PlanChange::Possible
    );
    assert_eq!(core.carrying_serials().len(), 2);
}

#[test]
fn link_paths_that_are_all_regular_or_all_on_standby_all_carry() {
    for standby_content in [false, true] {
        let (mut core, mut first, mut second, mut published) = two_link_paths(12_000);
        let (_, waker) = waker();
        let content = if standby_content {
            on_standby([])
        } else {
            driver([])
        };
        // both tell the core before anything is published
        for planner in [&mut first, &mut second] {
            assert_eq!(
                plans(planner, &mut core, &mut published, &content, &waker),
                None
            );
        }
        let _first_ticket = publish(&mut published, max_data());
        assert_eq!(
            plans(&mut first, &mut core, &mut published, &content, &waker),
            Some(vec![FrameSourceId::MaxData])
        );
        let _second_ticket = publish(&mut published, max_data());
        assert_eq!(
            plans(&mut second, &mut core, &mut published, &content, &waker),
            Some(vec![FrameSourceId::MaxData])
        );
        assert_eq!(core.carrying_serials().len(), 2);
    }
}

#[test]
fn stalled_link_paths_that_are_all_stalled_all_carry() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, waker) = waker();
    let _ = regular.observe(backed_off(12_000, 2));
    let _ = standby.observe(backed_off(12_000, 3));
    // both tell the core before anything is published
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        None
    );
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    let _first_ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        Some(vec![FrameSourceId::MaxData]),
        "the standby one is stalled too"
    );
    let _second_ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        Some(vec![FrameSourceId::MaxData])
    );
    // a regular one that is not stalled comes before both
    let mut other = active_link_path(&mut core, 3, limits(12_000));
    let _ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    assert_eq!(
        plans(&mut other, &mut core, &mut published, &driver([]), &waker),
        Some(vec![FrameSourceId::MaxData])
    );
}

#[test]
fn a_single_link_path_carries_whatever_its_preference_and_its_stall() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let mut published = Publisher::default();
    let _ = planner.observe(backed_off(12_000, 5));
    let _ticket = publish(&mut published, max_data());
    assert_eq!(
        plans(
            &mut planner,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        Some(vec![FrameSourceId::MaxData])
    );
}

/// What a datagram may carry for any active link path follows the link
/// paths that carry, and an intent waits as too large when it is too large
/// for all of them.
#[test]
fn the_room_and_what_is_too_large_follow_the_link_paths_that_carry() {
    let mut core = Core::new();
    for level in ALL {
        let _ = core.send_keys_available(level);
    }
    let mut regular = active_link_path(&mut core, 1, limits(12_000));
    let mut standby = active_link_path(
        &mut core,
        2,
        DatagramLimits {
            pmtu_conclusion: 1400,
            ..limits(12_000)
        },
    );
    let mut published = Publisher::default();
    let (_, waker) = waker();
    let rooms = [
        LinkPathDatagramRoom {
            link_path: 1,
            role: LinkPathRoleKind::Active,
            frame_room: 1171,
        },
        LinkPathDatagramRoom {
            link_path: 2,
            role: LinkPathRoleKind::Active,
            frame_room: 1371,
        },
        LinkPathDatagramRoom {
            link_path: 3,
            role: LinkPathRoleKind::Active,
            frame_room: 1000,
        },
        LinkPathDatagramRoom {
            link_path: 4,
            role: LinkPathRoleKind::Candidate,
            frame_room: 9000,
        },
    ];
    let ticket = publish(&mut published, stream_needing(1, 1300));
    // the standby link path says so, and the regular one carries
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        None
    );
    assert!(
        published.waits_too_large(&ticket),
        "too large for the one that carries, whatever the one on standby has"
    );
    // 3 is not known to the core: counted as its role is active
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, rooms.into_iter()),
        Some(1171)
    );
    // stalled, the regular one carries no more: the answer and the
    // judgement follow
    let _ = regular.observe(backed_off(12_000, 2));
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        None
    );
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, rooms.into_iter()),
        Some(1371)
    );
    assert!(!published.waits_too_large(&ticket));
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        Some(vec![FrameSourceId::Stream])
    );
    // with every link path stalled they are all counted
    let _ = standby.observe(backed_off(12_000, 2));
    let _ = plans(
        &mut standby,
        &mut core,
        &mut published,
        &on_standby([]),
        &waker,
    );
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, rooms[..2].iter().copied()),
        Some(1371)
    );
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, rooms[..1].iter().copied()),
        Some(1171)
    );
}
