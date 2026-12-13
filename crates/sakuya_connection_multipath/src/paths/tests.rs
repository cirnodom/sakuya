use super::*;
use sakuya_connection::v1::{close::TransportClose, confirmation::HandshakeConfirmation::*};
use sakuya_var_int::VarIntField;
use sakuya_wire_v1::transport_error::TransportErrorCode;

type Table = Paths<Duration>;

fn ids() -> ConnectionId {
    ConnectionId::new(b"cid").unwrap()
}

fn parameter(limit: u32) -> Option<InitialMaxPathId> {
    Some(InitialMaxPathId::new(PathId::new(limit)))
}

fn budget(limit: u32) -> PathBudget {
    PathBudget::new(
        core::num::NonZeroU64::new(u64::from(limit) + 1).unwrap(),
        None,
    )
    .unwrap()
}

fn table(local: u32, peer: u32) -> Table {
    Table::negotiate(
        Some(budget(local)),
        OnePathAtATime,
        parameter(peer),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap()
}

fn prepare(paths: &mut Table) -> Option<PathId> {
    paths
        .prepare_next(
            Confirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| Ok::<_, !>(()),
        )
        .unwrap()
}

fn field(path: u32) -> VarIntField<PathId> {
    VarIntField::shortest(PathId::new(path))
}

fn abandon(path: u32) -> PathAbandonFrame {
    PathAbandonFrame::new(
        field(path),
        VarIntField::shortest(TransportErrorCode::NO_ERROR),
    )
}

#[test]
fn absence_and_zero_have_different_meanings() {
    for (local, peer) in [(None, None), (parameter(1), None), (None, parameter(1))] {
        assert!(
            Table::negotiate(
                local.map(|value| budget(value.get().get())),
                OnePathAtATime,
                peer,
                ids(),
                ids(),
                12
            )
            .unwrap()
            .is_none()
        );
    }
    let reserved = PathBudget::new(core::num::NonZeroU64::new(2).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(0),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
    assert_eq!(prepare(&mut paths), None);
    assert!(paths.local_open_blocked());
    paths.sent_max_path_id(&paths.pending_max_path_id().unwrap());
    assert_eq!(prepare(&mut paths), None);
    assert!(
        paths
            .receive_max_path_id(&MaxPathIdFrame::new(field(1)))
            .unwrap()
    );
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
}

#[test]
fn invalid_negotiation_maps_to_transport_errors() {
    for (source, destination) in [(ConnectionId::EMPTY, ids()), (ids(), ConnectionId::EMPTY)] {
        let error = Table::negotiate(None, OnePathAtATime, parameter(0), source, destination, 12)
            .unwrap_err();
        assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
        assert_eq!(error.frame_type(), None);
    }
    let error = Table::negotiate(
        Some(budget(1)),
        OnePathAtATime,
        parameter(1),
        ids(),
        ids(),
        11,
    )
    .unwrap_err();
    assert_eq!(error.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
}

#[test]
fn preparation_is_incremental_confirmed_and_bounded_by_both_peers_and_the_factory() {
    let mut paths = table(u32::MAX, u32::MAX);
    assert_eq!(paths.nodes.len(), 1);
    assert_eq!(
        paths.prepare_next::<()>(
            NotConfirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| unreachable!()
        ),
        Ok(None)
    );
    assert_eq!(
        paths.prepare_next(
            Confirmed,
            PathId::MAX,
            &mut PathAdmissions::default(),
            |_| Err("full")
        ),
        Err("full")
    );
    assert_eq!(paths.nodes.len(), 1);
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(paths.nodes.len(), 2);
    assert_eq!(
        paths.prepare_next::<()>(
            Confirmed,
            PathId::new(1),
            &mut PathAdmissions::default(),
            |_| unreachable!()
        ),
        Ok(None)
    );
    for mut paths in [table(1, 4), table(4, 1)] {
        assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
        assert_eq!(prepare(&mut paths), None);
    }
}

#[test]
fn reordered_limits_never_shrink_or_reissue_paths() {
    let mut paths = table(3, 1);
    assert!(
        paths
            .receive_max_path_id(&MaxPathIdFrame::new(field(3)))
            .unwrap()
    );
    for earlier in [3, 2, 1] {
        assert!(
            !paths
                .receive_max_path_id(&MaxPathIdFrame::new(field(earlier)))
                .unwrap()
        );
    }
    let invalid = MaxPathIdFrame::new(field(0));
    let error = paths.receive_max_path_id(&invalid).unwrap_err();
    assert_eq!(error.frame_type(), Some(invalid.type_value()));
    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    for path in 1..=3 {
        assert_eq!(prepare(&mut paths), Some(PathId::new(path)));
    }
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn blocked_reports_are_checked_against_the_target_and_do_not_raise_limits() {
    let mut paths = table(2, 1);
    let path = prepare(&mut paths).unwrap();
    assert!(
        !paths
            .receive_paths_blocked(&PathsBlockedFrame::new(field(1)))
            .unwrap()
    );
    assert!(
        paths
            .receive_paths_blocked(&PathsBlockedFrame::new(field(2)))
            .unwrap()
    );
    let high = PathsBlockedFrame::new(field(3));
    assert_eq!(
        paths.receive_paths_blocked(&high).unwrap_err().frame_type(),
        Some(high.type_value())
    );
    let blocked = |id, seq| {
        PathCidsBlockedFrame::new(field(id), VarIntField::shortest(VarInt::from_u32(seq)))
    };
    assert!(
        paths
            .receive_path_cids_blocked(&blocked(1, 2), |id| {
                assert_eq!(id, path);
                VarInt::from_u32(2)
            })
            .unwrap()
    );
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(1, 3), |_| VarInt::from_u32(2)),
        Err(ConnectionError::BlockedSequenceExceeded { .. })
    ));
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(3, 0), |_| unreachable!()),
        Err(ConnectionError::PathLimitExceeded { .. })
    ));
    assert!(matches!(
        paths.receive_path_cids_blocked(&blocked(2, 1), |_| unreachable!()),
        Err(ConnectionError::BlockedSequenceExceeded { .. })
    ));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(
        !paths
            .receive_path_cids_blocked(&blocked(1, 9), |_| unreachable!())
            .unwrap()
    );
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn peer_can_abandon_an_unused_id_before_the_limits_converge() {
    let mut paths = table(3, 0);
    let now = Duration::ZERO;
    let pto = Duration::from_secs(1);
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(2),
                now,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Respond
    );
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(2),
                now,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Ignore
    );
    assert!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(4),
                now,
                pto,
                &Clock
            )
            .is_err()
    );
    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(3)))
        .unwrap();
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert_eq!(prepare(&mut paths), Some(PathId::new(3)));
    assert!(paths.skipped.is_empty());
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(2),
                now,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Ignore
    );
}

#[test]
fn unanswered_abandonment_retains_receive_state_then_settles_only_once() {
    let mut paths = table(3, 3);
    let path = prepare(&mut paths).unwrap();
    assert!(paths.validated(path));
    assert!(!paths.validated(path));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.validated(path));
    assert_eq!(paths.state(path), Some(State::AwaitingPeer));
    assert!(paths.has_open_path());
    assert!(!paths.remove_settled(path, Duration::MAX, |_| unreachable!()));
    let pto = Duration::from_secs(1);
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(1),
                pto,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Answered
    );
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(1),
                pto * 2,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Ignore
    );
    assert!(!paths.remove_settled(path, pto * 3, |_| unreachable!()));
    let mut settled = Vec::new();
    assert!(paths.remove_settled(path, pto * 4, |id| settled.push(id)));
    assert!(!paths.remove_settled(path, pto * 5, |id| settled.push(id)));
    assert_eq!(settled, [path]);
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(1),
                pto * 6,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Ignore
    );
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
}

#[test]
fn peer_closing_path_zero_keeps_a_validated_alternative() {
    let mut paths = table(1, 1);
    let extra = prepare(&mut paths).unwrap();
    assert!(paths.validated(extra));
    let pto = Duration::from_secs(1);
    assert_eq!(
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(0),
                pto,
                pto,
                &Clock
            )
            .unwrap(),
        Abandonment::Respond
    );
    assert!(!paths.sent_abandon(&mut PathAdmissions::default(), PathId::ZERO));
    assert!(paths.has_open_path());
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), extra));
    assert!(!paths.has_open_path());
}

#[derive(Clone)]
struct Clock;
impl sakuya_connection::clock::MonotonicClock for Clock {
    type Instant = Duration;
    type Sleep = core::future::Pending<()>;
    fn now(&self) -> Duration {
        unreachable!()
    }
    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }
    fn sleep_until(&self, _: Duration) -> Self::Sleep {
        unreachable!()
    }
    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

#[test]
fn unrepresentable_retention_deadlines_never_release_early() {
    for (now, pto) in [
        (Duration::MAX, Duration::from_secs(1)),
        (Duration::ZERO, Duration::MAX),
    ] {
        let reserved =
            PathBudget::new(core::num::NonZeroU64::new(2).unwrap(), parameter(0)).unwrap();
        let mut paths = Table::negotiate(
            Some(reserved),
            OnePathAtATime,
            parameter(0),
            ids(),
            ids(),
            12,
        )
        .unwrap()
        .unwrap();
        paths
            .receive_abandon(
                &mut PathAdmissions::default(),
                &abandon(0),
                now,
                pto,
                &Clock,
            )
            .unwrap();
        assert_eq!(
            paths.state(PathId::ZERO),
            Some(State::Retaining { until: None })
        );
        assert!(!paths.remove_settled(PathId::ZERO, Duration::MAX, |_| unreachable!()));
    }
}

#[test]
fn budget_includes_path_zero_and_can_reserve_capacity() {
    use super::budget::PathBudgetError;
    use core::num::NonZeroU64;
    let two = NonZeroU64::new(2).unwrap();
    assert_eq!(
        PathBudget::new(two, parameter(2)),
        Err(PathBudgetError::InitialLimit)
    );
    assert_eq!(
        PathBudget::new(two, None).unwrap().initial().get(),
        PathId::new(1)
    );
    assert_eq!(
        PathBudget::new(NonZeroU64::MAX, None),
        Err(PathBudgetError::TooManyPaths),
    );
    assert_eq!(budget(u32::MAX).initial().get(), PathId::MAX);
    assert_eq!(budget(0).initial().get(), PathId::ZERO);
}

#[test]
fn only_a_current_block_opens_one_reserved_slot_until_advertised() {
    let reserved = PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(10),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    let blocked = PathsBlockedFrame::new(field(0));
    assert!(paths.receive_paths_blocked(&blocked).unwrap());
    assert!(paths.receive_paths_blocked(&blocked).unwrap());
    assert!(!paths.local_open_blocked());
    assert_eq!(prepare(&mut paths), None);
    let first = paths.pending_max_path_id().unwrap();
    assert_eq!(first.maximum_path_id().get(), PathId::new(1));
    paths.sent_max_path_id(&first);
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert!(!paths.receive_paths_blocked(&blocked).unwrap());
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.local_open_blocked());
    let second = paths.pending_max_path_id().unwrap();
    assert_eq!(second.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&second);
    paths.sent_max_path_id(&first);
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
    assert!(!paths.local_open_blocked());
    assert_eq!(prepare(&mut paths), None);
}

#[test]
fn a_retaining_path_is_charged_until_removal_then_replaced_once() {
    let mut paths = table(1, 8);
    let path = prepare(&mut paths).unwrap();
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), path));
    assert!(!paths.local_open_blocked());
    let pto = Duration::from_secs(1);
    paths
        .receive_abandon(
            &mut PathAdmissions::default(),
            &abandon(1),
            Duration::ZERO,
            pto,
            &Clock,
        )
        .unwrap();
    assert!(!paths.local_open_blocked());
    assert!(!paths.remove_settled(path, pto, |_| unreachable!()));
    assert!(paths.pending_max_path_id().is_none());
    assert!(paths.remove_settled(path, pto * 3, |id| assert_eq!(id, path)));
    assert!(!paths.remove_settled(path, pto * 3, |_| unreachable!()));
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&grant);
    assert_eq!(prepare(&mut paths), Some(PathId::new(2)));
    assert_eq!(prepare(&mut paths), None);
    assert!(paths.retired(path));
}

#[test]
fn an_aggressive_policy_cannot_overcommit_or_reuse_path_ids() {
    #[derive(Debug)]
    struct All;
    impl PathLimitPolicy for All {
        fn increase(&mut self, _: Demand, _: PathId, _: PathId) -> PathId {
            PathId::MAX
        }
    }
    let reserved = PathBudget::new(core::num::NonZeroU64::new(4).unwrap(), parameter(0)).unwrap();
    let mut paths =
        Paths::<Duration, _>::negotiate(Some(reserved), All, parameter(20), ids(), ids(), 12)
            .unwrap()
            .unwrap();
    assert!(paths.local_open_blocked());
    let grant = paths.pending_max_path_id().unwrap();
    assert_eq!(grant.maximum_path_id().get(), PathId::new(3));
    paths.sent_max_path_id(&grant);
    assert!(!paths.local_open_blocked());
    assert_eq!(reserved.ceiling(PathId::MAX, 0), PathId::MAX);
}

#[test]
fn max_path_id_feedback_only_affects_the_latest_outstanding_increase() {
    let reserved = PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), parameter(0)).unwrap();
    let mut paths = Table::negotiate(
        Some(reserved),
        OnePathAtATime,
        parameter(10),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    assert!(paths.local_open_blocked());
    let first = paths.pending_max_path_id().unwrap();
    paths.sent_max_path_id(&first);
    paths.lost_max_path_id(PathId::new(1));
    assert_eq!(
        paths.pending_max_path_id().unwrap().maximum_path_id().get(),
        PathId::new(1)
    );
    assert!(paths.local_open_blocked());
    paths.delivered_max_path_id(PathId::new(1));
    let second = paths.pending_max_path_id().unwrap();
    assert_eq!(second.maximum_path_id().get(), PathId::new(2));
    paths.sent_max_path_id(&second);
    paths.lost_max_path_id(PathId::new(1));
    assert!(paths.pending_max_path_id().is_none());
    paths.lost_max_path_id(PathId::new(2));
    assert!(paths.pending_max_path_id().is_some());
    paths.delivered_max_path_id(PathId::new(2));
    paths.lost_max_path_id(PathId::new(2));
    assert!(paths.pending_max_path_id().is_none());
}

#[test]
fn only_live_admissions_can_allocate_a_receiver() {
    let mut admissions = PathAdmissions::default();
    let mut paths = table(4, 4);
    assert!(admissions.admit(&PathId::ZERO));
    assert!(!admissions.admit(&PathId::ZERO));
    assert!(!admissions.admit(&PathId::new(1)));
    assert_eq!(
        paths.prepare_next(
            NotConfirmed,
            PathId::MAX,
            &mut admissions,
            |_| -> Result<(), !> { unreachable!() }
        ),
        Ok(None)
    );
    assert_eq!(
        paths.prepare_next(Confirmed, PathId::MAX, &mut admissions, |_| Err(
            "queue full"
        )),
        Err("queue full")
    );
    assert!(!admissions.admit(&PathId::new(1)));

    let mut submitted = Vec::new();
    for _ in 0..3 {
        paths
            .prepare_next(Confirmed, PathId::MAX, &mut admissions, |id| {
                submitted.push(id);
                Ok::<_, !>(())
            })
            .unwrap();
    }
    assert!(paths.sent_abandon(&mut admissions, submitted[0]));
    paths
        .receive_abandon(
            &mut admissions,
            &abandon(2),
            Duration::ZERO,
            Duration::from_secs(1),
            &Clock,
        )
        .unwrap();
    assert!(!admissions.admit(&submitted[0]));
    assert!(!admissions.admit(&submitted[1]));
    assert!(admissions.admit(&submitted[2]));
    assert!(!admissions.admit(&submitted[2]));
    assert!(!admissions.admit(&PathId::new(4)));
    assert!(admissions.pending.is_empty());
}

#[test]
fn the_running_factory_sees_only_advertised_limits_and_cannot_exceed_them() {
    #[derive(Default)]
    struct Select {
        limit: u32,
        calls: Vec<(PathId, PathId, bool)>,
    }
    impl ConnectionIdFactory for Select {
        type Config = u32;
        fn new(limit: &u32) -> Self {
            Self {
                limit: *limit,
                ..Self::default()
            }
        }
    }
    impl MultipathConnectionIdsFactory for Select {
        fn prepare_up_to(&mut self, peer: PathId, local: PathId, confirmed: bool) -> PathId {
            self.calls.push((peer, local, confirmed));
            PathId::new(self.limit)
        }
    }
    let mut paths = Table::negotiate(
        Some(PathBudget::new(core::num::NonZeroU64::new(5).unwrap(), parameter(2)).unwrap()),
        OnePathAtATime,
        parameter(4),
        ids(),
        ids(),
        12,
    )
    .unwrap()
    .unwrap();
    let mut factory = Select::new(&u32::MAX);
    assert_eq!(
        paths.preparation_limit(NotConfirmed, &mut factory),
        PathId::ZERO
    );
    assert!(paths.local_open_blocked());
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(2)
    );
    let frame = paths.pending_max_path_id().unwrap();
    paths.sent_max_path_id(&frame);
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(3)
    );
    factory.limit = 1;
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut factory),
        PathId::new(1)
    );
    assert_eq!(
        factory.calls,
        [
            (PathId::new(4), PathId::new(2), false),
            (PathId::new(4), PathId::new(2), true),
            (PathId::new(4), PathId::new(3), true),
            (PathId::new(4), PathId::new(3), true),
        ]
    );
    let mut builtin = SequenceMapConnectionIdFactory::new(&Default::default());
    assert_eq!(
        paths.preparation_limit(Confirmed, &mut builtin),
        PathId::new(3)
    );
    assert_eq!(
        table(5, 1).preparation_limit(Confirmed, &mut builtin),
        PathId::new(1)
    );
}

#[test]
fn losing_a_local_abandon_repeats_its_reason_without_restarting_closure() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;
    let mut paths = table(1, 1);
    let mut admissions = PathAdmissions::default();
    let path = prepare(&mut paths).unwrap();
    assert!(paths.request_abandon(path, APPLICATION_ABANDON_PATH));
    assert!(!paths.request_abandon(path, TransportErrorCode::NO_ERROR));
    let frame = paths.pending_abandonments().next().unwrap();
    assert_eq!(frame.error_code().get(), APPLICATION_ABANDON_PATH);
    assert!(paths.wrote_abandon(&mut admissions, &frame));
    assert_eq!(paths.state(path), Some(State::AwaitingPeer));
    assert_eq!(paths.pending_abandonments().count(), 0);
    paths.lost_abandon(path);
    assert_eq!(paths.pending_abandonments().collect::<Vec<_>>(), [frame]);
    assert!(!paths.wrote_abandon(&mut admissions, &frame));
    paths.delivered_abandon(path);
    paths.lost_abandon(path);
    assert_eq!(paths.pending_abandonments().count(), 0);
    // A transport ACK alone never releases local IDs.
    assert_eq!(paths.state(path), Some(State::AwaitingPeer));
    assert_eq!(
        paths
            .receive_abandon(
                &mut admissions,
                &abandon(1),
                Duration::ZERO,
                Duration::from_secs(1),
                &Clock
            )
            .unwrap(),
        Abandonment::Answered
    );
    assert_eq!(paths.pending_abandonments().count(), 0);
}

#[test]
fn an_unused_path_still_owes_one_reply_without_a_receiver() {
    let mut paths = table(1, 0);
    let mut admissions = PathAdmissions::default();
    for expected in [Abandonment::Respond, Abandonment::Ignore] {
        assert_eq!(
            paths
                .receive_abandon(
                    &mut admissions,
                    &abandon(1),
                    Duration::ZERO,
                    Duration::from_secs(1),
                    &Clock
                )
                .unwrap(),
            expected
        );
    }
    let key = PathId::new(1);
    assert_eq!(paths.state(key), None);
    assert_eq!(
        paths.pending_abandonments().collect::<Vec<_>>(),
        [abandon(1)]
    );
    assert!(!paths.wrote_abandon(&mut admissions, &abandon(1)));
    paths.lost_abandon(key);
    assert_eq!(paths.pending_abandonments().count(), 1);
    paths.delivered_abandon(key);
    assert_eq!(paths.pending_abandonments().count(), 0);
    assert!(paths.retired(key));
}

#[test]
fn hints_never_follow_a_superseded_limit_or_a_missing_connection_id() {
    let mut paths = table(3, 0);
    assert!(paths.request_path_id());
    assert!(!paths.request_path_id());
    assert_eq!(
        paths.pending_paths_blocked(),
        Some(PathsBlockedFrame::new(field(0)))
    );
    paths.sent_paths_blocked();
    assert!(!paths.request_path_id());
    paths.lost_paths_blocked(PathId::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(paths.request_path_id());
    paths.delivered_paths_blocked(PathId::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(!paths.request_path_id());

    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(1)))
        .unwrap();
    assert!(!paths.request_path_id());
    assert_eq!(prepare(&mut paths), Some(PathId::new(1)));
    assert!(!paths.request_path_id());
    assert!(paths.validated(PathId::new(1)));
    assert!(paths.request_path_id());
    paths.delivered_paths_blocked(PathId::ZERO);
    assert_eq!(
        paths.pending_paths_blocked(),
        Some(PathsBlockedFrame::new(field(1)))
    );
    paths
        .receive_max_path_id(&MaxPathIdFrame::new(field(2)))
        .unwrap();
    paths.lost_paths_blocked(PathId::new(1));
    assert!(paths.pending_paths_blocked().is_none());
}

#[test]
fn a_first_id_hint_is_only_for_a_prepared_path_without_any_disclosure() {
    let mut paths = table(3, 3);
    let target = PathId::new(1);
    let early = PathId::new(2);
    assert!(!paths.need_first_peer_id(PathId::ZERO));
    assert!(!paths.need_first_peer_id(target));
    paths.received_peer_id(early);
    assert_eq!(prepare(&mut paths), Some(target));
    assert_eq!(prepare(&mut paths), Some(early));
    assert!(!paths.need_first_peer_id(early));
    assert!(paths.need_first_peer_id(target));
    assert!(!paths.need_first_peer_id(target));
    let hint = paths.pending_first_ids().next().unwrap();
    assert_eq!(hint.path_id().get(), target);
    assert_eq!(hint.next_sequence_number().get(), VarInt::ZERO);
    assert!(paths.pending_paths_blocked().is_none());
    assert!(paths.pending_max_path_id().is_none());
    paths.sent_first_id_hint(target);
    paths.lost_first_id_hint(target);
    assert!(paths.need_first_peer_id(target));
    paths.delivered_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
    assert!(paths.pending_first_ids().next().is_none());
    paths.received_peer_id(target);
    paths.lost_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
    assert!(paths.sent_abandon(&mut PathAdmissions::default(), target));
    paths.delivered_first_id_hint(target);
    assert!(!paths.need_first_peer_id(target));
}

#[test]
fn a_peer_disclosure_or_abandonment_withdraws_only_its_own_hint() {
    let mut paths = table(2, 2);
    let first = prepare(&mut paths).unwrap();
    let second = prepare(&mut paths).unwrap();
    assert!(paths.need_first_peer_id(first));
    assert!(paths.need_first_peer_id(second));
    assert_eq!(paths.pending_first_ids().count(), 2);
    paths.received_peer_id(first);
    assert_eq!(
        paths.pending_first_ids().next().unwrap().path_id().get(),
        second
    );
    paths
        .receive_abandon(
            &mut PathAdmissions::default(),
            &abandon(2),
            Duration::ZERO,
            Duration::from_secs(1),
            &Clock,
        )
        .unwrap();
    assert!(paths.pending_first_ids().next().is_none());
}
