use super::*;
use crate::paths::{
    PathAdmissions,
    budget::{OnePathAtATime, PathBudget},
};
use sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed;
use sakuya_wire_multipath::{
    frame::path_abandon::PathAbandonFrame, transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::connection_id::ConnectionId;

const AVAILABLE_TYPE: VarInt = VarInt::from_u32(0x3e77);

fn id(path: u32) -> PathId {
    PathId::new(path)
}

fn number(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

/// A negotiated table whose budget holds `limit + 1` paths, both limits at
/// `limit`, and the IDs up to `prepared` prepared.
fn table(limit: u32, prepared: u32) -> Paths {
    let cid = ConnectionId::new(b"cid").unwrap();
    let parameter = Some(InitialMaxPathId::new(id(limit)));
    let budget = PathBudget::new(
        core::num::NonZeroU64::new(u64::from(limit) + 1).unwrap(),
        None,
    )
    .unwrap();
    let mut paths = Paths::negotiate(Some(budget), OnePathAtATime, parameter, cid, cid, 12)
        .unwrap()
        .unwrap();
    for _ in 0..prepared {
        paths
            .prepare_next(
                Confirmed,
                PathId::MAX,
                &mut PathAdmissions::default(),
                |_| Ok::<_, !>(()),
            )
            .unwrap()
            .unwrap();
    }
    paths
}

fn pending(paths: &Paths) -> Vec<PendingPathStatus> {
    paths.pending_path_statuses().collect()
}

fn receive(
    paths: &mut Paths,
    path: u32,
    status: PathStatus,
    sequence: u32,
) -> Result<PeerStatusChange, ConnectionError> {
    paths.receive_path_status(id(path), status, number(sequence), AVAILABLE_TYPE)
}

#[test]
fn the_first_local_status_has_sequence_zero_and_a_change_takes_the_next_number() {
    let mut paths = table(2, 1);
    assert_eq!(
        paths.statuses(id(1)),
        Some(PathStatuses {
            local: None,
            peer: None
        })
    );
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Backup),
        LocalStatusOutcome::Queued
    );
    assert_eq!(
        pending(&paths),
        [PendingPathStatus {
            path: id(1),
            status: PathStatus::Backup,
            sequence: number(0)
        }]
    );
    // The same value again does nothing, queued or not.
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Backup),
        LocalStatusOutcome::Unchanged
    );
    assert_eq!(pending(&paths).len(), 1);
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Available),
        LocalStatusOutcome::Queued
    );
    // The new one replaces the queued one.
    assert_eq!(
        pending(&paths),
        [PendingPathStatus {
            path: id(1),
            status: PathStatus::Available,
            sequence: number(1)
        }]
    );
    assert_eq!(
        paths.statuses(id(1)).unwrap().local,
        Some(PathStatus::Available)
    );
    // Each path has its own sequence numbers.
    assert_eq!(
        paths.set_local_status(id(0), PathStatus::Backup),
        LocalStatusOutcome::Queued
    );
    assert_eq!(pending(&paths).len(), 2);
    assert!(
        pending(&paths)
            .iter()
            .any(|status| status.path == id(0) && status.sequence == number(0))
    );
}

#[test]
fn a_written_status_is_in_flight_and_only_the_latest_sequence_settles() {
    let mut paths = table(2, 1);
    paths.set_local_status(id(1), PathStatus::Backup);
    assert!(paths.awaits_path_status(id(1), PathStatus::Backup, number(0)));
    assert!(!paths.awaits_path_status(id(1), PathStatus::Available, number(0)));
    paths.sent_path_status(id(1), number(0));
    assert!(pending(&paths).is_empty());
    assert!(!paths.awaits_path_status(id(1), PathStatus::Backup, number(0)));
    // A change supersedes the one in flight.
    paths.set_local_status(id(1), PathStatus::Available);
    assert!(!paths.lost_path_status(id(1), number(0)));
    paths.delivered_path_status(id(1), number(0));
    assert_eq!(pending(&paths).len(), 1);
    paths.sent_path_status(id(1), number(1));
    // Nothing is written twice before feedback.
    paths.sent_path_status(id(1), number(0));
    assert!(pending(&paths).is_empty());
    assert!(paths.lost_path_status(id(1), number(1)));
    assert_eq!(pending(&paths).len(), 1);
    assert!(!paths.lost_path_status(id(1), number(1)));
    // A late acknowledgment cancels the queued retransmission.
    paths.delivered_path_status(id(1), number(1));
    assert!(pending(&paths).is_empty());
    assert!(!paths.lost_path_status(id(1), number(1)));
    assert_eq!(
        paths.statuses(id(1)).unwrap().local,
        Some(PathStatus::Available)
    );
    // The same value again does not queue anything.
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Available),
        LocalStatusOutcome::Unchanged
    );
    assert!(pending(&paths).is_empty());
}

#[test]
fn a_status_can_only_be_set_for_a_path_this_endpoint_holds() {
    let mut paths = table(3, 2);
    // Path 0 ended, path 1 and 2 are abandoned, and path 3 is below the
    // limit but not yet used.
    paths.sent_abandon(&mut PathAdmissions::default(), id(2));
    assert_eq!(paths.target(id(2)), PathIdStatus::Held);
    assert_eq!(paths.target(id(3)), PathIdStatus::Unused);
    paths.sent_abandon(&mut PathAdmissions::default(), id(1));
    paths.release_slot(id(0));
    assert_eq!(paths.target(id(0)), PathIdStatus::Ended);
    for path in [0, 1, 2, 3, 4, 100] {
        assert_eq!(
            paths.set_local_status(id(path), PathStatus::Backup),
            LocalStatusOutcome::NotHeld,
            "path {path}"
        );
        assert_eq!(paths.statuses(id(path)), None);
    }
    assert!(pending(&paths).is_empty());
}

#[test]
fn an_exhausted_sequence_space_is_reported_without_changing_the_record() {
    let mut paths = table(1, 1);
    paths.path_statuses.store_local(
        id(1),
        LocalStatus {
            status: PathStatus::Available,
            sequence: VarInt::MAX,
            delivery: Advertisement::Delivered,
        },
    );
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Backup),
        LocalStatusOutcome::SequenceExhausted
    );
    assert_eq!(
        paths.set_local_status(id(1), PathStatus::Available),
        LocalStatusOutcome::Unchanged
    );
    assert_eq!(
        paths.statuses(id(1)).unwrap().local,
        Some(PathStatus::Available)
    );
    assert!(pending(&paths).is_empty());
}

#[test]
fn a_peer_status_above_the_local_limit_is_a_protocol_violation() {
    let mut paths = table(2, 1);
    let error = receive(&mut paths, 3, PathStatus::Backup, 0).unwrap_err();
    assert!(matches!(
        error,
        ConnectionError::PathLimitExceeded { path, limit, .. } if path == id(3) && limit == id(2)
    ));
    // The limit itself names an ID not in use yet, which is allowed.
    assert_eq!(
        receive(&mut paths, 2, PathStatus::Backup, 0).unwrap(),
        PeerStatusChange::Changed
    );
}

#[test]
fn an_older_or_repeated_peer_sequence_number_is_ignored() {
    let mut paths = table(2, 1);
    assert_eq!(paths.statuses(id(1)).unwrap().peer, None);
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Backup, 5).unwrap(),
        PeerStatusChange::Changed
    );
    // Reordered: 3 arrives after 5.
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Available, 3).unwrap(),
        PeerStatusChange::Unchanged
    );
    // The same number with another value is ignored too.
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Available, 5).unwrap(),
        PeerStatusChange::Unchanged
    );
    assert_eq!(
        paths.statuses(id(1)).unwrap().peer,
        Some(PathStatus::Backup)
    );
    // A newer number repeating the value changes nothing for the caller.
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Backup, 6).unwrap(),
        PeerStatusChange::Unchanged
    );
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Available, 7).unwrap(),
        PeerStatusChange::Changed
    );
    assert_eq!(
        paths.statuses(id(1)).unwrap().peer,
        Some(PathStatus::Available)
    );
    // The sequence numbers of another path are compared on their own.
    assert_eq!(
        receive(&mut paths, 0, PathStatus::Backup, 0).unwrap(),
        PeerStatusChange::Changed
    );
    // The peer's status never touches this endpoint's own.
    assert_eq!(paths.statuses(id(1)).unwrap().local, None);
    assert!(pending(&paths).is_empty());
}

#[test]
fn a_peer_can_mark_an_unused_id_before_the_path_is_prepared() {
    let mut paths = table(2, 0);
    assert_eq!(paths.target(id(1)), PathIdStatus::Unused);
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Backup, 2).unwrap(),
        PeerStatusChange::Changed
    );
    assert_eq!(paths.statuses(id(1)), None);
    assert_eq!(
        paths
            .prepare_next(
                Confirmed,
                PathId::MAX,
                &mut PathAdmissions::default(),
                |_| Ok::<_, !>(())
            )
            .unwrap(),
        Some(id(1))
    );
    assert_eq!(
        paths.statuses(id(1)),
        Some(PathStatuses {
            local: None,
            peer: Some(PathStatus::Backup)
        })
    );
    // The recorded sequence number is kept.
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Available, 2).unwrap(),
        PeerStatusChange::Unchanged
    );
}

#[test]
fn a_peer_status_for_an_abandoned_or_ended_path_is_ignored() {
    let mut paths = table(3, 2);
    paths.sent_abandon(&mut PathAdmissions::default(), id(1));
    // An unused ID abandoned out of order.
    paths.sent_abandon(&mut PathAdmissions::default(), id(3));
    assert_eq!(paths.target(id(1)), PathIdStatus::Held);
    assert_eq!(paths.target(id(3)), PathIdStatus::Held);
    for path in [1, 3] {
        assert_eq!(
            receive(&mut paths, path, PathStatus::Backup, 0).unwrap(),
            PeerStatusChange::Unchanged
        );
    }
    paths.release_slot(id(1));
    assert_eq!(paths.target(id(1)), PathIdStatus::Ended);
    assert_eq!(
        receive(&mut paths, 1, PathStatus::Backup, 1).unwrap(),
        PeerStatusChange::Unchanged
    );
    assert!(paths.path_statuses.records.is_empty());
}

#[test]
fn abandonment_and_the_end_of_an_entry_drop_the_records_of_the_path() {
    let mut paths = table(3, 2);
    for path in [1, 2] {
        paths.set_local_status(id(path), PathStatus::Backup);
        receive(&mut paths, path, PathStatus::Available, 4).unwrap();
    }
    // An unused ID has a peer record.
    receive(&mut paths, 3, PathStatus::Backup, 0).unwrap();
    assert_eq!(pending(&paths).len(), 2);
    // This endpoint abandons path 1, the peer abandons the path 2.
    paths.sent_abandon(&mut PathAdmissions::default(), id(1));
    assert_eq!(paths.statuses(id(1)), None);
    assert_eq!(pending(&paths).len(), 1);
    let frame = PathAbandonFrame::new(
        VarIntField::shortest(id(2)),
        VarIntField::shortest(sakuya_wire_v1::transport_error::TransportErrorCode::NO_ERROR),
    );
    paths
        .receive_abandon(&mut PathAdmissions::default(), &frame)
        .unwrap();
    assert_eq!(paths.statuses(id(2)), None);
    assert!(pending(&paths).is_empty());
    assert_eq!(paths.path_statuses.pending, 0);
    // The abandonment of an unused ID drops its record.
    paths.sent_abandon(&mut PathAdmissions::default(), id(3));
    assert!(paths.path_statuses.records.is_empty());
    // The entries end later, and nothing is left or comes back.
    for path in [1, 2, 3] {
        paths.release_slot(id(path));
        assert_eq!(paths.statuses(id(path)), None);
    }
    assert!(paths.path_statuses.records.is_empty());
}

#[test]
fn the_records_stay_within_the_budget_however_many_ids_the_peer_names() {
    let mut paths = table(3, 1);
    for path in 0..=3 {
        receive(&mut paths, path, PathStatus::Backup, 0).unwrap();
    }
    for path in 4..100 {
        receive(&mut paths, path, PathStatus::Backup, 0).unwrap_err();
    }
    assert_eq!(paths.path_statuses.records.len(), 4);
}

#[test]
fn only_a_live_path_has_a_pending_frame_and_the_count_follows_the_records() {
    let mut paths = table(3, 3);
    for path in 0..=3 {
        paths.set_local_status(id(path), PathStatus::Backup);
    }
    assert_eq!(paths.path_statuses.pending, 4);
    assert_eq!(pending(&paths).len(), 4);
    paths.sent_path_status(id(2), number(0));
    assert_eq!(paths.path_statuses.pending, 3);
    paths.lost_path_status(id(2), number(0));
    assert_eq!(paths.path_statuses.pending, 4);
    paths.set_local_status(id(2), PathStatus::Available);
    assert_eq!(paths.path_statuses.pending, 4);
    paths.sent_abandon(&mut PathAdmissions::default(), id(2));
    assert_eq!(paths.path_statuses.pending, 3);
    let paths_listed = pending(&paths)
        .iter()
        .map(|status| status.path)
        .collect::<Vec<_>>();
    assert_eq!(paths_listed, [id(0), id(1), id(3)]);
}

#[test]
fn a_pending_status_becomes_the_frame_of_its_value() {
    let mut paths = table(1, 1);
    paths.set_local_status(id(1), PathStatus::Available);
    let [status] = pending(&paths)[..] else {
        panic!()
    };
    assert_eq!(
        status.intent(),
        PathControlIntent::PathStatusAvailable(PathStatusAvailableFrame::new(
            VarIntField::shortest(id(1)),
            VarIntField::shortest(number(0))
        ))
    );
    paths.set_local_status(id(1), PathStatus::Backup);
    let [status] = pending(&paths)[..] else {
        panic!()
    };
    assert_eq!(
        status.intent(),
        PathControlIntent::PathStatusBackup(PathStatusBackupFrame::new(
            VarIntField::shortest(id(1)),
            VarIntField::shortest(number(1))
        ))
    );
}
