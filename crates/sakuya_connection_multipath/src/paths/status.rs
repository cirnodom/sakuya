//! The usage preference each endpoint expressed for a path ID with
//! PATH_STATUS_AVAILABLE and PATH_STATUS_BACKUP (RFC 10069 §3.3, §4.3).
//!
//! The table only records and exchanges the preferences. It neither acts on
//! the peer's nor chooses this endpoint's own.

use super::{Advertisement, ConnectionError, PathId, PathIdStatus, PathLimitPolicy, Paths, VarInt};
use crate::frames::control::PathControlIntent;
use alloc::collections::BTreeMap;
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::frame::path_status::{PathStatusAvailableFrame, PathStatusBackupFrame};

/// A path's usage preference (RFC 10069 §3.3). Each endpoint expresses its
/// own, independently of the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathStatus {
    /// PATH_STATUS_AVAILABLE: the endpoint suggests that its peer use its
    /// own logic to split traffic among the available paths.
    Available,
    /// PATH_STATUS_BACKUP: the endpoint suggests that its peer send nothing
    /// on the path while another path is available and usable.
    Backup,
}

/// The preferences expressed for one path ID. An endpoint that never
/// expressed one has an unknown preference (RFC 10069 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PathStatuses {
    /// The preference this endpoint expressed, if it did. It is the value
    /// the endpoint set, whether or not the peer received it yet.
    pub local: Option<PathStatus>,
    /// The preference the peer expressed, if it did. It is the value of
    /// the frame with the highest sequence number received.
    pub peer: Option<PathStatus>,
}

/// What [`Paths::set_local_status`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only the entry points of a later step set a status"
    )
)]
pub(crate) enum LocalStatusOutcome {
    /// The path already has this local status. Nothing was done.
    Unchanged,
    /// The status changed and a frame of it is pending.
    Queued,
    /// This endpoint does not hold the path ID as a prepared or open path.
    NotHeld,
    /// The path's status sequence numbers ran out, so no further status
    /// can be sent for the path.
    SequenceExhausted,
}

/// What [`Paths::receive_path_status`] did to the peer's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerStatusChange {
    /// The peer's status value for the path is now another one, or its
    /// first.
    Changed,
    /// The frame was outdated or for a path that no longer takes status, or
    /// repeated the status value already recorded.
    Unchanged,
}

/// A local status waiting to be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingPathStatus {
    pub path: PathId,
    pub status: PathStatus,
    pub sequence: VarInt,
}

impl PendingPathStatus {
    /// The frame, in a plan.
    pub(crate) fn intent(self) -> PathControlIntent {
        let path = VarIntField::shortest(self.path);
        let sequence = VarIntField::shortest(self.sequence);
        match self.status {
            PathStatus::Available => PathControlIntent::PathStatusAvailable(
                PathStatusAvailableFrame::new(path, sequence),
            ),
            PathStatus::Backup => {
                PathControlIntent::PathStatusBackup(PathStatusBackupFrame::new(path, sequence))
            }
        }
    }
}

// The latest status this endpoint expressed, and how far it got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalStatus {
    status: PathStatus,
    // Starts at zero and grows by one with each change of the status. The
    // feedback of an older number never matters.
    sequence: VarInt,
    delivery: Advertisement,
}

impl LocalStatus {
    fn is_pending(self) -> bool {
        self.delivery == Advertisement::Pending
    }
}

// The status in the frame with the highest sequence number received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerStatus {
    status: PathStatus,
    sequence: VarInt,
}

// The two endpoints express their preferences independently, so neither
// side's presence says anything about the other's.
#[derive(Clone, Copy, Debug, Default)]
struct PathRecord {
    local: Option<LocalStatus>,
    peer: Option<PeerStatus>,
}

/// One record for each path ID with an expressed preference.
///
/// The table's budget bounds the records. A local record only exists for a
/// prepared or open path, and a peer record for such a path or for an
/// unused ID not above the local limit; the table drops both when either
/// endpoint abandons the ID, and never takes another for an abandoned or
/// ended one. Every such ID holds a slot of the budget (`held`) or is
/// ahead of the preparation cursor and below the limit
/// `PathBudget::ceiling` allows, which charges a slot for each one. So the
/// records are at most the budget's capacity, and a peer cannot make the
/// table grow by naming path IDs.
#[derive(Default, Debug)]
pub(super) struct PathStatusRecords {
    records: BTreeMap<PathId, PathRecord>,
    // Avoid scanning all records when no frame is pending.
    pending: usize,
}

impl PathStatusRecords {
    fn local(&self, path: PathId) -> Option<LocalStatus> {
        self.records.get(&path)?.local
    }

    // The local status, if its sequence number is the latest.
    fn latest(&self, path: PathId, sequence: VarInt) -> Option<LocalStatus> {
        self.local(path).filter(|local| local.sequence == sequence)
    }

    fn store_local(&mut self, path: PathId, next: LocalStatus) {
        let record = self.records.entry(path).or_default();
        let was_pending = record.local.is_some_and(LocalStatus::is_pending);
        record.local = Some(next);
        // A pending record was counted.
        self.pending = self.pending - usize::from(was_pending) + usize::from(next.is_pending());
    }

    fn store_peer(
        &mut self,
        path: PathId,
        status: PathStatus,
        sequence: VarInt,
    ) -> PeerStatusChange {
        let record = self.records.entry(path).or_default();
        let before = record.peer;
        // §4.3: ignore a frame no newer than the latest received.
        if before.is_some_and(|before| before.sequence >= sequence) {
            return PeerStatusChange::Unchanged;
        }
        record.peer = Some(PeerStatus { status, sequence });
        if before.map(|before| before.status) == Some(status) {
            PeerStatusChange::Unchanged
        } else {
            PeerStatusChange::Changed
        }
    }

    /// Drop the path's records. A path ID is never reused, so nothing
    /// remains to say it was once there.
    pub(super) fn forget(&mut self, path: PathId) {
        if let Some(record) = self.records.remove(&path)
            && record.local.is_some_and(LocalStatus::is_pending)
        {
            self.pending -= 1;
        }
    }
}

impl<P> Paths<P> {
    /// The preferences expressed for a path ID. The table keeps them while
    /// this endpoint holds the ID as a prepared or open path, and neither
    /// endpoint has abandoned it: otherwise `None`.
    pub fn statuses(&self, path: PathId) -> Option<PathStatuses> {
        let PathIdStatus::Live(_) = self.target(path) else {
            return None;
        };
        let record = self.path_statuses.records.get(&path).copied();
        Some(PathStatuses {
            local: record
                .and_then(|record| record.local)
                .map(|local| local.status),
            peer: record
                .and_then(|record| record.peer)
                .map(|peer| peer.status),
        })
    }

    /// Set this endpoint's status for a path ID (RFC 10069 §3.3). A change
    /// takes the next sequence number, the first one zero, and queues a
    /// frame. The frame it supersedes is not sent again if it is lost.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the entry points of a later step set a status"
        )
    )]
    pub(crate) fn set_local_status(
        &mut self,
        path: PathId,
        status: PathStatus,
    ) -> LocalStatusOutcome {
        if !matches!(self.target(path), PathIdStatus::Live(_)) {
            return LocalStatusOutcome::NotHeld;
        }
        let sequence = match self.path_statuses.local(path) {
            None => VarInt::ZERO,
            Some(local) if local.status == status => return LocalStatusOutcome::Unchanged,
            Some(local) => match local.sequence.checked_add(VarInt::from_u32(1)) {
                Some(next) => next,
                None => return LocalStatusOutcome::SequenceExhausted,
            },
        };
        self.path_statuses.store_local(
            path,
            LocalStatus {
                status,
                sequence,
                delivery: Advertisement::Pending,
            },
        );
        LocalStatusOutcome::Queued
    }

    /// The statuses waiting for transmission, including after loss. Each
    /// is for a prepared or open path, whose ID the peer's limit allows.
    pub(crate) fn pending_path_statuses(&self) -> impl Iterator<Item = PendingPathStatus> + '_ {
        self.path_statuses
            .records
            .iter()
            .filter_map(|(&path, record)| {
                let local = record.local.filter(|local| local.is_pending())?;
                matches!(self.target(path), PathIdStatus::Live(_)).then_some(PendingPathStatus {
                    path,
                    status: local.status,
                    sequence: local.sequence,
                })
            })
            .take(self.path_statuses.pending)
    }

    /// Whether the status is the path's latest and waits for transmission.
    pub(crate) fn awaits_path_status(
        &self,
        path: PathId,
        status: PathStatus,
        sequence: VarInt,
    ) -> bool {
        self.path_statuses
            .latest(path, sequence)
            .is_some_and(|local| local.is_pending() && local.status == status)
    }

    /// The frame of the path's latest status was written.
    pub(crate) fn sent_path_status(&mut self, path: PathId, sequence: VarInt) {
        if let Some(local) = self.path_statuses.latest(path, sequence)
            && local.is_pending()
        {
            self.path_statuses.store_local(
                path,
                LocalStatus {
                    delivery: Advertisement::InFlight,
                    ..local
                },
            );
        }
    }

    /// A late acknowledgment also cancels a queued retransmission. An older
    /// status is no longer of interest.
    pub(crate) fn delivered_path_status(&mut self, path: PathId, sequence: VarInt) {
        if let Some(local) = self.path_statuses.latest(path, sequence) {
            self.path_statuses.store_local(
                path,
                LocalStatus {
                    delivery: Advertisement::Delivered,
                    ..local
                },
            );
        }
    }

    /// Requeue only the path's latest status (RFC 10069 §4.3). Return
    /// whether it is pending again.
    pub(crate) fn lost_path_status(&mut self, path: PathId, sequence: VarInt) -> bool {
        match self.path_statuses.latest(path, sequence) {
            Some(local) if local.delivery == Advertisement::InFlight => {
                self.path_statuses.store_local(
                    path,
                    LocalStatus {
                        delivery: Advertisement::Pending,
                        ..local
                    },
                );
                true
            }
            _ => false,
        }
    }
}

impl<P: PathLimitPolicy> Paths<P> {
    /// Record the peer's status for a path ID from a PATH_STATUS_AVAILABLE
    /// or PATH_STATUS_BACKUP frame of type `frame_type`. Frames may arrive
    /// out of order: one with a sequence number no higher than the highest
    /// received for the ID is ignored (§4.3). So is one for a path either
    /// endpoint abandoned or whose entry ended. An ID below the limit can
    /// be marked before it is in use (§4.3).
    ///
    /// # Errors
    ///
    /// A path ID above the advertised local maximum violates §4.
    pub(crate) fn receive_path_status(
        &mut self,
        path: PathId,
        status: PathStatus,
        sequence: VarInt,
        frame_type: VarInt,
    ) -> Result<PeerStatusChange, ConnectionError> {
        self.check_limit(path, frame_type)?;
        Ok(match self.target(path) {
            PathIdStatus::Live(_) | PathIdStatus::Unused => {
                self.path_statuses.store_peer(path, status, sequence)
            }
            PathIdStatus::Held | PathIdStatus::Ended => PeerStatusChange::Unchanged,
        })
    }
}

#[cfg(test)]
mod tests;
