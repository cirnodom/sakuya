//! Framing for application acknowledgments, path control and connection IDs.
//!
//! The path named in a frame owns its state, even when a different path's
//! packet carries the frame. The packet summary keeps the same target so
//! that later feedback reaches the original owner.

#[doc(hidden)]
pub mod control;

use core::{marker::PhantomData, ops::Sub, time::Duration};
use sakuya_connection::{
    connection_id::{
        ConnectionIdFramesSpec, NewConnectionId,
        local::{
            NewConnectionIdIntent, NewConnectionIdSummary, PendingNewConnectionId,
            PendingNewConnectionIds, RetiredByPeerViolationError, supply_new_connection_id_with,
        },
        sequence_map::{
            PendingRetireConnectionId, PendingRetireConnectionIds, supply_retire_connection_id_with,
        },
        violation::NewConnectionIdViolationError,
    },
    feedback::InjectSummary,
    v1::{
        ack::AckError,
        feedback::AckSummary,
        send::{
            AckFrameState, ApplicationAckSpec, RetireConnectionIdIntent, RetireConnectionIdSummary,
            supply_ack_with,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_multipath::{
    frame::{
        path_ack::PathAckFrame,
        path_connection_id::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame},
    },
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::frame::{
    ack::AckFrame,
    new_connection_id::NewConnectionIdFrame,
    write::{AckOnlyClass, InFlightClass},
};

use crate::{
    error::{ConnectionError, PathAckSnafu, PathNewConnectionIdSnafu, PathRetireConnectionIdSnafu},
    paths::{PathIdStatus, Paths},
};
use snafu::ResultExt;

/// Multipath support announced by the peer, in addition to earlier parts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerSupport<S> {
    /// Support reported by the previous part of the protocol fold.
    pub previous: S,
    /// Absent for a peer that did not offer multipath in this handshake.
    pub initial_max_path_id: Option<InitialMaxPathId>,
}

/// A frame's effect on the logical path it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathSummary<S> {
    /// The owner of the frame state, independent of the packet's path.
    pub path: PathId,
    /// The same feedback the underlying acknowledgment or ID strategy uses.
    pub summary: S,
}

/// Application acknowledgment framing with RFC 10069 §4.1 support.
pub struct MultipathApplicationAck<Prev>(PhantomData<fn() -> Prev>);

impl<Prev: ApplicationAckSpec> ApplicationAckSpec for MultipathApplicationAck<Prev> {
    type PeerSupport = PeerSupport<Prev::PeerSupport>;
}

pub(crate) fn unsent_ack(frame: &PathAckFrame) -> AckError {
    AckError::UnsentPacketAcknowledged {
        space: ApplicationData,
        largest: frame.ack().largest_acknowledged().get(),
        next: sakuya_wire_v1::packet_number::PacketNumber::ZERO,
        ecn_counts: frame.ack().ecn_counts().is_some(),
    }
}

/// Check a PATH_ACK against the table. An absent result means the path
/// has ended and the frame must be ignored; otherwise, whether its target
/// may lack a packet number space because the path was abandoned.
pub(crate) fn checked_ack(
    paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
    frame: &PathAckFrame,
) -> Result<Option<bool>, ConnectionError> {
    let path = frame.path_id().get();
    paths.check_limit(path, frame.type_value())?;
    match paths.target(path) {
        PathIdStatus::Live(_) => Ok(Some(false)),
        // A retained journal still checks the ACK, if there is one.
        PathIdStatus::Held => Ok(Some(true)),
        PathIdStatus::Ended => Ok(None),
        // Even packet zero is unsent. A PATH_ACK never creates an entry.
        PathIdStatus::Unused => Err(unsent_ack(frame)).context(PathAckSnafu {
            path,
            ecn_counts: frame.ack().ecn_counts().is_some(),
        }),
    }
}

impl<Prev: ApplicationAckSpec> MultipathApplicationAck<Prev> {
    /// Process an acknowledgment in the target packet number space.
    /// Retained journals can still settle outstanding packets (§3.4.3).
    ///
    /// # Errors
    ///
    /// The target exceeds the local limit or its ACK processing failed.
    pub fn receive(
        paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
        frame: &PathAckFrame,
        acknowledge: impl FnOnce(PathId, &AckFrame) -> Result<(), AckError>,
    ) -> Result<(), ConnectionError> {
        if checked_ack(paths, frame)?.is_none() {
            return Ok(());
        }
        let path = frame.path_id().get();
        acknowledge(path, frame.ack()).context(PathAckSnafu {
            path,
            ecn_counts: frame.ack().ecn_counts().is_some(),
        })
    }

    /// Write a PATH_ACK for the target's application data packet number
    /// space. Count the path ID when fitting ranges to the packet.
    pub fn supply<A, I, W, P, Idx>(
        path: PathId,
        state: &mut A,
        now: I,
        packet: OpenPacket<W, AckOnlyClass, P>,
    ) -> Supplied<W, AckOnlyClass, P>
    where
        A: AckFrameState<I>,
        I: Copy + Ord + Sub<Output = Duration>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<PathSummary<AckSummary<I>>, Idx>,
        P: PacketPosition,
    {
        supply_ack_with(
            state,
            now,
            ApplicationData,
            packet,
            |ack| PathAckFrame::new(VarIntField::shortest(path), ack),
            |largest, before| PathSummary {
                path,
                summary: AckSummary { largest, before },
            },
        )
    }
}

// Separate the table loan from the target loan. An absent result here
// means the path was abandoned or has ended and the frame must be ignored,
// even later in the packet that carried the PATH_ABANDON.
pub(crate) fn checked_disclosure(
    paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
    frame: &PathNewConnectionIdFrame,
) -> Result<Option<NewConnectionId>, ConnectionError> {
    let path = frame.path_id().get();
    paths.check_limit(path, frame.type_value())?;
    if paths.ignores_ids(path) {
        return Ok(None);
    }
    Ok(Some(received_id(frame)))
}

fn received_id(frame: &PathNewConnectionIdFrame) -> NewConnectionId {
    let common = NewConnectionIdFrame::new(
        frame.sequence_number(),
        frame.retire_prior_to(),
        frame.connection_id(),
        frame.stateless_reset_token(),
    )
    .expect("PATH_NEW_CONNECTION_ID already checked Retire Prior To");
    NewConnectionId::from(&common)
}

// As for a disclosure, an abandoned path ignores it.
pub(crate) fn checked_retirement(
    paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
    frame: &PathRetireConnectionIdFrame,
) -> Result<Option<VarInt>, ConnectionError> {
    let path = frame.path_id().get();
    paths.check_limit(path, frame.type_value())?;
    if paths.ignores_ids(path) {
        return Ok(None);
    }
    let sequence = frame.sequence_number().get();
    if paths.target(path) == PathIdStatus::Unused {
        return Err(RetiredByPeerViolationError::NotIssued {
            sequence: sequence.get(),
        })
        .context(PathRetireConnectionIdSnafu { path });
    }
    Ok(Some(sequence))
}

/// The PATH_NEW_CONNECTION_ID frame of `path` for its pending disclosure.
pub(crate) fn new_id_frame(
    path: PathId,
    pending: &PendingNewConnectionId,
) -> PathNewConnectionIdFrame {
    PathNewConnectionIdFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(pending.sequence()),
        VarIntField::shortest(pending.retire_prior_to()),
        pending.id(),
        pending.reset_token(),
    )
    .expect("PendingNewConnectionId already checked Retire Prior To")
}

/// The PATH_RETIRE_CONNECTION_ID frame of `path` for its pending retirement.
pub(crate) fn retire_id_frame(
    path: PathId,
    pending: &PendingRetireConnectionId,
) -> PathRetireConnectionIdFrame {
    PathRetireConnectionIdFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(pending.sequence()),
    )
}

/// Connection ID framing with RFC 10069 §§4.4–4.5 support.
pub struct MultipathConnectionIdFrames<Prev>(PhantomData<fn() -> Prev>);

impl<Prev: ConnectionIdFramesSpec> ConnectionIdFramesSpec for MultipathConnectionIdFrames<Prev> {
    type PeerSupport = PeerSupport<Prev::PeerSupport>;
}

impl<Prev: ConnectionIdFramesSpec> MultipathConnectionIdFrames<Prev> {
    /// Deliver a disclosure to its target even if it arrived out of order
    /// on another path. A retired path cannot acquire new destination IDs.
    ///
    /// # Errors
    ///
    /// An excessive path ID or a violation reported by the target strategy.
    pub fn receive_new(
        paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
        frame: &PathNewConnectionIdFrame,
        apply: impl FnOnce(PathId, NewConnectionId) -> Result<bool, NewConnectionIdViolationError>,
    ) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        let Some(issued) = checked_disclosure(paths, frame)? else {
            return Ok(false);
        };
        apply(path, issued).context(PathNewConnectionIdSnafu { path })
    }

    /// Apply a retirement only while the target can still issue replacements.
    ///
    /// # Errors
    ///
    /// An excessive path ID or a violation reported by the local strategy.
    pub fn receive_retire(
        paths: &Paths<impl crate::paths::budget::PathLimitPolicy>,
        frame: &PathRetireConnectionIdFrame,
        apply: impl FnOnce(PathId, VarInt) -> Result<bool, RetiredByPeerViolationError>,
    ) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        let Some(sequence) = checked_retirement(paths, frame)? else {
            return Ok(false);
        };
        apply(path, sequence).context(PathRetireConnectionIdSnafu { path })
    }

    /// Disclose a registered ID. The source changes only after a successful
    /// write, including when the frame must be sent on a different path.
    pub fn supply_new<D, W, P, Idx>(
        path: PathId,
        state: &mut D,
        intent: NewConnectionIdIntent,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        D: PendingNewConnectionIds + ?Sized,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<PathSummary<NewConnectionIdSummary>, Idx>,
        P: PacketPosition,
    {
        supply_new_connection_id_with(
            state,
            intent.sequence(),
            packet,
            |pending| new_id_frame(path, &pending),
            |pending| PathSummary {
                path,
                summary: NewConnectionIdSummary {
                    sequence: pending.sequence().get(),
                },
            },
        )
    }

    /// Write a retirement owned by the target path's destination strategy.
    pub fn supply_retire<D, W, P, Idx>(
        path: PathId,
        state: &mut D,
        intent: RetireConnectionIdIntent,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        D: PendingRetireConnectionIds + ?Sized,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<PathSummary<RetireConnectionIdSummary>, Idx>,
        P: PacketPosition,
    {
        supply_retire_connection_id_with(
            state,
            intent.sequence(),
            packet,
            |pending| retire_id_frame(path, &pending),
            |pending| PathSummary {
                path,
                summary: RetireConnectionIdSummary {
                    sequence: pending.sequence().get(),
                },
            },
        )
    }
}

#[cfg(test)]
mod tests;
