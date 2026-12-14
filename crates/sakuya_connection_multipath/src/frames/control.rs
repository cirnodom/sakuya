//! Connection-wide control frames that can travel on any open path.

use super::*;
use crate::{
    abandonment::AbandonFrames,
    paths::{PathAdmissions, budget::PathLimitPolicy},
};
use sakuya_connection::{
    frame_source::{FrameSource, FrameSourceKind},
    send_strategy::{
        MinimumLengths, SendIntent,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire_multipath::frame::{
    path_abandon::PathAbandonFrame,
    path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame},
};

/// A plan names the exact frame whose length was used to reserve room.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathControlIntent {
    MaxPathId(MaxPathIdFrame),
    PathsBlocked(PathsBlockedFrame),
    FirstIdBlocked(PathCidsBlockedFrame),
    Abandon(PathAbandonFrame),
}

/// Identifies the state to settle after loss or acknowledgment. The path
/// table, or the path entry's local abandonment, retains the original
/// frame for any retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathControlSummary {
    MaxPathId(PathId),
    PathsBlocked(PathId),
    FirstIdBlocked(PathId),
    Abandon(PathId),
}

impl SendIntent for PathControlIntent {
    type SourceKey = PathControlSummary;
    type Class = InFlightClass;

    fn source_key(&self) -> Self::SourceKey {
        match self {
            Self::MaxPathId(frame) => PathControlSummary::MaxPathId(frame.maximum_path_id().get()),
            Self::PathsBlocked(frame) => {
                PathControlSummary::PathsBlocked(frame.maximum_path_id().get())
            }
            Self::FirstIdBlocked(frame) => {
                PathControlSummary::FirstIdBlocked(frame.path_id().get())
            }
            Self::Abandon(frame) => PathControlSummary::Abandon(frame.path_id().get()),
        }
    }

    fn min_lengths(&self) -> MinimumLengths {
        let len = match self {
            Self::MaxPathId(frame) => frame.encoded_len(),
            Self::PathsBlocked(frame) => frame.encoded_len(),
            Self::FirstIdBlocked(frame) => frame.encoded_len(),
            Self::Abandon(frame) => frame.encoded_len(),
        };
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

impl RankedIntent for PathControlIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

pub enum PathControlFrames {}

impl FrameSourceKind for PathControlFrames {
    type Item<'a> = &'a PathControlIntent;
    type Summary<I> = PathControlSummary;
}

/// Both transitions are committed only after the frame fits. A stale plan
/// cannot grant a superseded limit or repeat an already delivered frame.
/// Each write of a PATH_ABANDON calls `stop` with the abandoned path,
/// which sends nothing more once the frame is written (RFC 10069 §3.4).
pub struct PathControlSource<'a, F, A, S> {
    pub paths: &'a mut Paths<F>,
    pub admissions: &'a mut PathAdmissions,
    pub abandons: A,
    pub stop: S,
}

impl<F: PathLimitPolicy, A: AbandonFrames, S: FnMut(PathId)> FrameSource
    for PathControlSource<'_, F, A, S>
{
    type Summary = PathControlSummary;
    type Class = InFlightClass;
    type Item<'a> = &'a PathControlIntent;

    fn supply<W, P, Idx>(
        &mut self,
        item: &PathControlIntent,
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        let summary = || <SummaryOf<W>>::inject_summary(item.source_key());
        match *item {
            PathControlIntent::MaxPathId(frame) => {
                if self.paths.pending_max_path_id() == Some(frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_max_path_id(&frame);
                }
            }
            PathControlIntent::PathsBlocked(frame) => {
                if self.paths.pending_paths_blocked() == Some(frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_paths_blocked();
                }
            }
            PathControlIntent::FirstIdBlocked(frame) => {
                if self.paths.awaits_first_id(&frame)
                    && packet.write_frame(frame, summary()).is_ok()
                {
                    self.paths.sent_first_id_hint(frame.path_id().get());
                }
            }
            PathControlIntent::Abandon(frame) => {
                if self.abandons.due(&frame) && packet.write_frame(frame, summary()).is_ok() {
                    let path = frame.path_id().get();
                    self.abandons.wrote(&frame);
                    self.paths.sent_abandon(self.admissions, path);
                    (self.stop)(path);
                }
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: Self::Summary) {
        summary.delivered(self.paths, &mut self.abandons);
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &Self::Summary) {
        summary.lost(self.paths, &mut self.abandons);
    }

    fn unfulfilled(&mut self, _: Self::Item<'_>, _: Unfulfilled) {
        // Gathered directly from the path table, without publication.
    }
}

impl PathControlSummary {
    /// Return whether the local abandonment of a path must end now.
    pub(crate) fn delivered<F: PathLimitPolicy>(
        self,
        paths: &mut Paths<F>,
        abandons: &mut impl AbandonFrames,
    ) -> bool {
        match self {
            Self::MaxPathId(limit) => paths.delivered_max_path_id(limit),
            Self::PathsBlocked(limit) => paths.delivered_paths_blocked(limit),
            Self::FirstIdBlocked(path) => paths.delivered_first_id_hint(path),
            Self::Abandon(path) => return abandons.delivered(path),
        }
        false
    }

    /// Return whether a frame is pending again.
    pub(crate) fn lost<F: PathLimitPolicy>(
        self,
        paths: &mut Paths<F>,
        abandons: &mut impl AbandonFrames,
    ) -> bool {
        match self {
            Self::MaxPathId(limit) => {
                let before = paths.pending_max_path_id();
                paths.lost_max_path_id(limit);
                before != paths.pending_max_path_id()
            }
            Self::PathsBlocked(limit) => {
                paths.lost_paths_blocked(limit);
                false
            }
            Self::FirstIdBlocked(path) => {
                paths.lost_first_id_hint(path);
                false
            }
            Self::Abandon(path) => abandons.lost(path),
        }
    }
}

/// An application ACK frame of a path whose own packets cannot carry it,
/// written by another path as a PATH_ACK (RFC 10069 §4.1). The length is
/// the shortest frame with the path ID as encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathAckIntent {
    pub path: PathId,
    pub len: usize,
    /// It only rides along in a packet sent anyway.
    pub piggyback: bool,
}

impl SendIntent for PathAckIntent {
    type SourceKey = PathId;
    type Class = AckOnlyClass;

    fn source_key(&self) -> PathId {
        self.path
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.len,
            as_last: self.len,
        }
    }

    fn only_piggybacks(&self) -> bool {
        self.piggyback
    }
}

/// As for a path's own ACK frame, a due one holds its place.
impl RankedIntent for PathAckIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Acknowledgment,
            holds_place: !self.piggyback,
        }
    }
}

/// Which connection ID frame of a path another path writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathIdFrameKind {
    /// PATH_NEW_CONNECTION_ID, from the path's local strategy.
    New,
    /// PATH_RETIRE_CONNECTION_ID, from the path's destination strategy.
    Retire,
}

/// The path and the sequence number a connection ID frame is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathIdTarget {
    pub path: PathId,
    pub sequence: u64,
}

/// A connection ID frame of a path whose own packets cannot carry it,
/// written by another path (RFC 10069 §§4.4–4.5). The length is the
/// frame's as the target's pending record encodes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathIdIntent {
    pub kind: PathIdFrameKind,
    pub target: PathIdTarget,
    pub len: usize,
}

impl SendIntent for PathIdIntent {
    type SourceKey = Self;
    type Class = InFlightClass;

    fn source_key(&self) -> Self {
        *self
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.len,
            as_last: self.len,
        }
    }
}

impl RankedIntent for PathIdIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// PATH_ACK frames of paths other than the carrier's.
pub enum PathAckFrames {}

impl FrameSourceKind for PathAckFrames {
    type Item<'a> = PathAckIntent;
    type Summary<I> = PathSummary<AckSummary<I>>;
}

/// PATH_NEW_CONNECTION_ID frames of paths other than the carrier's.
pub enum PathNewIdFrames {}

impl FrameSourceKind for PathNewIdFrames {
    type Item<'a> = PathIdTarget;
    type Summary<I> = PathSummary<NewConnectionIdSummary>;
}

/// PATH_RETIRE_CONNECTION_ID frames of paths other than the carrier's.
pub enum PathRetireIdFrames {}

impl FrameSourceKind for PathRetireIdFrames {
    type Item<'a> = PathIdTarget;
    type Summary<I> = PathSummary<RetireConnectionIdSummary>;
}
