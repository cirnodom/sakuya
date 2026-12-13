//! Connection-wide control frames that can travel on any open path.

use super::*;
use crate::paths::{PathAdmissions, budget::PathLimitPolicy};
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

/// Identifies the state to settle after loss or acknowledgment.
/// The path table retains the original reason for any retransmission.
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
pub struct PathControlSource<'a, I, F, S> {
    pub paths: &'a mut Paths<I, F>,
    pub admissions: &'a mut PathAdmissions,
    pub stop: S,
}

impl<I: Copy + Ord, F: PathLimitPolicy, S: FnMut(PathId)> FrameSource
    for PathControlSource<'_, I, F, S>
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
                if self.paths.awaiting_abandon(&frame)
                    && packet.write_frame(frame, summary()).is_ok()
                    && self.paths.wrote_abandon(self.admissions, &frame)
                {
                    (self.stop)(frame.path_id().get());
                }
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: Self::Summary) {
        summary.delivered(self.paths);
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &Self::Summary) {
        summary.lost(self.paths);
    }

    fn unfulfilled(&mut self, _: Self::Item<'_>, _: Unfulfilled) {
        // Gathered directly from the path table, without publication.
    }
}

impl PathControlSummary {
    pub(crate) fn delivered<I: Copy + Ord, F: PathLimitPolicy>(self, paths: &mut Paths<I, F>) {
        match self {
            Self::MaxPathId(limit) => paths.delivered_max_path_id(limit),
            Self::PathsBlocked(limit) => paths.delivered_paths_blocked(limit),
            Self::FirstIdBlocked(path) => paths.delivered_first_id_hint(path),
            Self::Abandon(path) => paths.delivered_abandon(path),
        }
    }

    pub(crate) fn lost<I: Copy + Ord, F: PathLimitPolicy>(self, paths: &mut Paths<I, F>) -> bool {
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
            Self::Abandon(path) => paths.repeat_abandon(path),
        }
    }
}
