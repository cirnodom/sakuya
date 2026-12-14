//! Settle the PATH_ACK and PATH_*_CONNECTION_ID frames at the path they
//! name, whether another path carried them or the path itself.
//!
//! The loans that learn a carrier's packet was acknowledged or lost hold
//! the carrier's columns, and the losses found while its send journal is
//! lent hold the columns of its logical path; so the summaries wait in the
//! connection, in the order they were learned, and a reaction settles them
//! at the paths they name. A path whose state is gone (its retention
//! ended, or its send side with its abandonment) takes nothing, and no
//! summary creates it again.

use alloc::vec::Vec;
use core::marker::PhantomData;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{Defer, Members, Mut, Pos, Under, View, WakerOf},
    nitori_hetero::{List, list::List0, list_pat},
    react::{Deferred, Reaction, ReactionPoint},
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    connection_id::local::NewConnectionIdSummary,
    kind::{self, ConnectionPriority},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices,
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdsOf, PathLocalIdsOf},
        driver_declarations::{PathAckObligationsOf, PathReceiveJournals, TimerTable},
        feedback::AckSummary,
        key_phase::KeyPhaseNumbers,
        send::{LogicalPathColumns, RetireConnectionIdSummary, settle_retirement},
    },
};
use sakuya_wire_multipath::path_id::PathId;

use crate::{frames::PathSummary, sending::PathControlPending};

/// The summary of a frame written for a path other than its carrier's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetSummary<I> {
    Ack(PathSummary<AckSummary<I>>),
    NewId(PathSummary<NewConnectionIdSummary>),
    RetireId(PathSummary<RetireConnectionIdSummary>),
}

impl<I> TargetSummary<I> {
    fn path(&self) -> PathId {
        match self {
            Self::Ack(summary) => summary.path,
            Self::NewId(summary) => summary.path,
            Self::RetireId(summary) => summary.path,
        }
    }
}

/// The summaries of the PATH_ACK and PATH_*_CONNECTION_ID frames, in the
/// order their packets were acknowledged or lost, until the paths
/// they name take them.
#[doc(hidden)]
pub struct TargetFeedback<I> {
    waiting: Vec<(TargetSummary<I>, bool)>,
}

impl<I> TargetFeedback<I> {
    /// The frame of `summary` was delivered, or lost when `lost`.
    pub(crate) fn push(&mut self, summary: TargetSummary<I>, lost: bool) {
        self.waiting.push((summary, lost));
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct TargetFeedback;
}

impl<I> Numbered for TargetFeedback<I> {
    type Number = <number::TargetFeedback as Numbered>::Number;
}

/// The connection's waiting summaries.
#[doc(hidden)]
pub type TargetFeedbackOf<T> = TargetFeedback<InstantOf<T>>;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for TargetFeedbackOf<T>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            waiting: Vec::new(),
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for TargetFeedbackOf<T>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
}

/// Summaries wait for the paths they name.
#[doc(hidden)]
#[derive(nitori_driver::id::Numbered)]
pub struct TargetFeedbackPending;

impl ReactionPoint for TargetFeedbackPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

// A root `Under` over logical paths or send sides hides its key; the
// connection keeps both under the path ID.
pub(crate) fn member_key<K: 'static>(path: &PathId) -> &K {
    (path as &dyn core::any::Any)
        .downcast_ref()
        .expect("a root scope over paths keys them by path ID")
}

/// Settle the waiting summaries at the paths they name; a frame that is
/// pending again wakes the senders, any of which may carry it.
#[doc(hidden)]
pub struct SettleTargetFeedback<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<TargetFeedbackPending> for SettleTargetFeedback<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![
        Mut<TargetFeedbackOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        Under<HandshakeConfirmation, List![
            Mut<PathLocalIdsOf<T>>,
            Mut<PathReceiveJournals<InstantOf<T>>>,
            Mut<PathAckObligationsOf<T>>,
            Mut<KeyPhaseNumbers>,
            WakerOf<PathAckObligationsOf<T>>,
        ]>,
        Under<HandshakeConfirmation, Mut<ConnectionIdsOf<T>>>,
        Defer<PathControlPending>,
    ];

    fn run<I: Pos>(
        list_pat![feedback, timers, mut logical, mut sides, pending]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        let mut again = false;
        for (summary, lost) in feedback.waiting.drain(..) {
            let path = summary.path();
            if let TargetSummary::RetireId(PathSummary { summary, .. }) = summary {
                // An abandoned path's destination strategy is gone with its
                // send side: its retirements need no outcome.
                if let Some(ids) = sides.get_mut(member_key(&path)) {
                    settle_retirement::<T>(ids, summary, lost);
                    again |= lost;
                }
                continue;
            }
            let Some(list_pat![local_ids, journals, obligations, key_phase, ack_waker]) =
                logical.get_mut(member_key(&path))
            else {
                continue;
            };
            let mut columns = LogicalPathColumns::<T> {
                local_ids,
                journals,
                obligations,
                key_phase,
                ack_waker: *ack_waker,
                ids: None,
            };
            match summary {
                TargetSummary::Ack(PathSummary { summary, .. }) => {
                    again |= columns.settle_ack(timers, summary, lost);
                }
                TargetSummary::NewId(PathSummary { summary, .. }) => {
                    columns.settle_new_id(summary, lost);
                    again |= lost;
                }
                TargetSummary::RetireId(_) => {}
            }
        }
        if again {
            pending.defer();
        }
    }
}
