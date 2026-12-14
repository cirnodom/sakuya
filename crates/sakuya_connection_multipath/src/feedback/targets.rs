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
        connection_ids::{PathDestinationConnectionIdsOf, PathLocalConnectionIdsOf},
        driver_declarations::{PathAckObligationsOf, PathReceiveJournals, TimerTable},
        feedback::AckSummary,
        key_phase::KeyPhaseNumbers,
        send::{LogicalPathColumns, RetireConnectionIdSummary, settle_retirement},
    },
};
use sakuya_wire_multipath::path_id::PathId;

use crate::{frames::PathSummary, sending::PathControlPending};

/// The summary of a PATH_* frame, settled at the path it names, which may
/// be its carrier.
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

/// The key of a path's member in a connection-wide `Under` view, from its
/// path ID.
///
/// It works around a limit of nitori: the members of a `Under` need are
/// a `Members` whose `Key` the reaction cannot name. The view's type
/// depends on the need's position `I`, which `Reaction::run` is generic
/// over, and nitori offers no bound or associated type that ties that key
/// to the key of the node kind the scope reaches (`PathEntryKey`), so
/// `get_mut` cannot be called with a `PathId` directly.
///
/// The key is a `PathId` by construction: both scopes the callers use,
/// over logical paths and over send sides, are children of the path
/// entries, which a multipath connection keys by path ID
/// (`LogicalPathKeys<Key = PathId>`); the view keys a member by the keys
/// of the levels down to it, and the levels below the path entry have one
/// child each (key `()`). The cast fails only if the tree's layout
/// changed, which the tests settling any path's feedback would catch.
///
/// Once nitori exposes the key type of an `Under` view (for example as
/// `Members<V, Key = …>` derivable from the node kinds, or a lookup by the
/// node kind's key), the callers look the member up by `path` and this
/// function goes.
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
            Mut<PathLocalConnectionIdsOf<T>>,
            Mut<PathReceiveJournals<InstantOf<T>>>,
            Mut<PathAckObligationsOf<T>>,
            Mut<KeyPhaseNumbers>,
            WakerOf<PathAckObligationsOf<T>>,
        ]>,
        Under<HandshakeConfirmation, Mut<PathDestinationConnectionIdsOf<T>>>,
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
