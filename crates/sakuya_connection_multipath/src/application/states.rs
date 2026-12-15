//! What the host's path capabilities keep at the connection node
//! ([`PathHandleStates`]), and the reactions that wake the tasks waiting
//! on it.

use alloc::vec::Vec;
use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    need::{ComponentWaker, Defer, Mut, Pos, Ref, View, WakerOf},
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeStarted, Point, Reaction},
};
use sakuya_connection::{
    kind::{self, PathEntryKey},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, LocalConnectionIdStrategyOf,
        connection_ids::{LocalConnectionIdRegistrationOf, PathLocalConnectionIdsOf},
    },
};
use sakuya_wire_multipath::path_id::PathId;

use crate::{
    MultipathChoices, blocked::MultipathLocalConnectionIdStrategy, preparation::PathTableOf,
    sending::PathControlPending,
};

/// What the host's path capabilities keep at the connection node
/// (`PathHandleStates`): the tasks that wait to open a path, and how an
/// open has the sender write a hint it left pending.
///
/// A task that waits to open a path is woken whenever what blocked it may
/// have changed: an additional path's logical path started, so that a
/// prepared path is there or the one there is ready; a prepared path got
/// the peer's first connection ID; the handshake was confirmed, which
/// also ends the negotiation; a path was abandoned, by either side; the
/// connection began to close; and as this ends with the connection's tree,
/// so that the task learns that it ended. Each task is kept once.
///
/// The records of the paths the host opened, by path ID, go here as well.
pub struct PathHandleStates {
    // The tasks waiting to open a path, each once.
    openers: Vec<Waker>,
    // The waker of this component, kept as the connection node starts: a
    // loan from outside the tree has no other way to run its wake.
    waker: Option<ComponentWaker>,
    // An open left a hint pending for the sender (PATHS_BLOCKED,
    // MAX_PATH_ID, PATH_CIDS_BLOCKED): the wake has the senders write it.
    hint_pending: bool,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathHandleStates;
}

impl nitori_driver::id::Numbered for PathHandleStates {
    type Number = <number::PathHandleStates as nitori_driver::id::Numbered>::Number;
}

impl PathHandleStates {
    fn new() -> Self {
        Self {
            openers: Vec::new(),
            waker: None,
            hint_pending: false,
        }
    }

    /// Keep `waker` until an open may go on, unless a task kept there is
    /// the same.
    pub(crate) fn keep_opener(&mut self, waker: &Waker) {
        if !self.openers.iter().any(|kept| kept.will_wake(waker)) {
            self.openers.push(waker.clone());
        }
    }

    /// Wake every task waiting to open a path.
    pub(crate) fn wake_openers(&mut self) {
        for waker in core::mem::take(&mut self.openers) {
            waker.wake();
        }
    }

    /// An open left a hint pending for the sender: the waker to wake this
    /// component with, which has the senders write it; `None` before the
    /// connection node started.
    pub(crate) fn hint_pending(&mut self) -> Option<ComponentWaker> {
        self.hint_pending = true;
        self.waker
    }
}

/// The tasks still waiting learn that the connection ended.
impl Drop for PathHandleStates {
    fn drop(&mut self) {
        self.wake_openers();
    }
}

impl core::fmt::Debug for PathHandleStates {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathHandleStates")
            .field("openers", &self.openers.len())
            .field("hint_pending", &self.hint_pending)
            .finish_non_exhaustive()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for PathHandleStates
where
    T: Choices<Host: MultipathChoices>,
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
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for PathHandleStates
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type Needs = List![Mut<PathHandleStates>, Defer<PathControlPending>];

    fn wake<I: Pos>(list_pat![states, pending]: View<'_, Self::Needs, I>) {
        if core::mem::take(&mut states.hint_pending) {
            pending.defer();
        }
    }
}

/// Keep the waker of [`PathHandleStates`] in it as the connection starts.
#[doc(hidden)]
pub struct KeepPathHandleWaker<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for KeepPathHandleWaker<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![Mut<PathHandleStates>, WakerOf<PathHandleStates>];

    fn run<I: Pos>(list_pat![states, waker]: View<'_, Self::Needs, I>, (): ()) {
        states.waker = Some(waker);
    }
}

/// As an additional path's logical path starts: note it in the path table
/// when it cannot have a connection ID of this endpoint
/// ([`MultipathLocalConnectionIdStrategy::issuance_exhausted`]), and wake
/// the tasks waiting to open a path. It runs after version 1 told the
/// path's local strategy what it starts with: version 1 is the
/// composition's first part.
#[doc(hidden)]
pub struct NotePreparedPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for NotePreparedPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    LocalConnectionIdStrategyOf<T>:
        MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<PathLocalConnectionIdsOf<T>>,
        Mut<PathTableOf<T>>,
        Mut<PathHandleStates>,
    ];

    fn run<I: Pos>(list_pat![key, ids, table, states]: View<'_, Self::Needs, I>, (): ()) {
        let path = key.0;
        if path == PathId::ZERO {
            return;
        }
        if MultipathLocalConnectionIdStrategy::<LocalConnectionIdRegistrationOf<T>>::issuance_exhausted(
            ids.local_strategy(),
        ) {
            table.note_local_ids_exhausted(path);
        }
        states.wake_openers();
    }
}

/// Wake the tasks waiting to open a path at the point `E`.
#[doc(hidden)]
pub struct WakePathOpeners<E>(PhantomData<fn() -> E>);

#[nitori_driver::export_needs(export)]
impl<E> Reaction<E> for WakePathOpeners<E>
where
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = List![Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![states]: View<'_, Self::Needs, I>, (): ()) {
        states.wake_openers();
    }
}
