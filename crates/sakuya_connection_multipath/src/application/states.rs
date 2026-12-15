//! What the host's path capabilities keep at the connection node
//! ([`PathHandleStates`]), and the reactions that wake the tasks waiting
//! on it.

use alloc::{collections::BTreeMap, vec::Vec};
use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    need::{ComponentWaker, Defer, Mut, Pos, Ref, View, WakerOf},
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeEnding, NodeStarted, Point, Reaction},
};
use sakuya_connection::{
    kind::{self, PathEntryKey},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, LocalConnectionIdStrategyOf,
        connection_ids::{LocalConnectionIdRegistrationOf, PathLocalConnectionIdsOf},
        path_validation::{PathValidationOutcome, ValidationOutcomeReached},
    },
};
use sakuya_wire_multipath::path_id::PathId;

use crate::{
    MultipathChoices, blocked::MultipathLocalConnectionIdStrategy, preparation::PathTableOf,
    sending::PathControlPending,
};

/// What the host's path capabilities keep at the connection node
/// (`PathHandleStates`): the tasks that wait to open a path, how an open
/// has the sender write a hint it left pending, and a record of each path,
/// by its ID, with the tasks that wait on it.
///
/// A task that waits to open a path is woken whenever what blocked it may
/// have changed: an additional path's logical path started, so that a
/// prepared path is there or the one there is ready; a prepared path got
/// the peer's first connection ID; the handshake was confirmed, which
/// also ends the negotiation; a path was abandoned, by either side; the
/// connection began to close; and as this ends with the connection's tree,
/// so that the task learns that it ended. Each task is kept once.
///
/// A path's record is made as its logical path starts, and dropped as its
/// entry ends. It holds what the path's validation established, whether this endpoint stopped sending on the path,
/// and the tasks waiting for either; they are woken as either changes, as
/// the record is dropped, as the connection begins to close, and as this
/// ends with the connection's tree.
pub struct PathHandleStates {
    // The tasks waiting to open a path, each once.
    openers: Vec<Waker>,
    // The record of each path, by its ID.
    paths: BTreeMap<PathId, PathRecord>,
    // The waker of this component, kept as the connection node starts: a
    // loan from outside the tree has no other way to run its wake.
    waker: Option<ComponentWaker>,
    // An open left a hint pending for the sender (PATHS_BLOCKED,
    // MAX_PATH_ID, PATH_CIDS_BLOCKED): the wake has the senders write it.
    hint_pending: bool,
}

/// What a path's validation established, as its record keeps it
/// (`PathValidity`): both its address and its ability to carry 1200 bytes
/// have to be validated for it to be validated (RFC 9000 §8.2.4, §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathValidity {
    /// Not concluded yet.
    Pending,
    /// The address and the ability to carry 1200 bytes are validated. A
    /// later validation of the path, such as a migration's, changes
    /// nothing.
    Validated,
    /// The validation of the address gave up before the path was
    /// validated.
    AddressFailed,
    /// The validation of the ability to carry 1200 bytes gave up before the
    /// path was validated.
    MinimumUnsupported,
    /// The path was abandoned, by either side, before it was validated.
    Abandoned,
}

/// The record of a path (`PathRecord`): what its validation established,
/// whether this endpoint stopped sending on it, and the tasks waiting for
/// either, each once.
#[derive(Debug)]
struct PathRecord {
    validity: PathValidity,
    sending_stopped: bool,
    waiters: Vec<Waker>,
}

impl PathRecord {
    fn new(validity: PathValidity) -> Self {
        Self {
            validity,
            sending_stopped: false,
            waiters: Vec::new(),
        }
    }

    fn wake(&mut self) {
        for waker in core::mem::take(&mut self.waiters) {
            waker.wake();
        }
    }
}

/// What a path's record says, as a task waiting on the path reads it
/// (`PathView`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathView {
    pub(crate) validity: PathValidity,
    pub(crate) sending_stopped: bool,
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
            paths: BTreeMap::new(),
            waker: None,
            hint_pending: false,
        }
    }

    /// What the record of `path` says, `None` without one.
    pub(crate) fn path(&self, path: PathId) -> Option<PathView> {
        self.paths.get(&path).map(|record| PathView {
            validity: record.validity,
            sending_stopped: record.sending_stopped,
        })
    }

    /// Keep `waker` until the record of `path` changes or is dropped,
    /// unless a task kept there is the same; nothing without a record.
    pub(crate) fn keep_path_waiter(&mut self, path: PathId, waker: &Waker) {
        if let Some(record) = self.paths.get_mut(&path)
            && !record.waiters.iter().any(|kept| kept.will_wake(waker))
        {
            record.waiters.push(waker.clone());
        }
    }

    /// The logical path of `path` started: its record, unless it has one,
    /// with what its validation established so far.
    fn path_started(&mut self, path: PathId, validity: PathValidity) {
        self.paths
            .entry(path)
            .or_insert_with(|| PathRecord::new(validity));
    }

    /// A validation of a link path of `path` concluded with `outcome`: the
    /// path is validated once both its address and its ability to carry
    /// 1200 bytes are, and not validated once either gave up first. A
    /// path validated, failed or abandoned keeps that.
    fn validation_concluded(&mut self, path: PathId, outcome: PathValidationOutcome) {
        let Some(record) = self.paths.get_mut(&path) else {
            return;
        };
        if record.validity != PathValidity::Pending {
            return;
        }
        record.validity = match outcome {
            PathValidationOutcome::AddressValidated => return,
            PathValidationOutcome::Validated => PathValidity::Validated,
            PathValidationOutcome::AddressFailed => PathValidity::AddressFailed,
            PathValidationOutcome::MinimumUnsupported => PathValidity::MinimumUnsupported,
        };
        record.wake();
    }

    /// This endpoint stopped sending on `path`: its send side ended, as it
    /// sent its PATH_ABANDON or received the peer's. A path still to be
    /// validated is abandoned.
    fn sending_stopped(&mut self, path: PathId) {
        let Some(record) = self.paths.get_mut(&path) else {
            return;
        };
        record.sending_stopped = true;
        if record.validity == PathValidity::Pending {
            record.validity = PathValidity::Abandoned;
        }
        record.wake();
    }

    /// The entry of `path` ends: its record is dropped, and its tasks
    /// learn that it is gone.
    fn path_ended(&mut self, path: PathId) {
        if let Some(mut record) = self.paths.remove(&path) {
            record.wake();
        }
    }

    /// Wake every task waiting on a path.
    fn wake_path_waiters(&mut self) {
        for record in self.paths.values_mut() {
            record.wake();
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
        self.wake_path_waiters();
    }
}

impl core::fmt::Debug for PathHandleStates {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathHandleStates")
            .field("openers", &self.openers.len())
            .field("paths", &self.paths)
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

/// As a path's logical path starts: make the path's record, validated for
/// the initial path, not yet for an additional one. For an additional
/// path, besides: note it in the path table when it cannot have a
/// connection ID of this endpoint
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
            // The handshake validated the initial path (RFC 9000 §8.1),
            // with its datagrams expanded to 1200 bytes (§14.1).
            states.path_started(path, PathValidity::Validated);
            return;
        }
        states.path_started(path, PathValidity::Pending);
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

/// Wake every task waiting on the path capabilities at the point `E`: those
/// waiting to open a path, and those waiting on one.
#[doc(hidden)]
pub struct WakePathTasks<E>(PhantomData<fn() -> E>);

#[nitori_driver::export_needs(export)]
impl<E> Reaction<E> for WakePathTasks<E>
where
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = List![Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![states]: View<'_, Self::Needs, I>, (): ()) {
        states.wake_openers();
        states.wake_path_waiters();
    }
}

/// Keep what a validation of a link path concluded in its path's record.
#[doc(hidden)]
pub struct NoteValidationOutcome<P>(PhantomData<fn() -> P>);

#[nitori_driver::export_needs(export)]
impl<P> Reaction<ValidationOutcomeReached> for NoteValidationOutcome<P>
where
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>];

    fn run<I: Pos>(
        list_pat![key, states]: View<'_, Self::Needs, I>,
        outcome: PathValidationOutcome,
    ) {
        states.validation_concluded(key.0, outcome);
    }
}

/// Note in its path's record that this endpoint stopped sending on the path
/// as its send side ends: it sent its PATH_ABANDON, or received the peer's.
#[doc(hidden)]
pub struct NoteSendingStopped<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::SendSide<T, P>>> for NoteSendingStopped<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![key, states]: View<'_, Self::Needs, I>, (): ()) {
        states.sending_stopped(key.0);
    }
}

/// Drop a path's record as its entry ends, waking the tasks waiting on it.
#[doc(hidden)]
pub struct DropPathRecord<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::PathEntry<T, P>>> for DropPathRecord<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![key, states]: View<'_, Self::Needs, I>, (): ()) {
        states.path_ended(key.0);
    }
}
