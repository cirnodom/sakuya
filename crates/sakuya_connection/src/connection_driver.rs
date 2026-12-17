//! The connection as the host drives it on the nitori driver
//! ([`ConnectionDriver`]): the driver of the composition's tree, with what
//! the protocol parts keep outside it for the application's handles once
//! the tree ended.
//!
//! The tree ends when its root ends, when the future that drives the
//! connection is dropped, or after a panic through one of the driver's
//! entries. In each case what the parts keep stays outside the tree: the
//! root's end hooks hand it over, and after a panic, where no end hook
//! runs, the components hand it over as they are dropped with the tree. A panic in an operation from outside (a handle's) does not reach
//! the future that drives the connection: the driver wakes that future, so
//! that its next poll ends it. The tree is dropped, and the handles that
//! wait are woken, by the next entry through the driver or as that future
//! is dropped, whichever comes first.

mod host;
mod kept;

pub use host::NativeComposition;
#[doc(hidden)]
pub use kept::{
    BasePartRetained, FindPartRetained, PartKeeps, PartsKeep, PartsRetain, PartsRetainedOf,
    RetainPart, Retained,
};

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use nitori_driver::{
    call::{ClockOf, Composition, PartsOf, RootOf},
    component::ArgsOf,
    driver::{Driver, Lend, Lent, OperateError, OperationSet, OperationView},
    need::Need,
    structure::{KeyAddress, KindFor, NodeKind},
};

use crate::{
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, StartInitialPath, start_connection},
    share::{LogicalPathKeys, PathKey},
    shared::DrivenFromOutside,
    start::PartStarts,
    v1::{self, application_handles::connection::ConnectionHandleRemainsOf},
};

/// A composition whose root is a connection of version 1
/// (`ConnectionComposition`): the choices and the list of protocol parts
/// of its root, and the connection's priorities. The first of the parts,
/// the connection's base part, keeps the connection handle's records
/// outside the tree.
#[doc(hidden)]
pub trait ConnectionComposition: Composition {
    /// The choices of the connection.
    type Choices: v1::Choices;
    /// The connection's list of protocol parts.
    type Protocol: LogicalPathKeys
        + PartStarts<Self::Choices, Self::Protocol>
        + BasePartRetained<
            Self::Choices,
            Self::Protocol,
            Remains = ConnectionHandleRemainsOf<Self::Choices, Self::Protocol>,
        > + ConnectionErrorsOf
        + 'static;
}

impl<Q, T, P> ConnectionComposition for Q
where
    Q: Composition<Root = kind::Connection<T, P>, Priority = ConnectionPriority>,
    T: v1::Choices,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + BasePartRetained<T, P, Remains = ConnectionHandleRemainsOf<T, P>>
        + ConnectionErrorsOf
        + 'static,
{
    type Choices = T;
    type Protocol = P;
}

/// Where the composition `Q` lends the requests that start the first path.
type StartPosition<Q, T, P> = <Q as Lend<kind::Connection<T, P>, StartInitialPath<T, P>>>::Position;

/// The connection's driver (`ConnectionDriver`): a future that runs the
/// composition `Q`'s tree until its root ends, and lends the tree's nodes
/// to operations from outside it, such as the application's handles.
///
/// The application's close request
/// ([`ApplicationCloseRequest`](crate::v1::close_request::ApplicationCloseRequest))
/// is not the driver's: the connection handle lends the connection node and wakes
/// the request's component, whose call runs first in the next poll.
///
/// What the protocol parts keep outside the tree stays with it once the
/// tree ended ([`PartKeeps`]), version 1's among them: the reason the
/// connection closed for, the handshake's facts and the identities and
/// ends of the layers whose handles were given. After a panic through an
/// entry the reason is `Aborted(Panicked)` unless the close record already
/// had one. The handles read it through the connection's entry
/// ([`ConnectionHandle::lend_connection`](crate::v1::application_handles::connection::ConnectionHandle::lend_connection)),
/// found by its type.
pub struct ConnectionDriver<Q: ConnectionComposition> {
    /// The driver, until the future that drives the connection is dropped,
    /// or an entry after a panic drops it.
    tree: Tree<Q>,
    /// What the protocol parts keep outside the tree, one cell per part in
    /// protocol order, taken as the driver was made.
    outside: PartsRetainedOf<Q::Choices, Q::Protocol>,
    /// The waker of the last poll, woken after a panic in an operation.
    outer: Option<Waker>,
}

impl<Q, T, P> ConnectionDriver<Q>
where
    Q: Composition<Root = kind::Connection<T, P>, Priority = ConnectionPriority>
        + ConnectionComposition<Choices = T, Protocol = P>
        + Lend<kind::Connection<T, P>, StartInitialPath<T, P>>,
    kind::Connection<T, P>: KindFor<PartsOf<Q>>,
    T: v1::Choices,
    P: LogicalPathKeys + PartStarts<T, P> + PartsRetain<T, P, Q> + ConnectionErrorsOf + 'static,
{
    /// The driver of a new connection: its root built from `start` and
    /// the parts' arguments `args`, read on `clock`, with the logical path
    /// `path` and its active link path over `link` asked for before the
    /// first poll.
    pub fn new(
        clock: ClockOf<Q>,
        start: P::Starts,
        args: ArgsOf<PartsOf<Q>>,
        path: PathKey<P>,
        link: T::Link,
    ) -> Self {
        let starts = kind::split_for_root::<T, P>(start);
        let mut driver = Driver::new(clock, starts.root, args, ConnectionPriority::Normal);
        let root = KeyAddress::here();
        let outside = P::retain(&mut driver);
        let started = driver.lend::<_, StartInitialPath<T, P>, _>(&root, |requests| {
            start_connection::<T, P, StartPosition<Q, T, P>>(
                requests,
                starts.open,
                starts.initial,
                path,
                link,
            );
        });
        debug_assert_eq!(
            started,
            Ok(Some(())),
            "the root is there until the first poll"
        );
        Self {
            tree: Tree::Running(driver),
            outside,
            outer: None,
        }
    }
}

impl<Q: ConnectionComposition> ConnectionDriver<Q> {
    /// What the protocol parts keep outside the tree, one cell per part in
    /// protocol order: read by the connection's entries only.
    pub(crate) fn outside(&self) -> &PartsRetainedOf<Q::Choices, Q::Protocol> {
        &self.outside
    }

    /// Run `op` on the driver, and wake the future that drives the
    /// connection if `op` unwinds. `Ended` once that future was dropped.
    /// When an operation panicked through the driver before, the tree is
    /// dropped here, so that what its components keep is outside it before
    /// the caller reads it; this entry and the later ones report the panic
    /// until that future is dropped.
    fn enter<R>(
        &mut self,
        op: impl FnOnce(&mut Driver<Q>) -> Result<R, OperateError>,
    ) -> Result<R, OperateError> {
        let driver = match &mut self.tree {
            Tree::Running(driver) => driver,
            Tree::Dropped(after) => return Err(*after),
        };
        let notice = UnwindNotice(self.outer.as_ref());
        let out = op(driver);
        notice.disarm();
        if let Err(OperateError::Panicked) = out {
            // No longer unwinding: the panic was an earlier entry's. Later
            // entries still report it, until the driving future is dropped.
            self.tree = Tree::Dropped(OperateError::Panicked);
        }
        out
    }

    /// Borrow the complete view of the node at `at` for `f`; see
    /// [`Driver::operate`]. A panic in `f` stops the driver: the future
    /// that drives the connection is woken and ends at its next poll.
    pub fn operate<K: NodeKind, O>(
        &mut self,
        at: &KeyAddress<RootOf<Q>, K>,
        f: impl for<'a> FnOnce(<Q as OperationView<K>>::View<'a>) -> O,
    ) -> Result<Option<O>, OperateError>
    where
        Q: OperationView<K>,
    {
        self.enter(|driver| driver.operate(at, f))
    }

    /// Borrow the needs `N` at `at` for `f`; see [`Driver::lend`]. A panic
    /// in `f` stops the driver as in [`operate`](Self::operate).
    pub fn lend<K: NodeKind, N: Need, R>(
        &mut self,
        at: &KeyAddress<RootOf<Q>, K>,
        f: impl for<'a> FnOnce(Lent<'a, Q, K, N>) -> R,
    ) -> Result<Option<R>, OperateError>
    where
        Q: Lend<K, N>,
    {
        self.enter(|driver| driver.lend::<K, N, R>(at, f))
    }

    /// Run `f` on the composition's named operations; see
    /// [`Driver::operate_named`]. A panic in `f` or in an operation stops
    /// the driver as in [`operate`](Self::operate).
    pub fn operate_named<R>(
        &mut self,
        f: impl FnOnce(Q::Operations<'_>) -> R,
    ) -> Result<R, OperateError>
    where
        Q: OperationSet,
    {
        self.enter(|driver| Ok(driver.with_named_operations(f)))
    }
}

impl<Q: ConnectionComposition> Future for ConnectionDriver<Q> {
    type Output = ();

    /// Run the tree; see [`Driver`]'s poll. Ready once the root ended, after
    /// a panic through an entry, or once the future that drives it was
    /// dropped.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Tree::Running(driver) = &mut this.tree else {
            return Poll::Ready(());
        };
        match &mut this.outer {
            Some(outer) => outer.clone_from(cx.waker()),
            outer @ None => *outer = Some(cx.waker().clone()),
        }
        let polled = Pin::new(driver).poll(cx);
        if polled.is_ready() {
            this.outer = None;
        }
        polled
    }
}

/// The future that drives it is dropped: the tree ends as when the driver
/// is dropped, or, after a panic through an entry, is dropped as it is.
/// What the parts keep outside it stays.
impl<Q: ConnectionComposition> DrivenFromOutside for ConnectionDriver<Q> {
    fn driving_dropped(&mut self) {
        self.outer = None;
        self.tree = Tree::Dropped(OperateError::Ended);
    }
}

impl<Q: ConnectionComposition> Drop for ConnectionDriver<Q> {
    fn drop(&mut self) {
        self.outer = None;
    }
}

/// Nothing of it is pinned structurally: the driver keeps its calls in
/// boxes of their own.
impl<Q: ConnectionComposition> Unpin for ConnectionDriver<Q> {}

/// The driver of a connection's tree, or what an entry reports once the
/// tree was dropped (`Tree`).
enum Tree<Q: ConnectionComposition> {
    /// The driver runs the tree.
    Running(Driver<Q>),
    /// The tree was dropped: `Panicked` by an entry after a panic, until
    /// the driving future is dropped; `Ended` from then on.
    Dropped(OperateError),
}

/// Wakes the future that drives the connection when dropped armed: an
/// operation unwound through the driver, and that future's next poll ends
/// it, whether or not an entry comes first and drops the tree.
struct UnwindNotice<'a>(Option<&'a Waker>);

impl UnwindNotice<'_> {
    fn disarm(self) {
        core::mem::forget(self);
    }
}

impl Drop for UnwindNotice<'_> {
    fn drop(&mut self) {
        if let Some(outer) = self.0 {
            outer.wake_by_ref();
        }
    }
}
