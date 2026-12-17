//! What the host does with the paths of a connection through its
//! connection handle: a client opens additional paths ([`OpenPaths`]) and
//! is given the handle of each ([`PathHandle`]); either side waits for a
//! path's validation ([`AwaitPathValidation`]), abandons a path and waits
//! until it stopped sending on it ([`AbandonPaths`]).
//!
//! The capability is a trait of the multipath part, implemented on the
//! connection handle; it borrows the connection node through the handle's
//! entry ([`ConnectionHandle::lend_connection`]) to reach the open node's
//! path table and the host's path records on the connection node.
//!
//! Only a client opens a path (RFC 10069 §3.1): the capability is
//! implemented for the connection handle of a client, and a server's has
//! none. The other capabilities work on any path, by its ID, on the
//! connection handle of either side, and a path's handle forwards them.

use core::{future::Future, task::Poll};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Members, Mut, Pos, Ref, SequentialNeeds, Under},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    error::ConnectionErrorsOf,
    kind::{self, LogicalPathAdmissions, RecoveryStart},
    share::{LogicalPathKeys, PathKey},
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::{
                AbandonPath, AbandonPathCap, AbandonPathError, AbandonPathPosition, AddLinkPath,
                AddLinkPathCap, AddLinkPathError, AddLinkPathPosition, WakeNormalCap,
            },
            capabilities::ConnectionCloseCause,
            connection::{ConnectionAccess, ConnectionHandle},
            entry::{ConnectionEnded, ConnectionLoan},
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        common_choices::ClientSideTypes,
        confirmation::HandshakeConfirmation,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, ConnectionClosedError};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::Snafu;

use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    paths::{
        PathAdmissions,
        claim::{OpenPathBlocked, OpenPathError},
    },
    preparation::PathTableOf,
};

pub(crate) mod states;
mod wait;

use wait::{Waiter, wait_for};

use states::{PathHandleStates, PathValidity, PathView};

/// Open additional paths of a connection, as its client (`OpenPaths`).
///
/// The host names the link a path opens over; the connection chooses the
/// path ID: the smallest it prepared and nobody took (RFC 10069 §3.1.1).
/// Opening claims that ID, asks for the path's first link path over the
/// link, active from the start, with its recovery layer, and gives the
/// path's handle ([`PathHandle`]), all in one borrow of the connection: in
/// one call of [`try_open_path`](Self::try_open_path), in one poll of
/// [`open_path`](Self::open_path). The link path is built once the
/// connection handles the requests, which may be after the handle is
/// given. An active link path may carry any frame from the start, within
/// the limits of anti-amplification and congestion control (RFC 10069
/// §3.1.2); the path's validation goes on in the connection, apart from
/// the open, and the open does not wait for it.
///
/// Once opened, the connection manages the path: dropping its handles
/// does not abandon it.
///
/// Only a client opens a path (RFC 10069 §3.1): the connection handle of a
/// server does not implement it.
pub trait OpenPaths: ConnectionCloseCause + Sized {
    /// The link a path opens over.
    type Link;
    /// The future of [`open_path`](Self::open_path).
    type OpenPath<'a>: Future<Output = Result<PathHandle<Self>, OpenPathWaitError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// Open a path over `link`, once one can be opened.
    ///
    /// While the connection has no path to open ([`OpenPathBlocked`]), it
    /// waits for one, as long as the connection is not closed. Dropped
    /// while it waits, it opens nothing and claims no path ID: the open
    /// claims the ID only in the poll that opens the path. The hints the
    /// waiting sent, such as a PATHS_BLOCKED frame, and the paths the
    /// connection prepares meanwhile, stay.
    ///
    /// # Errors
    ///
    /// [`OpenPathWaitError`] when no path can be opened by waiting: the
    /// connection did not negotiate multipath, cannot issue the path a
    /// connection ID, or is closed.
    fn open_path(&self, link: Self::Link) -> Self::OpenPath<'_>;

    /// Open a path over `link` now.
    ///
    /// When the connection has no path to open now, the error says why
    /// ([`TryOpenPathError::Blocked`]), and the open sends the hint the
    /// obstacle calls for, as [`open_path`](Self::open_path) does.
    ///
    /// # Errors
    ///
    /// [`TryOpenPathError`] when no path was opened.
    fn try_open_path(
        &self,
        link: Self::Link,
    ) -> Result<PathHandle<Self>, TryOpenPathError<Self::CloseCause>>;
}

/// [`OpenPaths::try_open_path`] opened no path; `C` is this endpoint's
/// reason for closing, which the connection's close reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(module(try_open_path_error))]
pub enum TryOpenPathError<C> {
    /// The connection has no path to open now; a later change of the
    /// connection can remove the obstacle.
    #[snafu(display("a path cannot be opened now: {reason}"))]
    Blocked {
        /// The obstacle.
        reason: OpenPathBlocked,
    },
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(display("multipath was not negotiated"))]
    NotNegotiated,
    /// The connection cannot issue a connection ID for the path to open,
    /// and the path cannot open without one.
    #[snafu(display("the connection ID generator cannot issue an ID for the path"))]
    ConnectionIdsExhausted,
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// [`OpenPaths::open_path`] opened no path, and waiting would not open
/// one; `C` is this endpoint's reason for closing, which the connection's
/// close reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(module(open_path_wait_error))]
pub enum OpenPathWaitError<C> {
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(display("multipath was not negotiated"))]
    NotNegotiated,
    /// The connection cannot issue a connection ID for the path to open,
    /// and the path cannot open without one.
    #[snafu(display("the connection ID generator cannot issue an ID for the path"))]
    ConnectionIdsExhausted,
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// The handle of a path the host opened (`PathHandle`): a clone of the
/// connection handle `H` and the path's ID.
///
/// The connection manages the path: dropping the handle, or every clone
/// of it, does nothing, and abandons nothing. A clone is the same handle.
/// A server opens no path, so it is given none.
#[derive(Clone, Debug)]
pub struct PathHandle<H> {
    connection: H,
    path: PathId,
}

impl<H> PathHandle<H> {
    /// The path's ID.
    pub fn id(&self) -> PathId {
        self.path
    }
}

impl<H: AwaitPathValidation> PathHandle<H> {
    /// Wait until the path is validated, as
    /// [`AwaitPathValidation::path_validated`] for the path's ID.
    pub fn validated(&self) -> H::PathValidated<'_> {
        self.connection.path_validated(self.path)
    }
}

impl<H: AbandonPaths> PathHandle<H> {
    /// Ask the connection to abandon the path, with the PATH_ABANDON
    /// error code `error`, as [`AbandonPaths::abandon_path`] for the
    /// path's ID.
    pub fn abandon(&self, error: TransportErrorCode) {
        self.connection.abandon_path(self.path, error);
    }

    /// Wait until this endpoint stopped sending on the path, as
    /// [`AbandonPaths::path_sending_stopped`] for the path's ID.
    pub fn sending_stopped(&self) -> H::PathSendingStopped<'_> {
        self.connection.path_sending_stopped(self.path)
    }
}

/// Wait for the validation of a path of a connection
/// (`AwaitPathValidation`), on either side.
///
/// A path is validated once both its address and its ability to carry
/// 1200-byte datagrams are (RFC 9000 §8.2.4, §14; RFC 10069 §3.1.2): the
/// wait reports success only then. A failed link does not fail the wait
/// while another link of the path can still validate it. A later validation
/// of a validated path, such as one of a migration, changes nothing. The
/// initial path is reported validated when the handshake is confirmed.
pub trait AwaitPathValidation: ConnectionCloseCause {
    /// The future of [`path_validated`](Self::path_validated).
    type PathValidated<'a>: Future<Output = Result<(), PathValidationError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    /// Wait until the path `path` is validated.
    ///
    /// Dropping the future only stops this wait: the validation goes on.
    ///
    /// # Errors
    ///
    /// [`PathValidationError`] when the path was not validated: its
    /// validation gave up, it was abandoned before it was validated, or
    /// the connection has no such path or is closed.
    fn path_validated(&self, path: PathId) -> Self::PathValidated<'_>;
}

/// The path waited for was not validated ([`AwaitPathValidation`]); `C`
/// is this endpoint's reason for closing, which the connection's close
/// reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[snafu(module(path_validation_error))]
pub enum PathValidationError<C> {
    /// The validation of the path's address gave up (RFC 9000 §8.2.4).
    #[snafu(display("the path's address was not validated"))]
    AddressNotValidated,
    /// The path cannot carry 1200-byte datagrams: its validation, after
    /// its address, gave up (RFC 9000 §8.2.4, §14; RFC 10069 §3.1).
    #[snafu(display("the path cannot carry 1200-byte datagrams"))]
    MinimumUnsupported,
    /// The path was abandoned, by either side, before it was validated, or
    /// the connection has no such path.
    #[snafu(display("the path was abandoned"))]
    PathAbandoned,
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// Abandon a path of a connection, and wait until this endpoint stopped
/// sending on it (`AbandonPaths`), on either side.
///
/// Abandoning a path and waiting for it to stop are apart: the connection
/// takes the request and goes on with the abandonment by itself.
pub trait AbandonPaths: ConnectionCloseCause {
    /// The future of [`path_sending_stopped`](Self::path_sending_stopped).
    type PathSendingStopped<'a>: Future<Output = ()> + 'a
    where
        Self: 'a;

    /// Ask the connection to abandon the path `path`, with `error` as the
    /// error code of its PATH_ABANDON frame.
    ///
    /// A host that abandons a path at the request of the application gives
    /// [`APPLICATION_ABANDON_PATH`](sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH);
    /// [`error`](sakuya_wire_multipath::error) has the other codes of RFC
    /// 10069 §4.2.1, such as one for an interface observed to be unstable.
    /// It returns once the connection took the request: it waits neither
    /// for the peer's answer nor for the path's receive state to be freed.
    /// This endpoint stops sending on the path once it sent the
    /// PATH_ABANDON frame; [`path_sending_stopped`](Self::path_sending_stopped)
    /// waits for that. A path already abandoned, by either side, one the
    /// connection does not have, and a connection closed or closing, take
    /// nothing. Without negotiated multipath the request is ignored:
    /// the initial path still sends until the connection closes.
    fn abandon_path(&self, path: PathId, error: TransportErrorCode);

    /// Wait until this endpoint stopped sending on the path `path`: it
    /// sent its PATH_ABANDON frame, or received the peer's (RFC 10069
    /// §3.4). It completes at once when the connection has no such path,
    /// and when the connection is closed or closing.
    fn path_sending_stopped(&self, path: PathId) -> Self::PathSendingStopped<'_>;
}

/// What the path capabilities borrow of the connection node to open a
/// path: the close reason, the handshake's confirmation, the path table and
/// the permissions of the paths in preparation, what the host's path
/// capabilities keep with the normal wake capability, and the atomic
/// add-link-path capability.
#[doc(hidden)]
pub type OpenPathNeeds<T, L> = SequentialNeeds<
    List![
        Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
        Cap<HandshakeConfirmation>,
        Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<L>>]>,
        List![Mut<PathHandleStates>, Cap<WakeNormalCap>],
        Cap<AddLinkPathCap<T, L>>,
    ],
>;

/// What the path capabilities borrow of the connection node to wait on a
/// path: what the host's path capabilities keep, and the close reason.
#[doc(hidden)]
pub type PathWaitNeeds<T, L> = List![
    Mut<PathHandleStates>,
    Ref<CloseReasonRecord<CloseCauseOf<T, L>>>
];

/// What the path capabilities borrow of the connection node to abandon a
/// path: the negotiation, close reason and the atomic abandon-path
/// capability.
#[doc(hidden)]
pub type AbandonPathNeeds<T, L> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
        Cap<AbandonPathCap<T, L>>,
    ],
>;

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type DriverOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

type Head<Q> = <Q as Pos>::Head;
type Tail<Q> = <Q as Pos>::Tail;
type Inner<Q> = <Q as Pos>::Inner;

type OpenAddPos<Q, T, L> = Inner<
    Head<
        Tail<
            Tail<
                Tail<
                    Tail<Inner<<Q as Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>>::Position>>,
                >,
            >,
        >,
    >,
>;
type AbandonCapPos<Q, T, L> = Inner<
    Head<Tail<Tail<Inner<<Q as Lend<kind::Connection<T, L>, AbandonPathNeeds<T, L>>>::Position>>>>,
>;

/// Hides the nested [`Pos`] key-shape constraints of [`AddLinkPathCap`] and
/// [`AbandonPathCap`] behind a blanket impl so callers only require [`PathAccess`].
#[doc(hidden)]
pub trait PathOperations<T, L>:
    Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>
    + Lend<kind::Connection<T, L>, AbandonPathNeeds<T, L>>
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    fn add_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: T::Link,
        recovery: Option<RecoveryStart>,
    ) -> Result<(), AddLinkPathError>;

    fn abandon_path_now(
        abandon: AbandonPath<'_, T, L, AbandonCapPos<Self, T, L>>,
        path: PathKey<L>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError>;
}

impl<Q, T, L> PathOperations<T, L> for Q
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    Q: Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>
        + Lend<kind::Connection<T, L>, AbandonPathNeeds<T, L>>,
    OpenAddPos<Q, T, L>: AddLinkPathPosition<T, L>,
    AbandonCapPos<Q, T, L>: AbandonPathPosition<L>,
{
    fn add_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: T::Link,
        recovery: Option<RecoveryStart>,
    ) -> Result<(), AddLinkPathError> {
        add.add(path, link, recovery)
    }

    fn abandon_path_now(
        abandon: AbandonPath<'_, T, L, AbandonCapPos<Self, T, L>>,
        path: PathKey<L>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError> {
        abandon.abandon(path, error)
    }
}

/// A composition whose connections the path capabilities work with
/// (`PathAccess`): the connection handle works with it
/// ([`ConnectionAccess`]), and its connection node lends what an open
/// borrows ([`OpenPathNeeds`]), what a wait on a path borrows
/// ([`PathWaitNeeds`]), and what an abandonment borrows
/// ([`AbandonPathNeeds`]). Every composition `composition!` writes with
/// the multipath part is one.
pub trait PathAccess:
    ConnectionAccess<
        Choices: Choices<Host: MultipathChoices>,
        Protocol: LogicalPathKeys
                      + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + 'static,
        Driver: PathOperations<Self::Choices, Self::Protocol>
                    + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            PathWaitNeeds<Self::Choices, Self::Protocol>,
        >,
    >
{
}

impl<C> PathAccess for C where
    C: ConnectionAccess<
            Choices: Choices<Host: MultipathChoices>,
            Protocol: LogicalPathKeys
                          + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + 'static,
            Driver: PathOperations<Self::Choices, Self::Protocol>
                        + Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                PathWaitNeeds<Self::Choices, Self::Protocol>,
            >,
        >
{
}

/// The link of the choices `T`.
type LinkOf<T> = <T as ConnectionChoices>::Link;

/// Opening paths on the connection handle of a client: each call, and
/// each poll of a wait, borrows the connection once.
impl<S> OpenPaths for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Side: ClientSideTypes, Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type Link = LinkOf<ChoicesOf<S>>;
    type OpenPath<'a>
        = impl Future<
            Output = Result<
                PathHandle<ConnectionHandle<S>>,
                OpenPathWaitError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn open_path(&self, link: LinkOf<ChoicesOf<S>>) -> Self::OpenPath<'_> {
        let mut link = Some(link);
        wait_for::<S, _>(self, None, move |waiter| {
            assert!(link.is_some(), "an open path is polled after it opened");
            Poll::Ready(match open::<S>(self, &mut link, Some(waiter)) {
                Ok(path) => Ok(path_handle(self, path)),
                Err(TryOpenPathError::Blocked { .. }) => return Poll::Pending,
                Err(TryOpenPathError::NotNegotiated) => Err(OpenPathWaitError::NotNegotiated),
                Err(TryOpenPathError::ConnectionIdsExhausted) => {
                    Err(OpenPathWaitError::ConnectionIdsExhausted)
                }
                Err(TryOpenPathError::ConnectionClosed { source }) => {
                    Err(OpenPathWaitError::ConnectionClosed { source })
                }
            })
        })
    }

    fn try_open_path(
        &self,
        link: LinkOf<ChoicesOf<S>>,
    ) -> Result<PathHandle<Self>, TryOpenPathError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        open::<S>(self, &mut Some(link), None).map(|path| path_handle(self, path))
    }
}

/// Waiting for the validation of a path on the connection handle of
/// either side: each poll borrows the connection once.
impl<S> AwaitPathValidation for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type PathValidated<'a>
        = impl Future<Output = Result<(), PathValidationError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>>
        + 'a
    where
        Self: 'a;

    fn path_validated(&self, path: PathId) -> Self::PathValidated<'_> {
        wait_for::<S, _>(self, Some(path), move |waiter| {
            poll_path::<S, _>(
                self,
                path,
                waiter,
                |record| match record.map(|record| record.validity) {
                    Some(PathValidity::Pending) => None,
                    Some(PathValidity::Validated) => Some(Ok(())),
                    Some(PathValidity::AddressFailed) => {
                        Some(Err(PathValidationError::AddressNotValidated))
                    }
                    Some(PathValidity::MinimumUnsupported) => {
                        Some(Err(PathValidationError::MinimumUnsupported))
                    }
                    Some(PathValidity::Abandoned) | None => {
                        Some(Err(PathValidationError::PathAbandoned))
                    }
                },
                |source| Err(PathValidationError::ConnectionClosed { source }),
            )
        })
    }
}

/// Abandoning paths on the connection handle of either side: each call,
/// and each poll of a wait, borrows the connection once.
impl<S> AbandonPaths for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type PathSendingStopped<'a>
        = impl Future<Output = ()> + 'a
    where
        Self: 'a;

    fn abandon_path(&self, path: PathId, error: TransportErrorCode) {
        self.lend_connection_with::<AbandonPathNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            list![(), (), ()],
            (),
            |loan| {
                if let ConnectionLoan::Live(steps) = loan {
                    let (negotiated, next) = steps.next(|tables| {
                        matches!(
                            tables.iter().next(),
                            Some((_, crate::preparation::PathTable::Negotiated { .. }))
                        )
                    });
                    if !negotiated {
                        return;
                    }
                    let (open, next) = next.next(|record| record.reason().is_none());
                    if !open {
                        return;
                    }
                    next.next(|abandon| {
                        let _ = DriverOf::<S>::abandon_path_now(abandon, path, error);
                    });
                }
            },
        );
    }

    fn path_sending_stopped(&self, path: PathId) -> Self::PathSendingStopped<'_> {
        wait_for::<S, _>(self, Some(path), move |waiter| {
            poll_path::<S, _>(
                self,
                path,
                waiter,
                |record| match record {
                    Some(record) if !record.sending_stopped => None,
                    _ => Some(()),
                },
                |_| (),
            )
        })
    }
}

/// Poll a wait on the path `path` of `handle`'s connection, in one borrow
/// of it: what `settled` makes of the path's record (`None` without one),
/// or of `closed` once the connection is closed or closing. While
/// `settled` makes nothing of it, `waiter` is kept to be woken as the
/// record changes or is dropped.
fn poll_path<S, R>(
    handle: &ConnectionHandle<S>,
    path: PathId,
    waiter: Waiter<'_>,
    settled: impl FnOnce(Option<PathView>) -> Option<R>,
    closed: impl FnOnce(ConnectionClosedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>) -> R,
) -> Poll<R>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    handle.lend_connection_with::<PathWaitNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        list![MULTIPATH_AUTH, ()],
        (),
        |loan| match loan {
            ConnectionLoan::Live(list_pat![states, record]) => {
                let done = if let Some(reason) = record.reason() {
                    closed(ConnectionClosedError::new(reason.clone()))
                } else if let Some(done) = settled(states.path(path)) {
                    done
                } else {
                    states.keep_path_waiter(path, waiter);
                    return Poll::Pending;
                };
                waiter.finish(states, Some(path));
                Poll::Ready(done)
            }
            ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                Poll::Ready(closed(ConnectionClosedError::new(reason)))
            }
        },
    )
}

/// The handle of the path `path` of `connection`'s connection.
fn path_handle<H: Clone>(connection: &H, path: PathId) -> PathHandle<H> {
    PathHandle {
        connection: connection.clone(),
        path,
    }
}

type TryOpenResult<S> = Result<PathId, TryOpenPathError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>;

/// Open a path over the link in `link` on `handle`'s connection, in one
/// borrow of it: the path's ID, the link taken. When no path can be opened
/// now, `waiter` is kept to be woken once one may be, and `link` stays.
fn open<S>(
    handle: &ConnectionHandle<S>,
    link: &mut Option<LinkOf<ChoicesOf<S>>>,
    waiter: Option<Waiter<'_>>,
) -> TryOpenResult<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Side: ClientSideTypes, Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    handle.lend_connection_with::<OpenPathNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        list![
            (),
            (),
            list![MULTIPATH_AUTH, ()],
            list![MULTIPATH_AUTH, ()],
            ()
        ],
        (),
        |loan| match loan {
            ConnectionLoan::Live(steps) => {
                let (reason, next) = steps.next(|record| record.reason().cloned());
                if let Some(reason) = reason {
                    if let Some(waiter) = waiter {
                        next.skip()
                            .skip()
                            .next(|list_pat![states, _]| waiter.finish(states, None));
                    }
                    return Err(ConnectionClosedError::new(reason).into());
                }
                let (confirmation, next) = next.next(|confirmation| confirmation);
                let mut hinted = false;
                let (claimed, next) = next.next(|mut tables| {
                    let Some((_, list_pat![table, admissions])) = tables.iter_mut().next() else {
                        return Err(OpenPathError::NotNegotiated);
                    };
                    table.claim_next(confirmation, &admissions.paths, || hinted = true)
                });
                let (claimed, next) = next.next(|list_pat![states, mut wake]| {
                    // The senders write the hint the open left pending.
                    if hinted && let Some(waker) = states.hint_pending() {
                        wake.wake(&waker);
                    }
                    if let Some(waiter) = waiter {
                        if matches!(claimed, Err(OpenPathError::Blocked { .. })) {
                            states.keep_opener(waiter);
                        } else {
                            waiter.finish(states, None);
                        }
                    }
                    claimed
                });
                match claimed {
                    Ok(path) => {
                        // invariant: the caller gives the link until a path opens
                        let link = link.take().expect("the link of an open");
                        let (added, _) = next.next(|add| {
                            DriverOf::<S>::add_link_path(
                                add,
                                path,
                                link,
                                Some(RecoveryStart::default()),
                            )
                        });
                        match added {
                            Ok(()) => Ok(path),
                            Err(AddLinkPathError::NotOpen) => Err(ConnectionClosedError::new(
                                CloseReason::Aborted(AbortCause::DriverDropped),
                            )
                            .into()),
                            Err(
                                AddLinkPathError::PathMissing
                                | AddLinkPathError::SendSideEnded
                                | AddLinkPathError::LinkPathOccupied,
                            ) => Err(TryOpenPathError::NotNegotiated),
                        }
                    }
                    Err(OpenPathError::Blocked { reason }) => {
                        Err(TryOpenPathError::Blocked { reason })
                    }
                    Err(OpenPathError::NotNegotiated) => Err(TryOpenPathError::NotNegotiated),
                    Err(OpenPathError::ConnectionIdsExhausted) => {
                        Err(TryOpenPathError::ConnectionIdsExhausted)
                    }
                }
            }
            ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                Err(ConnectionClosedError::new(reason).into())
            }
        },
    )
}
