//! What the host does with the paths of a connection through its
//! connection handle: a client opens additional paths ([`OpenPaths`]) and
//! is given the handle of each ([`PathHandle`]).
//!
//! The capability is a trait of the multipath part, implemented on the
//! connection handle; it borrows the connection node through the handle's
//! entry ([`ConnectionHandle::lend_connection`]), and finds what it needs
//! there: the path table, and what the host's path capabilities keep at
//! the node. The trait is imported from this crate.
//!
//! Only a client opens a path (RFC 10069 §3.1): the capability is
//! implemented for the connection handle of a client, and a server's has
//! none.

use core::{
    future::{Future, poll_fn},
    task::{Poll, Waker},
};

use nitori_driver::{
    driver::Lend,
    need::{Mut, Ref, Requests, Wakes},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    error::ConnectionErrorsOf,
    kind::{
        self, ConnectionPriority, ConnectionRequest, LinkPathRequest, LinkPathStart,
        LogicalPathAdmissions, RecoveryStart,
    },
    role::LinkPathRole,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            capabilities::ConnectionCloseCause,
            connection::{ConnectionAccess, ConnectionHandle},
            entry::{ConnectionEnded, ConnectionLoan},
        },
        close::CloseReasonRecord,
        common_choices::ClientSideTypes,
        confirmation::HandshakeConfirmation,
    },
};
use sakuya_link::Link as _;
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use crate::{
    MultipathChoices,
    paths::{
        PathAdmissions,
        claim::{OpenPathBlocked, OpenPathError},
    },
    preparation::PathTableOf,
};

pub(crate) mod states;

use states::PathHandleStates;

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
    #[expect(
        dead_code,
        reason = "the path's capabilities that go through the connection come next"
    )]
    connection: H,
    path: PathId,
}

impl<H> PathHandle<H> {
    /// The path's ID.
    pub fn id(&self) -> PathId {
        self.path
    }
}

/// What the path capabilities borrow of the connection node to open a
/// path: the path table, the handshake's confirmation and the permissions
/// of the paths in preparation that it reads, what the host's path
/// capabilities keep, the close reason, the requests for the path's first
/// link path and its recovery layer, and the wakes.
#[doc(hidden)]
pub type OpenPathNeeds<T, L> = List![
    Mut<PathTableOf<T>>,
    Ref<HandshakeConfirmation>,
    Ref<LogicalPathAdmissions<L>>,
    Mut<PathHandleStates>,
    Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
    Requests<NodeRequest<kind::Connection<T, L>, kind::Connection<T, L>>>,
    Requests<NodeRequest<kind::Connection<T, L>, kind::LinkPath<T, L>>>,
    Wakes<ConnectionPriority>,
];

/// A composition whose connections the path capabilities work with
/// (`PathAccess`): the connection handle works with it
/// ([`ConnectionAccess`]), and its connection node lends what an open
/// borrows ([`OpenPathNeeds`]). Every composition `composition!` writes
/// with the multipath part is one.
pub trait PathAccess<T, L>:
    ConnectionAccess<T, L> + Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
}

impl<Q, T, L> PathAccess<T, L> for Q
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    Q: ConnectionAccess<T, L> + Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>,
{
}

/// The link of the choices `T`.
type LinkOf<T> = <T as ConnectionChoices>::Link;

/// Opening paths on the connection handle of a client: each call, and
/// each poll of a wait, borrows the connection once.
impl<T, L, S, Q> OpenPaths for ConnectionHandle<T, L, S>
where
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices>,
    L: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: PathAccess<T, L>,
{
    type Link = LinkOf<T>;
    type OpenPath<'a>
        = impl Future<
            Output = Result<
                PathHandle<ConnectionHandle<T, L, S>>,
                OpenPathWaitError<CloseCauseOf<T, L>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn open_path(&self, link: LinkOf<T>) -> Self::OpenPath<'_> {
        let mut link = Some(link);
        poll_fn(move |cx| {
            assert!(link.is_some(), "an open path is polled after it opened");
            Poll::Ready(
                match open::<T, L, S, Q>(self, &mut link, Some(cx.waker())) {
                    Ok(path) => Ok(path_handle(self, path)),
                    Err(TryOpenPathError::Blocked { .. }) => return Poll::Pending,
                    Err(TryOpenPathError::NotNegotiated) => Err(OpenPathWaitError::NotNegotiated),
                    Err(TryOpenPathError::ConnectionIdsExhausted) => {
                        Err(OpenPathWaitError::ConnectionIdsExhausted)
                    }
                    Err(TryOpenPathError::ConnectionClosed { source }) => {
                        Err(OpenPathWaitError::ConnectionClosed { source })
                    }
                },
            )
        })
    }

    fn try_open_path(
        &self,
        link: LinkOf<T>,
    ) -> Result<PathHandle<Self>, TryOpenPathError<CloseCauseOf<T, L>>> {
        open::<T, L, S, Q>(self, &mut Some(link), None).map(|path| path_handle(self, path))
    }
}

/// The handle of the path `path` of `connection`'s connection.
fn path_handle<H: Clone>(connection: &H, path: PathId) -> PathHandle<H> {
    PathHandle {
        connection: connection.clone(),
        path,
    }
}

/// Open a path over the link in `link` on `handle`'s connection, in one
/// borrow of it: the path's ID, the link taken. When no path can be opened
/// now, `waiter` is kept to be woken once one may be, and `link` stays.
fn open<T, L, S, Q>(
    handle: &ConnectionHandle<T, L, S>,
    link: &mut Option<LinkOf<T>>,
    waiter: Option<&Waker>,
) -> Result<PathId, TryOpenPathError<CloseCauseOf<T, L>>>
where
    T: Choices<Side: ClientSideTypes, Host: MultipathChoices>,
    L: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, L>
        + ConnectionErrorsOf
        + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: PathAccess<T, L>,
{
    handle.lend_connection::<OpenPathNeeds<T, L>, (), _>(|loan| match loan {
        ConnectionLoan::Live(
            list_pat![
                table,
                confirmation,
                admissions,
                states,
                record,
                requests,
                link_requests,
                wakes,
            ],
        ) => {
            if let Some(reason) = record.reason() {
                return Err(ConnectionClosedError::new(reason.clone()).into());
            }
            let mut hinted = false;
            let claimed = table.claim_next(*confirmation, &admissions.paths, || hinted = true);
            // The senders write the hint the open left pending.
            if hinted && let Some(waker) = states.hint_pending() {
                wakes.wake(&waker, ConnectionPriority::Normal);
            }
            match claimed {
                Ok(path) => {
                    // invariant: the caller gives the link until a path opens
                    let link = link.take().expect("the link of an open");
                    let id = link.id().clone();
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path,
                            link: id.clone(),
                            start: LinkPathStart {
                                link,
                                role: LinkPathRole::Active,
                                peer_switched_local_id: false,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: false,
                            },
                        },
                    ));
                    // As the connection's first path: no RTT was measured.
                    link_requests.push(NodeRequest::new(
                        kind::LogicalPath::<T, L>::below(
                            path,
                            KeyAddress::child::<kind::LinkPath<T, L>, _>(id),
                        ),
                        LinkPathRequest::AddRecovery(RecoveryStart::default()),
                    ));
                    Ok(path)
                }
                Err(OpenPathError::Blocked { reason }) => {
                    if let Some(waiter) = waiter {
                        states.keep_opener(waiter);
                    }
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
    })
}
