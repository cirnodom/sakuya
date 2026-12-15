//! What the connection handle and the handle of an established layer can
//! do besides their own fields (application-handles «各部分的能力分到三级
//! 句柄»): a trait for each kind of operation, implemented on the handle
//! that provides it, and brought in by the [prelude](crate::prelude).
//!
//! - [`CloseConnection`]: ask for the close and wait for its reason;
//! - [`AwaitHandshake`]: wait for the handshake's facts and its exporter;
//! - [`TakeEstablishedLayers`]: take the handle of the established layer,
//!   before the handshake completed or once it did;
//! - [`AwaitLayerEnd`]: wait for the end of an established layer.
//!
//! The first three are implemented on [`ConnectionHandle`], and share the
//! type of the reason the connection closed for ([`ConnectionCloseCause`]),
//! so that a bound on several of them names it once. The futures they give
//! are associated types, named for the method that gives them, as the
//! futures of [`Link`](sakuya_link::Link) are; each borrows the handle and
//! nothing else, and every task that waits gets the same result.

use alloc::sync::Arc;
use core::{
    future::{Future, poll_fn},
    task::Poll,
};

use nitori_driver::nitori_hetero::list_pat;
use sakuya_stream_v1::connection::{CloseReason, ConnectionClosedError, LayerEnd};

use super::{
    connection::{
        CloseRequestNeeds, ConnectionAccess, ConnectionHandle, ConnectionHandleRemainsOf,
        ExporterOf, HandleStateNeeds, HandshakeFactsOf, LayerSelectionOf,
        driver::note_close_reason, poll_kept,
    },
    entry::ConnectionLoan,
    established_layer::EstablishedLayerHandle,
};
use crate::{
    connection_driver::ConnectionDriver,
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{ApplicationErrorOf, Choices, CloseCauseOf, close_request::application_reason},
};

/// The type of the reason a connection closed for (`ConnectionCloseCause`),
/// which the capabilities of the connection handle share.
pub trait ConnectionCloseCause {
    /// The cause the connection's close reason carries.
    type CloseCause;
}

/// Ask for a connection to close, and wait for the reason it closed for
/// (`CloseConnection`).
pub trait CloseConnection: ConnectionCloseCause {
    /// What the application gives as the reason to close.
    type ApplicationError;
    /// The future of [`closed`](Self::closed).
    type Closed<'a>: Future<Output = CloseReason<Self::CloseCause>> + 'a
    where
        Self: 'a;

    /// Ask to close the connection with `error`. When the connection's
    /// record of why it closed has no reason yet, the request becomes the
    /// reason at once, and [`closed`] finds it; it does not wait for data to
    /// be sent, and tells nothing of which reason is first: that is
    /// [`closed`]'s. The rest of the close, ending the established layer and
    /// sealing the close packet, goes on in the connection driver's next
    /// poll. A client whose link accepted no datagram of the connection yet
    /// ends it then, with nothing sent. Once the connection ended, nothing
    /// happens.
    ///
    /// [`closed`]: Self::closed
    fn close(&self, error: Self::ApplicationError);

    /// The reason the connection closed for, once it did: the first in its
    /// record, the same for every caller.
    fn closed(&self) -> Self::Closed<'_>;
}

/// Wait for the handshake of a connection to complete (`AwaitHandshake`).
pub trait AwaitHandshake: ConnectionCloseCause {
    /// What the application learns of its handshake.
    type HandshakeFacts;
    /// The exporter of the handshake.
    type HandshakeExporter;
    /// The future of [`handshake_completed`](Self::handshake_completed).
    type HandshakeCompleted<'a>: Future<Output = Result<Self::HandshakeFacts, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a,
        Self::HandshakeFacts: Clone;
    /// The future of [`exporter`](Self::exporter).
    type Exporter<'a>: Future<
            Output = Result<
                Option<Arc<Self::HandshakeExporter>>,
                ConnectionClosedError<Self::CloseCause>,
            >,
        > + 'a
    where
        Self: 'a;

    /// The facts of the handshake, once it completed; also after the
    /// connection closed.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before the
    /// handshake completed.
    fn handshake_completed(&self) -> Self::HandshakeCompleted<'_>
    where
        Self::HandshakeFacts: Clone;

    /// The exporter of the handshake, once it completed: the connection's
    /// own, shared, until the connection closes, and `None` afterwards. A
    /// clone kept may be used after the connection closed.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before the
    /// handshake completed.
    fn exporter(&self) -> Self::Exporter<'_>;
}

/// Take the handle of the established layer of a connection
/// (`TakeEstablishedLayers`).
pub trait TakeEstablishedLayers: ConnectionCloseCause {
    /// The handle of an established layer.
    type Layer;
    /// The future of [`early`](Self::early).
    type Early<'a>: Future<Output = Result<Option<Self::Layer>, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;
    /// The future of [`established`](Self::established).
    type Established<'a>: Future<Output = Result<Self::Layer, ConnectionClosedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// The handle of the established layer before the handshake completed,
    /// once it is settled whether there is one: `None` when the connection
    /// never had one, `Some` when it had, also once the handshake completed.
    /// A server has one from its ServerHello written; a client has one from
    /// its ClientHello written when it sends 0-RTT. A client that takes it
    /// asks for 0-RTT (RFC 9001 §5.6): its close before the handshake
    /// completes then goes in a 0-RTT packet too.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before it was
    /// settled.
    fn early(&self) -> Self::Early<'_>;

    /// The handle of the established layer once the handshake completed;
    /// also after the connection closed, when the layer's operations report
    /// its end.
    ///
    /// # Errors
    ///
    /// [`ConnectionClosedError`] when the connection closed before the
    /// handshake completed.
    fn established(&self) -> Self::Established<'_>;
}

/// Wait for the end of an established layer (`AwaitLayerEnd`).
pub trait AwaitLayerEnd {
    /// The cause the connection's close reason carries.
    type CloseCause;
    /// The future of [`ended`](Self::ended).
    type Ended<'a>: Future<Output = LayerEnd<Self::CloseCause>> + 'a
    where
        Self: 'a;

    /// How the layer ended, once it did; called again, the same end at
    /// once.
    fn ended(&self) -> Self::Ended<'_>;
}

impl<T, L, S> ConnectionCloseCause for ConnectionHandle<T, L, S>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    type CloseCause = CloseCauseOf<T, L>;
}

impl<T, L, S, Q> CloseConnection for ConnectionHandle<T, L, S>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L>,
{
    type ApplicationError = ApplicationErrorOf<T>;
    type Closed<'a>
        = impl Future<Output = CloseReason<CloseCauseOf<T, L>>> + 'a
    where
        Self: 'a;

    fn close(&self, error: ApplicationErrorOf<T>) {
        self.lend_connection::<CloseRequestNeeds<T, L>, (), _>(|loan| match loan {
            ConnectionLoan::Live(list_pat![record, state, request, wakes]) => {
                if record.record(application_reason::<T, L>(error)).is_some() {
                    if let Some(reason) = record.reason() {
                        note_close_reason::<T, L>(state, reason);
                    }
                    if let Some(waker) = request.ask_begin() {
                        wakes.wake(&waker, kind::ConnectionPriority::StartOrClose);
                    }
                }
            }
            // an ended connection has nothing to close
            ConnectionLoan::Ended(_) => {}
        });
    }

    fn closed(&self) -> Self::Closed<'_> {
        poll_fn(|cx| poll_kept::<T, L, Q, S, _>(&self.connection, cx, |kept, _| kept.closed()))
    }
}

impl<T, L, S, Q> AwaitHandshake for ConnectionHandle<T, L, S>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L>,
{
    type HandshakeFacts = HandshakeFactsOf<T>;
    type HandshakeExporter = ExporterOf<T>;
    type HandshakeCompleted<'a>
        = impl Future<Output = Result<HandshakeFactsOf<T>, ConnectionClosedError<CloseCauseOf<T, L>>>>
        + 'a
    where
        Self: 'a,
        Self::HandshakeFacts: Clone;
    type Exporter<'a>
        = impl Future<
            Output = Result<Option<Arc<ExporterOf<T>>>, ConnectionClosedError<CloseCauseOf<T, L>>>,
        > + 'a
    where
        Self: 'a;

    fn handshake_completed(&self) -> Self::HandshakeCompleted<'_>
    where
        Self::HandshakeFacts: Clone,
    {
        poll_fn(|cx| {
            poll_kept::<T, L, Q, S, _>(&self.connection, cx, |kept, _| kept.handshake_completed())
        })
    }

    fn exporter(&self) -> Self::Exporter<'_> {
        poll_fn(|cx| {
            poll_kept::<T, L, Q, S, _>(&self.connection, cx, |kept, exporter| {
                kept.exporter(exporter)
            })
        })
    }
}

impl<T, L, S, Q> TakeEstablishedLayers for ConnectionHandle<T, L, S>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L>,
{
    type Layer = EstablishedLayerHandle<T, L, S, LayerSelectionOf<T>>;
    type Early<'a>
        = impl Future<
            Output = Result<
                Option<EstablishedLayerHandle<T, L, S, LayerSelectionOf<T>>>,
                ConnectionClosedError<CloseCauseOf<T, L>>,
            >,
        > + 'a
    where
        Self: 'a;
    type Established<'a>
        = impl Future<
            Output = Result<
                EstablishedLayerHandle<T, L, S, LayerSelectionOf<T>>,
                ConnectionClosedError<CloseCauseOf<T, L>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn early(&self) -> Self::Early<'_> {
        poll_fn(|cx| {
            self.lend_connection::<HandleStateNeeds<T, L>, ConnectionHandleRemainsOf<T, L>, _>(
                |loan| {
                    let early = match loan {
                        ConnectionLoan::Live(list_pat![state]) => {
                            let Some(early) = state.take_early() else {
                                state.keep_waker(cx.waker());
                                return Poll::Pending;
                            };
                            early
                        }
                        ConnectionLoan::Ended(ended) => ended
                            .kept
                            .early()
                            .unwrap_or_else(|| Err(ConnectionClosedError::new(ended.reason))),
                    };
                    Poll::Ready(early.map(|layer| layer.map(|given| self.layer(given))))
                },
            )
        })
    }

    fn established(&self) -> Self::Established<'_> {
        poll_fn(|cx| {
            poll_kept::<T, L, Q, S, _>(&self.connection, cx, |kept, _| {
                kept.established()
                    .map(|established| established.map(|given| self.layer(given)))
            })
        })
    }
}

impl<T, L, S, A, Q> AwaitLayerEnd for EstablishedLayerHandle<T, L, S, A>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L>,
{
    type CloseCause = CloseCauseOf<T, L>;
    type Ended<'a>
        = impl Future<Output = LayerEnd<CloseCauseOf<T, L>>> + 'a
    where
        Self: 'a;

    fn ended(&self) -> Self::Ended<'_> {
        let layer = self.reach();
        poll_fn(|cx| {
            poll_kept::<T, L, Q, S, _>(&layer.connection, cx, |kept, _| kept.layer_end(layer.id))
        })
    }
}
