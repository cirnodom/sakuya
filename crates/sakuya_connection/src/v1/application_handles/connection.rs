//! The connection handle ([`ConnectionHandle`]), the state of the
//! connection node it reads ([`ConnectionHandleState`]), what the state
//! keeps once the connection ended ([`ConnectionHandleRemains`]), and the
//! results of the handshake it gives ([`ClientHandshakeFacts`],
//! [`ServerHandshakeFacts`]).
//!
//! The state is a data component of the connection node. It is written by
//! what happens in the connection:
//!
//! - the record of why the connection closed: once written, the state
//!   keeps its reason, lets the exporter go, and every wait that has not
//!   ended ends with it;
//! - the advancing call: a client's ClientHello written settles whether
//!   it has a layer before the handshake completes, which it has when it
//!   sends 0-RTT, with the application protocol of the ticket; a server's
//!   ServerHello written keeps the selected target for the layer; the
//!   handshake completed keeps the facts and the exporter;
//! - the stream set of the established layer: built, it has the state give
//!   the layer its identity, which is the layer the connection has now;
//!   ended, it has the layer's end kept. The state gives the layer's handle
//!   once the layer was built and the handshake's selection came, in
//!   whichever order.
//!
//! The connection handle holds the connection in its wrapper
//! ([`SharedConnection`]) and nothing else: each of its operations borrows
//! the connection once through the connection's entry
//! ([`lend_connection`](ConnectionHandle::lend_connection)) and is lent the
//! state at the connection node. A wait reads the state and keeps its
//! waker there until the state changes. Once the connection's tree ended,
//! the state is gone, and the waits read what it kept outside the tree
//! ([`ConnectionHandleRemains`]), which the entry lends in its place.
//!
//! What a wait gives depends on what happened, not on when it is called
//! (application-handles «连接先结束时各个等待的结果»): a handshake that
//! completed gives `Ok` also once the connection closed, and so does the
//! established layer's handle, whose operations then report the end.
//!
//! The state is made together with the record, and takes the record's
//! reason also when the connection node ends: a connection that ends at
//! once where its reason is written ends before the state reads the record
//! again. When the connection's future is dropped, the state takes the
//! reason the record has then, [`CloseReason::Aborted`] unless one was
//! written before; after a panic, which runs no end action, it also ends
//! the layer the connection has. The stream set and the datagram queues
//! hear of the panic themselves, in their own layer
//! ([`StreamSet::driver_panicked`](crate::v1::streams::StreamSet::driver_panicked)).

pub(in crate::v1) mod driver;
pub(in crate::v1) mod established_driver;
#[doc(hidden)]
pub use driver::{
    RetainHandleNeeds, RetainedHandleState, RetainedHandleStateOf, retain_handle_records,
};

use crate::v1::common_choices::CommonSide;
use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use kasen_handshake::{
    client::engine::{EarlyDataOutcome, ServerIdentity},
    extension::alpn::ProtocolName,
    server::targets::SelectedTarget,
};

use sakuya_stream_v1::connection::{AbortCause, CloseReason, ConnectionClosedError, LayerEnd};

use nitori_driver::{
    driver::{ExternalAuthority, Lend},
    need::{Cap, Mut, Wakes},
    nitori_hetero::{list, list_pat},
};

use super::atomic_caps::RecordCloseCap;
use super::entry::{ConnectionEnded, ConnectionLoan, lend_connection_with_of};
use super::established_layer::EstablishedLayerHandle;
use crate::connection_driver::ConnectionComposition;
use crate::kind;
use crate::v1::{close::CloseReasonRecord, close_request::ApplicationCloseRequest};
use crate::{SAKUYA_AUTH, SakuyaAuth};
use crate::{
    shared::SharedConnection,
    v1::{CloseCauseOf, V1Choices},
};

#[cfg(test)]
mod tests;

/// What a client knows of its handshake once it completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHandshakeFacts {
    /// Who the server is.
    pub identity: ServerIdentity,
    /// The application protocol the server selected.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// What became of 0-RTT.
    pub early_data: EarlyDataOutcome,
}

/// What a server knows of its handshake once it completed; `T` is the type
/// of the selected target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHandshakeFacts<T> {
    /// The selected target and application protocol.
    pub selected: SelectedTarget<T>,
    /// Whether the client authenticated with the PSK of a ticket.
    pub resumed: bool,
}

/// Keep `waker` among `wakers`, unless one there wakes the same task.
pub fn keep_waker(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|kept| kept.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// Wake every waker of `wakers`, which is left empty.
pub fn wake_all(wakers: &mut Vec<Waker>) {
    for waker in core::mem::take(wakers) {
        waker.wake();
    }
}

/// The identity of an established layer among the layers of one
/// connection (`LayerId`): the layers are counted as they are built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerId(u64);

/// What the state keeps of one established layer whose handle it gave.
struct LayerRecord<A, C> {
    id: LayerId,
    /// What the layer runs with of the handshake's selection.
    selection: Arc<A>,
    /// How the layer ended, once it did.
    end: Option<LayerEnd<C>>,
}

/// Whether the connection had an established layer before its handshake
/// completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarlyLayer {
    /// Not settled yet.
    Undecided,
    /// It had none.
    Absent,
    /// It had this one.
    Present(LayerId),
}

/// What the connection handle's state keeps after the connection ended
/// (`ConnectionHandleRemains`): the reason it closed for, the facts of
/// the handshake when it completed, whether it had a layer before the
/// handshake completed, and the identity, selection and end of each layer
/// whose handle was given. Version 1's part of what the parts keep after
/// the end.
///
/// `C` is this endpoint's reason for closing, `F` the facts of the side's
/// handshake, `A` what a layer runs with of the handshake's selection. The
/// live state answers the waits from the same records.
pub struct ConnectionHandleRemains<C, F, A> {
    /// The reason the connection closed for, once the record has one.
    closed: Option<CloseReason<C>>,
    /// The facts of the handshake, once it completed.
    facts: Option<F>,
    early: EarlyLayer,
    /// The latest layer whose handle was given.
    layer: Option<LayerId>,
    layers: Vec<LayerRecord<A, C>>,
}

impl<C, F, A> ExternalAuthority for ConnectionHandleRemains<C, F, A> {
    type Authority = SakuyaAuth;
}

/// Nothing happened yet.
impl<C, F, A> Default for ConnectionHandleRemains<C, F, A> {
    fn default() -> Self {
        Self {
            closed: None,
            facts: None,
            early: EarlyLayer::Undecided,
            layer: None,
            layers: Vec::new(),
        }
    }
}

/// It shows how far the connection got, not what it holds.
impl<C, F, A> fmt::Debug for ConnectionHandleRemains<C, F, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandleRemains")
            .field("handshake_completed", &self.facts.is_some())
            .field("layers", &self.layers.len())
            .field("closed", &self.closed.is_some())
            .finish()
    }
}

/// The result of a wait on the handshake or on a layer's handle, or `None`
/// while it waits.
type Waited<R, C> = Option<Result<R, ConnectionClosedError<C>>>;

impl<C, F, A> ConnectionHandleRemains<C, F, A> {
    /// The record of the layer `id`.
    fn record(&self, id: LayerId) -> Option<&LayerRecord<A, C>> {
        self.layers.iter().find(|record| record.id == id)
    }

    /// The layer `id` with its selection.
    fn given(&self, id: LayerId) -> Option<(LayerId, Arc<A>)> {
        self.record(id)
            .map(|record| (id, Arc::clone(&record.selection)))
    }

    /// The connection closed: `Err` with the reason.
    fn closed_error<R>(&self) -> Waited<R, C> {
        self.closed
            .as_ref()
            .map(|reason| Err(ConnectionClosedError::new(reason.clone())))
    }

    pub(super) fn closed(&self) -> Option<CloseReason<C>> {
        self.closed.clone()
    }

    pub(super) fn handshake_completed(&self) -> Waited<F, C>
    where
        F: Clone,
    {
        match &self.facts {
            Some(facts) => Some(Ok(facts.clone())),
            None => self.closed_error(),
        }
    }

    pub(super) fn early(&self) -> Waited<Option<(LayerId, Arc<A>)>, C> {
        match self.early {
            EarlyLayer::Present(id) => self.given(id).map(|given| Ok(Some(given))),
            EarlyLayer::Absent => Some(Ok(None)),
            EarlyLayer::Undecided => self.closed_error(),
        }
    }

    pub(super) fn established(&self) -> Waited<(LayerId, Arc<A>), C> {
        match (&self.facts, self.layer) {
            (Some(_), Some(id)) => self.given(id).map(Ok),
            // a handshake that completed without its layer, or did not
            // complete, before the connection closed
            _ => self.closed_error(),
        }
    }

    /// The exporter `exporter` once the handshake completed.
    pub(super) fn exporter<X>(&self, exporter: &Option<Arc<X>>) -> Waited<Option<Arc<X>>, C> {
        match &self.facts {
            Some(_) => Some(Ok(exporter.clone())),
            None => self.closed_error(),
        }
    }

    /// How the layer `id` ended, once it did.
    pub fn layer_end(&self, id: LayerId) -> Option<LayerEnd<C>> {
        self.record(id)?.end.clone()
    }

    /// What is kept once the connection ended: the reason is there, and
    /// every layer that did not end ended with it.
    ///
    /// A connection ends where its reason is written or once the record
    /// that has one asks for it, and a dropped future writes it before any
    /// node ends, so the reason is there unless the parts kept nothing.
    pub(crate) fn ended(&mut self) -> &Self {
        let reason = self.closed.get_or_insert_with(|| {
            debug_assert!(false, "the connection ended without a reason kept");
            CloseReason::Aborted(AbortCause::DriverDropped)
        });
        for record in &mut self.layers {
            record
                .end
                .get_or_insert_with(|| LayerEnd::ConnectionClosed(reason.clone()));
        }
        self
    }
}

/// The state of the connection node that the connection handle reads
/// (`ConnectionHandleState`); see the [module documentation](self).
///
/// `C` is this endpoint's reason for closing, `F` the facts of the side's
/// handshake, `X` its exporter, `A` what an established layer runs with of
/// the handshake's selection. Every wait keeps its waker here, and every
/// change wakes them all.
pub struct ConnectionHandleState<C, F, X, A> {
    /// What is kept after the connection ended.
    kept: ConnectionHandleRemains<C, F, A>,
    kept_on_end: Option<driver::RetainedHandleState<C, F, A>>,
    /// The exporter, from the handshake's completion until the connection
    /// closes.
    exporter: Option<Arc<X>>,
    /// What the handshake selected the next layer to run with, once it
    /// did.
    selection: Option<A>,
    /// The layer built whose handle waits for its selection.
    built: Option<LayerId>,
    /// The layer the connection has now.
    current: Option<LayerId>,
    /// How many layers were built.
    layers_built: u64,
    /// Whether the application took the handle of the layer before the
    /// handshake completed: a client's application asks for 0-RTT so
    /// (RFC 9001 §5.6).
    early_taken: bool,
    wakers: Vec<Waker>,
}

impl<C, F, X, A> ExternalAuthority for ConnectionHandleState<C, F, X, A> {
    type Authority = SakuyaAuth;
}

impl<C, F, X, A> ConnectionHandleState<C, F, X, A> {
    /// The state of a connection where nothing has happened yet.
    pub fn new() -> Self {
        Self {
            kept: ConnectionHandleRemains::default(),
            kept_on_end: None,
            exporter: None,
            selection: None,
            built: None,
            current: None,
            layers_built: 0,
            early_taken: false,
            wakers: Vec::new(),
        }
    }

    /// Whether the application took the handle of the layer before the
    /// handshake completed.
    pub(crate) fn early_taken(&self) -> bool {
        self.early_taken
    }

    /// Mark the layer taken in the same loan that finds it: a close can
    /// seal its packet as soon as the loan ends.
    pub(super) fn take_early(&mut self) -> Waited<Option<(LayerId, Arc<A>)>, C> {
        let early = self.kept.early();
        if matches!(early, Some(Ok(Some(_)))) {
            self.early_taken = true;
        }
        early
    }

    /// Change the state with `change`, and wake every waiter.
    fn change(&mut self, change: impl FnOnce(&mut Self)) {
        change(self);
        wake_all(&mut self.wakers);
    }

    test_util_pub! {
        /// Keep `waker` until the state changes.
        pub fn keep_waker(&mut self, waker: &Waker) {
            keep_waker(&mut self.wakers, waker);
        }
    }

    /// What is kept after the connection ended, as it is now.
    pub(crate) fn kept(&self) -> &ConnectionHandleRemains<C, F, A> {
        &self.kept
    }

    fn take_remains(&mut self) -> ConnectionHandleRemains<C, F, A> {
        let mut kept = core::mem::take(&mut self.kept);
        kept.ended();
        kept
    }

    /// Whether `id` is the layer the connection has now.
    pub(crate) fn is_current(&self, id: LayerId) -> bool {
        self.current == Some(id)
    }

    /// The layer built last: the one the connection has, or, once it ended,
    /// the one that ended last. Read by a part of the established layer as
    /// the layer ends, whatever the order of the parts' end actions.
    pub fn latest_layer(&self) -> Option<LayerId> {
        self.layers_built.checked_sub(1).map(LayerId)
    }

    /// The identity of the established layer being built, read by a part
    /// of it as it is built, whatever the order of the parts'
    /// constructors: version 1's marks the layer built, and the parts
    /// listed before version 1 build before it.
    #[doc(hidden)]
    pub fn building_layer(&self) -> LayerId {
        // invariant: a layer is built only where the connection has no
        // current layer: the first one, and one that replaces a layer
        // whose 0-RTT was rejected, which ends first and is told
        // `ZeroRttRejected` (`Edit::replace` ends the old child before it
        // adds the new one), which ends it here; so the connection has a
        // current layer while one is built only once version 1's
        // constructor ran for it
        self.current.unwrap_or(LayerId(self.layers_built))
    }

    /// Give the layer built once its selection came.
    fn give_when_complete(&mut self) {
        if self.built.is_none() || self.selection.is_none() {
            return;
        }
        let (Some(id), Some(selection)) = (self.built.take(), self.selection.take()) else {
            return;
        };
        self.kept.layers.push(LayerRecord {
            id,
            selection: Arc::new(selection),
            end: None,
        });
        // the layer before the handshake completed when it has not
        if self.kept.early == EarlyLayer::Undecided {
            self.kept.early = match self.kept.facts {
                None => EarlyLayer::Present(id),
                Some(_) => EarlyLayer::Absent,
            };
        }
        self.kept.layer = Some(id);
    }

    // ---- what the connection writes ----

    /// The connection closed for `reason`, the first one in its record: the
    /// state lets its exporter go. Only the first reason is kept.
    pub(crate) fn connection_closed(&mut self, reason: CloseReason<C>) {
        self.change(|state| {
            if state.kept.closed.is_some() {
                return;
            }
            state.kept.closed = Some(reason);
            state.exporter = None;
        });
    }

    /// The hello this side sends first is written, and this side has no
    /// established layer before its handshake completes: a client that
    /// sends no 0-RTT.
    pub(crate) fn no_early_layer(&mut self) {
        self.change(|state| {
            if state.kept.early == EarlyLayer::Undecided {
                state.kept.early = EarlyLayer::Absent;
            }
        });
    }

    /// The next established layer runs with `selection` of the handshake's
    /// selection.
    #[doc(hidden)]
    pub fn keep_selection(&mut self, selection: A) {
        self.change(|state| {
            state.selection = Some(selection);
            state.give_when_complete();
        });
    }

    /// The handshake completed with `facts` and the connection's exporter,
    /// `None` when the connection let it go already. A connection that
    /// closed already does not keep the exporter.
    pub(crate) fn handshake_completed(&mut self, facts: F, exporter: Option<Arc<X>>) {
        self.change(|state| {
            if state.kept.facts.is_some() {
                return;
            }
            state.exporter = exporter.filter(|_| state.kept.closed.is_none());
            state.kept.facts = Some(facts);
        });
    }

    /// An established layer was built: it is the layer the connection has
    /// now, with an identity of its own. Its handle is given once the
    /// handshake selected what it runs with, as the handle of the layer
    /// before the handshake completed when it has not.
    pub(crate) fn layer_built(&mut self) {
        self.change(|state| {
            let id = LayerId(state.layers_built);
            state.layers_built += 1;
            state.current = Some(id);
            state.built = Some(id);
            state.give_when_complete();
        });
    }

    /// The layer the connection has ended as `end`; only its first end is
    /// kept. A layer whose handle was not given yet gives none.
    pub(crate) fn layer_ended(&mut self, end: LayerEnd<C>) {
        self.change(|state| {
            let Some(id) = state.current.take() else {
                return;
            };
            if state.built == Some(id) {
                state.built = None;
            }
            if let Some(record) = state.kept.layers.iter_mut().find(|record| record.id == id) {
                let end = record.end.get_or_insert(end);
                if let Some(kept) = &state.kept_on_end {
                    kept.keep_layer_end(id, end.clone());
                }
            }
        });
    }
}

impl<C, F, X, A> Default for ConnectionHandleState<C, F, X, A> {
    fn default() -> Self {
        Self::new()
    }
}

/// It shows how far the connection got, not what the state holds.
impl<C, F, X, A> fmt::Debug for ConnectionHandleState<C, F, X, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandleState")
            .field("handshake_completed", &self.kept.facts.is_some())
            .field("layer", &self.current.is_some())
            .field("closed", &self.kept.closed.is_some())
            .finish_non_exhaustive()
    }
}

// ---- the types of the choices ----

/// The facts of the handshake of the side of the choices `T`.
pub type HandshakeFactsOf<T> = <<T as V1Choices>::Side as CommonSide>::HandshakeFacts;

/// What an established layer of the choices `T` runs with of the
/// handshake's selection.
pub type LayerSelectionOf<T> = <<T as V1Choices>::Side as CommonSide>::LayerSelection;

/// The exporter of the side of the choices `T`.
pub type ExporterOf<T> = <<T as V1Choices>::Side as CommonSide>::Exporter;

/// The state the connection handle of the choices `T` and the list of
/// parts `L` reads.
pub type ConnectionHandleStateOf<T, L> = ConnectionHandleState<
    CloseCauseOf<T, L>,
    HandshakeFactsOf<T>,
    ExporterOf<T>,
    LayerSelectionOf<T>,
>;

/// What the state of the choices `T` and the list of parts `L` keeps after
/// the connection ended.
pub type ConnectionHandleRemainsOf<T, L> =
    ConnectionHandleRemains<CloseCauseOf<T, L>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

// ---- the state in the connection node ----

// ---- reading the state through the connection ----

/// What the connection handle borrows of the connection node: its state.
#[doc(hidden)]
pub type HandleStateNeeds<T, L> = nitori_hetero::List![Mut<ConnectionHandleStateOf<T, L>>];

/// What the connection handle borrows of the connection node to ask for
/// the close: the record of why it closed, its own state, the application's
/// close request that begins the closing, and the wakes.
#[doc(hidden)]
pub type CloseRequestNeeds<T, L> = nitori_hetero::List![
    Mut<CloseReasonRecord<CloseCauseOf<T, L>>>,
    Mut<ConnectionHandleStateOf<T, L>>,
    Mut<ApplicationCloseRequest>,
    Wakes<kind::ConnectionPriority>,
];

/// A composition whose connections the connection handle works with
/// (`ConnectionAccess`): its driver lends the state of the connection node
/// ([`HandleStateNeeds`]) and the atomic close capability
/// ([`RecordCloseCap`]). Every composition `composition!` writes is one.
pub trait ConnectionAccess:
    ConnectionComposition<
    Driver: Lend<
        kind::Connection<Self::Choices, Self::Protocol>,
        HandleStateNeeds<Self::Choices, Self::Protocol>,
    > + Lend<
        kind::Connection<Self::Choices, Self::Protocol>,
        Cap<RecordCloseCap<Self::Choices, Self::Protocol>>,
    >,
>
{
}

impl<C> ConnectionAccess for C where
    C: ConnectionComposition<
        Driver: Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            HandleStateNeeds<Self::Choices, Self::Protocol>,
        > + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            Cap<RecordCloseCap<Self::Choices, Self::Protocol>>,
        >,
    >
{
}

/// `Ready` with what `look` finds in what the state of the connection
/// node keeps, and in its exporter, or `Pending` with the waker of `cx`
/// kept in the state until it changes: `connection` is borrowed once
/// through the connection's authorized entry ([`lend_connection_with_of`]).
/// Once the tree ended, `look` reads what the state kept outside it, without
/// an exporter.
pub(crate) fn poll_kept<S, R>(
    connection: &S,
    cx: &mut Context<'_>,
    look: impl FnOnce(
        &ConnectionHandleRemainsOf<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        >,
        &Option<Arc<ExporterOf<<S::Composition as ConnectionComposition>::Choices>>>,
    ) -> Option<R>,
) -> Poll<R>
where
    S: SharedConnection<Composition: ConnectionAccess>,
{
    type TOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
    type POf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
    lend_connection_with_of::<
        S,
        HandleStateNeeds<TOf<S>, POf<S>>,
        ConnectionHandleRemainsOf<TOf<S>, POf<S>>,
        _,
    >(
        connection,
        list![SAKUYA_AUTH],
        SAKUYA_AUTH,
        |loan| match loan {
            ConnectionLoan::Live(list_pat![state]) => match look(&state.kept, &state.exporter) {
                Some(found) => Poll::Ready(found),
                None => {
                    state.keep_waker(cx.waker());
                    Poll::Pending
                }
            },
            ConnectionLoan::Ended(ConnectionEnded { reason, kept }) => {
                // A record lent in place of one missing has no reason yet.
                let fallback;
                let kept = if kept.closed.is_some() {
                    kept
                } else {
                    fallback = ConnectionHandleRemains {
                        closed: Some(reason),
                        ..Default::default()
                    };
                    &fallback
                };
                match look(kept, &None) {
                    Some(found) => Poll::Ready(found),
                    None => {
                        // invariant: with the reason there, every wait finds
                        // its result
                        debug_assert!(false, "a wait finds nothing once the connection ended");
                        Poll::Pending
                    }
                }
            }
        },
    )
}

// ---- the connection handle ----

/// The handle of a connection in the application's hands
/// (`ConnectionHandle`): it asks for the close, and waits for the reason,
/// the handshake's result and the handles of the established layers.
///
/// `S` is the connection in the wrapper the host chose
/// ([`SharedConnection`]). A clone is the same handle; dropping every handle
/// does not close the connection. Every operation borrows the connection
/// once; the futures of the waits borrow the handle and nothing else, and
/// every task that waits gets the same result.
///
/// The connection is a [`ConnectionDriver`](crate::connection_driver::ConnectionDriver)
/// of a composition with [`ConnectionAccess`]: every composition
/// `composition!` writes.
pub struct ConnectionHandle<S> {
    pub(in crate::v1) connection: S,
}

impl<S> ConnectionHandle<S> {
    /// The handle of `connection`.
    pub const fn new(connection: S) -> Self {
        Self { connection }
    }
}

impl<S: SharedConnection<Composition: ConnectionAccess>> ConnectionHandle<S> {
    /// The handle of the layer `id`, which runs with `selection`.
    pub(super) fn layer(
        &self,
        (id, selection): (
            LayerId,
            Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
        ),
    ) -> EstablishedLayerHandle<S> {
        EstablishedLayerHandle::new(self.connection.clone(), id, selection)
    }
}

/// A clone is the same handle.
impl<S: Clone> Clone for ConnectionHandle<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
        }
    }
}

impl<S> fmt::Debug for ConnectionHandle<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionHandle").finish_non_exhaustive()
    }
}
