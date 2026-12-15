//! The handle state follows the connection driver's close record, and
//! what version 1 keeps of it outside the connection's tree.

use alloc::vec::Vec;
use core::marker::PhantomData;
use std::sync::{Arc, Mutex};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::{Driver, Lend},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::Reaction,
    structure::KeyAddress,
};
use nitori_hetero::list::List0;
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use crate::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part,
        application_handles::established_layer::unknown_end,
        close::{CloseReasonRecord, RetainedCloseReason},
        component_events::CloseReasonWritten,
    },
};

use super::{
    ConnectionHandleRemains, ConnectionHandleRemainsOf, ConnectionHandleState,
    ConnectionHandleStateOf, HandshakeFactsOf, LayerId, LayerSelectionOf, wake_all,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionHandleState;
}

/// What version 1 keeps outside the connection's tree (`RetainedHandleState`):
/// the cell its handle's records go into as the tree ends
/// ([`ConnectionHandleRemains`]), and, for the components of a layer
/// dropped with the tree after a panic, the first close reason and the
/// layer ends as they are recorded. A clone is the same.
pub struct RetainedHandleState<C, F, A> {
    first_close: Arc<RetainedCloseReason<C>>,
    layer_ends: Arc<Mutex<LayerEnds<C>>>,
    records: Retained<ConnectionHandleRemains<C, F, A>>,
}

/// The ends of the layers whose handles were given, as they are recorded.
type LayerEnds<C> = Vec<(LayerId, LayerEnd<C>)>;

/// What version 1 of the choices `T` and the list of parts `L` keeps
/// outside the tree.
pub type RetainedHandleStateOf<T, L> =
    RetainedHandleState<CloseCauseOf<T, L>, HandshakeFactsOf<T>, LayerSelectionOf<T>>;

impl<C, F, A> RetainedHandleState<C, F, A> {
    fn new() -> Self {
        Self {
            first_close: Arc::new(RetainedCloseReason::new()),
            layer_ends: Arc::new(Mutex::new(Vec::new())),
            records: Retained::new(),
        }
    }

    pub(crate) fn close_record_slot(&self) -> Arc<RetainedCloseReason<C>> {
        Arc::clone(&self.first_close)
    }

    pub(super) fn keep_layer_end(&self, id: LayerId, end: LayerEnd<C>) {
        self.layer_ends
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((id, end));
    }

    /// The layer's recorded end, or the connection's first reason if the
    /// layer had not ended when the driver panicked.
    #[doc(hidden)]
    pub fn layer_end_after_panic(&self, id: Option<LayerId>) -> LayerEnd<C> {
        let end = id.and_then(|id| {
            self.layer_ends
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .find(|(layer, _)| *layer == id)
                .map(|(_, end)| end.clone())
        });
        end.unwrap_or_else(|| {
            LayerEnd::ConnectionClosed(
                self.first_close
                    .reason()
                    .unwrap_or(CloseReason::Aborted(AbortCause::Panicked)),
            )
        })
    }

    /// Read the first close reason once the root's end hooks have finished,
    /// or the state was dropped with the tree.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn closed(&self) -> Option<CloseReason<C>> {
        self.records
            .lend(|kept| kept.and_then(|kept| kept.closed()))
    }
}

impl<C, F, A> Clone for RetainedHandleState<C, F, A> {
    fn clone(&self) -> Self {
        Self {
            first_close: Arc::clone(&self.first_close),
            layer_ends: Arc::clone(&self.layer_ends),
            records: self.records.clone(),
        }
    }
}

impl<C, F, A> ConnectionHandleRemains<C, F, A> {
    /// The reason the connection closed for, read once the tree ended in
    /// what version 1 kept outside it, `kept`: should it be missing,
    /// `Aborted(Panicked)`.
    pub(crate) fn reason_once_ended(kept: Option<&Self>) -> CloseReason<C> {
        if let Some(reason) = kept.and_then(Self::closed) {
            return reason;
        }
        // invariant: before any entry finds the tree ended, its root's end
        // hook, or the state's drop with the tree, kept the records, and
        // what they keep has its reason
        debug_assert!(false, "the connection ended without its reason kept");
        CloseReason::Aborted(AbortCause::Panicked)
    }

    /// How the layer `id` ended, read once the tree ended in what version
    /// 1 kept outside it, `kept`: should it be missing, as the connection
    /// closed for `Aborted(Panicked)`.
    pub(crate) fn layer_end_once_ended(kept: Option<&Self>, id: LayerId) -> LayerEnd<C> {
        match kept {
            Some(kept) => kept.layer_end(id).unwrap_or_else(unknown_end),
            None => {
                // invariant: as for `reason_once_ended`
                debug_assert!(false, "the connection ended without its records kept");
                LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked))
            }
        }
    }
}

/// Version 1 keeps its connection handle's records outside the tree, as
/// the connection's base part.
impl<T, P> PartKeeps<T, P> for Part
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Remains = ConnectionHandleRemainsOf<T, P>;
}

/// The cell is taken from the connection handle's state
/// ([`retain_handle_records`]).
impl<T, P, Q> RetainPart<T, P, Q> for Part
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    fn retain(driver: &mut Driver<Q>) -> Retained<ConnectionHandleRemainsOf<T, P>> {
        retain_handle_records(driver)
    }
}

/// What the connection's base part borrows of the connection node as the
/// connection's driver is made ([`retain_handle_records`]): the
/// connection handle's state and the close record.
#[doc(hidden)]
pub type RetainHandleNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<ConnectionHandleStateOf<T, P>>,
    Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
];

/// The cell of the connection handle's records, taken from the fresh
/// `driver` by the connection's base part, which keeps them
/// ([`RetainPart`]): the state fills it as the tree ends, or as it is
/// dropped after a panic, and the close record shares its first reason
/// with what the state keeps as the reason is written.
#[doc(hidden)]
pub fn retain_handle_records<T, P, Q>(
    driver: &mut Driver<Q>,
) -> Retained<ConnectionHandleRemainsOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    let lent = driver.lend::<_, RetainHandleNeeds<T, P>, _>(
        &KeyAddress::here(),
        |::nitori_driver::nitori_hetero::list_pat![state, record]| {
            let kept = state.retain_after_end();
            record.retain_reason(kept.close_record_slot());
            kept.records
        },
    );
    match lent {
        Ok(Some(records)) => records,
        // A panic in `Driver::new` unwinds out of it, and no reaction
        // to the root's start ends a connection: a fresh driver has
        // its root.
        Ok(None) | Err(_) => unreachable!("a fresh connection driver has its root"),
    }
}

impl<C, F, X, A> ConnectionHandleState<C, F, X, A> {
    /// Keep the handle records available after the driver has ended.
    #[doc(hidden)]
    pub fn retain_after_end(&mut self) -> RetainedHandleState<C, F, A> {
        let kept = self
            .kept_on_end
            .get_or_insert_with(RetainedHandleState::new);
        if let Some(reason) = &self.kept.closed {
            kept.first_close.keep(reason);
        }
        kept.clone()
    }
}

/// Dropped with the tree without its end hook having run, which happens
/// only after a panic through an entry of the driver: the records go out
/// of the tree with the first close reason, or `Aborted(Panicked)` if none
/// was recorded, and every wait wakes.
impl<C, F, X, A> Drop for ConnectionHandleState<C, F, X, A> {
    fn drop(&mut self) {
        if let Some(keeps) = self.kept_on_end.take() {
            self.kept.closed = Some(
                keeps
                    .first_close
                    .reason()
                    .or_else(|| self.kept.closed.take())
                    .unwrap_or(CloseReason::Aborted(AbortCause::Panicked)),
            );
            self.exporter = None;
            keeps.records.keep(self.take_remains());
        }
        wake_all(&mut self.wakers);
    }
}

impl<C, F, X, A> Numbered for ConnectionHandleState<C, F, X, A> {
    type Number = <number::ConnectionHandleState as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionHandleStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![state, record]: View<'_, Self::Needs, I>,
        cause: EndCause<'_, ()>,
    ) {
        let reason = record.reason().cloned().or_else(|| {
            matches!(cause, EndCause::Dropped)
                .then_some(CloseReason::Aborted(AbortCause::DriverDropped))
        });
        if let Some(keeps) = state.kept_on_end.take() {
            if state.kept.closed.is_none() {
                state.kept.closed = reason;
            }
            state.exporter = None;
            keeps.records.keep(state.take_remains());
            wake_all(&mut state.wakers);
        } else if let Some(reason) = reason {
            state.connection_closed(reason);
        }
    }
}

/// Updates the connection handle after the first close reason is recorded.
pub struct UpdateHandleCloseReason<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: ConnectionErrorsOf + 'static> Reaction<CloseReasonWritten>
    for UpdateHandleCloseReason<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![state, record]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if let Some(reason) = record.reason() {
            note_close_reason::<T, P>(state, reason);
        }
    }
}

/// What the handle's state takes of the first close reason: kept outside
/// the tree, and the waits for the close woken. The connection handle's
/// close does it as it writes the reason, and the reaction to
/// [`CloseReasonWritten`] again, which changes nothing.
pub(crate) fn note_close_reason<T: Choices, P: ConnectionErrorsOf + 'static>(
    state: &mut ConnectionHandleStateOf<T, P>,
    reason: &CloseReason<CloseCauseOf<T, P>>,
) {
    // A raw nitori driver can retain the handle's state without
    // binding the close record to it (`retain_handle_records`).
    if let Some(kept) = &state.kept_on_end {
        kept.first_close.keep(reason);
    }
    state.connection_closed(reason.clone());
}
