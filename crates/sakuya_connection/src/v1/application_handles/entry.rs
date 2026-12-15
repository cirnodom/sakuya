//! The two entries through which the handles and the parts' capabilities
//! borrow a connection: the connection's ([`ConnectionHandle::lend_connection`])
//! and an established layer's ([`SharedEstablishedLayer::lend_layer`]).
//!
//! Each entry borrows the connection once and hands the operation one of
//! two things ([`ConnectionLoan`], [`LayerLoan`]): the needs lent at the
//! node while it is there, or, once it is gone, how it ended and what the
//! parts kept of it. Neither entry fails: a node that is gone is an
//! outcome, whether its tree ended at its root, the future that drives it
//! was dropped, or an operation panicked through the driver before, in
//! which case the entry drops the tree first.
//!
//! What the parts keep is found by its type. While the tree runs, the
//! connection node has it; once the tree ended, it is kept outside the
//! tree ([`KeptOutside`]), in its part's cell, where the components that
//! kept it handed it as they ended, or as they were dropped with the tree
//! after a panic; the record names its part ([`RemainsOfPart`]). What a
//! part keeps of the layers that ended is kept by layer ([`LayerRemains`]).
//! `()` keeps nothing.

use nitori_driver::{
    call::RootOf,
    driver::{Lend, Lent},
    need::{Mut, Need},
    nitori_hetero::{List, list_pat},
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd};

use super::{
    connection::{
        ConnectionAccess, ConnectionHandle, ConnectionHandleRemains, ConnectionHandleRemainsOf,
        HandleStateNeeds, LayerId,
    },
    established_layer::{SharedEstablishedLayer, unknown_end},
};
use crate::{
    connection_driver::{
        BasePartRetained, ConnectionComposition, ConnectionDriver, FindPartRetained, PartKeeps,
    },
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{Choices, CloseCauseOf},
};

/// What the connection's entry lends an operation (`ConnectionLoan`): the
/// needs `N` at the connection node while the tree runs, otherwise how the
/// connection ended and the record `K` kept outside the tree.
pub enum ConnectionLoan<'a, Q, N, K>
where
    Q: ConnectionComposition + Lend<RootOf<Q>, N>,
    N: Need,
{
    /// The connection node is there: the needs `N` lent at it.
    Live(Lent<'a, Q, RootOf<Q>, N>),
    /// The tree ended: its root ended, the future that drives it was
    /// dropped, or an operation panicked through the driver before.
    Ended(ConnectionEnded<'a, CloseCauseOf<Q::Choices, Q::Protocol>, K>),
}

/// The connection ended (`ConnectionEnded`): why, and the record `K` the
/// parts kept outside the tree. Reading it leaves it for other handles.
///
/// ```compile_fail,E0594
/// use sakuya_connection::v1::application_handles::entry::ConnectionEnded;
///
/// fn clear<C, K: Default>(ended: ConnectionEnded<'_, C, K>) {
///     *ended.kept = K::default();
/// }
/// ```
pub struct ConnectionEnded<'a, C, K> {
    /// The reason the connection closed for: the first in its record.
    pub reason: CloseReason<C>,
    /// The record kept outside the tree.
    pub kept: &'a K,
}

/// What an established layer's entry lends an operation (`LayerLoan`): the
/// needs `N` at the layer's node while the layer is the connection's,
/// otherwise how it ended and what the part kept of it, `X`.
pub enum LayerLoan<'a, Q, N, X>
where
    Q: ConnectionComposition + Lend<kind::Established<Q::Choices, Q::Protocol>, N>,
    N: Need,
{
    /// The layer is the connection's: the needs `N` lent at its node.
    Live(Lent<'a, Q, kind::Established<Q::Choices, Q::Protocol>, N>),
    /// The layer ended.
    Ended(LayerEnded<'a, CloseCauseOf<Q::Choices, Q::Protocol>, X>),
}

/// The layer ended (`LayerEnded`): how, and what the part kept of it, read
/// at the connection node, or outside the tree once that ended.
pub struct LayerEnded<'a, C, X> {
    /// How the layer ended.
    pub end: LayerEnd<C>,
    /// What the part kept of the layer; `None` when it kept nothing of it.
    pub left: Option<&'a mut X>,
}

// Only an entry can supply the driver to a record lookup. Parts declare
// which records they keep and how to find one layer in them.
mod sealed {
    use super::{ConnectionComposition, ConnectionDriver};

    /// Only an entry can make this borrow, after checking the node.
    pub struct Records<'a, Q: ConnectionComposition>(pub(super) &'a mut ConnectionDriver<Q>);

    /// Locate the cell of a part by its record type.
    pub trait Outside<T, P>: Default + 'static {
        /// Lend what the part kept as the tree ended.
        fn lend_kept<Q, R>(records: Records<'_, Q>, op: impl FnOnce(Option<&mut Self>) -> R) -> R
        where
            Q: ConnectionComposition<Choices = T, Protocol = P>;
    }

    /// Locate a part's layer records at the root of the running tree.
    pub trait AtConnection<Q: ConnectionComposition> {
        /// Lend only the record selected by its type.
        fn lend_at_connection<R>(
            records: Records<'_, Q>,
            op: impl FnOnce(&mut Self) -> R,
        ) -> Option<R>;
    }
}

/// A record the parts keep outside the tree of a connection of the
/// choices `T` and the protocol parts `P`, found by its type
/// (`KeptOutside`): a part's record, in the part's cell
/// ([`RemainsOfPart`]). `()` keeps nothing.
///
/// The record is there as soon as the tree ended; it is `Default` so that
/// an entry still lends one should it be missing, which no part allows.
/// Implement [`RemainsOfPart`] for the record of a part in `P` to get this
/// implementation. Only the entries can borrow the part's cell.
pub trait KeptOutside<T, P>: sealed::Outside<T, P> {}

impl<T, P, K: sealed::Outside<T, P>> KeptOutside<T, P> for K {}

/// The protocol part whose record kept outside the tree `Self` is
/// (`RemainsOfPart`): the part's cell among the parts' is where the
/// connection's entry finds it ([`KeptOutside`]).
pub trait RemainsOfPart {
    /// The part that keeps it ([`PartKeeps`]).
    type Part;
}

/// Nothing is kept.
impl<T, P> sealed::Outside<T, P> for () {
    fn lend_kept<Q, R>(_: sealed::Records<'_, Q>, op: impl FnOnce(Option<&mut Self>) -> R) -> R
    where
        Q: ConnectionComposition<Choices = T, Protocol = P>,
    {
        op(Some(&mut ()))
    }
}

/// A part's record, in the part's cell.
impl<X, T, P> sealed::Outside<T, P> for X
where
    X: RemainsOfPart + Default + 'static,
    X::Part: PartKeeps<T, P, Remains = X>,
    P: FindPartRetained<X::Part, T, P>,
{
    fn lend_kept<Q, R>(
        sealed::Records(driver): sealed::Records<'_, Q>,
        op: impl FnOnce(Option<&mut Self>) -> R,
    ) -> R
    where
        Q: ConnectionComposition<Choices = T, Protocol = P>,
    {
        P::find(driver.outside()).lend(op)
    }
}

/// The connection handle's records, in the cell of the connection's base
/// part, the first of its parts: version 1, or a part that stands in for
/// it, keeps them ([`ConnectionComposition`]), so they ask nothing more of
/// the parts.
impl<T, P> sealed::Outside<T, P> for ConnectionHandleRemainsOf<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    fn lend_kept<Q, R>(
        sealed::Records(driver): sealed::Records<'_, Q>,
        op: impl FnOnce(Option<&mut Self>) -> R,
    ) -> R
    where
        Q: ConnectionComposition<Choices = T, Protocol = P>,
    {
        lend_connection_record(driver, op)
    }
}

/// Run `op` on the connection handle's records kept outside the tree of
/// `driver`, `None` when they are not there.
fn lend_connection_record<Q, R>(
    driver: &ConnectionDriver<Q>,
    op: impl FnOnce(Option<&mut ConnectionHandleRemainsOf<Q::Choices, Q::Protocol>>) -> R,
) -> R
where
    Q: ConnectionComposition,
{
    <Q::Protocol as BasePartRetained<Q::Choices, Q::Protocol>>::base(driver.outside()).lend(op)
}

/// What a part keeps of the layers that ended, by layer, for the
/// composition `Q` (`LayerRemains`): a component of the connection node
/// while the tree runs, and kept outside the tree once it ended, the same
/// type in both places. Implement [`RemainsOfPart`] and have `Q` lend
/// `List![Mut<Self>]` at the connection node. `()` keeps nothing.
pub trait LayerRemains<Q: ConnectionComposition>:
    KeptOutside<Q::Choices, Q::Protocol> + sealed::AtConnection<Q>
{
    /// What it keeps of one layer.
    type Layer: 'static;

    /// What it keeps of the layer `id`, if anything.
    fn layer_mut(&mut self, id: LayerId) -> Option<&mut Self::Layer>;
}

/// Nothing is kept, of any layer.
impl<Q: ConnectionComposition> LayerRemains<Q> for () {
    type Layer = !;

    fn layer_mut(&mut self, _: LayerId) -> Option<&mut !> {
        None
    }
}

impl<Q: ConnectionComposition> sealed::AtConnection<Q> for () {
    fn lend_at_connection<R>(
        _: sealed::Records<'_, Q>,
        op: impl FnOnce(&mut ()) -> R,
    ) -> Option<R> {
        Some(op(&mut ()))
    }
}

impl<Q, K> sealed::AtConnection<Q> for K
where
    Q: ConnectionComposition + Lend<RootOf<Q>, List![Mut<K>]>,
    K: RemainsOfPart + 'static,
{
    fn lend_at_connection<R>(
        sealed::Records(driver): sealed::Records<'_, Q>,
        op: impl FnOnce(&mut Self) -> R,
    ) -> Option<R> {
        driver
            .lend::<_, List![Mut<K>], _>(&KeyAddress::here(), |list_pat![kept]| op(kept))
            .ok()
            .flatten()
    }
}

/// Run `op` on the record `K` the parts keep outside the tree of `driver`,
/// lending a fresh one should it be missing.
fn lend_kept_outside<Q, K, R>(driver: &mut ConnectionDriver<Q>, op: impl FnOnce(&mut K) -> R) -> R
where
    Q: ConnectionComposition,
    K: KeptOutside<Q::Choices, Q::Protocol>,
{
    K::lend_kept(sealed::Records(driver), |kept| match kept {
        Some(kept) => op(kept),
        None => {
            // invariant: before any entry finds the tree ended, its root's
            // end hook, or the components' drop with the tree, handed what
            // they keep outside it
            debug_assert!(false, "the tree ended without the parts' record kept");
            op(&mut K::default())
        }
    })
}

/// Borrow `connection` once for `op`: see [`ConnectionHandle::lend_connection`].
pub(crate) fn lend_connection_of<T, L, Q, S, N, K, R>(
    connection: &S,
    op: impl for<'a> FnOnce(ConnectionLoan<'a, Q, N, K>) -> R,
) -> R
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L> + Lend<kind::Connection<T, L>, N>,
    N: Need,
    K: KeptOutside<T, L>,
{
    connection.with(|driver| {
        let mut op = Some(op);
        let lent = driver.lend::<_, N, _>(&KeyAddress::here(), |needs| {
            op.take().map(|op| op(ConnectionLoan::Live(needs)))
        });
        if let Ok(Some(Some(done))) = lent {
            return done;
        }
        // invariant: the loan took `op` only when it ran, and then gave its
        // result
        let op = op.take().expect("the connection node was not lent");
        let reason = lend_connection_record(driver, |kept| {
            ConnectionHandleRemains::reason_once_ended(kept.as_deref())
        });
        lend_kept_outside::<Q, K, _>(driver, |kept| {
            op(ConnectionLoan::Ended(ConnectionEnded { reason, kept }))
        })
    })
}

impl<T, L, S, Q> ConnectionHandle<T, L, S>
where
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L>,
{
    /// Borrow the connection once for `op`: lent the needs `N` at the
    /// connection node while the tree runs, otherwise the reason the
    /// connection closed for and the record `K` the parts kept outside the
    /// tree (`()` for none).
    pub fn lend_connection<N, K, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, Q, N, K>) -> R,
    ) -> R
    where
        N: Need,
        Q: Lend<kind::Connection<T, L>, N>,
        K: KeptOutside<T, L>,
    {
        lend_connection_of::<T, L, Q, S, N, K, R>(&self.connection, op)
    }
}

impl<S, Q, T, L> SharedEstablishedLayer<S>
where
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L> + ConnectionComposition<Choices = T, Protocol = L>,
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    /// Borrow the connection once for `op`: the layer's identity is
    /// checked at the connection node first; lent the needs `N` at the
    /// layer's node while it is the connection's, otherwise how it ended
    /// and what the part kept of it in `K` (`()` for nothing), read at the
    /// connection node, or outside the tree once that ended.
    pub fn lend_layer<N, K, R>(
        &self,
        op: impl for<'a> FnOnce(LayerLoan<'a, Q, N, K::Layer>) -> R,
    ) -> R
    where
        N: Need,
        Q: Lend<kind::Established<T, L>, N>,
        K: LayerRemains<Q>,
    {
        let id = self.id;
        self.connection.with(|driver| {
            let root = KeyAddress::here();
            // The layer's identity is read first, at the connection node:
            // every loan below runs in the same borrow of the connection.
            let current = driver.lend::<_, HandleStateNeeds<T, L>, _>(&root, |list_pat![state]| {
                if state.is_current(id) {
                    None
                } else {
                    Some(state.kept().layer_end(id).unwrap_or_else(unknown_end))
                }
            });
            let mut op = Some(op);
            let end = match current {
                Ok(Some(None)) => {
                    let layer = KeyAddress::<kind::Connection<T, L>, kind::Connection<T, L>>::child::<
                        kind::Established<T, L>,
                        _,
                    >(());
                    let lent = driver.lend::<_, N, _>(&layer, |needs| {
                        op.take().map(|op| op(LayerLoan::Live(needs)))
                    });
                    if let Ok(Some(Some(done))) = lent {
                        return done;
                    }
                    // the connection's layer is missing from its tree
                    Some(unknown_end())
                }
                Ok(Some(Some(end))) => Some(end),
                Ok(None) | Err(_) => None,
            };
            if let Some(end) = end {
                let lent = K::lend_at_connection(sealed::Records(driver), |kept| {
                    op.take().map(|op| {
                        op(LayerLoan::Ended(LayerEnded {
                            end,
                            left: kept.layer_mut(id),
                        }))
                    })
                });
                if let Some(Some(done)) = lent {
                    return done;
                }
            }
            // invariant: each loan above took `op` only when it ran, and then
            // gave its result
            let op = op.take().expect("the layer was not lent");
            let end = lend_connection_record(driver, |kept| {
                ConnectionHandleRemains::layer_end_once_ended(kept.as_deref(), id)
            });
            lend_kept_outside::<Q, K, _>(driver, |kept| {
                op(LayerLoan::Ended(LayerEnded {
                    end,
                    left: kept.layer_mut(id),
                }))
            })
        })
    }
}
