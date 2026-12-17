//! The two entries through which the handles and the parts' capabilities
//! borrow a connection: the connection's ([`ConnectionHandle::lend_connection`] /
//! [`ConnectionHandle::lend_connection_with`]) and an established layer's
//! ([`SharedEstablishedLayer::lend_layer`] / [`SharedEstablishedLayer::lend_layer_with`]).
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
    driver::{AuthorizedNeed, ExternalAuthority, Lend, Lent, PublicNeed},
    need::{Mut, Need, Ref},
    nitori_hetero::{List, list, list_pat},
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
    SAKUYA_AUTH, SakuyaAuth,
    connection_driver::{
        BasePartRetained, ConnectionComposition, ConnectionDriver, FindPartRetained, PartKeeps,
    },
    error::ConnectionErrorsOf,
    kind,
    shared::SharedConnection,
    v1::{Choices, CloseCauseOf},
};

/// What the connection's entry lends an operation (`ConnectionLoan`): the
/// needs `N` at the connection node while the tree runs, otherwise how the
/// connection ended and the record `Kept` kept outside the tree.
pub enum ConnectionLoan<'a, C, N, Kept>
where
    C: ConnectionComposition,
    C::Driver: Lend<RootOf<C::Driver>, N>,
    N: Need,
{
    /// The connection node is there: the needs `N` lent at it.
    Live(Lent<'a, C::Driver, RootOf<C::Driver>, N>),
    /// The tree ended: its root ended, the future that drives it was
    /// dropped, or an operation panicked through the driver before.
    Ended(ConnectionEnded<CloseCauseOf<C::Choices, C::Protocol>, Kept>),
}

/// The connection ended (`ConnectionEnded`): why, and the record `Kept` the
/// parts kept outside the tree. Reading it leaves it for other handles.
///
/// ```compile_fail,E0594
/// use sakuya_connection::v1::application_handles::entry::ConnectionEnded;
///
/// fn clear<C, K: Default>(ended: ConnectionEnded<C, &'_ K>) {
///     *ended.kept = K::default();
/// }
/// ```
pub struct ConnectionEnded<CloseCause, Kept> {
    /// The reason the connection closed for: the first in its record.
    pub reason: CloseReason<CloseCause>,
    /// The record kept outside the tree (`&K` on `lend_connection`,
    /// `&mut K` on `lend_connection_with`).
    pub kept: Kept,
}

/// What an established layer's entry lends an operation (`LayerLoan`): the
/// needs `N` at the layer's node while the layer is the connection's,
/// otherwise how it ended and what the part kept of it, `Left`.
pub enum LayerLoan<'a, C, N, Left>
where
    C: ConnectionComposition,
    C::Driver: Lend<kind::Established<C::Choices, C::Protocol>, N>,
    N: Need,
{
    /// The layer is the connection's: the needs `N` lent at its node.
    Live(Lent<'a, C::Driver, kind::Established<C::Choices, C::Protocol>, N>),
    /// The layer ended.
    Ended(LayerEnded<CloseCauseOf<C::Choices, C::Protocol>, Left>),
}

/// The layer ended (`LayerEnded`): how, and what the part kept of it, read
/// at the connection node, or outside the tree once that ended.
///
/// ```compile_fail,E0594
/// use sakuya_connection::v1::application_handles::entry::LayerEnded;
///
/// fn clear<C, X: Default>(ended: LayerEnded<C, &'_ X>) {
///     if let Some(left) = ended.left {
///         *left = X::default();
///     }
/// }
/// ```
pub struct LayerEnded<CloseCause, Left> {
    /// How the layer ended.
    pub end: LayerEnd<CloseCause>,
    /// What the part kept of the layer (`Option<&X>` on `lend_layer`,
    /// `Option<&mut X>` on `lend_layer_with`); `None` when it kept nothing
    /// of it.
    pub left: Option<Left>,
}

// Only an entry can supply the driver to a record lookup. Parts declare
// which records they keep and how to find one layer in them.
mod sealed {
    use super::{ConnectionComposition, ConnectionDriver, KeptOutside};

    /// Only an entry can make this borrow, after checking the node.
    pub struct Records<'a, C: ConnectionComposition>(pub(super) &'a mut ConnectionDriver<C>);

    /// Locate the cell of a part by its record type.
    pub trait Outside<T, P>: Default + 'static {
        /// Lend what the part kept as the tree ended.
        fn lend_kept<C, R>(records: Records<'_, C>, op: impl FnOnce(Option<&mut Self>) -> R) -> R
        where
            C: ConnectionComposition<Choices = T, Protocol = P>;
    }

    /// Locate a part's layer records read-only at the root of the running tree.
    pub trait AtConnectionRef<C: ConnectionComposition> {
        /// Lend a shared reference to the record selected by its type.
        fn lend_at_connection_ref<R>(
            records: Records<'_, C>,
            op: impl FnOnce(&Self) -> R,
        ) -> Option<R>;
    }

    /// Locate a part's layer records mutably at the root of the running tree.
    pub trait AtConnectionMut<C: ConnectionComposition>:
        KeptOutside<C::Choices, C::Protocol>
    {
        /// Lend an exclusive reference to the record selected by its type.
        fn lend_at_connection_mut<R>(
            records: Records<'_, C>,
            kept_proof: Self::Authority,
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
pub trait KeptOutside<T, P>: sealed::Outside<T, P> {
    /// The proof type required to borrow `&mut Self` after the tree ended.
    type Authority: Copy + 'static;
}

/// The protocol part whose record kept outside the tree `Self` is
/// (`RemainsOfPart`): the part's cell among the parts' is where the
/// connection's entry finds it ([`KeptOutside`]), gated by its
/// [`ExternalAuthority`] proof for mutable loans.
pub trait RemainsOfPart: ExternalAuthority {
    /// The part that keeps it ([`PartKeeps`]).
    type Part;
}

impl<T, P> KeptOutside<T, P> for () {
    type Authority = ();
}

impl<X, T, P> KeptOutside<T, P> for X
where
    X: RemainsOfPart + Default + 'static,
    X::Part: PartKeeps<T, P, Remains = X>,
    P: FindPartRetained<X::Part, T, P>,
{
    type Authority = X::Authority;
}

impl<T, P> KeptOutside<T, P> for ConnectionHandleRemainsOf<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Authority = SakuyaAuth;
}

/// Nothing is kept.
impl<T, P> sealed::Outside<T, P> for () {
    fn lend_kept<C, R>(_: sealed::Records<'_, C>, op: impl FnOnce(Option<&mut Self>) -> R) -> R
    where
        C: ConnectionComposition<Choices = T, Protocol = P>,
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
    fn lend_kept<C, R>(
        sealed::Records(driver): sealed::Records<'_, C>,
        op: impl FnOnce(Option<&mut Self>) -> R,
    ) -> R
    where
        C: ConnectionComposition<Choices = T, Protocol = P>,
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
    fn lend_kept<C, R>(
        sealed::Records(driver): sealed::Records<'_, C>,
        op: impl FnOnce(Option<&mut Self>) -> R,
    ) -> R
    where
        C: ConnectionComposition<Choices = T, Protocol = P>,
    {
        lend_connection_record(driver, op)
    }
}

/// Run `op` on the connection handle's records kept outside the tree of
/// `driver`, `None` when they are not there.
fn lend_connection_record<C, R>(
    driver: &ConnectionDriver<C>,
    op: impl FnOnce(Option<&mut ConnectionHandleRemainsOf<C::Choices, C::Protocol>>) -> R,
) -> R
where
    C: ConnectionComposition,
{
    <C::Protocol as BasePartRetained<C::Choices, C::Protocol>>::base(driver.outside()).lend(op)
}

/// What a part keeps of the layers that ended, by layer, for the
/// composition `C` (`LayerRemains`): a component of the connection node
/// while the tree runs, and kept outside the tree once it ended, the same
/// type in both places. Implement [`RemainsOfPart`] and have `C::Driver` lend
/// `List![Ref<Self>]` and `List![Mut<Self>]` at the connection node. `()`
/// keeps nothing.
pub trait LayerRemains<C: ConnectionComposition>:
    KeptOutside<C::Choices, C::Protocol> + sealed::AtConnectionRef<C> + sealed::AtConnectionMut<C>
{
    /// What it keeps of one layer.
    type Layer: 'static;

    /// What it keeps of the layer `id`, read-only, if anything.
    fn layer(&self, id: LayerId) -> Option<&Self::Layer>;

    /// What it keeps of the layer `id`, mutably, if anything.
    fn layer_mut(&mut self, id: LayerId) -> Option<&mut Self::Layer>;
}

/// Nothing is kept, of any layer.
impl<C: ConnectionComposition> LayerRemains<C> for () {
    type Layer = !;

    fn layer(&self, _: LayerId) -> Option<&!> {
        None
    }

    fn layer_mut(&mut self, _: LayerId) -> Option<&mut !> {
        None
    }
}

impl<C: ConnectionComposition> sealed::AtConnectionRef<C> for () {
    fn lend_at_connection_ref<R>(
        _: sealed::Records<'_, C>,
        op: impl FnOnce(&()) -> R,
    ) -> Option<R> {
        Some(op(&()))
    }
}

impl<C: ConnectionComposition> sealed::AtConnectionMut<C> for () {
    fn lend_at_connection_mut<R>(
        _: sealed::Records<'_, C>,
        (): (),
        op: impl FnOnce(&mut ()) -> R,
    ) -> Option<R> {
        Some(op(&mut ()))
    }
}

impl<C, K> sealed::AtConnectionRef<C> for K
where
    C: ConnectionComposition,
    C::Driver: Lend<RootOf<C::Driver>, List![Ref<K>]>,
    K: RemainsOfPart + 'static,
{
    fn lend_at_connection_ref<R>(
        sealed::Records(driver): sealed::Records<'_, C>,
        op: impl FnOnce(&Self) -> R,
    ) -> Option<R> {
        driver
            .lend_public::<_, List![Ref<K>], _>(&KeyAddress::here(), |list_pat![kept]| op(kept))
            .ok()
            .flatten()
    }
}

impl<C, K> sealed::AtConnectionMut<C> for K
where
    C: ConnectionComposition,
    C::Driver: Lend<RootOf<C::Driver>, List![Mut<K>]>,
    K: RemainsOfPart
        + KeptOutside<C::Choices, C::Protocol, Authority = <K as ExternalAuthority>::Authority>
        + 'static,
{
    fn lend_at_connection_mut<R>(
        sealed::Records(driver): sealed::Records<'_, C>,
        kept_proof: <K as ExternalAuthority>::Authority,
        op: impl FnOnce(&mut Self) -> R,
    ) -> Option<R> {
        driver
            .lend_authorized::<_, List![Mut<K>], _>(
                &KeyAddress::here(),
                list![kept_proof],
                |list_pat![kept]| op(kept),
            )
            .ok()
            .flatten()
    }
}

/// Run `op` on the record `K` the parts keep outside the tree of `driver`,
/// lending a fresh one should it be missing.
fn lend_kept_outside<C, K, R>(driver: &mut ConnectionDriver<C>, op: impl FnOnce(&mut K) -> R) -> R
where
    C: ConnectionComposition,
    K: KeptOutside<C::Choices, C::Protocol>,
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

/// Borrow `connection` once with public needs `N` for `op`: see
/// [`ConnectionHandle::lend_connection`].
pub(crate) fn lend_connection_of<S, N, K, R>(
    connection: &S,
    op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a K>) -> R,
) -> R
where
    S: SharedConnection<Composition: ConnectionAccess>,
    N: PublicNeed,
    <S::Composition as ConnectionComposition>::Driver:
        Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
    K: KeptOutside<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        >,
{
    N::authorize(N::public_proof());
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
        lend_kept_outside::<S::Composition, K, _>(driver, |kept| {
            op(ConnectionLoan::Ended(ConnectionEnded {
                reason,
                kept: &*kept,
            }))
        })
    })
}

/// Borrow `connection` once with authorized needs `N` for `op`: see
/// [`ConnectionHandle::lend_connection_with`].
pub(crate) fn lend_connection_with_of<S, N, K, R>(
    connection: &S,
    proof: N::Proof,
    kept_proof: K::Authority,
    op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a mut K>) -> R,
) -> R
where
    S: SharedConnection<Composition: ConnectionAccess>,
    N: AuthorizedNeed,
    <S::Composition as ConnectionComposition>::Driver:
        Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
    K: KeptOutside<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        >,
{
    let _ = kept_proof;
    N::authorize(proof);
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
        lend_kept_outside::<S::Composition, K, _>(driver, |kept| {
            op(ConnectionLoan::Ended(ConnectionEnded { reason, kept }))
        })
    })
}

impl<S: SharedConnection<Composition: ConnectionAccess>> ConnectionHandle<S> {
    /// Borrow the connection once for `op`: lent the public needs `N` at the
    /// connection node while the tree runs, otherwise the reason the
    /// connection closed for and a shared reference to the record `K` the
    /// parts kept outside the tree (`()` for none).
    ///
    /// Mutating core components without an authority proof is rejected:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{call::RootOf, driver::Lend, need::Mut};
    /// use sakuya_connection::{
    ///     connection_driver::ConnectionComposition,
    ///     shared::SharedConnection,
    ///     v1::{
    ///         application_handles::connection::{ConnectionAccess, ConnectionHandle},
    ///         close::CloseReasonRecord,
    ///     },
    /// };
    ///
    /// fn mutate<S>(handle: &ConnectionHandle<S>)
    /// where
    ///     S: SharedConnection<Composition: ConnectionAccess>,
    ///     <S::Composition as ConnectionComposition>::Driver: Lend<
    ///             RootOf<<S::Composition as ConnectionComposition>::Driver>,
    ///             Mut<CloseReasonRecord<()>>,
    ///         >,
    /// {
    ///     handle.lend_connection::<Mut<CloseReasonRecord<()>>, (), _>(|_| ());
    /// }
    /// ```
    pub fn lend_connection<N, K, R>(
        &self,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a K>) -> R,
    ) -> R
    where
        N: PublicNeed,
        <S::Composition as ConnectionComposition>::Driver:
            Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
        K: KeptOutside<
                <S::Composition as ConnectionComposition>::Choices,
                <S::Composition as ConnectionComposition>::Protocol,
            >,
    {
        lend_connection_of::<S, N, K, R>(&self.connection, op)
    }

    /// Borrow the connection once with authorized needs `N` gated by `proof`:
    /// lent the needs `N` at the connection node while the tree runs,
    /// otherwise the reason the connection closed for and an exclusive
    /// reference to the record `K` (`()` for none) gated by `kept_proof`.
    ///
    /// Components without an [`ExternalAuthority`] implementation cannot be
    /// borrowed mutably even via `lend_connection_with`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{call::RootOf, driver::Lend, need::Mut};
    /// use sakuya_connection::{
    ///     connection_driver::ConnectionComposition,
    ///     shared::SharedConnection,
    ///     v1::{
    ///         application_handles::connection::{ConnectionAccess, ConnectionHandle},
    ///         events::{ConnectionEventSink, NoEvents},
    ///     },
    /// };
    ///
    /// fn mutate<S>(handle: &ConnectionHandle<S>)
    /// where
    ///     S: SharedConnection<Composition: ConnectionAccess>,
    ///     <S::Composition as ConnectionComposition>::Driver: Lend<
    ///             RootOf<<S::Composition as ConnectionComposition>::Driver>,
    ///             Mut<ConnectionEventSink<NoEvents>>,
    ///         >,
    /// {
    ///     handle.lend_connection_with::<Mut<ConnectionEventSink<NoEvents>>, (), _>((), (), |_| ());
    /// }
    /// ```
    ///
    /// Nor can an external crate forge [`SakuyaAuth`]:
    ///
    /// ```compile_fail,E0423
    /// use sakuya_connection::SakuyaAuth;
    /// let _ = SakuyaAuth(());
    /// ```
    pub fn lend_connection_with<N, K, R>(
        &self,
        proof: N::Proof,
        kept_proof: K::Authority,
        op: impl for<'a> FnOnce(ConnectionLoan<'a, S::Composition, N, &'a mut K>) -> R,
    ) -> R
    where
        N: AuthorizedNeed,
        <S::Composition as ConnectionComposition>::Driver:
            Lend<RootOf<<S::Composition as ConnectionComposition>::Driver>, N>,
        K: KeptOutside<
                <S::Composition as ConnectionComposition>::Choices,
                <S::Composition as ConnectionComposition>::Protocol,
            >,
    {
        lend_connection_with_of::<S, N, K, R>(&self.connection, proof, kept_proof, op)
    }
}

impl<S: SharedConnection<Composition: ConnectionAccess>> SharedEstablishedLayer<S> {
    /// Borrow the connection once for `op`: the layer's identity is checked
    /// at the connection node first; lent the public needs `N` at the layer's
    /// node while it is the connection's, otherwise how it ended and a
    /// shared reference to what the part kept of it in `K` (`()` for
    /// nothing), read at the connection node, or outside the tree once that
    /// ended.
    ///
    /// Mutating components at the established layer without an authority proof
    /// is rejected:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::Lend, need::Mut};
    /// use sakuya_connection::{
    ///     connection_driver::ConnectionComposition,
    ///     kind,
    ///     shared::SharedConnection,
    ///     v1::{
    ///         application_handles::{
    ///             connection::ConnectionAccess,
    ///             established_layer::SharedEstablishedLayer,
    ///         },
    ///         send_planning::SendStrategyCore,
    ///     },
    /// };
    ///
    /// fn mutate<S>(layer: &SharedEstablishedLayer<S>)
    /// where
    ///     S: SharedConnection<Composition: ConnectionAccess>,
    ///     <S::Composition as ConnectionComposition>::Driver: Lend<
    ///         kind::Established<
    ///             <S::Composition as ConnectionComposition>::Choices,
    ///             <S::Composition as ConnectionComposition>::Protocol,
    ///         >,
    ///         Mut<SendStrategyCore<()>>,
    ///     >,
    /// {
    ///     layer.lend_layer::<Mut<SendStrategyCore<()>>, (), _>(|_| ());
    /// }
    /// ```
    pub fn lend_layer<N, K, R>(
        &self,
        op: impl for<'a> FnOnce(LayerLoan<'a, S::Composition, N, &'a K::Layer>) -> R,
    ) -> R
    where
        N: PublicNeed,
        <S::Composition as ConnectionComposition>::Driver: Lend<
                kind::Established<
                    <S::Composition as ConnectionComposition>::Choices,
                    <S::Composition as ConnectionComposition>::Protocol,
                >,
                N,
            >,
        K: LayerRemains<S::Composition>,
    {
        N::authorize(N::public_proof());
        let id = self.id;
        self.connection.with(|driver| {
            type TOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
            type POf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
            let root = KeyAddress::here();
            // The layer's identity is read first, at the connection node:
            // every loan below runs in the same borrow of the connection.
            let current = driver.lend_authorized::<_, HandleStateNeeds<TOf<S>, POf<S>>, _>(
                &root,
                list![SAKUYA_AUTH],
                |list_pat![state]| {
                    if state.is_current(id) {
                        None
                    } else {
                        Some(state.kept().layer_end(id).unwrap_or_else(unknown_end))
                    }
                },
            );
            let mut op = Some(op);
            let end = match current {
                Ok(Some(None)) => {
                    let layer = kind::Established::<TOf<S>, POf<S>>::at();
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
                let lent = K::lend_at_connection_ref(sealed::Records(driver), |kept| {
                    op.take().map(|op| {
                        op(LayerLoan::Ended(LayerEnded {
                            end,
                            left: kept.layer(id),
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
            lend_kept_outside::<S::Composition, K, _>(driver, |kept| {
                op(LayerLoan::Ended(LayerEnded {
                    end,
                    left: kept.layer(id),
                }))
            })
        })
    }

    /// Borrow the connection once with authorized needs `N` gated by `proof`
    /// and outside layer record `K` gated by `kept_proof`.
    pub fn lend_layer_with<N, K, R>(
        &self,
        proof: N::Proof,
        kept_proof: K::Authority,
        op: impl for<'a> FnOnce(LayerLoan<'a, S::Composition, N, &'a mut K::Layer>) -> R,
    ) -> R
    where
        N: AuthorizedNeed,
        <S::Composition as ConnectionComposition>::Driver: Lend<
                kind::Established<
                    <S::Composition as ConnectionComposition>::Choices,
                    <S::Composition as ConnectionComposition>::Protocol,
                >,
                N,
            >,
        K: LayerRemains<S::Composition>,
    {
        N::authorize(proof);
        let id = self.id;
        self.connection.with(|driver| {
            type TOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
            type POf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
            let root = KeyAddress::here();
            let current = driver.lend_authorized::<_, HandleStateNeeds<TOf<S>, POf<S>>, _>(
                &root,
                list![SAKUYA_AUTH],
                |list_pat![state]| {
                    if state.is_current(id) {
                        None
                    } else {
                        Some(state.kept().layer_end(id).unwrap_or_else(unknown_end))
                    }
                },
            );
            let mut op = Some(op);
            let end = match current {
                Ok(Some(None)) => {
                    let layer = kind::Established::<TOf<S>, POf<S>>::at();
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
                let lent = K::lend_at_connection_mut(sealed::Records(driver), kept_proof, |kept| {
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
            lend_kept_outside::<S::Composition, K, _>(driver, |kept| {
                op(LayerLoan::Ended(LayerEnded {
                    end,
                    left: kept.layer_mut(id),
                }))
            })
        })
    }
}
