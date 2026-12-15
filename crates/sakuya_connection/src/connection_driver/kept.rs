//! What each protocol part keeps outside the connection's tree
//! ([`PartKeeps`]): a record its components in the tree hand over as they
//! end, or as they are dropped with the tree after a panic, into a cell
//! ([`Retained`]) that the connection's driver takes from the part as it
//! is made ([`RetainPart`]) and holds with the others, one per part in
//! protocol order ([`PartsRetainedOf`]). The connection's entry lends the
//! record from there, found by its type, to every operation that comes
//! after the tree ended. The first of the parts, the connection's base
//! part, keeps the connection handle's records ([`BasePartRetained`]).

use alloc::sync::Arc;
use core::fmt;
use std::sync::{Mutex, MutexGuard};

use nitori_driver::{call::Composition, driver::Driver};
use nitori_hetero::{
    list::{At, FullList, List, List0, NonEmpty, for_list_shapes},
    position::In,
};

use crate::part::PartPosition;

/// The cell a part's record goes into as the connection's tree ends
/// (`Retained`): the component that keeps the record holds one clone, the
/// connection's driver another. Empty until the record is handed over. It
/// is written while a panic may unwind, and so takes its lock whatever a
/// holder that panicked left of it. A clone is the same cell.
#[doc(hidden)]
pub struct Retained<X>(Arc<Mutex<Option<X>>>);

impl<X> Retained<X> {
    /// An empty cell.
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    /// Keep `record`, in place of what the cell kept.
    pub fn keep(&self, record: X) {
        *self.lock() = Some(record);
    }

    /// Add to the record with `add`, on a fresh one if the cell is empty.
    pub fn keep_with(&self, add: impl FnOnce(&mut X))
    where
        X: Default,
    {
        add(self.lock().get_or_insert_with(X::default));
    }

    /// Run `op` on the record, `None` while the cell is empty.
    pub(crate) fn lend<R>(&self, op: impl FnOnce(Option<&mut X>) -> R) -> R {
        op(self.lock().as_mut())
    }

    fn lock(&self) -> MutexGuard<'_, Option<X>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<X> Default for Retained<X> {
    fn default() -> Self {
        Self::new()
    }
}

impl<X> Clone for Retained<X> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<X> fmt::Debug for Retained<X> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Retained").finish_non_exhaustive()
    }
}

/// What the protocol part keeps outside the connection's tree
/// (`PartKeeps`), for the choices `T` and the protocol parts `P`: the
/// record its components hand over as the tree ends, or as they are
/// dropped with the tree after a panic, which the handles read once the
/// tree ended. A part that keeps nothing keeps `()`.
#[doc(hidden)]
pub trait PartKeeps<T, P> {
    /// The part's record, or `()`.
    type Remains: 'static;
}

/// What the parts `P` keep outside the tree for the choices `T`, one cell
/// per protocol part in order.
#[doc(hidden)]
pub type PartsRetainedOf<T, P> = <P as PartsKeep<T, P>>::Retained;

/// What the parts `Self` of the full protocol list `P` keep outside the
/// tree (`PartsKeep`).
#[doc(hidden)]
pub trait PartsKeep<T, P> {
    /// The cells in protocol order.
    type Retained: List + 'static;
}

impl<T, P> PartsKeep<T, P> for List0 {
    type Retained = List0;
}

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;
type PartRemains<T, P, O> = <O as PartKeeps<T, P>>::Remains;
type Cells<T, P, L> = <L as PartsKeep<T, P>>::Retained;
type WithFirstCell<T, P, L> =
    <Cells<T, P, Rest<L>> as List>::Prepended<Retained<PartRemains<T, P, First<L>>>>;

macro_rules! parts_keep {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, $($part,)+ $rest: FullList> PartsKeep<T, P> for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: PartKeeps<T, P>, Tail: PartsKeep<T, P>>,
            WithFirstCell<T, P, Self>: 'static,
        {
            type Retained = WithFirstCell<T, P, Self>;
        }
    };
}

for_list_shapes!(parts_keep);

/// How the protocol part takes its cell from the driver of the composition
/// `Q` as the connection's driver is made (`RetainPart`): borrowed from
/// its components at the root, which fill it. A part that keeps nothing
/// borrows nothing, and its cell stays empty.
#[doc(hidden)]
pub trait RetainPart<T, P, Q: Composition>: PartKeeps<T, P> {
    /// Take the part's cell from the fresh `driver`.
    fn retain(driver: &mut Driver<Q>) -> Retained<Self::Remains>;
}

/// The parts `Self` take their cells from the driver of the composition
/// `Q`, each in turn (`PartsRetain`).
#[doc(hidden)]
pub trait PartsRetain<T, P, Q: Composition>: PartsKeep<T, P> {
    /// Take the parts' cells from the fresh `driver`, in protocol order.
    fn retain(driver: &mut Driver<Q>) -> Self::Retained;
}

impl<T, P, Q: Composition> PartsRetain<T, P, Q> for List0 {
    fn retain(_: &mut Driver<Q>) -> List0 {
        List0
    }
}

macro_rules! parts_retain {
    (empty $empty:path) => {};
    (segment $krate:ident::list::$shape:ident; $rest:ident $tail:ident; $(($part:ident $value:ident))+) => {
        impl<T, P, Q: Composition, $($part,)+ $rest: FullList> PartsRetain<T, P, Q>
            for $krate::list::$shape<$($part,)+ $rest>
        where
            Self: NonEmpty<Head: RetainPart<T, P, Q>, Tail: PartsRetain<T, P, Q>>
                + PartsKeep<T, P, Retained = WithFirstCell<T, P, Self>>,
        {
            fn retain(driver: &mut Driver<Q>) -> Self::Retained {
                let first = <First<Self> as RetainPart<T, P, Q>>::retain(driver);
                <Rest<Self> as PartsRetain<T, P, Q>>::retain(driver).prepend(first)
            }
        }
    };
}

for_list_shapes!(parts_retain);

/// A list of parts that contains `O` and finds its cell among theirs by
/// the part's place (`FindPartRetained`).
#[doc(hidden)]
pub trait FindPartRetained<O: PartKeeps<T, P>, T, P>: PartsKeep<T, P> {
    /// Borrow the cell of `O` among these parts' cells.
    fn find(outside: &Self::Retained) -> &Retained<O::Remains>;
}

impl<O, T, P, L> FindPartRetained<O, T, P> for L
where
    O: PartKeeps<T, P>,
    L: PartsKeep<T, P> + PartPosition<O>,
    L::Retained: At<L::Index, Item = Retained<O::Remains>>,
{
    fn find(outside: &Self::Retained) -> &Retained<O::Remains> {
        outside.at()
    }
}

/// A list of parts that finds the cell of its first part, the
/// connection's base part, first among theirs (`BasePartRetained`).
#[doc(hidden)]
pub trait BasePartRetained<T, P>: PartsKeep<T, P> {
    /// What the base part keeps.
    type Remains: 'static;

    /// Borrow the base part's cell among these parts' cells.
    fn base(outside: &Self::Retained) -> &Retained<Self::Remains>;
}

impl<T, P, L> BasePartRetained<T, P> for L
where
    L: PartsKeep<T, P> + NonEmpty<Head: PartKeeps<T, P>>,
    L::Retained: At<In<0>, Item = Retained<PartRemains<T, P, First<L>>>>,
{
    type Remains = PartRemains<T, P, First<L>>;

    fn base(outside: &Self::Retained) -> &Retained<Self::Remains> {
        outside.at()
    }
}
