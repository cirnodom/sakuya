//! How a handle of one part of a stream is held ([`StreamHolder`]): alone
//! ([`Exclusive`]), or by several copies that count themselves
//! ([`RcCounted`], [`ArcCounted`]).
//!
//! A stream set gives a part out once, held alone. The handle that
//! `IntoShared` makes of it can be cloned: the copies share a count and
//! nothing else, and each reaches the stream set for itself. Whichever copy
//! is dropped last gives the part back, exactly one of them, on whatever
//! thread.

#[cfg(test)]
mod tests;

use alloc::{rc::Rc, sync::Arc};
use core::sync::atomic::{AtomicBool, Ordering};

/// What the copies of a handle know in common.
#[derive(Debug, Default)]
struct Known {
    /// Whether the stream was seen to have had data in a 0-RTT packet: known
    /// also once the layer ended.
    zero_rtt: AtomicBool,
}

pub(crate) mod sealed {
    /// What a handle asks of the way it is held.
    pub trait Holder: Sized {
        /// Let go; whether nobody holds the part any more. Of the copies let
        /// go at once, one gets `true`.
        fn let_go(self) -> bool;

        /// Whether no other copy holds the part.
        fn is_exclusive(&self) -> bool;

        /// The stream had data in a 0-RTT packet.
        fn note_zero_rtt(&self);

        /// Whether any copy noted 0-RTT data.
        fn zero_rtt(&self) -> bool;
    }
}

/// How a handle of one part of a stream is held (`StreamHolder`):
/// [`Exclusive`], [`RcCounted`] or [`ArcCounted`], and nothing else.
pub trait StreamHolder: sealed::Holder {}

/// One handle holds the part (`Exclusive`), as a stream set gives it out.
#[derive(Debug, Default)]
pub struct Exclusive(Known);

/// Copies on one thread hold the part (`RcCounted`), counted with an [`Rc`].
#[derive(Debug, Clone)]
pub struct RcCounted(Rc<Known>);

/// Copies on any thread hold the part (`ArcCounted`), counted with an
/// [`Arc`].
#[derive(Debug, Clone)]
pub struct ArcCounted(Arc<Known>);

impl From<Exclusive> for RcCounted {
    fn from(alone: Exclusive) -> Self {
        Self(Rc::new(alone.0))
    }
}

impl From<Exclusive> for ArcCounted {
    fn from(alone: Exclusive) -> Self {
        Self(Arc::new(alone.0))
    }
}

impl StreamHolder for Exclusive {}
impl StreamHolder for RcCounted {}
impl StreamHolder for ArcCounted {}

impl sealed::Holder for Exclusive {
    fn let_go(self) -> bool {
        true
    }

    fn is_exclusive(&self) -> bool {
        true
    }

    fn note_zero_rtt(&self) {
        self.0.zero_rtt.store(true, Ordering::Relaxed);
    }

    fn zero_rtt(&self) -> bool {
        self.0.zero_rtt.load(Ordering::Relaxed)
    }
}

impl sealed::Holder for RcCounted {
    fn let_go(self) -> bool {
        Rc::into_inner(self.0).is_some()
    }

    fn is_exclusive(&self) -> bool {
        Rc::strong_count(&self.0) == 1
    }

    fn note_zero_rtt(&self) {
        self.0.zero_rtt.store(true, Ordering::Relaxed);
    }

    fn zero_rtt(&self) -> bool {
        self.0.zero_rtt.load(Ordering::Relaxed)
    }
}

impl sealed::Holder for ArcCounted {
    fn let_go(self) -> bool {
        Arc::into_inner(self.0).is_some()
    }

    fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }

    fn note_zero_rtt(&self) {
        self.0.zero_rtt.store(true, Ordering::Relaxed);
    }

    fn zero_rtt(&self) -> bool {
        self.0.zero_rtt.load(Ordering::Relaxed)
    }
}
