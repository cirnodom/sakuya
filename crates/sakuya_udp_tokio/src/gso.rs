//! Whether a link sends with GSO: it pauses GSO for itself after the kernel
//! refused it, and probes it again later.

use core::{sync::atomic::Ordering, time::Duration};
use std::sync::Arc;

use nitori_clock::MonotonicClock;

use crate::{demux::LinkEntry, shared::lock};

/// Initial cooldown after a confirmed per-link GSO fallback.
pub(crate) const GSO_INITIAL_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Maximum cooldown between GSO probes on a link.
pub(crate) const GSO_MAX_RETRY_DELAY: Duration = Duration::from_secs(600);

/// Minimum successful non-GSO sends required during cooldown before probing
/// GSO again.
pub(crate) const GSO_MIN_SINGLE_SENDS_BEFORE_RETRY: u32 = 64;

/// Per-link GSO transmission and backoff-probe state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkGsoState<I> {
    /// GSO batching is enabled for this link.
    Enabled,
    /// GSO failed on this link and is paused until both the cooldown expires
    /// and enough single-datagram sends succeed.
    Paused {
        retry_after: Option<I>,
        single_sends_since_failure: u32,
        backoff_level: u8,
    },
    /// One multi-datagram GSO probe is in flight; concurrent sends on this link
    /// fall back to single-datagram sends until the probe settles or is
    /// cancelled.
    Probing {
        backoff_level: u8,
        retry_after: Option<I>,
        single_sends_since_failure: u32,
    },
}

/// Returns the GSO probe cooldown for `backoff_level`, doubling from 30 s up
/// to 600 s.
pub(crate) fn gso_backoff_delay(level: u8) -> Duration {
    let factor = 1u32.checked_shl(u32::from(level)).unwrap_or(u32::MAX);
    GSO_INITIAL_RETRY_DELAY
        .saturating_mul(factor)
        .min(GSO_MAX_RETRY_DELAY)
}

/// RAII guard restoring [`LinkGsoState::Probing`] back to [`LinkGsoState::Paused`]
/// if the probing send future is dropped or ends without a GSO outcome.
pub(crate) struct GsoProbeGuard<I> {
    entry: Arc<LinkEntry<I>>,
    armed: bool,
}

impl<I> GsoProbeGuard<I> {
    fn new(entry: Arc<LinkEntry<I>>) -> Self {
        Self { entry, armed: true }
    }

    /// Marks the probe as succeeded and re-enables GSO on the link.
    pub(crate) fn confirm_enabled(mut self) {
        self.armed = false;
        let mut state = lock(&self.entry.gso);
        *state = LinkGsoState::Enabled;
        self.entry.gso_paused.store(false, Ordering::Release);
    }

    /// Records a confirmed GSO failure during the probe and enters the next
    /// exponential backoff cooldown.
    pub(crate) fn record_failure<C: MonotonicClock<Instant = I>>(mut self, clock: &C, at: I) {
        self.armed = false;
        let mut state = lock(&self.entry.gso);
        let next_level = match *state {
            LinkGsoState::Probing { backoff_level, .. }
            | LinkGsoState::Paused { backoff_level, .. } => backoff_level.saturating_add(1),
            LinkGsoState::Enabled => 0,
        };
        *state = LinkGsoState::Paused {
            retry_after: clock.checked_add(at, gso_backoff_delay(next_level)),
            single_sends_since_failure: 0,
            backoff_level: next_level,
        };
        self.entry.gso_paused.store(true, Ordering::Release);
    }
}

impl<I> Drop for GsoProbeGuard<I> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = lock(&self.entry.gso);
        if matches!(*state, LinkGsoState::Probing { .. }) {
            let LinkGsoState::Probing {
                backoff_level,
                retry_after,
                single_sends_since_failure,
            } = core::mem::replace(&mut *state, LinkGsoState::Enabled)
            else {
                unreachable!("matched Probing immediately above");
            };
            *state = LinkGsoState::Paused {
                retry_after,
                single_sends_since_failure,
                backoff_level,
            };
            self.entry.gso_paused.store(true, Ordering::Release);
        }
    }
}

impl<I: Ord + Copy> LinkEntry<I> {
    /// Decides whether a send with `can_gso_multi` may use GSO, acquiring a
    /// probe guard when transitioning from [`LinkGsoState::Paused`] to
    /// [`LinkGsoState::Probing`].
    pub(crate) fn begin_gso_attempt<C: MonotonicClock<Instant = I>>(
        self: &Arc<Self>,
        clock: &C,
        can_gso_multi: bool,
    ) -> (bool, Option<GsoProbeGuard<I>>) {
        if !can_gso_multi {
            return (false, None);
        }
        if !self.gso_paused.load(Ordering::Acquire) {
            return (true, None);
        }
        let mut state = lock(&self.gso);
        match *state {
            LinkGsoState::Enabled => (true, None),
            LinkGsoState::Paused {
                retry_after: Some(deadline),
                single_sends_since_failure,
                backoff_level,
            } if single_sends_since_failure >= GSO_MIN_SINGLE_SENDS_BEFORE_RETRY
                && clock.now() >= deadline =>
            {
                *state = LinkGsoState::Probing {
                    backoff_level,
                    retry_after: Some(deadline),
                    single_sends_since_failure,
                };
                (true, Some(GsoProbeGuard::new(Arc::clone(self))))
            }
            LinkGsoState::Paused { .. } | LinkGsoState::Probing { .. } => (false, None),
        }
    }

    /// Records a confirmed non-probe GSO fallback to [`LinkGsoState::Paused`].
    pub(crate) fn record_gso_fallback<C: MonotonicClock<Instant = I>>(&self, clock: &C, at: I) {
        let mut state = lock(&self.gso);
        if matches!(*state, LinkGsoState::Enabled) {
            *state = LinkGsoState::Paused {
                retry_after: clock.checked_add(at, gso_backoff_delay(0)),
                single_sends_since_failure: 0,
                backoff_level: 0,
            };
            self.gso_paused.store(true, Ordering::Release);
        }
    }

    /// Counts a successful non-probing single-datagram send while paused.
    pub(crate) fn record_single_send(&self) {
        if !self.gso_paused.load(Ordering::Acquire) {
            return;
        }
        let mut state = lock(&self.gso);
        if let LinkGsoState::Paused {
            single_sends_since_failure,
            ..
        } = &mut *state
        {
            *single_sends_since_failure = single_sends_since_failure.saturating_add(1);
        }
    }
}
