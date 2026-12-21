//! A layer gives the strategy one waker for all its payload waits.
//! Only a pending future owns its task's waker: a change to either
//! source, or cancellation, must not leave that task held by the other.

use std::{
    sync::{Arc, Mutex, Weak},
    task::{Wake, Waker},
};

use crate::lock;

#[derive(Default)]
struct Waiting(Mutex<Vec<Weak<Waker>>>);

impl Waiting {
    fn notify(&self) {
        let tasks = core::mem::take(&mut *lock(&self.0));
        for task in tasks {
            if let Some(waker) = task.upgrade() {
                waker.wake_by_ref();
            }
        }
    }
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.notify();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// Who is waiting, and how many times the peer updated the limit.
/// The layer keeps the limit even before the queues exist.
#[derive(Default)]
pub(crate) struct PayloadWaiters {
    peer_generation: u64,
    waiting: Option<Arc<Waiting>>,
}

impl PayloadWaiters {
    pub(crate) fn peer_generation(&self) -> u64 {
        self.peer_generation
    }

    pub(super) fn peer_updated(&mut self) {
        self.peer_generation = self.peer_generation.wrapping_add(1);
        if let Some(waiting) = &self.waiting {
            waiting.notify();
        }
    }

    /// Register before handing the shared waker to the strategy. Reusing
    /// it lets the strategy coalesce registrations across tasks.
    pub(crate) fn register(
        &mut self,
        registration: &mut Option<Arc<Waker>>,
        waker: &Waker,
    ) -> Waker {
        let waiting = self.waiting.get_or_insert_with(Arc::default);
        let task = registration.get_or_insert_with(|| Arc::new(waker.clone()));
        if !task.will_wake(waker) {
            *task = Arc::new(waker.clone());
        }
        let weak = Arc::downgrade(task);
        let mut tasks = lock(&waiting.0);
        tasks.retain(|other| other.strong_count() != 0 && !other.ptr_eq(&weak));
        tasks.push(weak);
        Waker::from(Arc::clone(waiting))
    }
}

impl Drop for PayloadWaiters {
    fn drop(&mut self) {
        // The layer ended, also when a panic skipped its end hook.
        if let Some(waiting) = &self.waiting {
            waiting.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn peer_update_wakes_only_live_waits_and_releases_their_registrations() {
        let mut waits = PayloadWaiters::default();
        let task = Arc::new(Count::default());
        let waker = Waker::from(task.clone());
        let mut first = None;
        let mut cancelled = None;
        let wake = waits.register(&mut first, &waker);
        assert!(wake.will_wake(&waits.register(&mut first, &waker)));
        assert!(wake.will_wake(&waits.register(&mut cancelled, &waker)));
        drop(cancelled);
        let before = waits.peer_generation();
        waits.peer_updated();
        assert_ne!(waits.peer_generation(), before);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        wake.wake();
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        drop(first);
        assert_eq!(Arc::strong_count(&task), 2);
    }
}
