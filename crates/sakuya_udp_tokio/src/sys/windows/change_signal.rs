//! The sign that something changed, given on any thread and taken by whoever
//! looks first.

use core::{
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
};

use tokio::sync::Notify;

/// Whether something may have changed since that was last taken in.
#[derive(Default)]
pub(super) struct ChangeSignal {
    raised: AtomicBool,
    waiting: Notify,
}

impl ChangeSignal {
    /// Something may have changed.
    pub(super) fn raise(&self) {
        // Before waking: whoever wakes, or is about to wait, finds it raised.
        self.raise_quietly();
        self.waiting.notify_waiters();
    }

    /// The same without waking anybody, for a caller that looks again itself. It
    /// can hold locks.
    pub(super) fn raise_quietly(&self) {
        self.raised.store(true, Ordering::Release);
    }

    pub(super) fn is_raised(&self) -> bool {
        self.raised.load(Ordering::Acquire)
    }

    /// Lowers it, and says whether it was raised. The caller looks at everything
    /// afterwards: what changes from now on raises it again.
    pub(super) fn take(&self) -> bool {
        self.raised.swap(false, Ordering::AcqRel)
    }

    /// Waits until it is raised. Someone else can have taken it by the time this
    /// ends.
    pub(super) async fn raised(&self) {
        let mut raised = pin!(self.waiting.notified());
        // Among those who are woken before looking, so that a change in between
        // is not missed.
        raised.as_mut().enable();
        if !self.is_raised() {
            raised.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{
        task::{Context, Poll, Waker},
        time::Duration,
    };
    use std::sync::{Arc, mpsc};

    use tokio::time::timeout;

    use super::*;

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime builds")
            .block_on(test);
    }

    #[test]
    fn it_is_raised_until_it_is_taken() {
        let signal = ChangeSignal::default();
        assert!(!signal.is_raised() && !signal.take());
        signal.raise();
        signal.raise();
        assert!(signal.is_raised());
        assert!(signal.take());
        assert!(!signal.is_raised() && !signal.take());
        signal.raise_quietly();
        assert!(signal.take() && !signal.take());
    }

    #[test]
    fn everyone_who_waits_is_woken_and_who_comes_later_does_not_wait() {
        run(async {
            let signal = ChangeSignal::default();
            let mut cx = Context::from_waker(Waker::noop());
            let (mut first, mut second) = (pin!(signal.raised()), pin!(signal.raised()));
            assert!(first.as_mut().poll(&mut cx).is_pending());
            assert!(second.as_mut().poll(&mut cx).is_pending());
            signal.raise();
            assert_eq!(first.poll(&mut cx), Poll::Ready(()));
            assert_eq!(second.poll(&mut cx), Poll::Ready(()));
            assert_eq!(pin!(signal.raised()).poll(&mut cx), Poll::Ready(()));
        });
    }

    #[test]
    fn no_change_on_another_thread_is_missed() {
        const ROUNDS: usize = 2000;

        let signal = Arc::new(ChangeSignal::default());
        let (seen, was_seen) = mpsc::channel::<()>();
        let raising = {
            let signal = Arc::clone(&signal);
            std::thread::spawn(move || {
                // Each only after the one before was seen, so that none stands in
                // for another.
                for _ in 0..ROUNDS {
                    signal.raise();
                    if was_seen.recv().is_err() {
                        return;
                    }
                }
            })
        };
        run(async {
            for round in 0..ROUNDS {
                while !signal.take() {
                    timeout(Duration::from_secs(10), signal.raised())
                        .await
                        .unwrap_or_else(|_| panic!("change {round} is seen"));
                }
                seen.send(()).unwrap();
            }
        });
        raising.join().unwrap();
    }
}
