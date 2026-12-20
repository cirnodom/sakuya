//! Cancel an incoming connection's wait when its endpoint closes.

use alloc::{sync::Arc, task::Wake};
use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Context, Poll, Waker},
};

use futures_util::task::AtomicWaker;
use nitori_sync::SharedState as _;

use super::Domain;
use crate::{choices::EndpointChoices, endpoint::EndpointClosedError};

/// The receive area and the CRYPTO reader can outlive an interrupted
/// operation. Lend them this notification, never the task itself.
pub(super) struct IncomingWaiter(AtomicWaker);

impl IncomingWaiter {
    pub(super) fn notify(&self) {
        self.0.wake();
    }
}

impl Wake for IncomingWaiter {
    fn wake(self: Arc<Self>) {
        self.notify();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// Each operation has its own registration even when several share a task.
struct Registration<'a, E: EndpointChoices> {
    domain: &'a Domain<E>,
    waiter: Arc<IncomingWaiter>,
    registered: bool,
}

impl<E: EndpointChoices> Registration<'_, E> {
    fn register(&mut self) {
        if !self.registered {
            self.registered = self.domain.shared.with(|state| {
                // Close sets the flag before taking the list under this
                // same borrow. Never add a waiter after the list was taken.
                if self.domain.is_closed() {
                    return false;
                }
                state.incoming_waiters.push(Arc::clone(&self.waiter));
                true
            });
        }
    }
}

impl<E: EndpointChoices> Drop for Registration<'_, E> {
    fn drop(&mut self) {
        // Disconnect every copy of the waker, including those in the
        // incoming connection returned to the application.
        drop(self.waiter.0.take());
        if self.registered {
            self.domain.shared.with(|state| {
                let waiters = &mut state.incoming_waiters;
                if let Some(index) = waiters.iter().position(|w| Arc::ptr_eq(w, &self.waiter)) {
                    waiters.swap_remove(index);
                }
            });
        }
    }
}

impl<E: EndpointChoices> Domain<E> {
    /// Poll the incoming connection's operation only while the endpoint
    /// is open. A completed operation needs no close notification.
    pub(crate) async fn while_open<F: Future>(
        &self,
        operation: F,
    ) -> Result<F::Output, EndpointClosedError> {
        let mut operation = pin!(operation);
        let mut registration = Registration {
            domain: self,
            waiter: Arc::new(IncomingWaiter(AtomicWaker::new())),
            registered: false,
        };
        let waker = Waker::from(Arc::clone(&registration.waiter));
        poll_fn(|cx| {
            if self.is_closed() {
                return Poll::Ready(Err(EndpointClosedError));
            }
            registration.waiter.0.register(cx.waker());
            if let Poll::Ready(output) = operation.as_mut().poll(&mut Context::from_waker(&waker)) {
                return Poll::Ready(Ok(output));
            }
            registration.register();
            // Close could have raced the first pending poll, before there
            // was an entry for it to notify.
            if self.is_closed() {
                Poll::Ready(Err(EndpointClosedError))
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

#[cfg(test)]
pub(super) fn check_while_open<E: EndpointChoices>(domain: &Domain<E>, racing: &Domain<E>) {
    use alloc::boxed::Box;
    use core::{
        future::{pending, ready},
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct Signal(AtomicUsize);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let count = || domain.shared.with(|state| state.incoming_waiters.len());
    let mut noop = Context::from_waker(Waker::noop());
    assert_eq!(
        pin!(domain.while_open(ready(7))).poll(&mut noop),
        Poll::Ready(Ok(7))
    );
    assert_eq!(count(), 0);

    let mut polls = 0;
    let completes = poll_fn(|_| {
        polls += 1;
        if polls == 1 {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    });
    let mut completing = pin!(domain.while_open(completes));
    assert!(completing.as_mut().poll(&mut noop).is_pending());
    assert_eq!(count(), 1);
    assert_eq!(completing.as_mut().poll(&mut noop), Poll::Ready(Ok(())));
    assert_eq!(count(), 0);

    let mut first = pin!(domain.while_open(pending::<()>()));
    let mut second = pin!(domain.while_open(pending::<()>()));
    let mut cancelled = Box::pin(domain.while_open(pending::<()>()));
    let old = Arc::<Signal>::default();
    let old_ref = Arc::downgrade(&old);
    let old_waker = Waker::from(old);
    let mut old_cx = Context::from_waker(&old_waker);
    assert!(first.as_mut().poll(&mut old_cx).is_pending());
    assert!(cancelled.as_mut().poll(&mut old_cx).is_pending());
    drop(old_waker);
    assert_eq!(count(), 2);

    let a = Arc::<Signal>::default();
    let b = Arc::<Signal>::default();
    let a_waker = Waker::from(Arc::clone(&a));
    let b_waker = Waker::from(Arc::clone(&b));
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&a_waker))
            .is_pending()
    );
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&b_waker))
            .is_pending()
    );
    assert_eq!(count(), 3);
    assert!(old_ref.upgrade().is_some());
    drop(cancelled);
    assert!(old_ref.upgrade().is_none());
    assert_eq!(count(), 2);
    assert!(!domain.is_closed());

    domain.close();
    assert_eq!(count(), 0);
    assert_eq!(a.0.load(Ordering::Relaxed), 1);
    assert_eq!(b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        first.as_mut().poll(&mut noop),
        Poll::Ready(Err(EndpointClosedError))
    );
    assert_eq!(
        second.as_mut().poll(&mut noop),
        Poll::Ready(Err(EndpointClosedError))
    );
    let never_polled = poll_fn(|_| -> Poll<()> { panic!("operation polled after close") });
    assert_eq!(
        pin!(domain.while_open(never_polled)).poll(&mut noop),
        Poll::Ready(Err(EndpointClosedError))
    );

    let close_during_poll = poll_fn(|_| {
        racing.close();
        Poll::<()>::Pending
    });
    assert_eq!(
        pin!(racing.while_open(close_during_poll)).poll(&mut noop),
        Poll::Ready(Err(EndpointClosedError))
    );
    assert!(
        racing
            .shared
            .with(|state| state.incoming_waiters.is_empty())
    );
}
