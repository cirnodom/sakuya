//! The reply task owns its futures. Its producer never needs to borrow
//! those futures and can finish handling one input without waiting for I/O.

use alloc::collections::VecDeque;
use core::{
    future::{Future, poll_fn},
    mem,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use nitori_sync::{SharedState as _, Synchronization};

use super::{PER_TURN, SendReport};

pub(super) struct State<T> {
    pending: VecDeque<T>,
    // One reservation stays with a response from submission to completion,
    // including while the driver holds the response outside the queue.
    reserved: usize,
    capacity: NonZeroUsize,
    closed: bool,
    waiter: Option<Waker>,
    pub(super) report: SendReport,
    pub(super) encoding_failed: u64,
}

pub(super) struct Sender<Y: Synchronization, T> {
    pub(super) shared: Y::SharedState<State<T>>,
}

pub(super) struct Driver<Y: Synchronization, T> {
    shared: Y::SharedState<State<T>>,
}

pub(super) struct Channel<Y: Synchronization, T> {
    pub(super) sender: Sender<Y, T>,
    pub(super) driver: Driver<Y, T>,
}

impl<Y: Synchronization, T> Channel<Y, T> {
    pub(super) fn new(capacity: NonZeroUsize) -> Self {
        let shared = Y::share(State {
            pending: VecDeque::new(),
            reserved: 0,
            capacity,
            closed: false,
            waiter: None,
            report: SendReport::default(),
            encoding_failed: 0,
        });
        Self {
            sender: Sender {
                shared: shared.clone(),
            },
            driver: Driver { shared },
        }
    }
}

impl<Y: Synchronization, T> Sender<Y, T> {
    pub(super) fn submit(&self, item: T) {
        let result = self.shared.with(|state| {
            if state.closed {
                state.report.stopped = state.report.stopped.saturating_add(1);
                return Err(item);
            }
            if state.reserved == state.capacity.get() {
                state.report.full = state.report.full.saturating_add(1);
                return Err(item);
            }
            state.reserved += 1;
            state.pending.push_back(item);
            Ok(state.waiter.take())
        });
        // Both releasing an unused link and waking the driver may reenter.
        if let Ok(Some(task)) = result {
            task.wake();
        }
    }

    pub(super) fn report(&self) -> SendReport {
        self.shared.with(|state| state.report)
    }

    pub(super) fn close(&self) {
        let task = self.shared.with(|state| {
            state.closed = true;
            state.waiter.take()
        });
        if let Some(task) = task {
            task.wake();
        }
    }
}

impl<Y: Synchronization, T> Drop for Sender<Y, T> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<Y: Synchronization, T> Driver<Y, T> {
    fn poll_input(&self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut task = Some(cx.waker().clone());
        let progress = self.shared.with(|state| {
            if let Some(item) = state.pending.pop_front() {
                return Poll::Ready(Some(item));
            }
            if state.closed {
                return Poll::Ready(None);
            }
            mem::swap(&mut task, &mut state.waiter);
            Poll::Pending
        });
        drop(task);
        progress
    }

    pub(super) async fn run<F, A, B>(self, send: impl Fn(T) -> F) -> SendReport
    where
        F: Future<Output = Result<A, B>>,
    {
        let mut active = FuturesUnordered::<F>::new();
        poll_fn(|cx| {
            for _ in 0..PER_TURN {
                // Always poll newly added sends before waiting for input.
                // A completed future leaves the set before its slot is reused.
                if let Poll::Ready(Some(outcome)) = active.poll_next_unpin(cx) {
                    let sent = outcome.is_ok();
                    self.shared.with(|state| {
                        state.reserved -= 1;
                        let count = if sent {
                            &mut state.report.sent
                        } else {
                            &mut state.report.failed
                        };
                        *count = count.saturating_add(1);
                    });
                    continue;
                }
                match self.poll_input(cx) {
                    Poll::Ready(Some(item)) => active.push(send(item)),
                    Poll::Ready(None) if active.is_empty() => {
                        return Poll::Ready(self.shared.with(|state| state.report));
                    }
                    Poll::Ready(None) | Poll::Pending => return Poll::Pending,
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }
}

impl<Y: Synchronization, T> Drop for Driver<Y, T> {
    fn drop(&mut self) {
        let abandoned = self.shared.with(|state| {
            state.closed = true;
            state.report.cancelled = state
                .report
                .cancelled
                .saturating_add(u64::try_from(state.reserved).unwrap_or(u64::MAX));
            state.reserved = 0;
            (state.waiter.take(), mem::take(&mut state.pending))
        });
        drop(abandoned);
    }
}
