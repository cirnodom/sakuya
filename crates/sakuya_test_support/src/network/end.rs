//! How a binding of the network in memory ends, and what its links, accepts
//! and connects give after that.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use nitori_clock::MonotonicClock;
use snafu::Snafu;

use super::{BindingShared, LinkShared, lock};

/// Why a [`MemoryBinding`](super::MemoryBinding) ended: its
/// [`EndReason`](sakuya_link::LinkBinding::EndReason), and, since every link of it ends
/// with it, the error its links, accepts and connects give from then on.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum BindingEndedError {
    /// The holder of the binding ended it ([`end`](sakuya_link::LinkBinding::end)).
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
}

/// The future of [`ended`](sakuya_link::LinkBinding::ended): it holds the
/// binding's shared state, not the binding.
pub struct BindingEnded<C: MonotonicClock + 'static> {
    pub(super) binding: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> Future for BindingEnded<C> {
    type Output = BindingEndedError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BindingEndedError> {
        let mut state = lock(&self.binding.state);
        if let Some(end) = self.binding.end.get() {
            return Poll::Ready(end.clone());
        }
        // a future polled again while waiting keeps one waker
        if !state.enders.iter().any(|waker| waker.will_wake(cx.waker())) {
            state.enders.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// Why [`MemoryLink::send`](super::MemoryLink) gave up a datagram.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum SendDatagramError {
    /// The first datagram is larger than the link's limit.
    #[snafu(display("the datagram is larger than the link's limit"))]
    TooLarge,
    /// The binding of the link has ended; the link has ended.
    #[snafu(display("the link has ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// The future of [`MemoryLink::ended`](super::MemoryLink): ready with the end of
/// the link's binding, which is the only way a link ends.
pub struct MemoryLinkEnded<C: MonotonicClock + 'static> {
    pub(super) link: Arc<LinkShared<C>>,
}

impl<C: MonotonicClock + 'static> Future for MemoryLinkEnded<C> {
    type Output = BindingEndedError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<BindingEndedError> {
        let mut state = lock(&self.link.state);
        if let Some(end) = self.link.end() {
            return Poll::Ready(end);
        }
        // a future polled again while waiting keeps one waker
        if !state.enders.iter().any(|waker| waker.will_wake(cx.waker())) {
            state.enders.push(cx.waker().clone());
        }
        Poll::Pending
    }
}
