//! Separate, single-consumer queues for unclaimed Initials and version replies.
//!
//! Pass the [`receiver`](QueuedDatagrams::receiver) to the endpoint. Each
//! consumer can wait independently. Pausing stops new deliveries to both
//! queues without changing their contents. Closing the receiver lets the
//! consumers drain the queues and then ends both waits.

use alloc::collections::VecDeque;
use core::{
    fmt,
    future::poll_fn,
    mem,
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use nitori_sync::{SharedState, Synchronization};
use sakuya_datagram_routing_v1::route::{interpretation::RecognizedInitial, router::Unmatched};

use super::{
    ReceiveUnmatched, RetainedDatagram, UnclaimedInitial, UnmatchedDatagram, UnmatchedReason,
    VersionResponse,
};
use crate::choices::{DatagramOf, EndpointChoices, LocalOf, SharedStateOf, SynchronizationOf};

/// Creates the endpoint's queued receiver, initially accepting input.
///
/// Initial and 0-RTT copies use the originating endpoint's unclaimed byte
/// budget. At most `version_capacity` version replies are queued, in arrival
/// order. Other misses are released without copying the datagram.
#[must_use]
pub fn queued<E: EndpointChoices>(version_capacity: NonZeroUsize) -> QueuedDatagrams<E> {
    let sender = Sender::<SynchronizationOf<E>, UnclaimedInitial<E>, VersionResponse<E>>::new(
        version_capacity,
    );
    QueuedDatagrams {
        initials: InitialQueue {
            queue: sender.initials(),
            pending: None,
        },
        versions: VersionQueue {
            queue: sender.versions(),
        },
        control: QueueControl {
            shared: sender.shared.clone(),
        },
        receiver: QueuedReceiver { sender },
    }
}

/// The parts of a [queued receiver](queued), handed to their respective owners.
pub struct QueuedDatagrams<E: EndpointChoices> {
    /// The endpoint's synchronous receiver.
    pub receiver: QueuedReceiver<E>,
    /// Attempts that may start a new connection.
    pub initials: InitialQueue<E>,
    /// The information needed to answer unsupported versions.
    pub versions: VersionQueue<E>,
    /// Pauses and resumes delivery to both queues.
    pub control: QueueControl<E>,
}

type Shared<E> = SharedStateOf<E, State<UnclaimedInitial<E>, VersionResponse<E>>>;

/// The sending end of both queues. Dropping it has the same effect as
/// [`close`](ReceiveUnmatched::close).
pub struct QueuedReceiver<E: EndpointChoices> {
    sender: Sender<SynchronizationOf<E>, UnclaimedInitial<E>, VersionResponse<E>>,
}

impl<E: EndpointChoices> ReceiveUnmatched<E> for QueuedReceiver<E> {
    fn receive(&self, input: UnmatchedDatagram<'_, E>) {
        match input.reason() {
            UnmatchedReason::Initial(_) => self.sender.initial(|| {
                let RetainedDatagram::Initial(initial) = input.try_keep().ok()? else {
                    // A direct miss never has the Initial reason.
                    unreachable!("only unclaimed Initials can be retained here");
                };
                Some(initial)
            }),
            UnmatchedReason::Other(Unmatched::UnsupportedVersion(_)) => {
                self.sender.version(|| input.version_response());
            }
            UnmatchedReason::Other(_) => {}
        }
    }

    fn close(&self) {
        self.sender.close();
    }
}

/// Controls admission to both queues. Clones control the same receiver.
pub struct QueueControl<E: EndpointChoices> {
    shared: Shared<E>,
}

impl<E: EndpointChoices> Clone for QueueControl<E> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<E: EndpointChoices> QueueControl<E> {
    /// Rejects new input. Already queued input is still available.
    pub fn pause(&self) {
        self.shared.with(|state| state.paused = true);
    }

    /// Accepts new input again. Closed queues stay closed.
    pub fn resume(&self) {
        self.shared.with(|state| state.paused = false);
    }

    /// Whether admission is paused, independent of receiver closure.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.shared.with(|state| state.paused)
    }

    /// Version replies refused because the version queue was full.
    /// This remains observable while its consumer runs on another task.
    #[must_use]
    pub fn dropped_versions(&self) -> u64 {
        self.shared.with(|state| state.dropped)
    }
}

/// The only consumer of unclaimed Initial and 0-RTT input. Dropping this
/// queue releases both the current input and the backlog.
pub struct InitialQueue<E: EndpointChoices> {
    queue: Consumer<Shared<E>, UnclaimedInitial<E>>,
    pending: Option<UnclaimedInitial<E>>,
}

impl<E: EndpointChoices> InitialQueue<E> {
    /// Borrows the oldest input, waiting if necessary. Until the caller
    /// [takes](PendingInitial::take) or [discards](PendingInitial::discard)
    /// it, the next call lends the same input again, even after closure.
    /// Returns `None` once the receiver has closed and all input is gone.
    /// Cancelling a wait leaves the queue intact.
    pub async fn next(&mut self) -> Option<PendingInitial<'_, E>> {
        if self.pending.is_none() {
            self.pending = Some(self.queue.pop().await?);
        }
        Some(PendingInitial {
            current: &mut self.pending,
        })
    }
}

/// An exclusive loan from [`InitialQueue`]. Ending the loan alone does
/// not release the input or its byte charge.
pub struct PendingInitial<'a, E: EndpointChoices> {
    current: &'a mut Option<UnclaimedInitial<E>>,
}

impl<E: EndpointChoices> PendingInitial<'_, E> {
    fn input(&self) -> &UnclaimedInitial<E> {
        // The loan starts with a value and only consuming it can remove one.
        self.current
            .as_ref()
            .expect("an active loan holds its input")
    }

    /// The whole datagram and its arrival facts.
    pub fn datagram(&self) -> &DatagramOf<E> {
        self.input().datagram()
    }

    /// The routing interpretation of the first packet.
    pub fn initial(&self) -> &RecognizedInitial<LocalOf<E>> {
        self.input().initial()
    }

    /// Takes ownership of the original input, its routing history and byte
    /// charge. The caller now decides its fate independently of the queue.
    #[must_use]
    pub fn take(self) -> UnclaimedInitial<E> {
        // The consuming loan is the only access to this occupied slot.
        self.current.take().expect("an active loan holds its input")
    }

    /// Releases this input and allows the next one to be lent.
    pub fn discard(self) {
        drop(self.take());
    }
}

/// The only consumer of version replies. Dropping it releases the queued
/// destinations without affecting [`InitialQueue`].
pub struct VersionQueue<E: EndpointChoices> {
    queue: Consumer<Shared<E>, VersionResponse<E>>,
}

impl<E: EndpointChoices> VersionQueue<E> {
    /// Takes the oldest reply, waiting if necessary. Returns `None` when
    /// closed and drained. Cancelling a wait does not remove a reply.
    pub async fn next(&mut self) -> Option<VersionResponse<E>> {
        self.queue.pop().await
    }

    /// Another handle to the admission control shared by both queues.
    #[must_use]
    pub fn control(&self) -> QueueControl<E> {
        QueueControl {
            shared: self.queue.shared.clone(),
        }
    }

    /// Replies refused because this queue was full, saturating at `u64::MAX`.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.queue.shared.with(|state| state.dropped)
    }
}

impl<E: EndpointChoices> fmt::Debug for QueuedDatagrams<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedDatagrams")
            .field("initials", &self.initials)
            .field("versions", &self.versions)
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for QueuedReceiver<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedReceiver").finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for QueueControl<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueControl")
            .field("paused", &self.is_paused())
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for InitialQueue<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialQueue")
            .field("pending", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for PendingInitial<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInitial").finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> fmt::Debug for VersionQueue<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionQueue")
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

struct State<I, V> {
    paused: bool,
    initials: Queue<I>,
    versions: Queue<V>,
    version_capacity: NonZeroUsize,
    dropped: u64,
}

struct Queue<T> {
    items: VecDeque<T>,
    closed: bool,
    waiter: Option<Waker>,
}

impl<T> Queue<T> {
    fn new() -> Self {
        Self {
            items: VecDeque::new(),
            closed: false,
            waiter: None,
        }
    }

    fn close(&mut self) -> Option<Waker> {
        self.closed = true;
        self.waiter.take()
    }

    fn push(&mut self, item: T) -> Push<T> {
        self.items.push_back(item);
        Push::Queued(self.waiter.take())
    }
}

// Dropping a rejected input can release a link and wake its driver.
enum Push<T> {
    Queued(Option<Waker>),
    Rejected(T),
}

impl<T> Push<T> {
    fn finish(self) {
        match self {
            Self::Queued(Some(waiter)) => waiter.wake(),
            Self::Queued(None) => {}
            Self::Rejected(item) => drop(item),
        }
    }
}

struct Sender<Y: Synchronization, I, V> {
    shared: Y::SharedState<State<I, V>>,
}

impl<Y: Synchronization, I, V> Sender<Y, I, V> {
    fn new(version_capacity: NonZeroUsize) -> Self {
        Self {
            shared: Y::share(State {
                paused: false,
                initials: Queue::new(),
                versions: Queue::new(),
                version_capacity,
                dropped: 0,
            }),
        }
    }

    fn initials(&self) -> Consumer<Y::SharedState<State<I, V>>, I> {
        Consumer {
            shared: self.shared.clone(),
            select: |state| &mut state.initials,
        }
    }

    fn versions(&self) -> Consumer<Y::SharedState<State<I, V>>, V> {
        Consumer {
            shared: self.shared.clone(),
            select: |state| &mut state.versions,
        }
    }

    // Don't reserve bytes for a paused or abandoned queue. The copy or
    // version lookup runs outside the borrow, so check again at insertion.
    fn initial(&self, keep: impl FnOnce() -> Option<I>) {
        if self.shared.with(|s| s.paused || s.initials.closed) {
            return;
        }
        let Some(input) = keep() else {
            return;
        };
        self.shared
            .with(|s| {
                if s.paused || s.initials.closed {
                    Push::Rejected(input)
                } else {
                    s.initials.push(input)
                }
            })
            .finish();
    }

    fn version(&self, response: impl FnOnce() -> Option<V>) {
        if self.shared.with(|s| s.paused || s.versions.closed) {
            return;
        }
        let Some(reply) = response() else {
            return;
        };
        self.shared
            .with(|s| {
                if s.paused || s.versions.closed {
                    Push::Rejected(reply)
                } else if s.versions.items.len() >= s.version_capacity.get() {
                    s.dropped = s.dropped.saturating_add(1);
                    Push::Rejected(reply)
                } else {
                    s.versions.push(reply)
                }
            })
            .finish();
    }

    fn close(&self) {
        let waiters = self
            .shared
            .with(|s| [s.initials.close(), s.versions.close()]);
        for waiter in waiters.into_iter().flatten() {
            waiter.wake();
        }
    }
}

impl<Y: Synchronization, I, V> Drop for Sender<Y, I, V> {
    fn drop(&mut self) {
        self.close();
    }
}

struct Consumer<S: SharedState, T> {
    shared: S,
    select: fn(&mut S::State) -> &mut Queue<T>,
}

impl<S: SharedState, T> Consumer<S, T> {
    async fn pop(&mut self) -> Option<T> {
        let mut wait = Wait {
            consumer: self,
            registered: false,
        };
        poll_fn(|cx| wait.poll(cx)).await
    }
}

impl<S: SharedState, T> Drop for Consumer<S, T> {
    fn drop(&mut self) {
        let released = self.shared.with(|state| {
            let queue = (self.select)(state);
            (queue.close(), mem::take(&mut queue.items))
        });
        drop(released);
    }
}

// Only one wait can borrow a given consumer. Cancellation takes its task
// out of that queue alone, even when both queues have the same waker.
struct Wait<'a, S: SharedState, T> {
    consumer: &'a mut Consumer<S, T>,
    registered: bool,
}

impl<S: SharedState, T> Wait<'_, S, T> {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut task = Some(cx.waker().clone());
        let result = self.consumer.shared.with(|state| {
            let queue = (self.consumer.select)(state);
            if let Some(item) = queue.items.pop_front() {
                return Poll::Ready(Some(item));
            }
            if queue.closed {
                return Poll::Ready(None);
            }
            mem::swap(&mut task, &mut queue.waiter);
            Poll::Pending
        });
        self.registered = result.is_pending();
        drop(task);
        result
    }
}

impl<S: SharedState, T> Drop for Wait<'_, S, T> {
    fn drop(&mut self) {
        if self.registered {
            let task = self
                .consumer
                .shared
                .with(|state| (self.consumer.select)(state).waiter.take());
            drop(task);
        }
    }
}

#[cfg(test)]
mod tests;
