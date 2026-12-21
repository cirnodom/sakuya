//! Serve new attempts and Version Negotiation independently.
//!
//! [`initial_server`] gives the host a sequential consumer and a separate
//! reply task. Run [`InitialReplies::run`] concurrently with calls to
//! [`InitialServer::next`]. [`serve_versions`] gives the host an independent
//! task and a monitor. Neither constructor spawns a task.
//!
//! Hosts that want their own admission or sending policy can instead use
//! the [queues](super::queue) and [admission operations](super::admission)
//! directly.

use core::{fmt, future::poll_fn, num::NonZeroUsize, task::Poll};

use futures_util::future::join;
use nitori_crypto::Random;
use nitori_sync::SharedState as _;

use super::{
    admission::{Admission, AdmissionError, InitialDisposition, ServerLoad},
    queue::{InitialQueue, QueueControl, VersionQueue},
};
use crate::{
    address_token::AddressTokens,
    choices::{EndpointChoices, LinkOf, PeerOf, SynchronizationOf},
    incoming::registered::RegisteredInput,
    retry::StatelessRetryPolicy,
    stateless_check::StatelessResponse,
};

mod replies;
use replies::{Channel, Driver, Sender, State};

/// Cumulative send outcomes. Counts saturate at `u64::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendReport {
    /// Responses the link accepted.
    pub sent: u64,
    /// Responses the link failed to accept.
    pub failed: u64,
    /// Responses dropped because queued and active sends filled the budget.
    pub full: u64,
    /// Responses handed to the service after its reply task was dropped.
    pub stopped: u64,
    /// Queued or active responses abandoned when the task was dropped.
    /// An active send may already have reached the transport.
    pub cancelled: u64,
}

type Response<E> = StatelessResponse<LinkOf<E>>;
type Replies<E> = Driver<SynchronizationOf<E>, Response<E>>;
type Submissions<E> = Sender<SynchronizationOf<E>, Response<E>>;

/// Create the consumer and reply task for one Initial queue. The capacity
/// bounds the total number of queued and in-flight stateless responses.
#[must_use]
pub fn initial_server<E, Tk, P>(
    queue: InitialQueue<E>,
    admission: Admission<E, Tk>,
    policy: P,
    send_capacity: NonZeroUsize,
) -> InitialService<E, Tk, P>
where
    E: EndpointChoices,
    Tk: AddressTokens<PeerOf<E>>,
    P: StatelessRetryPolicy<PeerOf<E>>,
{
    let Channel { sender, driver } =
        Channel::<SynchronizationOf<E>, Response<E>>::new(send_capacity);
    InitialService {
        server: InitialServer {
            queue,
            admission,
            policy,
            sender,
            budget: Budget::default(),
        },
        replies: InitialReplies { driver },
    }
}

/// The two owners of the Initial service. Run them concurrently.
pub struct InitialService<E: EndpointChoices, Tk, P> {
    /// Supplies new registrations directly to the host.
    pub server: InitialServer<E, Tk, P>,
    /// Sends stateless Retry and INVALID_TOKEN responses.
    pub replies: InitialReplies<E>,
}

/// A single consumer of new connection attempts.
pub struct InitialServer<E: EndpointChoices, Tk, P> {
    queue: InitialQueue<E>,
    admission: Admission<E, Tk>,
    policy: P,
    sender: Submissions<E>,
    budget: Budget,
}

impl<E, Tk, P> InitialServer<E, Tk, P>
where
    E: EndpointChoices,
    Tk: AddressTokens<PeerOf<E>>,
    P: StatelessRetryPolicy<PeerOf<E>>,
{
    /// Wait for a registration or an admission error. Calls `load` once for
    /// each input just before processing it. Existing receivers get the first
    /// opportunity to claim their input. Stateless replies go to the
    /// independent [reply task](InitialReplies::run).
    ///
    /// Keep consuming while a registered attempt waits for its Initial.
    /// That Initial may already be in this queue awaiting another offer.
    /// Cancelling a wait leaves unprocessed input in the queue. Dropping
    /// this server releases the backlog and ends submission of replies.
    ///
    /// Returns `None` when closed and drained. The reply task then finishes
    /// the sends it already owns. [`AdmissionError`] preserves recoverable
    /// input for the host as [`Admission::process`] does.
    pub async fn next(
        &mut self,
        mut load: impl FnMut() -> ServerLoad,
    ) -> Option<Result<RegisteredInput<E, Tk>, AdmissionError<E>>> {
        loop {
            self.budget.step().await;
            let Some(input) = self.queue.next().await else {
                self.sender.close();
                return None;
            };
            let current = load();
            match self.admission.process(input.take(), &self.policy, current) {
                Ok(InitialDisposition::Continue(input)) => return Some(Ok(input)),
                Ok(InitialDisposition::Reply(response)) => self.sender.submit(response),
                Ok(InitialDisposition::Offered | InitialDisposition::Released(_)) => {}
                Err(error) => return Some(Err(error)),
            }
        }
    }

    /// A snapshot of the stateless reply outcomes.
    #[must_use]
    pub fn send_report(&self) -> SendReport {
        self.sender.report()
    }
}

/// The task that delivers stateless replies while the host handles registrations.
#[must_use = "run the reply task alongside the Initial consumer"]
pub struct InitialReplies<E: EndpointChoices> {
    driver: Replies<E>,
}

impl<E: EndpointChoices> InitialReplies<E> {
    /// Submit each reply once. Returns after the server is dropped or
    /// finishes its queue and all accepted sends settle. Dropping this
    /// future cancels the remaining sends and rejects further submissions.
    pub async fn run(self) -> SendReport {
        self.driver.run(StatelessResponse::send).await
    }
}

/// Version Negotiation outcomes, with separate ingress and send limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VersionReport {
    /// Reply requests lost because the version queue was full.
    pub queue_full: u64,
    /// Responses that could not be encoded because the random source failed.
    pub encoding_failed: u64,
    /// Outcomes after successful encoding.
    pub sends: SendReport,
}

/// Create a Version Negotiation task with its own randomness and send budget.
/// The host runs [`VersionReplies::run`] independently of Initial admission.
#[must_use]
pub fn serve_versions<E: EndpointChoices, R: Random>(
    queue: VersionQueue<E>,
    random: R,
    send_capacity: NonZeroUsize,
) -> VersionService<E, R> {
    let Channel { sender, driver } =
        Channel::<SynchronizationOf<E>, Response<E>>::new(send_capacity);
    let monitor = VersionMonitor {
        control: queue.control(),
        results: sender.shared.clone(),
    };
    VersionService {
        replies: VersionReplies {
            queue,
            random,
            sender,
            driver,
            monitor: monitor.clone(),
        },
        monitor,
    }
}

/// The Version Negotiation task and its live counters.
pub struct VersionService<E: EndpointChoices, R> {
    /// Encodes and sends the responses.
    pub replies: VersionReplies<E, R>,
    /// Observes outcomes without borrowing the running task.
    pub monitor: VersionMonitor<E>,
}

/// An observer of a single version service.
pub struct VersionMonitor<E: EndpointChoices> {
    control: QueueControl<E>,
    results: crate::choices::SharedStateOf<E, State<Response<E>>>,
}

impl<E: EndpointChoices> Clone for VersionMonitor<E> {
    fn clone(&self) -> Self {
        Self {
            control: self.control.clone(),
            results: self.results.clone(),
        }
    }
}

impl<E: EndpointChoices> VersionMonitor<E> {
    /// Read the queue and send counters independently. Concurrent progress
    /// can occur between the two reads.
    #[must_use]
    pub fn report(&self) -> VersionReport {
        let queue_full = self.control.dropped_versions();
        self.results.with(|state| VersionReport {
            queue_full,
            encoding_failed: state.encoding_failed,
            sends: state.report,
        })
    }
}

/// A version queue and its dedicated send task.
#[must_use = "run the version task to answer unsupported versions"]
pub struct VersionReplies<E: EndpointChoices, R> {
    queue: VersionQueue<E>,
    random: R,
    sender: Submissions<E>,
    driver: Replies<E>,
    monitor: VersionMonitor<E>,
}

impl<E: EndpointChoices, R: Random> VersionReplies<E, R> {
    /// Consume the queue through closure, then finish all submitted sends.
    /// Dropping this future releases the queue and cancels its outstanding sends.
    pub async fn run(self) -> VersionReport {
        let Self {
            mut queue,
            random,
            sender,
            driver,
            monitor,
        } = self;
        let encode = async move {
            let mut budget = Budget::default();
            while let Some(request) = queue.next().await {
                match request.encode(&random) {
                    Ok(response) => sender.submit(response),
                    Err(_) => sender.shared.with(|state| {
                        state.encoding_failed = state.encoding_failed.saturating_add(1);
                    }),
                }
                budget.step().await;
            }
            sender.close();
        };
        join(encode, driver.run(StatelessResponse::send)).await;
        monitor.report()
    }
}

// A long run of immediately available input, including reoffers and
// releases, must eventually return control to the task driving replies.
const PER_TURN: usize = 64;

#[derive(Default)]
struct Budget(usize);

impl Budget {
    async fn step(&mut self) {
        if self.0 == PER_TURN {
            self.0 = 0;
            let mut yielded = false;
            poll_fn(|cx| {
                if core::mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
        }
        self.0 += 1;
    }
}

impl<E: EndpointChoices> fmt::Debug for VersionMonitor<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionMonitor")
            .field("report", &self.report())
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices, Tk, P> fmt::Debug for InitialServer<E, Tk, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialServer")
            .field("queue", &self.queue)
            .field("sends", &self.sender.report())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
