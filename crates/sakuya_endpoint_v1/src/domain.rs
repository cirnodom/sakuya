//! The routing domain of an endpoint: its router, and what its bindings,
//! its reflow driver and its incoming and outgoing connections share.

mod closing;

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::{
    fmt,
    task::{Context, Poll, Waker},
};

use hashbrown::HashMap;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_connection::v1::{
    input::LogicalPathDatagramReceiver, stateless_reset::StatelessResetSignal,
};
use sakuya_datagram_routing_v1::route::{
    acceptance::{
        InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
        ResumeOutcome,
    },
    association::{MatchAssociation, PacketForms, RouteMatcher},
    index::RouteIndex,
    interpretation::RecognizedInitial,
    recognizer::ConnectionIdGenerator,
    reset::{StatelessResetDetector, StatelessResetTokens},
    router::{DatagramRouter, VersionService},
};
use sakuya_link::{BindingId, CopiedPayload, LinkId, ReceivedDatagram, byte_quota::ByteQuota};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::StatelessResetToken;
use sakuya_wire_v1::header::VersionRecognizer as _;
use smallvec::SmallVec;

use crate::{
    binding::driving::{RouteDatagram, StopSignal},
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, EndpointDeliverer, HashBuilderOf,
        LinkOf, LocalOf, PeerOf, ReceivePosterOf, ReflowPosterOf, RegistrationOf, ResetTokensOf,
        RouteIndexOf, SharedStateOf, SynchronizationOf, WorkOf, ZeroLengthLocalsOf,
    },
    config::BindingDeclarations,
    version_negotiation::NegotiatingVersionService,
    zero_length::ZeroLengthLocalRecognizer,
};

/// What remained possible with the input already delivered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InputProgress<T> {
    Ready(T),
    BindingStopped,
}

/// The result of one publication attempt. Only unpublished work retains
/// the original datagram, offer history and unclaimed byte charge.
#[must_use]
pub(crate) enum Publication<E: EndpointChoices> {
    Published(Born<E>),
    Offered,
    BindingStopped(WorkOf<E>),
    EndpointClosed(WorkOf<E>),
    PreparationFailed(WorkOf<E>),
    /// The receiver was published but the endpoint closed before handover.
    /// Its registration has been revoked and its first datagram consumed.
    ClosedAfterRegistering,
}

/// The router of an endpoint of the choices `E`.
pub(crate) type RouterOf<E> = DatagramRouter<
    CopiedPayload,
    LinkOf<E>,
    RouteIndexOf<E>,
    ZeroLengthLocalRecognizer<<E as EndpointChoices>::Recognizer, ZeroLengthLocalsOf<E>>,
    PeerGroupedResetDetector<E>,
    BindingVersionService<E>,
    InitialAcceptance<BirthFactory<E>, ReflowPosterOf<E>>,
    (),
    <E as EndpointChoices>::VersionRecognizer,
>;

/// The information needed to send one deferred version reply. The
/// declaration is a property of this work, not of the link.
pub(crate) struct ReplyDestination<E: EndpointChoices> {
    pub(crate) link: LinkOf<E>,
    pub(crate) declarations: Option<Arc<BindingDeclarations>>,
}

pub(crate) enum BindingVersionService<E: EndpointChoices> {
    // Ordinary misses go through the domain's route_with callback.
    Direct,
    Queued {
        births: Arc<Births<E>>,
        versions: NegotiatingVersionService<ReplyDestination<E>, SynchronizationOf<E>>,
    },
}

impl<E: EndpointChoices> VersionService<CopiedPayload, LinkOf<E>> for BindingVersionService<E> {
    fn unsupported_version(&self, version: Version, datagram: DatagramOf<E>) {
        if let Self::Queued { births, versions } = self {
            versions.enqueue_for(version, datagram, |link| ReplyDestination {
                declarations: births.declarations(&link.registration()),
                link: link.clone(),
            });
        }
    }
}

/// Detects the stateless resets of an endpoint of the choices `E` in its
/// table of the peers' tokens, by the peer of the arriving link.
#[doc(hidden)]
pub struct PeerGroupedResetDetector<E: EndpointChoices> {
    tokens: ResetTokensOf<E>,
}

impl<E: EndpointChoices> PeerGroupedResetDetector<E> {
    pub(crate) fn new(tokens: ResetTokensOf<E>) -> Self {
        Self { tokens }
    }
}

impl<E: EndpointChoices> StatelessResetDetector<LocalOf<E>, PeerOf<E>>
    for PeerGroupedResetDetector<E>
{
    type Target = Arc<Arc<StatelessResetSignal>>;

    fn detect(
        &self,
        tail: &StatelessResetToken,
        link: &LinkId<LocalOf<E>, PeerOf<E>>,
    ) -> Option<Self::Target> {
        self.tokens.detect_from(tail, &link.peer)
    }
}

impl<E: EndpointChoices> fmt::Debug for PeerGroupedResetDetector<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerGroupedResetDetector")
            .finish_non_exhaustive()
    }
}

/// What the bindings, the reflow driver and the incoming and outgoing
/// connections of one endpoint share.
#[doc(hidden)]
pub struct Domain<E: EndpointChoices> {
    pub(crate) inlet: Option<Arc<crate::unmatched::Inlet<E>>>,
    pub(crate) router: RouterOf<E>,
    pub(crate) reset_tokens: ResetTokensOf<E>,
    pub(crate) zero_length: ZeroLengthLocalsOf<E>,
    pub(crate) births: Arc<Births<E>>,
    pub(crate) connection_ids: <E::ConnectionIds as ConnectionIdGenerator>::Config,
    pub(crate) crypto: E::Crypto,
    pub(crate) random: E::Random,
    pub(crate) clock: E::Clock,
    /// The calendar clock, shared with the issuers of the NEW_TOKEN tokens
    /// of the server's connections.
    pub(crate) wall_clock: Arc<E::WallClock>,
    /// Whether the endpoint has been closed, shared with the registries
    /// of the bindings' links.
    closed: Arc<AtomicBool>,
    /// What the drivers waiting for the close and the bindings' declarations
    /// share, in the wrapper the host chose.
    shared: SharedStateOf<E, DomainState<E>>,
}

/// The declarations of the bindings currently driven by the endpoint.
struct DomainState<E: EndpointChoices> {
    close_wakers: Vec<Waker>,
    incoming_waiters: Vec<Arc<closing::IncomingWaiter>>,
    next_declaration_generation: BindingGeneration,
    declarations: HashMap<BindingRegistration, Arc<BindingDeclarations>, HashBuilderOf<E>>,
}

/// A distinct generation for each driver, even when the host adds a
/// clone of a binding whose previous driver is still receiving.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct BindingGeneration(u64);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct BindingRegistration {
    pub(crate) id: BindingId,
    pub(crate) generation: BindingGeneration,
}

/// The parts of a domain other than its router and its births.
pub(crate) struct DomainParts<E: EndpointChoices> {
    pub(crate) reset_tokens: ResetTokensOf<E>,
    pub(crate) zero_length: ZeroLengthLocalsOf<E>,
    pub(crate) connection_ids: <E::ConnectionIds as ConnectionIdGenerator>::Config,
    pub(crate) crypto: E::Crypto,
    pub(crate) random: E::Random,
    pub(crate) clock: E::Clock,
    pub(crate) wall_clock: E::WallClock,
}

impl<E: EndpointChoices> Domain<E> {
    pub(crate) fn new(router: RouterOf<E>, births: Arc<Births<E>>, parts: DomainParts<E>) -> Self {
        let shared = births.shared().clone();
        Self {
            inlet: None,
            router,
            reset_tokens: parts.reset_tokens,
            zero_length: parts.zero_length,
            births,
            connection_ids: parts.connection_ids,
            crypto: parts.crypto,
            random: parts.random,
            clock: parts.clock,
            wall_clock: Arc::new(parts.wall_clock),
            closed: Arc::new(AtomicBool::new(false)),
            shared,
        }
    }

    /// Always give new candidates priority, even when the driver that
    /// supplied this datagram has already stopped.
    pub(crate) fn publish(&self, work: WorkOf<E>) -> Publication<E> {
        match self.router.try_resume(work) {
            ResumeOutcome::Offered => Publication::Offered,
            ResumeOutcome::Published(born) => self.finish_publication(born),
            ResumeOutcome::Unpublished(work) => {
                if self.is_closed() {
                    Publication::EndpointClosed(work)
                } else if work.datagram().link().binding_stopped() {
                    Publication::BindingStopped(work)
                } else {
                    Publication::PreparationFailed(work)
                }
            }
        }
    }

    fn finish_publication(&self, born: Born<E>) -> Publication<E> {
        // The router checked both stops under the key's lock, before
        // counting the entry. Close could have observed an empty index in
        // between. Pair this read with that observation and revoke before
        // returning. The work is already consumed, but no incoming connection
        // takes it over, so its NEW_TOKEN must remain unused.
        if self.is_closed_after_registering() {
            drop(born);
            return Publication::ClosedAfterRegistering;
        }
        // A later binding stop does not undo publication. Starting I/O
        // still checks that same generation.
        Publication::Published(born)
    }

    /// Whether the endpoint has been closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether the endpoint has been closed, read after registering an
    /// entry in the routing index.
    ///
    /// The close and this read are sequentially consistent, as the count of
    /// registrations is in the index: either a binding driver that saw the
    /// endpoint closed then sees the registration, and does not end, or this
    /// read sees the close.
    pub(crate) fn is_closed_after_registering(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Whether the endpoint has been closed, as a flag a binding's link
    /// registry keeps.
    pub(crate) fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closed)
    }

    /// Closes the endpoint: the domain offers no new connection, and every
    /// driver waiting for the close is woken.
    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.births.stop_offering();
        if let Some(inlet) = &self.inlet {
            inlet.close();
        }
        let (wakers, incoming) = self.shared.with(|state| {
            (
                core::mem::take(&mut state.close_wakers),
                core::mem::take(&mut state.incoming_waiters),
            )
        });
        for waiter in incoming {
            waiter.notify();
        }
        for waker in wakers {
            waker.wake();
        }
    }

    /// Ready once the endpoint has been closed; otherwise arranges for the
    /// task of `cx` to be woken when it is.
    pub(crate) fn poll_closed(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.is_closed() {
            return Poll::Ready(());
        }
        self.shared.with(|state| {
            let wakers = &mut state.close_wakers;
            if !wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                wakers.push(cx.waker().clone());
            }
        });
        if self.is_closed() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(crate) fn next_registration(&self, id: BindingId) -> BindingRegistration {
        let generation = self.shared.with(|state| {
            let next = &mut state.next_declaration_generation;
            let generation = *next;
            next.0 = next.0.wrapping_add(1);
            generation
        });
        BindingRegistration { id, generation }
    }

    /// Keep the declarations of this registration until its driver ends.
    pub(crate) fn declare(
        &self,
        registration: BindingRegistration,
        declarations: BindingDeclarations,
    ) {
        let declarations = Arc::new(declarations);
        self.shared.with(|state| {
            state.declarations.insert(registration, declarations);
        });
    }

    pub(crate) fn release_binding(&self, registration: &BindingRegistration) {
        let incoming = self.shared.with(|state| {
            let declarations = &mut state.declarations;
            declarations.remove(registration);
            let capacity = declarations.capacity();
            if capacity >= 64 && declarations.len().saturating_mul(4) <= capacity {
                declarations.shrink_to(capacity / 2);
            }
            state
                .incoming_waiters
                .extract_if(.., |waiter| waiter.binding.as_ref() == Some(registration))
                .collect::<Vec<_>>()
        });
        // A wake can immediately start another operation on this domain.
        for waiter in incoming {
            waiter.notify();
        }
    }

    /// Length and capacity of `declarations`, for regression tests.
    #[cfg(test)]
    pub(crate) fn declarations_len_and_capacity(&self) -> (usize, usize) {
        self.shared
            .with(|state| (state.declarations.len(), state.declarations.capacity()))
    }

    /// Registers a route entry matching `versions` under `association`,
    /// delivering to `receiver`.
    pub(crate) fn register(
        &self,
        association: MatchAssociation<LocalOf<E>>,
        receiver: &ConnectionDatagramReceiver<E>,
        versions: impl IntoIterator<Item = Version>,
    ) -> RegistrationOf<E> {
        self.register_posting(association, receiver.poster(), versions)
    }

    /// Registers `association` matching `versions` for the datagram receiver
    /// that `poster` posts to, as [`register`](Self::register) does.
    pub(crate) fn register_posting(
        &self,
        association: MatchAssociation<LocalOf<E>>,
        poster: ReceivePosterOf<E>,
        versions: impl IntoIterator<Item = Version>,
    ) -> RegistrationOf<E> {
        self.router.index().register(
            RouteMatcher::for_versions(association, PacketForms::ALL, versions),
            Arc::new(EndpointDeliverer::new(
                poster,
                Arc::clone(self.births.accounts()),
            )),
        )
    }
}

impl<E: EndpointChoices> fmt::Debug for Domain<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Domain")
            .field("closed", &self.is_closed())
            .field("registrations", &self.router.index().registration_count())
            .finish_non_exhaustive()
    }
}

/// A binding driver hands each datagram to the domain's router.
impl<E: EndpointChoices> RouteDatagram<LinkOf<E>> for Arc<Domain<E>> {
    fn route(&self, datagram: ReceivedDatagram<&[u8], LinkOf<E>>) {
        if let Some(inlet) = &self.inlet {
            self.router
                .route_with(datagram, |reason, input| inlet.direct(reason, input));
        } else {
            self.router.route(datagram);
        }
    }
}

/// A binding driver ends once the endpoint has been closed and no
/// registration is left in its domain.
impl<E: EndpointChoices> StopSignal for Arc<Domain<E>> {
    fn poll_stop(&self, cx: &mut Context<'_>) -> Poll<()> {
        match self.poll_closed(cx) {
            Poll::Ready(()) => self.router.index().poll_empty(cx),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// What the receivers of an endpoint's route entries account for what
/// arrives for them.
pub(crate) struct ReceiveAccounts {
    /// The quota of the datagrams that incoming connections not accepted yet
    /// hold, in all: the first ones the endpoint took, and those queued in
    /// their receivers.
    incoming: Arc<ByteQuota>,
    /// The quota of the copies routing makes of the datagrams that may start
    /// a connection, from when it delivers them until a connection claims
    /// them or the reflow driver has dealt with them.
    unclaimed: Arc<ByteQuota>,
    /// How many datagrams a receive area could not hold.
    receive_area_full: AtomicU64,
}

impl ReceiveAccounts {
    pub(crate) fn new(incoming_byte_capacity: usize, unclaimed_byte_capacity: usize) -> Self {
        Self {
            incoming: ByteQuota::new(incoming_byte_capacity),
            unclaimed: ByteQuota::new(unclaimed_byte_capacity),
            receive_area_full: AtomicU64::new(0),
        }
    }

    pub(crate) fn incoming(&self) -> &Arc<ByteQuota> {
        &self.incoming
    }

    pub(crate) fn unclaimed(&self) -> &Arc<ByteQuota> {
        &self.unclaimed
    }

    pub(crate) fn count_receive_area_full(&self) {
        self.receive_area_full.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn receive_area_full(&self) -> u64 {
        self.receive_area_full.load(Ordering::Relaxed)
    }
}

/// The receivers routing publishes for new connections, as the reflow
/// driver resumes unclaimed work.
#[doc(hidden)]
pub struct Births<E: EndpointChoices> {
    /// Whether the domain offers to create connections.
    offering: AtomicBool,
    /// The byte capacity of a new receiver's receive area.
    receive_queue_byte_capacity: usize,
    /// What every receiver of the domain accounts what arrives for it in.
    accounts: Arc<ReceiveAccounts>,
    /// Server-level offered versions fallback.
    offered_versions: Vec<Version>,
    /// Server-level fully deployed versions fallback.
    fully_deployed_versions: Option<Vec<Version>>,
    /// Shared domain state containing per-binding declarations.
    shared: SharedStateOf<E, DomainState<E>>,
}

mod publication {
    use super::*;

    /// A receiver with its registration and the datagram that created it.
    pub struct Born<E: EndpointChoices> {
        pub(crate) receiver: ConnectionDatagramReceiver<E>,
        pub(crate) datagram: DatagramOf<E>,
        pub(crate) initial: RecognizedInitial<LocalOf<E>>,
        pub(crate) declarations: Option<Arc<BindingDeclarations>>,
    }
}

pub(crate) use publication::Born;

impl<E: EndpointChoices> Births<E> {
    pub(crate) fn new(
        receive_queue_byte_capacity: usize,
        incoming_byte_capacity: usize,
        unclaimed_byte_capacity: usize,
        offered_versions: Vec<Version>,
        fully_deployed_versions: Option<Vec<Version>>,
    ) -> Self {
        Self {
            offering: AtomicBool::new(false),
            receive_queue_byte_capacity,
            accounts: Arc::new(ReceiveAccounts::new(
                incoming_byte_capacity,
                unclaimed_byte_capacity,
            )),
            offered_versions,
            fully_deployed_versions,
            shared: SynchronizationOf::<E>::share(DomainState {
                close_wakers: Vec::new(),
                incoming_waiters: Vec::new(),
                next_declaration_generation: BindingGeneration::default(),
                declarations: HashMap::with_hasher(HashBuilderOf::<E>::default()),
            }),
        }
    }

    fn shared(&self) -> &SharedStateOf<E, DomainState<E>> {
        &self.shared
    }

    /// Snapshot exactly this live generation before preparing a receiver
    /// or queuing a reply. Never hold the domain borrow across either.
    pub(crate) fn declarations(
        &self,
        id: &BindingRegistration,
    ) -> Option<Arc<BindingDeclarations>> {
        self.shared
            .with(|state| state.declarations.get(id).cloned())
    }

    pub(crate) fn offered_versions<'a>(
        &'a self,
        binding: Option<&'a BindingDeclarations>,
    ) -> &'a [Version] {
        binding
            .and_then(|d| d.offered_versions.as_deref())
            .unwrap_or(&self.offered_versions)
    }

    /// Binding deployment, server deployment, binding offer, server offer.
    pub(crate) fn fully_deployed_versions<'a>(
        &'a self,
        binding: Option<&'a BindingDeclarations>,
    ) -> &'a [Version] {
        binding
            .and_then(|d| d.fully_deployed_versions.as_deref())
            .or(self.fully_deployed_versions.as_deref())
            .unwrap_or_else(|| self.offered_versions(binding))
    }

    pub(crate) fn initial_route_versions(
        &self,
        binding: Option<&BindingDeclarations>,
        initial_version: Version,
    ) -> SmallVec<[Version; 2]> {
        let recognizer = E::VersionRecognizer::default();
        let mut versions = SmallVec::<[Version; 2]>::new();
        versions.push(initial_version);
        let mut push_recognized = |version: Version| {
            if recognizer.recognize(version).is_some() && !versions.contains(&version) {
                versions.push(version);
            }
        };
        for &version in self
            .offered_versions(binding)
            .iter()
            .chain(self.fully_deployed_versions(binding))
        {
            push_recognized(version);
        }
        versions
    }

    pub(crate) fn accounts(&self) -> &Arc<ReceiveAccounts> {
        &self.accounts
    }

    /// Whether the domain offers to create connections now.
    pub(crate) fn set_offering(&self, offering: bool) {
        self.offering.store(offering, Ordering::Release);
    }

    pub(crate) fn stop_offering(&self) {
        self.set_offering(false);
    }

    pub(crate) fn is_offering(&self) -> bool {
        self.offering.load(Ordering::Acquire)
    }
}

impl<E: EndpointChoices> fmt::Debug for Births<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Births")
            .field("offering", &self.is_offering())
            .finish_non_exhaustive()
    }
}

/// Prepares the receivers of new connections for routing.
#[doc(hidden)]
pub struct BirthFactory<E: EndpointChoices> {
    births: Arc<Births<E>>,
}

impl<E: EndpointChoices> BirthFactory<E> {
    pub(crate) fn new(births: Arc<Births<E>>) -> Self {
        Self { births }
    }
}

impl<E: EndpointChoices> fmt::Debug for BirthFactory<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BirthFactory").finish_non_exhaustive()
    }
}

impl<E: EndpointChoices> InitialReceiverFactory<CopiedPayload, LinkOf<E>, RouteIndexOf<E>>
    for BirthFactory<E>
{
    type Receiver = PreparedBirth<E>;

    /// The checks of the datagram itself are the reflow driver's, which
    /// answers with a Retry or a close where the protocol asks it to.
    fn admits(
        &self,
        _: &RecognizedInitial<LocalOf<E>>,
        _: &ReceivedDatagram<&[u8], LinkOf<E>>,
    ) -> bool {
        self.births.is_offering()
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<LocalOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        // Without the arrival link there is no binding generation to check.
        None
    }

    fn prepare_for_datagram(
        &self,
        initial: &RecognizedInitial<LocalOf<E>>,
        datagram: &ReceivedDatagram<CopiedPayload, LinkOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        let link = datagram.link();
        let declarations = self.births.declarations(&link.registration())?;
        let versions = self
            .births
            .initial_route_versions(Some(&declarations), initial.version());
        let mut receiver =
            ConnectionDatagramReceiver::<E>::new(self.births.receive_queue_byte_capacity).ok()?;
        // What queues in the receiver of an incoming connection counts in
        // the quota of those, until the connection is accepted.
        receiver
            .lock()
            .charge_to(Arc::clone(self.births.accounts.incoming()))
            .expect("a newly created delivery queue is empty");
        let deliverer = Arc::new(EndpointDeliverer::new(
            receiver.poster(),
            Arc::clone(&self.births.accounts),
        ));
        let mut prepared = PreparedReceiver::new(
            deliverer,
            PreparedBirth {
                receiver,
                declarations,
            },
        )
        .with_versions(versions);
        for stop in link.publication_stops() {
            prepared = prepared.with_publication_stop(Arc::clone(stop));
        }
        Some(prepared)
    }
}

/// The receiver of a new connection before routing published its entry.
#[doc(hidden)]
pub struct PreparedBirth<E: EndpointChoices> {
    receiver: ConnectionDatagramReceiver<E>,
    declarations: Arc<BindingDeclarations>,
}

impl<E: EndpointChoices> InitialDatagramReceiver<CopiedPayload, LinkOf<E>, RouteIndexOf<E>>
    for PreparedBirth<E>
{
    type Output = Born<E>;

    fn receive_first(
        self,
        registration: RegistrationOf<E>,
        datagram: DatagramOf<E>,
        initial: RecognizedInitial<LocalOf<E>>,
    ) -> Self::Output {
        Born {
            receiver: self.receiver.with_initial(registration),
            declarations: Some(self.declarations),
            datagram,
            initial,
        }
    }
}

#[cfg(test)]
mod tests;
