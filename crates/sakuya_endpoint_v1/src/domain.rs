//! The routing domain of an endpoint: its router, and what its bindings,
//! its reflow driver and its incoming and outgoing connections share.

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
    },
    association::{MatchAssociation, PacketForms, RouteMatcher},
    index::RouteIndex,
    interpretation::RecognizedInitial,
    recognizer::ConnectionIdGenerator,
    reset::{StatelessResetDetector, StatelessResetTokens},
    router::DatagramRouter,
};
use sakuya_link::{
    BindingId, CopiedPayload, Link as _, LinkId, ReceivedDatagram, byte_quota::ByteQuota,
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::StatelessResetToken;
use sakuya_wire_v1::header::VersionRecognizer as _;
use smallvec::SmallVec;

use crate::{
    binding::driving::{RouteDatagram, StopSignal},
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, EndpointDeliverer, HashBuilderOf,
        LinkOf, LocalOf, PeerOf, ReceivePosterOf, ReflowPosterOf, RegistrationOf, ResetTokensOf,
        RouteIndexOf, SharedStateOf, SynchronizationOf, ZeroLengthLocalsOf,
    },
    config::BindingDeclarations,
    synchronization::EndpointSynchronization,
    version_negotiation::NegotiatingVersionService,
    zero_length::ZeroLengthLocalRecognizer,
};

/// The router of an endpoint of the choices `E`.
pub(crate) type RouterOf<E> = DatagramRouter<
    CopiedPayload,
    LinkOf<E>,
    RouteIndexOf<E>,
    ZeroLengthLocalRecognizer<<E as EndpointChoices>::Recognizer, ZeroLengthLocalsOf<E>>,
    PeerGroupedResetDetector<E>,
    NegotiatingVersionService<LinkOf<E>, SynchronizationOf<E>>,
    InitialAcceptance<BirthFactory<E>, ReflowPosterOf<E>>,
    (),
    <E as EndpointChoices>::VersionRecognizer,
>;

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
    /// Whether the endpoint has been closed, shared with the link
    /// connectors of the client connections.
    closed: Arc<AtomicBool>,
    /// What the drivers waiting for the close and the bindings' declarations
    /// share, in the wrapper the host chose.
    shared: SharedStateOf<E, DomainState<HashBuilderOf<E>>>,
}

/// The state of a domain other than whether it is closed; `S` builds the
/// hashers of the declarations.
pub(crate) struct DomainState<S> {
    close_wakers: Vec<Waker>,
    next_declaration_generation: u64,
    declarations: HashMap<BindingId, (u64, BindingDeclarations), S>,
}

/// Removes a binding's declarations from the domain when its binding is
/// released.
pub(crate) struct DeclarationGuard<Y: EndpointSynchronization> {
    id: BindingId,
    generation: u64,
    shared: Y::SharedState<DomainState<Y::HashBuilder>>,
}

impl<Y: EndpointSynchronization> Drop for DeclarationGuard<Y> {
    fn drop(&mut self) {
        let removed = self.shared.with(|state| {
            let should_remove = state
                .declarations
                .get(&self.id)
                .is_some_and(|&(generation, _)| generation == self.generation);
            if should_remove {
                let removed = state.declarations.remove(&self.id);
                shrink_declarations(&mut state.declarations);
                removed
            } else {
                None
            }
        });
        drop(removed);
    }
}

fn shrink_declarations<S: core::hash::BuildHasher>(
    declarations: &mut HashMap<BindingId, (u64, BindingDeclarations), S>,
) {
    let capacity = declarations.capacity();
    if capacity >= 64 && declarations.len().saturating_mul(4) <= capacity {
        declarations.shrink_to(capacity / 2);
    }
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

    /// Whether the endpoint has been closed, as a flag a link connector
    /// keeps.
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
        let wakers = self
            .shared
            .with(|state| core::mem::take(&mut state.close_wakers));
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

    /// Records the declarations of the binding `id`, returning a guard that
    /// removes them when dropped.
    pub(crate) fn declare(
        &self,
        id: BindingId,
        declarations: BindingDeclarations,
    ) -> DeclarationGuard<E::Synchronization> {
        let (generation, replaced) = self.shared.with(|state| {
            let generation = state.next_declaration_generation;
            state.next_declaration_generation = generation.wrapping_add(1);
            let replaced = state
                .declarations
                .insert(id.clone(), (generation, declarations));
            (generation, replaced)
        });
        drop(replaced);
        DeclarationGuard {
            id,
            generation,
            shared: self.shared.clone(),
        }
    }

    /// Length and capacity of `declarations`, for regression tests.
    #[cfg(test)]
    pub(crate) fn declarations_len_and_capacity(&self) -> (usize, usize) {
        self.shared
            .with(|state| (state.declarations.len(), state.declarations.capacity()))
    }

    /// Whether the binding `id` declared that its transport validates the
    /// peer's address.
    pub(crate) fn transport_validated(&self, id: &BindingId) -> bool {
        self.shared.with(|state| {
            state
                .declarations
                .get(id)
                .is_some_and(|(_, declarations)| declarations.transport_validated)
        })
    }

    /// The versions a Version Negotiation packet sent on the binding `id`
    /// lists.
    pub(crate) fn offered_versions(&self, id: &BindingId) -> Vec<Version> {
        self.births.offered_versions(id)
    }

    /// The effective `fully_deployed_versions` for the binding `id`, falling
    /// back from binding override -> server config -> binding `offered_versions`
    /// -> server `offered_versions`.
    pub(crate) fn fully_deployed_versions(&self, id: &BindingId) -> Vec<Version> {
        self.births.fully_deployed_versions(id)
    }

    /// The recognized route versions for a connection accepted or handed off
    /// on binding `id` starting with `initial_version`.
    pub(crate) fn initial_route_versions(
        &self,
        id: &BindingId,
        initial_version: Version,
    ) -> SmallVec<[Version; 2]> {
        self.births
            .initial_route_versions(Some(id), initial_version)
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
        self.router.route(datagram);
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
    /// The receiver routing published in the round being resumed, with its
    /// first datagram, in the wrapper the host chose.
    born: SharedStateOf<E, Option<Born<E>>>,
    /// Server-level offered versions fallback.
    offered_versions: Vec<Version>,
    /// Server-level fully deployed versions fallback.
    fully_deployed_versions: Option<Vec<Version>>,
    /// Shared domain state containing per-binding declarations.
    shared: SharedStateOf<E, DomainState<HashBuilderOf<E>>>,
}

/// A receiver routing published for a new connection, with the datagram
/// that made it.
pub(crate) struct Born<E: EndpointChoices> {
    pub(crate) receiver: ConnectionDatagramReceiver<E>,
    pub(crate) datagram: DatagramOf<E>,
    pub(crate) initial: RecognizedInitial<LocalOf<E>>,
}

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
            born: SynchronizationOf::<E>::share(None),
            offered_versions,
            fully_deployed_versions,
            shared: SynchronizationOf::<E>::share(DomainState {
                close_wakers: Vec::new(),
                next_declaration_generation: 0,
                declarations: HashMap::with_hasher(HashBuilderOf::<E>::default()),
            }),
        }
    }

    pub(crate) fn shared(&self) -> &SharedStateOf<E, DomainState<HashBuilderOf<E>>> {
        &self.shared
    }

    pub(crate) fn offered_versions(&self, id: &BindingId) -> Vec<Version> {
        self.shared
            .with(|state| {
                state
                    .declarations
                    .get(id)
                    .and_then(|(_, declarations)| declarations.offered_versions.clone())
            })
            .unwrap_or_else(|| self.offered_versions.clone())
    }

    pub(crate) fn fully_deployed_versions(&self, id: &BindingId) -> Vec<Version> {
        let from_binding = self.shared.with(|state| {
            let decl = state.declarations.get(id).map(|(_, d)| d);
            if let Some(deployed) = decl.and_then(|d| d.fully_deployed_versions.as_ref()) {
                return Some(deployed.clone());
            }
            if let Some(server_deployed) = &self.fully_deployed_versions {
                return Some(server_deployed.clone());
            }
            decl.and_then(|d| d.offered_versions.clone())
        });
        from_binding.unwrap_or_else(|| self.offered_versions.clone())
    }

    fn initial_route_versions(
        &self,
        binding: Option<&BindingId>,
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
        let (offered, deployed) = match binding {
            Some(id) => (self.offered_versions(id), self.fully_deployed_versions(id)),
            None => (
                self.offered_versions.clone(),
                self.fully_deployed_versions
                    .clone()
                    .unwrap_or_else(|| self.offered_versions.clone()),
            ),
        };
        for version in offered {
            push_recognized(version);
        }
        for version in deployed {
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

    /// The receiver published in the round just resumed, if one was.
    pub(crate) fn take_born(&self) -> Option<Born<E>> {
        self.born.with(Option::take)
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
        initial: &RecognizedInitial<LocalOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        let versions = self.births.initial_route_versions(None, initial.version());
        self.prepare_with_versions(versions)
    }

    fn prepare_for_datagram(
        &self,
        initial: &RecognizedInitial<LocalOf<E>>,
        datagram: &ReceivedDatagram<CopiedPayload, LinkOf<E>>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
        let versions = self
            .births
            .initial_route_versions(Some(&datagram.link().id().binding), initial.version());
        self.prepare_with_versions(versions)
    }
}

impl<E: EndpointChoices> BirthFactory<E> {
    fn prepare_with_versions(
        &self,
        versions: SmallVec<[Version; 2]>,
    ) -> Option<PreparedReceiver<EndpointDeliverer<E>, PreparedBirth<E>>> {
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
        Some(
            PreparedReceiver::new(
                deliverer,
                PreparedBirth {
                    receiver,
                    births: Arc::clone(&self.births),
                },
            )
            .with_versions(versions),
        )
    }
}

/// The receiver of a new connection before routing published its entry.
#[doc(hidden)]
pub struct PreparedBirth<E: EndpointChoices> {
    receiver: ConnectionDatagramReceiver<E>,
    births: Arc<Births<E>>,
}

impl<E: EndpointChoices> InitialDatagramReceiver<CopiedPayload, LinkOf<E>, RouteIndexOf<E>>
    for PreparedBirth<E>
{
    fn receive_first(
        self,
        registration: RegistrationOf<E>,
        datagram: DatagramOf<E>,
        initial: RecognizedInitial<LocalOf<E>>,
    ) {
        let born = Born {
            receiver: self.receiver.with_initial(registration),
            datagram,
            initial,
        };
        // A receiver not taken from an earlier round, which cannot be, is
        // dropped outside the wrapper.
        let earlier = self.births.born.with(|slot| slot.replace(born));
        drop(earlier);
    }
}

#[cfg(test)]
mod tests {
    use core::{future::Pending, time::Duration};

    use kasen_handshake::clock::SystemClock;
    use nitori_clock::MonotonicClock;
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_hetero::{List, Sum, sum::Sum1};
    use sakuya_connection::connection_id::local::ConnectionIdIssuer;
    use sakuya_datagram_routing_v1::route::recognizer::{
        ConnectionIdGenerator, ConnectionIdLengths,
    };
    use sakuya_link::ArrivalFacts;
    use sakuya_wire_v1::{
        connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
        header::VERSION,
    };

    use crate::{
        choices::EndpointChoices,
        config::{BindingDeclarations, EndpointConfig},
        endpoint::Endpoint,
        link::LinkCore,
        memory_link::{MemoryBinding, MemoryLink},
        role::{NoClient, NoServer},
        synchronization::RefCellEndpointSynchronization,
    };

    use super::*;

    #[derive(Clone)]
    struct ZeroClock;

    impl MonotonicClock for ZeroClock {
        type Instant = Duration;
        type Sleep = Pending<()>;

        fn now(&self) -> Duration {
            Duration::ZERO
        }

        fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
            at.checked_add(by)
        }

        fn sleep_until(&self, _: Duration) -> Self::Sleep {
            core::future::pending()
        }

        fn timer_granularity(&self) -> Duration {
            Duration::ZERO
        }
    }

    #[derive(Clone, Default)]
    struct CountingGenerator(u8);

    impl ConnectionIdGenerator for CountingGenerator {
        type Config = Self;

        fn new(config: &Self) -> Self {
            config.clone()
        }

        fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
            self.0 += 1;
            (
                NonEmptyCid::try_from(&[self.0; 8][..]).unwrap(),
                StatelessResetToken::new([self.0; 16]),
            )
        }

        fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
            None
        }
    }

    use crate::issuer::generator::{
        ConnectionIdSequence, DeduplicatingConnectionIdGenerator, GeneratedConnectionId,
        IntoConnectionIdSequence,
    };
    use sakuya_connection::connection_id::local::ConnectionIdGenerationError;

    struct TestChoices<G = DeduplicatingConnectionIdGenerator<CountingGenerator>>(
        core::marker::PhantomData<G>,
    );

    impl<G: IntoConnectionIdSequence<Sequence: 'static> + 'static> EndpointChoices for TestChoices<G> {
        type Links = Sum![MemoryLink];
        type Bindings = List![MemoryBinding];
        type Clock = ZeroClock;
        type Crypto = AwsLcBackend;
        type Random = AwsLcBackend;
        type WallClock = SystemClock;
        type ConnectionIds = G;
        type Recognizer = ConnectionIdLengths;
        type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;
    }

    #[test]
    fn releasing_bindings_removes_declarations_and_shrinks_capacity() {
        let (endpoint, _reflow) =
            Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
                server: (),
                client: (),
                clock: ZeroClock,
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                wall_clock: SystemClock,
                connection_ids: crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                    CountingGenerator::default(),
                    crate::issuer::generator::ConnectionIdLimits {
                        total: core::num::NonZeroUsize::new(128).unwrap(),
                        attempts: core::num::NonZeroUsize::new(1).unwrap(),
                    },
                ),
                recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
            })
            .unwrap();

        let mut peak_capacity = 0;
        for _round in 0..3 {
            let mut active = Vec::new();
            for _ in 0..200 {
                let binding = MemoryBinding::new();
                let decl = BindingDeclarations {
                    transport_validated: true,
                    ..Default::default()
                };
                active.push(endpoint.add_accepting_binding(binding, decl).unwrap());
            }
            let (len, capacity) = endpoint.domain().declarations_len_and_capacity();
            assert_eq!(len, 200);
            peak_capacity = peak_capacity.max(capacity);
            assert!(peak_capacity >= 200);

            drop(active);

            let (len_after, capacity_after) = endpoint.domain().declarations_len_and_capacity();
            assert_eq!(len_after, 0);
            assert!(
                capacity_after < 64,
                "declarations capacity remained at {capacity_after} after releasing all bindings (peak {peak_capacity})"
            );
        }
    }

    #[test]
    fn dropping_stale_declaration_guard_does_not_remove_overwritten_declaration() {
        let (endpoint, _reflow) =
            Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
                server: (),
                client: (),
                clock: ZeroClock,
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                wall_clock: SystemClock,
                connection_ids: crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                    CountingGenerator::default(),
                    crate::issuer::generator::ConnectionIdLimits {
                        total: core::num::NonZeroUsize::new(128).unwrap(),
                        attempts: core::num::NonZeroUsize::new(1).unwrap(),
                    },
                ),
                recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
            })
            .unwrap();

        let id = sakuya_link::BindingId::new();
        let first_guard = endpoint.domain().declare(
            id.clone(),
            BindingDeclarations {
                transport_validated: false,
                ..Default::default()
            },
        );
        let second_guard = endpoint.domain().declare(
            id.clone(),
            BindingDeclarations {
                transport_validated: true,
                ..Default::default()
            },
        );

        assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 1);
        assert!(endpoint.domain().transport_validated(&id));

        drop(first_guard);
        assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 1);
        assert!(endpoint.domain().transport_validated(&id));

        drop(second_guard);
        assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 0);
        assert!(!endpoint.domain().transport_validated(&id));
    }

    // No candidates were allocated for this connection. The routing generator
    // still has its ordinary stateless behavior.
    struct EmptySequence;
    impl IntoConnectionIdSequence for CountingGenerator {
        type Sequence = EmptySequence;

        fn into_sequence(self) -> EmptySequence {
            EmptySequence
        }
    }
    impl ConnectionIdSequence for EmptySequence {
        fn generate_unique(
            &mut self,
        ) -> Result<GeneratedConnectionId, ConnectionIdGenerationError> {
            Err(ConnectionIdGenerationError::Exhausted)
        }
    }

    #[test]
    fn first_generation_failure_never_registers_a_route() {
        type Empty = TestChoices<CountingGenerator>;
        let (endpoint, _reflow) = Endpoint::<Empty, NoServer, NoClient>::new(EndpointConfig {
            server: (),
            client: (),
            clock: ZeroClock,
            crypto: AwsLcBackend,
            random: AwsLcBackend,
            wall_clock: SystemClock,
            connection_ids: CountingGenerator::default(),
            recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
        })
        .unwrap();
        let mut receiver = ConnectionDatagramReceiver::<Empty>::new(64 * 1024).unwrap();
        let binding = BindingId::new();
        let (member, _peer) = MemoryLink::<()>::new(4433, ([192, 0, 2, 7], 50000).into(), &binding);
        let link = LinkCore::from_member(Sum1::V0(member)).endpoint_link();
        let domain = endpoint.domain();
        let result = crate::connection::register_first_local(
            domain,
            &mut receiver,
            &link,
            &mut None,
            None,
            smallvec::smallvec![VERSION],
        );
        assert!(matches!(
            result,
            Err(crate::connection::RegisterFirstLocalError::Generation {
                source: ConnectionIdGenerationError::Exhausted,
            })
        ));
        assert_eq!(domain.router.index().registration_count(), 0);
    }

    #[test]
    fn connection_ids_share_a_generator_and_route_to_the_selected_receivers() {
        use crate::issuer::PosterPathDelivery;
        use sakuya_connection::v1::connection_ids::delivery::PathDelivery as _;

        let generator = crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
            CountingGenerator::default(),
            crate::issuer::generator::ConnectionIdLimits {
                total: core::num::NonZeroUsize::new(4).unwrap(),
                attempts: core::num::NonZeroUsize::new(1).unwrap(),
            },
        );
        let (endpoint, _reflow) =
            Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
                server: (),
                client: (),
                clock: ZeroClock,
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                wall_clock: SystemClock,
                connection_ids: generator,
                recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
            })
            .unwrap();
        let domain = endpoint.domain();
        const CAPACITY: usize = 16 * 1024;
        let mut initial = ConnectionDatagramReceiver::<TestChoices>::new(CAPACITY).unwrap();
        let binding = BindingId::new();
        let (member, _peer) = MemoryLink::<()>::new(4433, ([192, 0, 2, 7], 50000).into(), &binding);
        let link = LinkCore::from_member(Sum1::V0(member)).endpoint_link();
        let mut registered = crate::connection::register_first_local(
            domain,
            &mut initial,
            &link,
            &mut None,
            None,
            smallvec::smallvec![VERSION],
        )
        .unwrap();
        let first = NonEmptyCid::try_from(registered.id.id()).unwrap();
        let issuer = registered.issuer.issuer_mut();
        let route = |cid: NonEmptyCid| {
            let mut packet = [0x5b; CAPACITY];
            packet[0] = 0x40;
            packet[1..1 + cid.as_bytes().len()].copy_from_slice(cid.as_bytes());
            domain.route(ReceivedDatagram::new(
                &packet[..],
                ArrivalFacts::new(link.clone(), Duration::ZERO, None),
            ));
            packet
        };
        let assert_delivery = |receiver: &mut ConnectionDatagramReceiver<TestChoices>,
                               packet: [u8; CAPACITY]| {
            let delivered = receiver.lock().box_front().unwrap();
            assert_eq!(delivered.bytes(), &packet);
            assert!(receiver.lock().is_empty());
        };

        assert_eq!(first.as_bytes(), &[1; 8]);
        let first_packet = route(first);
        route(first);
        assert_eq!(initial.lock().held_bytes(), CAPACITY);
        assert_eq!(initial.lock().dropped(), 1);

        // Create a second receive area while the initial one is full.
        let mut additional = PosterPathDelivery::<TestChoices>::new_receiver(issuer).unwrap();
        let delivery = PosterPathDelivery::<TestChoices>::for_receiver(&additional);
        assert_eq!(additional.lock().held_bytes(), 0);
        assert_eq!(domain.router.index().registration_count(), 1);
        let extra = delivery.issue(issuer).unwrap();
        assert_eq!(extra.id.as_bytes(), &[2; 8]);
        let extra_packet = route(extra.id);
        assert_eq!(additional.lock().held_bytes(), CAPACITY);
        assert_eq!(additional.lock().dropped(), 0);
        route(extra.id);
        assert_eq!(additional.lock().dropped(), 1);
        assert_eq!(initial.lock().dropped(), 1);
        assert_delivery(&mut additional, extra_packet);
        assert_delivery(&mut initial, first_packet);

        let third = issuer.issue().unwrap();
        assert_eq!(third.id.as_bytes(), &[3; 8]);
        assert_delivery(&mut initial, route(third.id));
        assert!(additional.lock().is_empty());

        assert_eq!(domain.router.index().registration_count(), 3);
        drop(extra.registration);
        let replacement = delivery.issue(issuer).unwrap();
        assert_eq!(replacement.id.as_bytes(), &[4; 8]);
        assert_delivery(&mut additional, route(replacement.id));
        assert!(initial.lock().is_empty());
        drop(replacement.registration);
        assert_eq!(
            issuer.for_receiver(&additional).issue().unwrap_err(),
            sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
        );
        assert_eq!(
            issuer.issue().unwrap_err(),
            sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
        );
        assert_eq!(domain.router.index().registration_count(), 2);
        route(extra.id);
        assert!(initial.lock().is_empty());
        assert!(additional.lock().is_empty());
        assert_delivery(&mut initial, route(first));
        assert_delivery(&mut initial, route(third.id));
        assert!(additional.lock().is_empty());
    }
}
