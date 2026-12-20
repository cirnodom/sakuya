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
        RouteIndexOf, SharedBindingOf, SharedStateOf, SynchronizationOf, ZeroLengthLocalsOf,
    },
    config::BindingDeclarations,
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
    /// Whether the endpoint has been closed, shared with the registries
    /// of the bindings' links.
    closed: Arc<AtomicBool>,
    /// What the drivers waiting for the close and the bindings' declarations
    /// share, in the wrapper the host chose.
    shared: SharedStateOf<E, DomainState<E>>,
}

/// The bindings currently driven by the endpoint and their declarations.
struct DomainState<E: EndpointChoices> {
    close_wakers: Vec<Waker>,
    next_declaration_generation: BindingGeneration,
    declarations: HashMap<BindingRegistration, DeclaredBinding<E>, HashBuilderOf<E>>,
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

struct DeclaredBinding<E: EndpointChoices> {
    declarations: BindingDeclarations,
    /// Only the tests of the domain read it.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no link takes its binding from the domain any more"
        )
    )]
    binding: Arc<SharedBindingOf<E>>,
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

    pub(crate) fn next_registration(&self, id: BindingId) -> BindingRegistration {
        let generation = self.shared.with(|state| {
            let next = &mut state.next_declaration_generation;
            let generation = *next;
            next.0 = next.0.wrapping_add(1);
            generation
        });
        BindingRegistration { id, generation }
    }

    /// Keep the binding beside its declarations until its driver ends.
    pub(crate) fn declare(
        &self,
        registration: BindingRegistration,
        declarations: BindingDeclarations,
        binding: Arc<SharedBindingOf<E>>,
    ) {
        let replaced = self.shared.with(|state| {
            state.declarations.insert(
                registration,
                DeclaredBinding {
                    declarations,
                    binding,
                },
            )
        });
        drop(replaced);
    }

    pub(crate) fn release_binding(&self, registration: &BindingRegistration) {
        let removed = self.shared.with(|state| {
            let declarations = &mut state.declarations;
            let removed = declarations.remove(registration);
            let capacity = declarations.capacity();
            if capacity >= 64 && declarations.len().saturating_mul(4) <= capacity {
                declarations.shrink_to(capacity / 2);
            }
            removed
        });
        // Drop the binding outside the borrow.
        drop(removed);
    }

    /// A later registration of the same binding cannot replace this driver.
    #[cfg(test)]
    pub(crate) fn binding_for(
        &self,
        registration: &BindingRegistration,
    ) -> Option<Arc<SharedBindingOf<E>>> {
        self.shared.with(|state| {
            state
                .declarations
                .get(registration)
                .map(|entry| Arc::clone(&entry.binding))
        })
    }

    /// Length and capacity of `declarations`, for regression tests.
    #[cfg(test)]
    pub(crate) fn declarations_len_and_capacity(&self) -> (usize, usize) {
        self.shared
            .with(|state| (state.declarations.len(), state.declarations.capacity()))
    }

    /// Whether the binding `id` declared that its transport validates the
    /// peer's address.
    pub(crate) fn transport_validated(&self, id: &BindingRegistration) -> bool {
        self.shared.with(|state| {
            state
                .declarations
                .get(id)
                .is_some_and(|entry| entry.declarations.transport_validated)
        })
    }

    /// The versions a Version Negotiation packet sent on the binding `id`
    /// lists.
    pub(crate) fn offered_versions(&self, id: &BindingRegistration) -> Vec<Version> {
        self.births.offered_versions(id)
    }

    /// The effective `fully_deployed_versions` for the binding `id`, falling
    /// back from binding override -> server config -> binding `offered_versions`
    /// -> server `offered_versions`.
    pub(crate) fn fully_deployed_versions(&self, id: &BindingRegistration) -> Vec<Version> {
        self.births.fully_deployed_versions(id)
    }

    /// The recognized route versions for a connection accepted or handed off
    /// on binding `id` starting with `initial_version`.
    pub(crate) fn initial_route_versions(
        &self,
        id: &BindingRegistration,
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
    shared: SharedStateOf<E, DomainState<E>>,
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
                next_declaration_generation: BindingGeneration::default(),
                declarations: HashMap::with_hasher(HashBuilderOf::<E>::default()),
            }),
        }
    }

    fn shared(&self) -> &SharedStateOf<E, DomainState<E>> {
        &self.shared
    }

    pub(crate) fn offered_versions(&self, id: &BindingRegistration) -> Vec<Version> {
        self.shared
            .with(|state| {
                state
                    .declarations
                    .get(id)
                    .and_then(|entry| entry.declarations.offered_versions.clone())
            })
            .unwrap_or_else(|| self.offered_versions.clone())
    }

    pub(crate) fn fully_deployed_versions(&self, id: &BindingRegistration) -> Vec<Version> {
        let from_binding = self.shared.with(|state| {
            let decl = state.declarations.get(id).map(|entry| &entry.declarations);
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
        binding: Option<&BindingRegistration>,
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
            .initial_route_versions(Some(&datagram.link().registration()), initial.version());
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
mod tests;
