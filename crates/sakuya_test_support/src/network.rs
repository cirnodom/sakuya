//! A network in memory between a server's address and its clients', with
//! impairments that follow from a seed.
//!
//! A [`MemoryNetwork`] has bindings ([`MemoryBinding`]), one for each
//! address, that accept links as datagrams come from new peers and connect
//! links to given peers, as a UDP socket does. Sending on a
//! [`MemoryLink`] hands each datagram to the network, which numbers it in
//! its direction, decides its fate ([`DirectionImpairments`]) and queues
//! it, maybe changed, maybe twice, on the link of the destination binding
//! to the sender's address, to be received once its delay has passed on the
//! network's clock. With tokio's time paused on a current-thread runtime, a
//! run with the same seed sends the same datagrams and meets the same
//! fates.
//!
//! The network can also change while it runs: the limit the links of one
//! address report ([`set_max_datagram_size`](MemoryNetwork::set_max_datagram_size)),
//! the largest datagram the path carries without saying so
//! ([`set_path_mtu`](MemoryNetwork::set_path_mtu)), the address a
//! client's datagrams come from, as a NAT that rebinds
//! ([`rebind`](MemoryNetwork::rebind)), and the address the datagrams sent
//! to one go to instead ([`redirect`](MemoryNetwork::redirect)). It keeps
//! the datagrams sent to each address ([`sent_to`](MemoryNetwork::sent_to)).
//!
//! The server's side is its IP address: the datagrams to any port of it go
//! towards the server, so that a server can have a preferred address on
//! another port. A binding connects only to a peer of its own IP version.
//!
//! A binding ends when its holder says so ([`end`](LinkBinding::end)), and
//! every link it gave ends with it ([`BindingEndedError`]); datagrams sent
//! to it afterwards go nowhere. Links end in no other way, and do not mark
//! ECN: the network in memory cannot validate ECN or make a CE mark. ECN is covered by the unit tests of
//! `sakuya_connection` and by the runner's `ecn` test case. A link accepts
//! the prefix of a batch within its size limit and gives up a datagram over
//! that limit.

mod connect;
mod end;
mod impairment;
mod random;
mod receive;

use core::{
    future::{Future, Ready},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::{Bytes, BytesMut};
use nitori_clock::MonotonicClock;
use sakuya_link::{
    AcceptingLinkBinding, BindingId, ConnectingLinkBinding, Link, LinkBinding, LinkId,
    MIN_DATAGRAM_SIZE, OutgoingDatagram, SendAcceptance,
};

pub use connect::{ConnectError, UnreachablePeerError};
pub use end::{BindingEnded, BindingEndedError, MemoryLinkEnded, SendDatagramError};
pub use impairment::{
    Blackhole, DatagramFate, Direction, DirectionImpairments, DropCause, Impairments, Probability,
    RandomLoss, Reorder,
};
pub use random::SplitMix64;
pub use receive::MemoryRecv;

use impairment::{DirectionCount, Verdict, decide};

/// The limit a link reports until it is set: Ethernet's 1500 bytes less
/// the IPv6 and UDP headers.
const DEFAULT_MAX_DATAGRAM_SIZE: usize = 1452;

/// How many links a binding holds that nobody accepted yet.
const ACCEPT_BACKLOG: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A network in memory; its clones share it.
pub struct MemoryNetwork<C: MonotonicClock + 'static> {
    shared: Arc<NetworkShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for MemoryNetwork<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

struct NetworkShared<C: MonotonicClock + 'static> {
    clock: C,
    seed: u64,
    server: SocketAddr,
    start: C::Instant,
    state: Mutex<NetworkState<C>>,
}

struct NetworkState<C: MonotonicClock + 'static> {
    impairments: Impairments,
    to_server: DirectionCount,
    to_client: DirectionCount,
    fates: Vec<(Direction, DatagramFate)>,
    bindings: HashMap<SocketAddr, Arc<BindingShared<C>>>,
    /// The address a client's datagrams come from instead of its binding's,
    /// by its binding's address.
    rebound_from: HashMap<SocketAddr, SocketAddr>,
    /// The binding a rebound address is delivered to, by that address.
    rebound_to: HashMap<SocketAddr, SocketAddr>,
    /// The address the datagrams sent to an address go to instead, by that
    /// address.
    redirected: HashMap<SocketAddr, SocketAddr>,
    /// The datagrams sent to each address, in order.
    sent_to: HashMap<SocketAddr, Vec<Bytes>>,
}

impl<C: MonotonicClock + 'static> MemoryNetwork<C> {
    /// A network whose server is at `server`, impaired as `impairments`
    /// says with fates that follow from `seed`; it starts now on `clock`.
    pub fn new(clock: C, seed: u64, server: SocketAddr, impairments: Impairments) -> Self {
        let start = clock.now();
        Self {
            shared: Arc::new(NetworkShared {
                clock,
                seed,
                server,
                start,
                state: Mutex::new(NetworkState {
                    impairments,
                    to_server: DirectionCount::default(),
                    to_client: DirectionCount::default(),
                    fates: Vec::new(),
                    bindings: HashMap::new(),
                    rebound_from: HashMap::new(),
                    rebound_to: HashMap::new(),
                    redirected: HashMap::new(),
                    sent_to: HashMap::new(),
                }),
            }),
        }
    }

    /// A binding at `local`, which accepts links from new peers and
    /// connects links to given ones.
    ///
    /// # Panics
    ///
    /// When a binding at `local` exists already.
    pub fn bind(&self, local: SocketAddr) -> MemoryBinding<C> {
        let shared = Arc::new(BindingShared {
            id: BindingId::new(),
            local,
            end: OnceLock::new(),
            state: Mutex::new(BindingState {
                links: HashMap::new(),
                unaccepted: VecDeque::new(),
                acceptor: None,
                enders: Vec::new(),
                max_datagram_size: DEFAULT_MAX_DATAGRAM_SIZE,
            }),
        });
        let previous = lock(&self.shared.state)
            .bindings
            .insert(local, Arc::clone(&shared));
        assert!(previous.is_none(), "one binding at {local}");
        MemoryBinding {
            network: Arc::clone(&self.shared),
            shared,
        }
    }

    /// The links of the binding at `local` report `size` as their limit
    /// from now on, and each of their
    /// [`max_datagram_size_changed`](Link::max_datagram_size_changed) is
    /// ready.
    pub fn set_max_datagram_size(&self, local: SocketAddr, size: usize) {
        let binding = lock(&self.shared.state).bindings.get(&local).cloned();
        let Some(binding) = binding else { return };
        let links: Vec<_> = {
            let mut state = lock(&binding.state);
            state.max_datagram_size = size;
            state.links.values().filter_map(Weak::upgrade).collect()
        };
        for link in links {
            let wakers = {
                let mut state = lock(&link.state);
                state.max_datagram_size = size;
                state.generation += 1;
                core::mem::take(&mut state.limit_wakers)
            };
            wakers.into_iter().for_each(Waker::wake);
        }
    }

    /// The path of `direction` carries datagrams up to `mtu` bytes from now
    /// on, silently dropping larger ones; `None` carries any.
    pub fn set_path_mtu(&self, direction: Direction, mtu: Option<usize>) {
        lock(&self.shared.state)
            .impairments
            .of_mut(direction)
            .path_mtu = mtu;
    }

    /// The datagrams of the binding at `client` come from `to` from now on,
    /// and those to `to` go to it, as when a NAT rebinds; those to its own
    /// address, or to an address it had before, are dropped.
    pub fn rebind(&self, client: SocketAddr, to: SocketAddr) {
        let mut state = lock(&self.shared.state);
        if let Some(old) = state.rebound_from.insert(client, to) {
            state.rebound_to.remove(&old);
        }
        state.rebound_to.insert(to, client);
    }

    /// Delivers `payload` to the binding at `to` as if it came from `from`,
    /// as an attacker that copied a datagram and sends it from another
    /// address does, due at once: it takes no number, has no fate, and is
    /// not among [`sent_to`](Self::sent_to). Nothing happens when no binding
    /// is at `to`.
    pub fn inject(&self, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let binding = lock(&self.shared.state).bindings.get(&to).cloned();
        let Some(binding) = binding else { return };
        let now = self.shared.clock.now();
        binding.deliver(&self.shared, from, BytesMut::from(payload), now, 1);
    }

    /// The datagrams sent to `to` go to `instead` from now on, until it is
    /// `None`; their fates and their counts are those of `to`.
    pub fn redirect(&self, to: SocketAddr, instead: Option<SocketAddr>) {
        let mut state = lock(&self.shared.state);
        match instead {
            Some(instead) => state.redirected.insert(to, instead),
            None => state.redirected.remove(&to),
        };
    }

    /// The datagrams sent to `to` so far, in the order they were sent, as
    /// they were sent, whatever became of them.
    pub fn sent_to(&self, to: SocketAddr) -> Vec<Bytes> {
        lock(&self.shared.state)
            .sent_to
            .get(&to)
            .cloned()
            .unwrap_or_default()
    }

    /// The fates of the datagrams of `direction` so far, in the order they
    /// came.
    pub fn fates(&self, direction: Direction) -> Vec<DatagramFate> {
        lock(&self.shared.state)
            .fates
            .iter()
            .filter(|(of, _)| *of == direction)
            .map(|(_, fate)| fate.clone())
            .collect()
    }

    /// The numbers of the datagrams of `direction` dropped so far.
    pub fn dropped(&self, direction: Direction) -> Vec<u64> {
        self.fates(direction)
            .into_iter()
            .filter(|fate| fate.dropped.is_some())
            .map(|fate| fate.number)
            .collect()
    }
}

impl<C: MonotonicClock + 'static> NetworkShared<C> {
    /// Takes `payload`, sent from `from` to `to`.
    fn transmit(self: &Arc<Self>, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let now = self.clock.now();
        let mut guard = lock(&self.state);
        let source = guard.rebound_from.get(&from).copied().unwrap_or(from);
        let direction = if to.ip() == self.server.ip() {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        guard
            .sent_to
            .entry(to)
            .or_default()
            .push(Bytes::copy_from_slice(payload));
        let to = guard.redirected.get(&to).copied().unwrap_or(to);
        let since_start = now - self.start;
        let state = &mut *guard;
        let count = match direction {
            Direction::ToServer => &mut state.to_server,
            Direction::ToClient => &mut state.to_client,
        };
        let (verdict, mut fate) = decide(
            self.seed,
            direction,
            state.impairments.of(direction),
            count,
            payload.len(),
            since_start,
        );
        // a rebound client's own address and its earlier ones are gone
        let destination = match state.rebound_to.get(&to) {
            Some(&client) => Some(client),
            None if state.rebound_from.contains_key(&to) => None,
            None => Some(to),
        };
        let binding = destination
            .and_then(|at| state.bindings.get(&at).cloned())
            .filter(|binding| binding.end.get().is_none());
        let delivery = match (verdict, binding) {
            (Verdict::Drop, _) => None,
            (Verdict::Deliver { .. }, None) => {
                fate.dropped = Some(DropCause::NoDestination);
                fate.corrupted = None;
                fate.duplicated = false;
                fate.reordered = false;
                None
            }
            (
                Verdict::Deliver {
                    delay,
                    corrupt,
                    duplicate,
                },
                Some(binding),
            ) => Some((binding, delay, corrupt, duplicate)),
        };
        let record = state.fates.len();
        state.fates.push((direction, fate));
        drop(guard);
        let Some((binding, delay, corrupt, duplicate)) = delivery else {
            return;
        };
        let mut bytes = BytesMut::from(payload);
        if let Some((offset, change)) = corrupt {
            bytes[offset] = bytes[offset].wrapping_add(change);
        }
        let at = now + delay;
        let copies = if duplicate { 2 } else { 1 };
        if !binding.deliver(self, source, bytes, at, copies) {
            let mut state = lock(&self.state);
            let fate = &mut state.fates[record].1;
            fate.dropped = Some(DropCause::AcceptBacklog);
        }
    }
}

/// A binding of a [`MemoryNetwork`] at one address; its clones share it.
pub struct MemoryBinding<C: MonotonicClock + 'static> {
    network: Arc<NetworkShared<C>>,
    shared: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for MemoryBinding<C> {
    fn clone(&self) -> Self {
        Self {
            network: Arc::clone(&self.network),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: MonotonicClock + 'static> MemoryBinding<C> {
    /// The address of the binding.
    pub fn local_address(&self) -> SocketAddr {
        self.shared.local
    }
}

struct BindingShared<C: MonotonicClock + 'static> {
    id: BindingId,
    local: SocketAddr,
    /// Why the binding ended, once it has. Its links read it under their own
    /// state's lock, which is how they miss no wake of the end.
    end: OnceLock<BindingEndedError>,
    state: Mutex<BindingState<C>>,
}

struct BindingState<C: MonotonicClock + 'static> {
    /// The live links, by their peers.
    links: HashMap<SocketAddr, Weak<LinkShared<C>>>,
    unaccepted: VecDeque<MemoryLink<C>>,
    acceptor: Option<Waker>,
    /// The futures of [`LinkBinding::ended`] that wait.
    enders: Vec<Waker>,
    max_datagram_size: usize,
}

impl<C: MonotonicClock + 'static> BindingShared<C> {
    /// Ends the binding and every link of it with `reason`, unless it has
    /// ended: the first reason is kept.
    fn end(&self, reason: BindingEndedError) {
        if self.end.set(reason).is_err() {
            return;
        }
        let (wakers, links) = {
            let mut state = lock(&self.state);
            let wakers: Vec<Waker> = state
                .acceptor
                .take()
                .into_iter()
                .chain(core::mem::take(&mut state.enders))
                .collect();
            let links: Vec<_> = state.links.values().filter_map(Weak::upgrade).collect();
            (wakers, links)
        };
        wakers.into_iter().for_each(Waker::wake);
        for link in links {
            let wakers: Vec<Waker> = {
                let mut state = lock(&link.state);
                state
                    .receiver
                    .take()
                    .into_iter()
                    .chain(core::mem::take(&mut state.enders))
                    .collect()
            };
            wakers.into_iter().for_each(Waker::wake);
        }
    }

    /// The live link to `peer`, made if there is none.
    fn link_to(
        self: &Arc<Self>,
        network: &Arc<NetworkShared<C>>,
        state: &mut BindingState<C>,
        peer: SocketAddr,
    ) -> MemoryLink<C> {
        if let Some(shared) = state.links.get(&peer).and_then(Weak::upgrade) {
            return MemoryLink {
                network: Arc::clone(network),
                shared,
            };
        }
        let shared = Arc::new(LinkShared {
            id: LinkId::new::<MemoryLink<C>>(self.local, peer, &self.id),
            local: self.local,
            binding: Arc::downgrade(self),
            conclusion: AtomicUsize::new(MIN_DATAGRAM_SIZE),
            state: Mutex::new(LinkState {
                queue: VecDeque::new(),
                receiver: None,
                enders: Vec::new(),
                max_datagram_size: state.max_datagram_size,
                generation: 0,
                limit_wakers: Vec::new(),
            }),
        });
        state.links.insert(peer, Arc::downgrade(&shared));
        MemoryLink {
            network: Arc::clone(network),
            shared,
        }
    }

    /// Queues `copies` of `payload` from `peer`, to be received at `at`;
    /// false when the binding holds too many links not yet accepted to take
    /// a new one.
    fn deliver(
        self: &Arc<Self>,
        network: &Arc<NetworkShared<C>>,
        peer: SocketAddr,
        payload: BytesMut,
        at: C::Instant,
        copies: usize,
    ) -> bool {
        if self.end.get().is_some() {
            // an ended binding takes nothing, and not for want of room
            return true;
        }
        let mut state = lock(&self.state);
        let existing = state.links.get(&peer).and_then(Weak::upgrade);
        let (link, acceptor) = match existing {
            Some(link) => (link, None),
            None => {
                if state.unaccepted.len() >= ACCEPT_BACKLOG {
                    return false;
                }
                let link = self.link_to(network, &mut state, peer);
                let shared = Arc::clone(&link.shared);
                state.unaccepted.push_back(link);
                (shared, state.acceptor.take())
            }
        };
        drop(state);
        let receiver = {
            let mut link_state = lock(&link.state);
            for _ in 0..copies {
                // after every datagram due no later, so that equal delays
                // keep their order
                let position = link_state.queue.partition_point(|(due, _)| *due <= at);
                link_state.queue.insert(position, (at, payload.clone()));
            }
            link_state.receiver.take()
        };
        receiver.into_iter().for_each(Waker::wake);
        acceptor.into_iter().for_each(Waker::wake);
        true
    }
}

impl<C: MonotonicClock + 'static> LinkBinding for MemoryBinding<C> {
    type Link = MemoryLink<C>;
    type EndReason = BindingEndedError;
    type Ended = BindingEnded<C>;

    fn id(&self) -> &BindingId {
        &self.shared.id
    }

    /// The address of the binding, which every link it gives has as its
    /// local end.
    fn local(&self) -> &SocketAddr {
        &self.shared.local
    }

    fn ended(&self) -> BindingEnded<C> {
        BindingEnded {
            binding: Arc::clone(&self.shared),
        }
    }

    /// Ends the binding and all its links, the ones not yet accepted
    /// included, with [`BindingEndedError::Requested`]. The address stays
    /// taken: the network binds an address once.
    fn end(&self) {
        self.shared.end(BindingEndedError::Requested);
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for MemoryBinding<C> {
    type AcceptError = BindingEndedError;
    type Accept<'a>
        = MemoryAccept<'a, C>
    where
        Self: 'a;

    fn accept(&self) -> MemoryAccept<'_, C> {
        MemoryAccept { binding: self }
    }
}

/// The future of [`MemoryBinding::accept`].
pub struct MemoryAccept<'a, C: MonotonicClock + 'static> {
    binding: &'a MemoryBinding<C>,
}

impl<C: MonotonicClock + 'static> Future for MemoryAccept<'_, C> {
    type Output = Result<MemoryLink<C>, BindingEndedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = lock(&self.binding.shared.state);
        if let Some(end) = self.binding.shared.end.get() {
            return Poll::Ready(Err(end.clone()));
        }
        match state.unaccepted.pop_front() {
            Some(link) => Poll::Ready(Ok(link)),
            None => {
                state.acceptor = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for MemoryBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a>
        = Ready<Result<MemoryLink<C>, ConnectError>>
    where
        Self: 'a;

    /// The link to `remote`, ready at once; none to a peer of the other IP
    /// version, which a binding at an address of one does not reach, and
    /// none once the binding has ended.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        if let Some(end) = self.shared.end.get() {
            return core::future::ready(Err(ConnectError::Ended {
                source: end.clone(),
            }));
        }
        if remote.is_ipv4() != self.shared.local.is_ipv4() {
            return core::future::ready(Err(ConnectError::Unreachable {
                source: UnreachablePeerError { peer: remote },
            }));
        }
        let mut state = lock(&self.shared.state);
        let link = self.shared.link_to(&self.network, &mut state, remote);
        core::future::ready(Ok(link))
    }
}

/// A link of a [`MemoryNetwork`] between a binding's address and a peer's.
pub struct MemoryLink<C: MonotonicClock + 'static> {
    network: Arc<NetworkShared<C>>,
    shared: Arc<LinkShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for MemoryLink<C> {
    fn clone(&self) -> Self {
        Self {
            network: Arc::clone(&self.network),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: MonotonicClock + 'static> core::fmt::Debug for MemoryLink<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("MemoryLink").field(&self.shared.id).finish()
    }
}

struct LinkShared<C: MonotonicClock + 'static> {
    id: LinkId<SocketAddr, SocketAddr>,
    local: SocketAddr,
    /// The binding that gave the link. The network keeps every binding, so
    /// it is there as long as the link can be used.
    binding: Weak<BindingShared<C>>,
    conclusion: AtomicUsize,
    state: Mutex<LinkState<C>>,
}

impl<C: MonotonicClock + 'static> LinkShared<C> {
    /// Why the link has ended, if it has: its binding ended. Called with
    /// the link's state locked, so that registering a waker after a `None`
    /// misses no end.
    fn end(&self) -> Option<BindingEndedError> {
        self.binding.upgrade()?.end.get().cloned()
    }
}

struct LinkState<C: MonotonicClock + 'static> {
    /// The datagrams that arrived or are on their way, with when each is
    /// due, in that order.
    queue: VecDeque<(C::Instant, BytesMut)>,
    receiver: Option<Waker>,
    /// The futures of [`Link::ended`] that wait.
    enders: Vec<Waker>,
    max_datagram_size: usize,
    /// How many times the limit was set.
    generation: u64,
    limit_wakers: Vec<Waker>,
}

impl<C: MonotonicClock + 'static> Link for MemoryLink<C> {
    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = BytesMut
    where
        Self: 'a;
    type Instant = C::Instant;
    type RecvError = BindingEndedError;
    type Recv<'a>
        = MemoryRecv<'a, C>
    where
        Self: 'a;
    type Ended = MemoryLinkEnded<C>;
    type MaxDatagramSizeError = BindingEndedError;
    type SendError = SendDatagramError;
    type Send<'a> = Ready<Result<SendAcceptance<C::Instant>, Self::SendError>>;
    type MaxDatagramSizeChanged = MemoryLimitChanged<C>;
    type ConnectBeside = Ready<Result<Self, !>>;

    fn id(&self) -> &LinkId<SocketAddr, SocketAddr> {
        &self.shared.id
    }

    fn may_mark_ecn(&self) -> bool {
        // The network in memory carries no ECN, so it cannot validate ECN
        // or deliver a CE mark: the unit tests of `sakuya_connection` and
        // the runner's `ecn` test case cover that.
        false
    }

    fn max_datagram_size(&self) -> Result<usize, BindingEndedError> {
        let state = lock(&self.shared.state);
        match self.shared.end() {
            Some(end) => Err(end),
            None => Ok(state.max_datagram_size),
        }
    }

    fn recv(&self) -> MemoryRecv<'_, C> {
        MemoryRecv {
            link: self,
            sleep: None,
        }
    }

    fn ended(&self) -> Self::Ended {
        MemoryLinkEnded {
            link: Arc::clone(&self.shared),
        }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        let peer = self.shared.id.peer;
        let limit = {
            let state = lock(&self.shared.state);
            if let Some(source) = self.shared.end() {
                return core::future::ready(Err(SendDatagramError::Ended { source }));
            }
            state.max_datagram_size
        };
        let accepted = batch.iter().take_while(|d| d.payload.len() <= limit);
        let mut count = 0;
        for datagram in accepted {
            count += 1;
            self.network
                .transmit(self.shared.local, peer, datagram.payload);
        }
        let Some(count) = NonZeroUsize::new(count) else {
            return core::future::ready(Err(SendDatagramError::TooLarge));
        };
        core::future::ready(Ok(SendAcceptance {
            count,
            at: self.network.clock.now(),
        }))
    }

    fn max_datagram_size_changed(&self) -> MemoryLimitChanged<C> {
        MemoryLimitChanged {
            generation: lock(&self.shared.state).generation,
            link: Arc::clone(&self.shared),
        }
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.shared.conclusion.load(Ordering::Relaxed)
    }

    /// The link of the same binding from this link's local address to
    /// `peer`, ready at once; none for a peer of the other IP version,
    /// which the binding does not reach, and none once the binding has
    /// ended or been dropped.
    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        let binding = self.shared.binding.upgrade()?;
        if binding.end.get().is_some() || peer.is_ipv4() != self.shared.local.is_ipv4() {
            return None;
        }
        let mut state = lock(&binding.state);
        let link = binding.link_to(&self.network, &mut state, peer);
        Some(core::future::ready(Ok(link)))
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.shared.conclusion.fetch_max(size, Ordering::Relaxed);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.shared
            .conclusion
            .fetch_min(size.max(MIN_DATAGRAM_SIZE), Ordering::Relaxed);
    }
}

/// The future of [`MemoryLink::max_datagram_size_changed`].
pub struct MemoryLimitChanged<C: MonotonicClock + 'static> {
    link: Arc<LinkShared<C>>,
    generation: u64,
}

impl<C: MonotonicClock + 'static> Future for MemoryLimitChanged<C> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = lock(&self.link.state);
        if state.generation != self.generation {
            return Poll::Ready(());
        }
        // a future polled again while waiting keeps one waker
        if !state
            .limit_wakers
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            state.limit_wakers.push(cx.waker().clone());
        }
        Poll::Pending
    }
}
