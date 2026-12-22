//! What a binding and its links share: the socket, the table that routes
//! what arrives to each link, and the reading of the socket by whichever
//! of them holds the reader permit.

use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    os::fd::AsFd,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

use futures_util::future::{Either, select};
use nitori_buffer::reclaimable::{
    ReclaimableBuffer, ReclaimableBufferPool, block::ReclaimableSlice,
};
use nitori_clock::MonotonicClock;
use nix::errno::Errno;
use sakuya_link::{BindingId, EcnCodepoint, LinkId};
use tokio::{io::Interest, sync::Notify, sync::Semaphore};

use crate::{
    BindingEndedError, SocketFailedError, UdpBindingConfig, UdpLink,
    network::{KnownMtu, Network},
    receive_pool::{ReceivePool, new_receive_pool},
    sys,
};

/// How many receives the reader makes before it lets its task do other
/// work.
const RECEIVES_PER_TURN: usize = 32;

/// The first wait after a transient receive error; each further one
/// doubles, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_millis(1);
const MAX_BACKOFF: Duration = Duration::from_millis(100);

/// Where a link's datagrams go: this side's IP address and the peer.
pub(crate) type Key = (IpAddr, SocketAddr);

/// A datagram waiting in its link's queue. It holds no clone of the link:
/// a queued datagram does not keep its link open.
pub(crate) struct Arrived<I> {
    pub(crate) payload: QueuedPayload,
    pub(crate) at: I,
    pub(crate) ecn: Option<EcnCodepoint>,
}

/// The bytes of a queued datagram.
pub(crate) enum QueuedPayload {
    /// A slice of the block the socket was read into, for a link that was
    /// accepted or connected to: its receiver takes it promptly, and the
    /// block is reused once no slice of it is left.
    Pooled(ReclaimableSlice),
    /// A copy in an allocation of its own, for a link not yet accepted,
    /// which may wait long: it pins no block. It stays a copy when the link
    /// is taken.
    Copied(Box<[u8]>),
}

impl QueuedPayload {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Pooled(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Pooled(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }
}

/// Initial cooldown after a confirmed per-link GSO fallback.
pub(crate) const GSO_INITIAL_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Maximum cooldown between GSO probes on a link.
pub(crate) const GSO_MAX_RETRY_DELAY: Duration = Duration::from_secs(600);

/// Minimum successful non-GSO sends required during cooldown before probing
/// GSO again.
pub(crate) const GSO_MIN_SINGLE_SENDS_BEFORE_RETRY: u32 = 64;

/// Per-link GSO transmission and backoff-probe state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkGsoState<I> {
    /// GSO batching is enabled for this link.
    Enabled,
    /// GSO failed on this link and is paused until both the cooldown expires
    /// and enough single-datagram sends succeed.
    Paused {
        retry_after: Option<I>,
        single_sends_since_failure: u32,
        backoff_level: u8,
    },
    /// One multi-datagram GSO probe is in flight; concurrent sends on this link
    /// fall back to single-datagram sends until the probe settles or is
    /// cancelled.
    Probing {
        backoff_level: u8,
        retry_after: Option<I>,
        single_sends_since_failure: u32,
    },
}

/// Returns the GSO probe cooldown for `backoff_level`, doubling from 30 s up
/// to 600 s.
pub(crate) fn gso_backoff_delay(level: u8) -> Duration {
    let factor = 1u32.checked_shl(u32::from(level)).unwrap_or(u32::MAX);
    GSO_INITIAL_RETRY_DELAY
        .saturating_mul(factor)
        .min(GSO_MAX_RETRY_DELAY)
}

/// RAII guard restoring [`LinkGsoState::Probing`] back to [`LinkGsoState::Paused`]
/// if the probing send future is dropped or ends without a GSO outcome.
pub(crate) struct GsoProbeGuard<I> {
    entry: Arc<LinkEntry<I>>,
    armed: bool,
}

impl<I> GsoProbeGuard<I> {
    fn new(entry: Arc<LinkEntry<I>>) -> Self {
        Self { entry, armed: true }
    }

    /// Marks the probe as succeeded and re-enables GSO on the link.
    pub(crate) fn confirm_enabled(mut self) {
        self.armed = false;
        let mut state = lock(&self.entry.gso);
        *state = LinkGsoState::Enabled;
        self.entry.gso_paused.store(false, Ordering::Release);
    }

    /// Records a confirmed GSO failure during the probe and enters the next
    /// exponential backoff cooldown.
    pub(crate) fn record_failure<C: MonotonicClock<Instant = I>>(mut self, clock: &C, at: I) {
        self.armed = false;
        let mut state = lock(&self.entry.gso);
        let next_level = match *state {
            LinkGsoState::Probing { backoff_level, .. }
            | LinkGsoState::Paused { backoff_level, .. } => backoff_level.saturating_add(1),
            LinkGsoState::Enabled => 0,
        };
        *state = LinkGsoState::Paused {
            retry_after: clock.checked_add(at, gso_backoff_delay(next_level)),
            single_sends_since_failure: 0,
            backoff_level: next_level,
        };
        self.entry.gso_paused.store(true, Ordering::Release);
    }
}

impl<I> Drop for GsoProbeGuard<I> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = lock(&self.entry.gso);
        if matches!(*state, LinkGsoState::Probing { .. }) {
            let LinkGsoState::Probing {
                backoff_level,
                retry_after,
                single_sends_since_failure,
            } = core::mem::replace(&mut *state, LinkGsoState::Enabled)
            else {
                unreachable!("matched Probing immediately above");
            };
            *state = LinkGsoState::Paused {
                retry_after,
                single_sends_since_failure,
                backoff_level,
            };
            self.entry.gso_paused.store(true, Ordering::Release);
        }
    }
}

/// One link: its identity, the datagrams that arrived for it, and how many
/// clones of it exist.
pub(crate) struct LinkEntry<I> {
    pub(crate) id: LinkId<SocketAddr, SocketAddr>,
    pub(crate) queue: Mutex<VecDeque<Arrived<I>>>,
    /// Notified once for each datagram queued, and for all waiters when the
    /// socket fails.
    pub(crate) arrived: Notify,
    /// How many clones of the link exist. Once it is zero under the demux
    /// lock the link is closed for good: it rises again only from a clone,
    /// or from the table under that lock.
    pub(crate) clones: AtomicUsize,
    pub(crate) conclusion: AtomicUsize,
    pub(crate) gso: Mutex<LinkGsoState<I>>,
    pub(crate) gso_paused: AtomicBool,
    /// The MTU of the interface that has the link's local address, as last
    /// looked up.
    mtu: Mutex<Option<KnownMtu>>,
    /// Locked only under the demux lock.
    charge: Mutex<Charge>,
}

/// Whether a link's datagrams count against the binding's budget for links
/// not yet accepted.
pub(crate) enum Charge {
    /// The link waits to be accepted, with this many datagrams and bytes
    /// counted.
    Unaccepted { datagrams: usize, bytes: usize },
    /// The link was accepted or connected to: its datagrams are not
    /// counted.
    Taken,
}

impl<I> LinkEntry<I> {
    pub(crate) fn key(&self) -> Key {
        (self.id.local.ip(), self.id.peer)
    }

    pub(crate) fn pop(&self) -> Option<Arrived<I>> {
        lock(&self.queue).pop_front()
    }

    fn has_queued(&self) -> bool {
        !lock(&self.queue).is_empty()
    }

    /// The MTU of the interface that has the link's local address now. It is
    /// looked up only when the interfaces have changed.
    pub(crate) fn interface_mtu(&self, network: &Network) -> KnownMtu {
        network.refresh();
        let mut known = lock(&self.mtu);
        match *known {
            Some(known) if known.generation == network.generation() => known,
            _ => *known.insert(network.mtu(self.id.local.ip())),
        }
    }
}

impl<I: Ord + Copy> LinkEntry<I> {
    /// Decides whether a send with `can_gso_multi` may use GSO, acquiring a
    /// probe guard when transitioning from [`LinkGsoState::Paused`] to
    /// [`LinkGsoState::Probing`].
    pub(crate) fn begin_gso_attempt<C: MonotonicClock<Instant = I>>(
        self: &Arc<Self>,
        clock: &C,
        can_gso_multi: bool,
    ) -> (bool, Option<GsoProbeGuard<I>>) {
        if !can_gso_multi {
            return (false, None);
        }
        if !self.gso_paused.load(Ordering::Acquire) {
            return (true, None);
        }
        let mut state = lock(&self.gso);
        match *state {
            LinkGsoState::Enabled => (true, None),
            LinkGsoState::Paused {
                retry_after: Some(deadline),
                single_sends_since_failure,
                backoff_level,
            } if single_sends_since_failure >= GSO_MIN_SINGLE_SENDS_BEFORE_RETRY
                && clock.now() >= deadline =>
            {
                *state = LinkGsoState::Probing {
                    backoff_level,
                    retry_after: Some(deadline),
                    single_sends_since_failure,
                };
                (true, Some(GsoProbeGuard::new(Arc::clone(self))))
            }
            LinkGsoState::Paused { .. } | LinkGsoState::Probing { .. } => (false, None),
        }
    }

    /// Records a confirmed non-probe GSO fallback to [`LinkGsoState::Paused`].
    pub(crate) fn record_gso_fallback<C: MonotonicClock<Instant = I>>(&self, clock: &C, at: I) {
        let mut state = lock(&self.gso);
        if matches!(*state, LinkGsoState::Enabled) {
            *state = LinkGsoState::Paused {
                retry_after: clock.checked_add(at, gso_backoff_delay(0)),
                single_sends_since_failure: 0,
                backoff_level: 0,
            };
            self.gso_paused.store(true, Ordering::Release);
        }
    }

    /// Counts a successful non-probing single-datagram send while paused.
    pub(crate) fn record_single_send(&self) {
        if !self.gso_paused.load(Ordering::Acquire) {
            return;
        }
        let mut state = lock(&self.gso);
        if let LinkGsoState::Paused {
            single_sends_since_failure,
            ..
        } = &mut *state
        {
            *single_sends_since_failure = single_sends_since_failure.saturating_add(1);
        }
    }
}

pub(crate) struct Demux<C: MonotonicClock + 'static> {
    pub(crate) links: HashMap<Key, Arc<LinkEntry<C::Instant>>>,
    /// Links made for new peers and not yet taken by `accept`.
    pub(crate) unaccepted: VecDeque<UdpLink<C>>,
    /// Whether new peers get links: off when the binding is told not to
    /// take them, or has been dropped.
    pub(crate) accepting: bool,
    /// The datagrams counted against the links not yet accepted.
    unaccepted_datagrams: usize,
    /// The bytes of those datagrams.
    unaccepted_bytes: usize,
}

impl<C: MonotonicClock + 'static> Demux<C> {
    /// Stops accepting new peers and releases the budget of the links still
    /// waiting. Drop the links after releasing the demux lock.
    pub(crate) fn stop_accepting(&mut self) -> VecDeque<UdpLink<C>> {
        self.accepting = false;
        let unaccepted = core::mem::take(&mut self.unaccepted);
        for link in &unaccepted {
            self.take(link.entry());
        }
        unaccepted
    }

    /// The live link of `key`: an entry whose clones are all dropped is a
    /// closed link, even before its last clone has taken it out.
    pub(crate) fn live(&self, key: &Key) -> Option<Arc<LinkEntry<C::Instant>>> {
        self.links
            .get(key)
            .filter(|entry| entry.clones.load(Ordering::Acquire) > 0)
            .map(Arc::clone)
    }

    /// Whether the budget of the links not yet accepted takes one more
    /// datagram, of `len` bytes.
    fn unaccepted_room(&self, config: &UdpBindingConfig, len: usize) -> bool {
        self.unaccepted_datagrams < config.max_unaccepted_datagrams
            && self
                .unaccepted_bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= config.max_unaccepted_datagram_bytes)
    }

    /// `entry` is accepted or connected to: its datagrams, copied while it
    /// waited, stay in its queue and stop counting against the budget of
    /// links not yet accepted.
    pub(crate) fn take(&mut self, entry: &LinkEntry<C::Instant>) {
        let mut charge = lock(&entry.charge);
        if let Charge::Unaccepted { datagrams, bytes } = *charge {
            self.unaccepted_datagrams -= datagrams;
            self.unaccepted_bytes -= bytes;
        }
        *charge = Charge::Taken;
    }
}

/// The buffers of the reader, used only by the holder of the reader
/// permit.
struct ReadBuffers {
    pool: ReceivePool,
    control: Vec<u8>,
}

/// End notifications can outlive the socket and its queues.
/// Dropping every owner without ending the binding leaves a wait pending.
pub(crate) struct BindingEnd {
    reason: OnceLock<BindingEndedError>,
    notification: Notify,
}

impl BindingEnd {
    pub(crate) fn get(&self) -> Option<&BindingEndedError> {
        self.reason.get()
    }

    pub(crate) async fn wait(self: Arc<Self>) -> BindingEndedError {
        loop {
            let ended = self.notification.notified();
            if let Some(reason) = self.get() {
                return reason.clone();
            }
            ended.await;
        }
    }
}

pub(crate) struct Shared<C: MonotonicClock + 'static> {
    pub(crate) socket: tokio::net::UdpSocket,
    pub(crate) clock: C,
    pub(crate) id: BindingId,
    pub(crate) bound: SocketAddr,
    pub(crate) config: UdpBindingConfig,
    pub(crate) network: Arc<Network>,
    pub(crate) no_fragment_v4: bool,
    pub(crate) no_fragment_v6: bool,
    pub(crate) may_mark_ecn: AtomicBool,
    /// One permit: whoever holds it reads the socket for everyone.
    pub(crate) reader: Semaphore,
    buffers: Mutex<ReadBuffers>,
    pub(crate) demux: Mutex<Demux<C>>,
    pub(crate) new_link: Notify,
    pub(crate) end: Arc<BindingEnd>,
}

impl<C: MonotonicClock + 'static> Shared<C> {
    pub(crate) fn new(
        opened: sys::Opened,
        config: UdpBindingConfig,
        clock: C,
        network: Arc<Network>,
    ) -> io::Result<Self> {
        let accepting = config.accept_new_peers;
        let id = BindingId::new();
        Ok(Self {
            socket: tokio::net::UdpSocket::from_std(opened.socket)?,
            clock,
            id,
            bound: opened.local,
            config,
            network,
            no_fragment_v4: opened.no_fragment_v4,
            no_fragment_v6: opened.no_fragment_v6,
            may_mark_ecn: AtomicBool::new(true),
            reader: Semaphore::new(1),
            buffers: Mutex::new(ReadBuffers {
                pool: new_receive_pool(),
                control: sys::control_space(),
            }),
            demux: Mutex::new(Demux {
                links: HashMap::new(),
                unaccepted: VecDeque::new(),
                accepting,
                unaccepted_datagrams: 0,
                unaccepted_bytes: 0,
            }),
            new_link: Notify::new(),
            end: Arc::new(BindingEnd {
                reason: OnceLock::new(),
                notification: Notify::new(),
            }),
        })
    }

    /// Whether the socket is on the unspecified address, so that each
    /// datagram says which local address it arrived at.
    pub(crate) fn unspecified(&self) -> bool {
        self.bound.ip().is_unspecified()
    }

    pub(crate) fn demux(&self) -> MutexGuard<'_, Demux<C>> {
        lock(&self.demux)
    }

    /// The next link waiting to be accepted, which stops counting against
    /// the budget of links not yet accepted.
    pub(crate) fn take_unaccepted(&self) -> Option<UdpLink<C>> {
        let mut demux = self.demux();
        let link = demux.unaccepted.pop_front()?;
        demux.take(link.entry());
        Some(link)
    }

    /// The socket failed: every link and the binding end with `errno`.
    pub(crate) fn fail(&self, errno: Errno) {
        self.end_with(BindingEndedError::SocketFailed {
            source: SocketFailedError { source: errno },
        });
    }

    /// The binding ends with `reason`, and so does every link of it, unless
    /// it has ended already: the first reason is the one kept.
    pub(crate) fn end_with(&self, reason: BindingEndedError) {
        let (links, unaccepted) = {
            let mut demux = self.demux();
            if self.end.reason.set(reason).is_err() {
                return;
            }
            let unaccepted = demux.stop_accepting();
            (core::mem::take(&mut demux.links), unaccepted)
        };
        // Dropping the last clone takes the demux lock. Release payloads
        // and wake waiters outside the locks as well.
        drop(unaccepted);
        self.reader.close();
        for entry in links.into_values() {
            let queued = core::mem::take(&mut *lock(&entry.queue));
            drop(queued);
            entry.arrived.notify_waiters();
        }
        self.new_link.notify_waiters();
        self.end.notification.notify_waiters();
    }

    /// Waits for `wait`, unless the binding ends first: `None` then. A
    /// holder of the reader's permit or a send that waits on the socket
    /// must not outlast the end.
    pub(crate) async fn unless_ended<T>(&self, wait: impl Future<Output = T>) -> Option<T> {
        // Made before looking at the end, so that an end in between wakes it.
        let ended = pin!(self.end.notification.notified());
        if self.end.get().is_some() {
            return None;
        }
        match select(pin!(wait), ended).await {
            Either::Left((output, _)) => Some(output),
            Either::Right(_) => None,
        }
    }

    /// The live link from `local_ip` to `peer`, made if there is none, as
    /// [`connect`](sakuya_link::ConnectingLinkBinding::connect) and
    /// [`connect_beside`](sakuya_link::Link::connect_beside) give it: with
    /// one live link of the pair there is one, and what is given is a clone
    /// of it. `peer` is in its canonical form.
    pub(crate) fn connect_link(
        self: &Arc<Self>,
        local_ip: IpAddr,
        peer: SocketAddr,
    ) -> Result<UdpLink<C>, BindingEndedError> {
        let key = (local_ip, peer);
        let mut demux = self.demux();
        if let Some(end) = self.end.get() {
            return Err(end.clone());
        }
        let entry = match demux.live(&key) {
            Some(entry) => {
                if matches!(*lock(&entry.charge), Charge::Unaccepted { .. }) {
                    // Under the demux lock an unaccepted entry still owns
                    // exactly one place in the backlog. Transfer that clone.
                    let queued = demux
                        .unaccepted
                        .iter()
                        .position(|link| Arc::ptr_eq(link.entry(), &entry))
                        .expect("an unaccepted link is in the backlog");
                    demux.take(&entry);
                    let link = demux.unaccepted.remove(queued).expect("found above");
                    return Ok(link);
                }
                entry
            }
            None => {
                let local = SocketAddr::new(local_ip, self.bound.port());
                let entry = new_entry::<C>(local, peer, &self.id, Charge::Taken);
                demux.links.insert(key, Arc::clone(&entry));
                entry
            }
        };
        Ok(UdpLink::from_entry(entry, self))
    }

    async fn back_off(&self, delay: Duration) -> Option<()> {
        self.unless_ended(self.clock.sleep_until(self.clock.now() + delay))
            .await
    }

    /// Reads the socket until `own` has a datagram queued (for a link's
    /// receive), until a link waits to be accepted (for `accept`, with
    /// `own` `None`), or until the socket fails. The caller holds the
    /// reader permit.
    pub(crate) async fn read(self: &Arc<Self>, own: Option<&LinkEntry<C::Instant>>) {
        let mut backoff = FIRST_BACKOFF;
        let mut turn = 0;
        loop {
            let done = match own {
                Some(entry) => entry.has_queued(),
                None => !self.demux().unaccepted.is_empty(),
            };
            if done || self.end.get().is_some() {
                return;
            }
            if turn == RECEIVES_PER_TURN {
                turn = 0;
                YieldOnce(false).await;
            }
            match self.unless_ended(self.socket.readable()).await {
                None => return,
                Some(Err(error)) => {
                    self.fail(error.raw_os_error().map_or(Errno::EBADF, Errno::from_raw));
                    return;
                }
                Some(Ok(())) => {}
            }
            turn += 1;
            match self.socket.try_io(Interest::READABLE, || {
                self.receive_once().map_err(io::Error::from)
            }) {
                Ok(()) => backoff = FIRST_BACKOFF,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    let errno = error.raw_os_error().map_or(Errno::EIO, Errno::from_raw);
                    if errno == Errno::EINTR {
                        continue;
                    }
                    if sys::is_fatal(errno) {
                        self.fail(errno);
                        return;
                    }
                    if self.back_off(backoff).await.is_none() {
                        return;
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    /// One receive, and the routing of its datagrams to their links.
    fn receive_once(self: &Arc<Self>) -> Result<(), Errno> {
        let mut buffers = lock(&self.buffers);
        let ReadBuffers { pool, control } = &mut *buffers;
        let block = pool.room();
        let received = sys::receive(
            self.socket.as_fd(),
            &mut block[..sys::RECEIVE_SIZE],
            control,
        )?;
        let at = self.clock.now();
        // On the unspecified address, a datagram that does not say where it
        // arrived is dropped: a link's local end is then always a specific
        // address, never the binding's own.
        let local_ip = match received.local_ip {
            Some(ip) if self.unspecified() => ip,
            None if self.unspecified() => return Ok(()),
            _ => self.bound.ip(),
        };
        if !received.replyable() {
            return Ok(());
        }
        let key = (local_ip, received.peer);
        let config = &self.config;
        // A datagram of zero bytes is a message too: it is one segment.
        let first_len = received.stride.min(received.len);
        // The datagrams go into their link's queue under the demux lock,
        // which also closes a link and makes a new one: a datagram never
        // goes to a link that has closed.
        let mut demux = self.demux();
        if self.end.get().is_some() {
            return Ok(());
        }
        let (entry, new_link) = match demux.live(&key) {
            Some(entry) => (entry, false),
            // A new link is made only when its first datagram fits the
            // budget and its queue can hold it, so that its first receive
            // delivers it.
            None if config.max_queued_datagrams > 0
                && demux.accepting
                && demux.unaccepted.len() < config.max_unaccepted_links
                && demux.unaccepted_room(config, first_len) =>
            {
                let local = SocketAddr::new(local_ip, self.bound.port());
                let charge = Charge::Unaccepted {
                    datagrams: 0,
                    bytes: 0,
                };
                let entry = new_entry::<C>(local, received.peer, &self.id, charge);
                demux.links.insert(key, Arc::clone(&entry));
                demux
                    .unaccepted
                    .push_back(UdpLink::from_entry(Arc::clone(&entry), self));
                (entry, true)
            }
            None => return Ok(()),
        };
        let mut queue = lock(&entry.queue);
        let previous_len = queue.len();
        let mut charge = lock(&entry.charge);
        let mut offset = 0;
        loop {
            if queue.len() >= config.max_queued_datagrams {
                break;
            }
            let seg_len = received.stride.min(received.len - offset);
            let payload = match &mut *charge {
                Charge::Taken => {
                    // `charge` stays `Taken` for the whole loop, so `offset`
                    // advances only by what `split_to` removes from `block`,
                    // which held at least `sys::RECEIVE_SIZE` bytes before
                    // the receive, of which it read `received.len`: the
                    // `seg_len` bytes are within what is left.
                    offset += seg_len;
                    Some(QueuedPayload::Pooled(block.split_to(seg_len).expect(
                        "the block holds the rest of the datagrams of the receive",
                    )))
                }
                Charge::Unaccepted { datagrams, bytes } => {
                    let segment = &block[offset..offset + seg_len];
                    offset += seg_len;
                    demux.unaccepted_room(config, seg_len).then(|| {
                        *datagrams += 1;
                        *bytes += seg_len;
                        demux.unaccepted_datagrams += 1;
                        demux.unaccepted_bytes += seg_len;
                        QueuedPayload::Copied(Box::from(segment))
                    })
                }
            };
            if let Some(payload) = payload {
                queue.push_back(Arrived {
                    payload,
                    at,
                    ecn: received.ecn,
                });
            }
            if offset >= received.len {
                break;
            }
        }
        let arrivals = queue.len() - previous_len;
        drop(charge);
        drop(queue);
        drop(demux);
        drop(buffers);
        // A waker can immediately receive from the link or end the binding.
        if new_link {
            self.new_link.notify_one();
        }
        for _ in 0..arrivals {
            entry.arrived.notify_one();
        }
        Ok(())
    }
}

#[cfg(test)]
impl<C: MonotonicClock + 'static> Shared<C> {
    /// How many blocks the reader's pool has allocated, and how many times
    /// it has reused one.
    pub(crate) fn pool_counts(&self) -> (usize, usize) {
        let buffers = lock(&self.buffers);
        (buffers.pool.allocated, buffers.pool.reclaimed)
    }
}

/// A new link's entry, with one clone counted: the caller makes that
/// clone.
pub(crate) fn new_entry<C: MonotonicClock + 'static>(
    local: SocketAddr,
    peer: SocketAddr,
    binding: &BindingId,
    charge: Charge,
) -> Arc<LinkEntry<C::Instant>> {
    Arc::new(LinkEntry {
        id: LinkId::new::<UdpLink<C>>(local, peer, binding),
        queue: Mutex::new(VecDeque::new()),
        arrived: Notify::new(),
        clones: AtomicUsize::new(0),
        conclusion: AtomicUsize::new(sakuya_link::MIN_DATAGRAM_SIZE),
        gso: Mutex::new(LinkGsoState::Enabled),
        gso_paused: AtomicBool::new(false),
        mtu: Mutex::new(None),
        charge: Mutex::new(charge),
    })
}

/// Locks a mutex whose data no panic can leave inconsistent: each holder
/// only pushes, pops or replaces whole values.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Returns `Pending` once, waking its task first.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests;
