//! What a binding and its links share: the sockets, the ends of what is on it,
//! and the reading of it by whichever of them holds the reader permit.

use core::{
    future::{Future, poll_fn},
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::atomic::AtomicBool,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    os::fd::AsFd,
    sync::{Arc, Mutex, MutexGuard, Weak},
};

use futures_util::future::{Either, select};
use nitori_buffer::reclaimable::{ReclaimableBuffer, ReclaimableBufferPool};
use nitori_clock::MonotonicClock;
use nix::errno::Errno;
use sakuya_link::BindingId;
use snafu::ResultExt;
use tokio::{io::Interest, net::UdpSocket, sync::Notify, sync::Semaphore};

use crate::{
    BindingEndedError, ConnectError, LinkEndedError, SocketFailedError, UdpBindingConfig, UdpLink,
    binding::NoRouteSnafu,
    demux::{Arrived, Charge, Demux, LinkEntry, QueuedPayload, new_entry},
    driver::{Coverage, link_local, scoped},
    end::End,
    network::{Attachment, Change, Loss, Network, NetworkListener, Tie},
    receive_pool::{ReceivePool, new_receive_pool},
    request::InterfaceIndex,
    sockets::{Socket, Sockets},
    sys,
};

/// How many receives the reader makes before it lets its task do other
/// work.
const RECEIVES_PER_TURN: usize = 32;

/// The first wait after a transient receive error; each further one
/// doubles, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_millis(1);
const MAX_BACKOFF: Duration = Duration::from_millis(100);

/// How long after a socket for an interface could not be opened it is tried
/// again, while nothing changes on the network: another program may release the
/// port, or this process other files.
const REOPEN_AFTER: Duration = Duration::from_secs(5);

/// The buffers of the reader, used only by the holder of the reader
/// permit.
struct ReadBuffers {
    pool: ReceivePool,
    control: Vec<u8>,
}

pub(crate) struct Shared<C: MonotonicClock + 'static> {
    pub(crate) sockets: Sockets,
    /// When the interfaces without a socket are tried again, if there are any.
    reopen_at: Mutex<Option<C::Instant>>,
    pub(crate) clock: C,
    pub(crate) id: BindingId,
    pub(crate) config: UdpBindingConfig,
    pub(crate) network: Arc<Network<Self>>,
    pub(crate) coverage: Coverage,
    pub(crate) may_mark_ecn: AtomicBool,
    /// One permit: whoever holds it reads the sockets for everyone.
    pub(crate) reader: Semaphore,
    buffers: Mutex<ReadBuffers>,
    pub(crate) demux: Mutex<Demux<C>>,
    pub(crate) new_link: Notify,
    pub(crate) end: Arc<End<BindingEndedError>>,
}

impl<C: MonotonicClock + 'static> Shared<C> {
    pub(crate) fn new(
        sockets: Sockets,
        config: UdpBindingConfig,
        clock: C,
        network: Arc<Network<Self>>,
        coverage: Coverage,
    ) -> Self {
        let accepting = config.accept_new_peers;
        let id = BindingId::new();
        Self {
            sockets,
            reopen_at: Mutex::new(None),
            clock,
            id,
            config,
            network,
            coverage,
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
            end: Arc::new(End::new()),
        }
    }

    /// Why `entry` has ended, alone or with the binding.
    pub(crate) fn link_end(&self, entry: &LinkEntry<C::Instant>) -> Option<LinkEndedError> {
        let own = entry.end.get().cloned();
        own.or_else(|| self.end.get().cloned().map(LinkEndedError::from))
    }

    /// The socket that sends for `entry`, through its interface.
    pub(crate) fn sender(&self, entry: &LinkEntry<C::Instant>) -> io::Result<Arc<Socket>> {
        if let Some(socket) = entry.sender.get().and_then(Weak::upgrade) {
            return Ok(socket);
        }
        let interface = entry.attachment.interface;
        let socket = self.sockets.sender(interface, entry.id.peer, || {
            let interfaces = self.network.interfaces();
            interfaces
                .get(interface)
                .is_some_and(|facts| facts.loopback)
        })?;
        entry.sender.get_or_init(|| Arc::downgrade(&socket));
        Ok(socket)
    }

    /// Takes in that the network changed, up to `change`: ends what depends on
    /// something that is gone, and opens the sockets for new interfaces.
    pub(crate) fn follow(&self, change: Change) {
        if change == Change::Loss {
            self.end_what_was_lost();
        }
        self.open_missing();
    }

    /// Opens the sockets for the interfaces that have none, where the binding
    /// has one for each, and sets when to try again for those that fail.
    fn open_missing(&self) {
        if self.end.get().is_some() {
            return;
        }
        let reopened = {
            // Held throughout, so that of two calls the one that has seen the
            // later interfaces also sets the time last.
            let mut reopen_at = lock(&self.reopen_at);
            let interfaces = self.network.interfaces().all();
            let reopened = self.sockets.open_missing(&interfaces);
            *reopen_at = reopened.missing.then(|| self.clock.now() + REOPEN_AFTER);
            reopened
        };
        for socket in &reopened.sockets {
            self.sockets.start_reading(socket);
        }
        if reopened.missing {
            // It waits until then from now on.
            self.sockets.wake_reader();
        }
    }

    /// Tries again to open the sockets that are missing, when it is time. The
    /// reader runs it beside its wait for the sockets, which has the reader
    /// woken when a time is set.
    async fn reopen(&self) -> ! {
        loop {
            let at = poll_fn(|cx| {
                // Before looking, so that a time set in between wakes it.
                self.sockets.register_reader(cx.waker());
                match *lock(&self.reopen_at) {
                    Some(at) => Poll::Ready(at),
                    None => Poll::Pending,
                }
            });
            self.clock.sleep_until(at.await).await;
            self.open_missing();
        }
    }

    /// Waits until a socket may have something to read, and takes in the
    /// changes of the network meanwhile.
    async fn readable(&self) {
        let readable = self.network.during(self.sockets.readable());
        match select(pin!(self.reopen()), pin!(readable)).await {
            Either::Left((never, _)) => never,
            Either::Right(((), _)) => {}
        }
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

    /// A socket failed: every link and the binding end with `errno`. An
    /// interface that goes, or is taken down, is no such failure.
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
            if !self.end.set(reason) {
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
        self.end.notify();
    }

    /// Ends the binding if what it covers is gone, and otherwise the links
    /// whose connection or local address is.
    pub(crate) fn end_what_was_lost(&self) {
        let tie = self.coverage.tie;
        let holds = self.network.interfaces().holds(&tie);
        match tie {
            _ if holds => {}
            Tie::Host => {}
            Tie::Interface(interface, _) => {
                return self.end_with(BindingEndedError::InterfaceGone { interface });
            }
            Tie::Address(_, address, _) => {
                return self.end_with(BindingEndedError::AddressGone { address });
            }
        }
        let mut ended = Vec::new();
        let unaccepted: Vec<_> = {
            let mut demux = self.demux();
            let interfaces = self.network.interfaces();
            demux.links.retain(|_, entry| {
                let Some(loss) = interfaces.lost(&entry.attachment) else {
                    return true;
                };
                let reason = match loss {
                    Loss::Connection => LinkEndedError::Disconnected {
                        interface: entry.attachment.interface,
                    },
                    Loss::Address => LinkEndedError::AddressGone {
                        address: entry.id.local.ip(),
                    },
                };
                // Only this ends a link alone, once it takes it out.
                entry.end.set(reason);
                ended.push(Arc::clone(entry));
                false
            });
            self.sockets.keep(|index| interfaces.get(index).is_some());
            let (gone, waiting) = core::mem::take(&mut demux.unaccepted)
                .into_iter()
                .partition(|link| link.entry().end.get().is_some());
            demux.unaccepted = waiting;
            for link in &gone {
                demux.take(link.entry());
            }
            Vec::from(gone)
        };
        // As in `end_with`: outside the locks.
        drop(unaccepted);
        for entry in ended {
            let queued = core::mem::take(&mut *lock(&entry.queue));
            drop(queued);
            entry.arrived.notify_waiters();
            entry.end.notify();
        }
    }

    /// Waits for `wait`, unless the binding, or the link of `own`, ends
    /// first: `None` then. A holder of the reader's permit or a send that
    /// waits on the socket must not outlast the end.
    pub(crate) async fn unless_ended<T>(
        &self,
        own: Option<&LinkEntry<C::Instant>>,
        wait: impl Future<Output = T>,
    ) -> Option<T> {
        let ended = async {
            let binding = pin!(self.end.reached());
            match own {
                Some(entry) => {
                    select(binding, pin!(entry.end.reached())).await;
                }
                None => {
                    binding.await;
                }
            }
        };
        match select(pin!(ended), pin!(wait)).await {
            Either::Left(_) => None,
            Either::Right((output, _)) => Some(output),
        }
    }

    /// The live link from `local_ip` to `peer`, made on `interface` if there
    /// is none, as
    /// [`connect`](sakuya_link::ConnectingLinkBinding::connect) and
    /// [`connect_beside`](sakuya_link::Link::connect_beside) give it: with
    /// one live link of the pair there is one, and what is given is a clone
    /// of it. `peer` is in its canonical form.
    pub(crate) fn connect_link(
        self: &Arc<Self>,
        local_ip: IpAddr,
        interface: InterfaceIndex,
        peer: SocketAddr,
    ) -> Result<UdpLink<C>, ConnectError> {
        let local = scoped(local_ip, self.sockets.bound.port(), interface);
        let key = (local, peer);
        let mut demux = self.demux();
        if let Some(end) = self.end.get() {
            return Err(end.clone().into());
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
                let attachment = self
                    .network
                    .interfaces()
                    .attach(interface, local_ip)
                    .ok_or_else(|| ConnectError::NoRoute {
                        peer,
                        source: Errno::ENODEV.into(),
                    })?;
                let entry = new_entry::<C>(local, peer, &self.id, attachment, Charge::Taken);
                demux.links.insert(key, Arc::clone(&entry));
                entry
            }
        };
        let link = UdpLink::from_entry(entry, self);
        drop(demux);
        self.end_if_lost(link.entry());
        Ok(link)
    }

    /// The link from `local_ip`, an address of `interface`, to `peer`.
    ///
    /// It goes through that interface wherever the routes lead, except from
    /// an address of the loopback interface: a host can have an address there
    /// that it uses on its other interfaces, so there the routes say.
    pub(crate) fn connect_from(
        self: &Arc<Self>,
        local_ip: IpAddr,
        interface: InterfaceIndex,
        peer: SocketAddr,
    ) -> Result<UdpLink<C>, ConnectError> {
        let peer = on_interface(peer, interface).ok_or(ConnectError::Unreachable { peer })?;
        let loopback = {
            let interfaces = self.network.interfaces();
            interfaces
                .get(interface)
                .is_some_and(|facts| facts.loopback)
        };
        let interface = if loopback {
            let port = self.sockets.bound.port();
            let route = self.network.route(port, peer, Some(local_ip), None);
            let route = route.context(NoRouteSnafu { peer })?;
            self.leaving(route.interface, peer)
        } else {
            interface
        };
        self.connect_link(local_ip, interface, peer)
    }

    /// Ends a link that was just made if what it depends on was lost before
    /// it was in the table, where the loss would have found it.
    fn end_if_lost(&self, entry: &LinkEntry<C::Instant>) {
        let lost = self.network.interfaces().lost(&entry.attachment).is_some();
        if lost {
            self.end_what_was_lost();
        }
    }

    /// The interface a link to `peer` sends through when a route leads to it
    /// through `interface`.
    ///
    /// Linux routes what it sends to an address of its own to the loopback
    /// interface. A socket of that interface reaches the IPv4 ones, but an IPv6
    /// one only a socket of the interface that has the address.
    pub(crate) fn leaving(&self, interface: InterfaceIndex, peer: SocketAddr) -> InterfaceIndex {
        let interfaces = self.network.interfaces();
        let loopback = interfaces
            .get(interface)
            .is_some_and(|facts| facts.loopback);
        if self.coverage.tie != Tie::Host || peer.is_ipv4() || !loopback {
            return interface;
        }
        let holders = interfaces.holders(peer.ip());
        holders.first().copied().unwrap_or(interface)
    }

    /// The interface a link sends through that a datagram from `peer` makes,
    /// which arrived at `local_ip` on `interface`: that one, unless no route
    /// leads to the peer through it. Then it is the one the routes say, as for a
    /// host whose requests come in on one interface and whose replies go out on
    /// another.
    fn replying(
        &self,
        local_ip: IpAddr,
        interface: InterfaceIndex,
        peer: SocketAddr,
    ) -> InterfaceIndex {
        // A binding of one interface keeps to it, and so does a link-local end.
        if matches!(self.coverage.tie, Tie::Interface(..))
            || link_local(local_ip)
            || link_local(peer.ip())
        {
            return interface;
        }
        let port = self.sockets.bound.port();
        let (here, own) = {
            let interfaces = self.network.interfaces();
            let peer = peer.ip();
            (
                interfaces.has(interface, peer),
                interfaces.has_anywhere(peer),
            )
        };
        // An address of this host is not reached through another interface,
        // although a route there can match it.
        if here || !own && self.network.leads(port, peer, interface) {
            return interface;
        }
        match self.network.route(port, peer, Some(local_ip), None) {
            Ok(route) => self.leaving(route.interface, peer),
            Err(_) => interface,
        }
    }

    /// What a link of a datagram from `peer` that arrived at `local_ip` on
    /// `interface` depends on; `None` if the binding does not cover that
    /// address there.
    fn attach_arrival(
        &self,
        local_ip: IpAddr,
        interface: InterfaceIndex,
        peer: SocketAddr,
    ) -> Option<Attachment> {
        // An address may have come since the reports were last taken in.
        self.network.catch_up();
        let interface = self.replying(local_ip, interface, peer);
        let interfaces = self.network.interfaces();
        let covered = match self.coverage.tie {
            Tie::Host | Tie::Address(..) => true,
            Tie::Interface(index, _) => interfaces.has(index, local_ip),
        };
        covered
            .then(|| interfaces.attach(interface, local_ip))
            .flatten()
    }

    async fn back_off(&self, delay: Duration) -> Option<()> {
        let slept = self.clock.sleep_until(self.clock.now() + delay);
        self.unless_ended(None, slept).await
    }

    /// Reads the sockets until `own` has a datagram queued (for a link's
    /// receive), until a link waits to be accepted (for `accept`, with
    /// `own` `None`), or until a socket fails. The caller holds the
    /// reader permit.
    pub(crate) async fn read(self: &Arc<Self>, own: Option<&LinkEntry<C::Instant>>) {
        let mut backoff = FIRST_BACKOFF;
        let mut turn = 0;
        loop {
            let done = match own {
                Some(entry) => entry.has_queued() || entry.end.get().is_some(),
                None => !self.demux().unaccepted.is_empty(),
            };
            if done || self.end.get().is_some() {
                return;
            }
            if turn == RECEIVES_PER_TURN {
                turn = 0;
                YieldOnce(false).await;
            }
            if self.unless_ended(own, self.readable()).await.is_none() {
                return;
            }
            let Some(socket) = self.sockets.take_ready() else {
                continue;
            };
            turn += 1;
            match socket.io.try_io(Interest::READABLE, || {
                self.receive_once(&socket.io).map_err(io::Error::from)
            }) {
                Ok(()) => {
                    socket.put_back();
                    backoff = FIRST_BACKOFF;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(error) = socket.wait_for_more() {
                        self.fail(error.raw_os_error().map_or(Errno::EBADF, Errno::from_raw));
                        return;
                    }
                }
                Err(error) => {
                    socket.put_back();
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
    fn receive_once(self: &Arc<Self>, socket: &UdpSocket) -> Result<(), Errno> {
        let mut buffers = lock(&self.buffers);
        let ReadBuffers { pool, control } = &mut *buffers;
        let block = pool.room();
        let received = sys::receive(socket.as_fd(), &mut block[..sys::RECEIVE_SIZE], control)?;
        let at = self.clock.now();
        // A datagram that does not say where it arrived is dropped: a link's
        // local end is always a specific address, on a known interface.
        let Some((local_ip, interface)) = received.arrival else {
            return Ok(());
        };
        if !received.replyable() {
            return Ok(());
        }
        let local = scoped(local_ip, self.sockets.bound.port(), interface);
        let key = (local, received.peer);
        let config = &self.config;
        // A datagram of zero bytes is a message too: it is one segment.
        let first_len = received.stride.min(received.len);
        // The datagrams go into their link's queue under the demux lock,
        // which also closes a link and makes a new one: a datagram never
        // goes to a link that has closed.
        let mut attachment = None;
        let (mut demux, entry, new_link) = loop {
            let mut demux = self.demux();
            if self.end.get().is_some() {
                return Ok(());
            }
            if let Some(entry) = demux.live(&key) {
                break (demux, entry, false);
            }
            // A new link is made only when its first datagram fits the
            // budget and its queue can hold it, so that its first receive
            // delivers it.
            if config.max_queued_datagrams == 0
                || !demux.accepting
                || demux.unaccepted.len() >= config.max_unaccepted_links
                || !demux.unaccepted_room(config, first_len)
            {
                return Ok(());
            }
            let Some(attachment) = attachment else {
                // Looking at the network can end links, which takes the
                // demux lock.
                drop(demux);
                attachment = self.attach_arrival(local_ip, interface, received.peer);
                if attachment.is_none() {
                    return Ok(());
                }
                continue;
            };
            let charge = Charge::Unaccepted {
                datagrams: 0,
                bytes: 0,
            };
            let entry = new_entry::<C>(local, received.peer, &self.id, attachment, charge);
            demux.links.insert(key, Arc::clone(&entry));
            demux
                .unaccepted
                .push_back(UdpLink::from_entry(Arc::clone(&entry), self));
            break (demux, entry, true);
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
        if new_link {
            self.end_if_lost(&entry);
        }
        Ok(())
    }
}

impl<C: MonotonicClock + 'static> NetworkListener for Shared<C> {
    fn network_changed(&self, change: Change) {
        self.follow(change);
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

/// `peer` as datagrams from it arrive on `interface`: a link-local address
/// carries its interface. `None` if it is on another one.
pub(crate) fn on_interface(peer: SocketAddr, interface: InterfaceIndex) -> Option<SocketAddr> {
    match peer {
        SocketAddr::V6(v6) if link_local(peer.ip()) => {
            let scope = v6.scope_id();
            (scope == 0 || scope == interface.get())
                .then(|| scoped(peer.ip(), peer.port(), interface))
        }
        _ => Some(peer),
    }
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
