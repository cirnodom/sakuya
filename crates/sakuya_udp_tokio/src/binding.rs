//! The binding: one UDP socket, with the links of its peers.

use core::{
    future::{Future, Ready},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
};
use std::{mem, sync::Arc};

use futures_util::future::{Either, select};
use nitori_clock::MonotonicClock;
use sakuya_link::{AcceptingLinkBinding, BindingId, ConnectingLinkBinding, LinkBinding};
use snafu::{ResultExt, Snafu};

use crate::{
    SocketFailedError, UdpLink,
    shared::Shared,
    sys::{self, BindError, RegisterSnafu},
};

/// How a [`UdpBinding`] binds and what it keeps.
///
/// It is made with [`new`](Self::new), and its fields are changed from
/// there.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpBindingConfig {
    /// The address to bind. An IPv6 socket on the unspecified address takes
    /// IPv4 too, and each link's local address is the one its datagrams
    /// arrive at; a datagram that does not say which one it arrived at is
    /// dropped, so no link has the unspecified address as its local end.
    pub address: SocketAddr,
    /// Whether datagrams from a peer with no link make a new link for
    /// [`accept`](AcceptingLinkBinding::accept). Without it, the binding
    /// only reaches the peers it is asked to connect to and drops the
    /// datagrams of any other. Default: `true`.
    ///
    /// A binding that is only used to connect, on which nobody accepts,
    /// should turn it off: its new links would wait to be accepted for as
    /// long as the binding lives, holding the datagrams in them.
    pub accept_new_peers: bool,
    /// How many new links may wait to be accepted; datagrams from further
    /// new peers are dropped meanwhile. Default: 1024.
    pub max_unaccepted_links: usize,
    /// How many datagrams may wait, in all the links not yet accepted
    /// together; more for those links are dropped. A link stops counting
    /// against it once it is accepted, or connected to. Default: 1024.
    pub max_unaccepted_datagrams: usize,
    /// How many bytes the datagrams waiting in all the links not yet
    /// accepted may take together, as [`max_unaccepted_datagrams`] bounds
    /// their number; a datagram that would go past it is dropped. A link
    /// stops counting against it once it is accepted, or connected to: the
    /// datagrams it holds then are its own. Default: 2 MiB.
    ///
    /// Each of those datagrams is a copy in an allocation of its own size,
    /// so a link that waits pins no buffer the socket is read into.
    ///
    /// [`max_unaccepted_datagrams`]: Self::max_unaccepted_datagrams
    pub max_unaccepted_datagram_bytes: usize,
    /// How many datagrams may wait in one link to be received; more are
    /// dropped. Default: 256.
    ///
    /// Those of a link that was accepted or connected to are slices of the
    /// buffers the socket is read into, which are reused once no slice of
    /// them is left: a link whose receiver falls behind keeps those
    /// buffers from being reused.
    pub max_queued_datagrams: usize,
    /// The MTU of the interfaces, from which each link's datagram size
    /// limit is taken. Default: 1500.
    pub interface_mtu: usize,
}

impl UdpBindingConfig {
    /// The configuration that binds `address`, with the defaults for the
    /// rest.
    #[must_use]
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            accept_new_peers: true,
            max_unaccepted_links: 1024,
            max_unaccepted_datagrams: 1024,
            max_unaccepted_datagram_bytes: 2 * 1024 * 1024,
            max_queued_datagrams: 256,
            interface_mtu: 1500,
        }
    }
}

/// Why a [`UdpBinding`] ended: its
/// [`EndReason`](LinkBinding::EndReason), and, since every link of it ends
/// with it, the error that its links, and what the binding itself is asked
/// after the end, give.
///
/// The first reason is the one kept.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum BindingEndedError {
    /// The holder of the binding ended it
    /// ([`end`](LinkBinding::end)).
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
    /// The socket failed.
    #[snafu(display("the binding ended because its socket failed"), context(false))]
    SocketFailed {
        /// The failure of the socket.
        source: SocketFailedError,
    },
}

/// A link could not be set up by [`UdpBinding::connect`].
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum ConnectError {
    /// The peer's IP version is one the socket cannot reach: an IPv6 peer
    /// on an IPv4 socket, or an IPv4 peer on an IPv6 socket bound to a
    /// specific address.
    #[snafu(display("the socket cannot reach {peer}"))]
    Unreachable {
        /// The peer.
        peer: SocketAddr,
    },
    /// The socket is on the unspecified address, and the local address the
    /// kernel would send to the peer from could not be found.
    #[snafu(display("no local address routes to {peer}"))]
    NoRoute {
        /// The peer.
        peer: SocketAddr,
        /// The error of the lookup.
        source: std::io::Error,
    },
    /// The binding has ended.
    #[snafu(display("the binding has ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// A UDP socket as a link binding: each peer it exchanges datagrams with,
/// from each local address, is one [`UdpLink`].
///
/// Its links report instants on `C`, the clock the endpoint composed with
/// them uses as well.
///
/// The socket does not fragment: IPv4 datagrams carry DF and IPv6 ones are
/// not fragmented locally, and neither follows the path MTU the kernel
/// learns from ICMP. It reads the ECN codepoint of what arrives, marks what
/// it sends (turning marking off for the binding if an unmarked send goes
/// through after a refusal), and batches with GSO and GRO when the kernel
/// can; GSO fallback applies per [`UdpLink`], which probes GSO again after a
/// cooldown and enough successful single-datagram sends. Linux only.
pub struct UdpBinding<C: MonotonicClock + 'static> {
    shared: Arc<Shared<C>>,
}

impl<C: MonotonicClock + 'static> UdpBinding<C> {
    /// Binds a socket as `config` says; its links read `clock`.
    ///
    /// # Errors
    ///
    /// The socket could not be opened, set up, bound, or registered with
    /// the runtime.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled, as
    /// [`tokio::net::UdpSocket::from_std`] does.
    pub fn bind(config: UdpBindingConfig, clock: C) -> Result<Self, BindError> {
        let opened = sys::open(config.address)?;
        let shared = Shared::new(opened, config, clock).context(RegisterSnafu)?;
        Ok(Self {
            shared: Arc::new(shared),
        })
    }

    /// The address the socket is bound to, with the port the kernel chose
    /// when the configuration asked for port 0.
    #[must_use]
    pub fn local_address(&self) -> SocketAddr {
        self.shared.bound
    }

    #[cfg(test)]
    pub(crate) fn shared(&self) -> &Shared<C> {
        &self.shared
    }

    async fn take_link(&self) -> Result<UdpLink<C>, BindingEndedError> {
        let shared = &self.shared;
        loop {
            let new_link = pin!(shared.new_link.notified());
            if let Some(end) = shared.end.get() {
                return Err(end.clone());
            }
            if let Some(link) = shared.take_unaccepted() {
                return Ok(link);
            }
            let turn = pin!(shared.reader.acquire());
            if let Either::Right((Ok(permit), _)) = select(new_link, turn).await {
                shared.read(None).await;
                drop(permit);
            }
        }
    }

    fn connect_now(&self, peer: SocketAddr) -> Result<UdpLink<C>, ConnectError> {
        let shared = &self.shared;
        if let Some(end) = shared.end.get() {
            return Err(end.clone().into());
        }
        let peer = sys::canonical(peer);
        let bound = shared.bound;
        let reachable = match (bound, peer) {
            (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => true,
            (SocketAddr::V6(_), SocketAddr::V4(_)) => bound.ip().is_unspecified(),
            (SocketAddr::V4(_), SocketAddr::V6(_)) => false,
        };
        if !reachable {
            return UnreachableSnafu { peer }.fail();
        }
        let local_ip = if shared.unspecified() {
            route_source(peer).context(NoRouteSnafu { peer })?
        } else {
            bound.ip()
        };
        Ok(shared.connect_link(local_ip, peer))
    }
}

/// The local address the kernel would send to `peer` from.
fn route_source(peer: SocketAddr) -> std::io::Result<IpAddr> {
    let any = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let probe = std::net::UdpSocket::bind(SocketAddr::new(any, 0))?;
    probe.connect(peer)?;
    Ok(probe.local_addr()?.ip())
}

impl<C: MonotonicClock + 'static> Drop for UdpBinding<C> {
    /// Takes no more new peers, and closes the links not yet accepted.
    fn drop(&mut self) {
        let unaccepted = {
            let mut demux = self.shared.demux();
            demux.accepting = false;
            let unaccepted = mem::take(&mut demux.unaccepted);
            for link in &unaccepted {
                demux.take(link.entry());
            }
            unaccepted
        };
        // Outside the lock: dropping the last clone of a link takes it.
        drop(unaccepted);
    }
}

impl<C: MonotonicClock + 'static> LinkBinding for UdpBinding<C> {
    type Link = UdpLink<C>;
    type EndReason = BindingEndedError;
    type Ended = impl Future<Output = BindingEndedError>;

    fn id(&self) -> &BindingId {
        &self.shared.id
    }

    /// The address the socket is bound to, with the port the kernel chose.
    /// On the unspecified address no link has it as its local end: each
    /// link's is the specific address its datagrams arrive at.
    fn local(&self) -> &SocketAddr {
        &self.shared.bound
    }

    /// Ready when the socket has failed, or [`end`](Self::end) was called:
    /// whichever came first is the reason.
    fn ended(&self) -> Self::Ended {
        Shared::wait_for_end(Arc::clone(&self.shared))
    }

    /// Ends the binding and all its links with
    /// [`BindingEndedError::Requested`], unless it has ended already. The
    /// socket stays open until the binding and every link are dropped.
    fn end(&self) {
        self.shared.end_with(BindingEndedError::Requested);
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for UdpBinding<C> {
    type AcceptError = BindingEndedError;
    type Accept<'a>
        = impl Future<Output = Result<UdpLink<C>, BindingEndedError>> + 'a
    where
        Self: 'a;

    /// The next link a new peer's datagram made, or the end of the binding.
    /// A binding configured not to accept new peers never gives one.
    fn accept(&self) -> Self::Accept<'_> {
        self.take_link()
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for UdpBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a>
        = Ready<Result<UdpLink<C>, ConnectError>>
    where
        Self: 'a;

    /// The link to `remote`; it is ready at once. An IPv4 address mapped
    /// into IPv6 is taken as the IPv4 address it is.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        core::future::ready(self.connect_now(remote))
    }
}
