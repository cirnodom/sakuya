//! The interface of a link where the routes say it.

use core::net::{IpAddr, SocketAddr};

use nitori_clock::MonotonicClock;

use crate::{driver::link_local, network::Tie, request::InterfaceIndex, shared::Shared};

impl<C: MonotonicClock + 'static> Shared<C> {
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
    pub(crate) fn replying(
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
}
