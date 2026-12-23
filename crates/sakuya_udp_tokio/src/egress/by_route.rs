//! The interface of a link where the routes say it.

use core::net::{IpAddr, SocketAddr};

use nitori_clock::MonotonicClock;
use snafu::ResultExt;

use crate::{
    ConnectError,
    binding::NoRouteSnafu,
    driver::link_local,
    network::{Route, Tie},
    request::InterfaceIndex,
    shared::Shared,
};

impl<C: MonotonicClock + 'static> Shared<C> {
    /// Whether the binding takes what arrives on an interface: always, because a
    /// socket gets only what arrives on the interface it is kept to.
    pub(crate) fn admits(&self, _arrival: InterfaceIndex) -> bool {
        true
    }

    /// The local address and the interface of a link to `peer`, which is asked
    /// for without either. `only` is the one interface it may use, if there is
    /// one.
    pub(crate) fn outgoing(
        &self,
        peer: SocketAddr,
        only: Option<InterfaceIndex>,
    ) -> Result<Route, ConnectError> {
        let port = self.sockets.bound.port();
        let route = self.network.route(port, peer, None, only);
        let Route { interface, source } = route.context(NoRouteSnafu { peer })?;
        // Know what the route was looked up from: the address may have only
        // just come, or have left since. One that no interface has could
        // leave without the link hearing of it.
        self.network.catch_up();
        let (interface, covered) = match self.coverage.interface() {
            // A route can name an address of another interface.
            Some(bound) => (bound, self.network.interfaces().has(bound, source)),
            None => (
                self.leaving(interface, peer),
                self.network.interfaces().has_anywhere(source),
            ),
        };
        if !covered {
            let source = std::io::ErrorKind::AddrNotAvailable.into();
            return Err(ConnectError::NoRoute { peer, source });
        }
        Ok(Route { interface, source })
    }

    /// The interface of a link from `local_ip`, an address of `holder`, to
    /// `peer`: that one wherever the routes lead, except from an address of the
    /// loopback interface. A host can have an address there that it uses on its
    /// other interfaces, so there the routes say.
    pub(crate) fn outgoing_from(
        &self,
        local_ip: IpAddr,
        holder: InterfaceIndex,
        peer: SocketAddr,
    ) -> Result<InterfaceIndex, ConnectError> {
        let loopback = {
            let interfaces = self.network.interfaces();
            interfaces.get(holder).is_some_and(|facts| facts.loopback)
        };
        if !loopback {
            return Ok(holder);
        }
        let port = self.sockets.bound.port();
        let route = self.network.route(port, peer, Some(local_ip), None);
        let route = route.context(NoRouteSnafu { peer })?;
        Ok(self.leaving(route.interface, peer))
    }

    /// The interface a link to `peer` sends through when a route leads to it
    /// through `interface`.
    ///
    /// Linux routes what it sends to an address of its own to the loopback
    /// interface. A socket of that interface reaches the IPv4 ones, but an IPv6
    /// one only a socket of the interface that has the address.
    fn leaving(&self, interface: InterfaceIndex, peer: SocketAddr) -> InterfaceIndex {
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
