//! What the links of a binding ask, answered by what the system says and by the
//! interfaces as they are then.

use core::net::{IpAddr, SocketAddr};

use nitori_clock::MonotonicClock;

use crate::{ConnectError, network::Route, request::InterfaceIndex, shared::Shared, sys};

impl<C: MonotonicClock + 'static> Shared<C> {
    /// Whether the binding takes what arrives on `arrival`.
    pub(crate) fn admits(&self, arrival: InterfaceIndex) -> bool {
        super::admits(&self.coverage.tie, arrival)
    }

    /// The local address and the interface of a link to `peer`, which is asked
    /// for without either. `only` is the one interface it may use, if there is
    /// one.
    pub(crate) fn outgoing(
        &self,
        peer: SocketAddr,
        only: Option<InterfaceIndex>,
    ) -> Result<Route, ConnectError> {
        let source = sys::source_towards(peer);
        // Know what the address was looked up from: it may have only just come,
        // or have left since.
        self.network.catch_up();
        let interfaces = self.network.interfaces();
        match only {
            Some(only) => super::outgoing_through(&interfaces, peer, only, source, |address| {
                self.sockets.is_open(address)
            }),
            None => super::outgoing(&interfaces, peer, source),
        }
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
        let by_routes = super::leaves_by_routes(&self.network.interfaces(), local_ip, holder, peer);
        if !by_routes {
            return Ok(holder);
        }
        Ok(self.outgoing(peer, None)?.interface)
    }

    /// The interface a link sends through that a datagram makes which arrived at
    /// `local_ip` on `interface`. That goes by the address, whoever the peer is.
    pub(crate) fn replying(
        &self,
        local_ip: IpAddr,
        interface: InterfaceIndex,
        _peer: SocketAddr,
    ) -> InterfaceIndex {
        super::replying(&self.network.interfaces(), local_ip, interface)
    }
}
