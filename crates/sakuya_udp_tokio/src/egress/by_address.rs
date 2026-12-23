//! The interface of a link where a socket sends through the one that has the
//! address it is bound to.
//!
//! What the system says of a route is given as the local address it would send
//! from. Looking that up takes system calls, and the changes of the network have
//! to be taken in after it, so the caller does both before it has the interfaces:
//! that is `lookup`.

#[cfg(not(target_os = "linux"))]
mod lookup;

use core::{
    cmp::Reverse,
    net::{IpAddr, SocketAddr},
};
use std::io;

use snafu::ResultExt;

use crate::{
    ConnectError,
    binding::NoRouteSnafu,
    driver::link_local,
    network::{Interfaces, LocalAddress, Route, Tie},
    request::InterfaceIndex,
};

/// Whether a binding with `tie` takes what arrives on `arrival`, also for a link
/// it has. A socket gets what is sent to its address on any interface, and a
/// binding of one interface is to have only what arrives on that.
pub(crate) fn admits(tie: &Tie, arrival: InterfaceIndex) -> bool {
    match tie {
        Tie::Interface(index, _) => arrival == *index,
        Tie::Host | Tie::Address(..) => true,
    }
}

/// The interface of a link that a datagram makes which arrived at `local_ip` on
/// `arrival`: the one the link sends through.
///
/// That is the one that has the address. A host can have an address on its
/// loopback interface that it uses on the others: what is sent from there goes by
/// the routes, and the link is taken to be on the interface the peer is behind.
pub(crate) fn replying(
    interfaces: &Interfaces,
    local_ip: IpAddr,
    arrival: InterfaceIndex,
) -> InterfaceIndex {
    if interfaces.has(arrival, local_ip) {
        return arrival;
    }
    match holder(interfaces, local_ip) {
        Some(holder) if !is_loopback(interfaces, holder) => holder,
        Some(_) | None => arrival,
    }
}

/// Whether a link to `peer` from `local_ip`, an address of `holder`, leaves where
/// the routes lead, which [`outgoing`] then tells: from an address of the loopback
/// interface to another host, unless it is a link-local one, which is of no use
/// elsewhere. Any other is on `holder`.
pub(crate) fn leaves_by_routes(
    interfaces: &Interfaces,
    local_ip: IpAddr,
    holder: InterfaceIndex,
    peer: SocketAddr,
) -> bool {
    is_loopback(interfaces, holder) && !link_local(local_ip) && !interfaces.has_anywhere(peer.ip())
}

/// The local address and the interface of a link to `peer`, to which the system
/// sends from `source`: the interface is the one that has the address.
pub(crate) fn outgoing(
    interfaces: &Interfaces,
    peer: SocketAddr,
    source: io::Result<SocketAddr>,
) -> Result<Route, ConnectError> {
    let source = source.context(NoRouteSnafu { peer })?;
    let interface = match source {
        // Several interfaces can have it, and the system says which it means.
        SocketAddr::V6(v6) if link_local(source.ip()) => InterfaceIndex::new(v6.scope_id())
            .filter(|interface| interfaces.has(*interface, source.ip())),
        _ => holder(interfaces, source.ip()),
    };
    let interface = interface
        .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))
        .context(NoRouteSnafu { peer })?;
    Ok(Route {
        interface,
        source: source.ip(),
    })
}

/// Like [`outgoing`], for a link that may use the interface `only` alone.
///
/// Where the system would send from an address of another interface, or knows no
/// way, one of this interface is chosen. That does not say that a route leads to
/// `peer` through it: if none does, the first send fails. `is_open` says which
/// addresses have a socket.
pub(crate) fn outgoing_through(
    interfaces: &Interfaces,
    peer: SocketAddr,
    only: InterfaceIndex,
    source: io::Result<SocketAddr>,
    is_open: impl Fn(&LocalAddress) -> bool,
) -> Result<Route, ConnectError> {
    let route = |source| Route {
        interface: only,
        source,
    };
    let of_system = match source {
        Ok(source) if interfaces.has(only, source.ip()) => return Ok(route(source.ip())),
        Ok(_) => io::ErrorKind::AddrNotAvailable.into(),
        Err(error) => error,
    };
    let peer_ip = peer.ip();
    let chosen = interfaces
        .local_addresses()
        .filter(|address| {
            address.interface == only
                && address.ip.is_ipv4() == peer_ip.is_ipv4()
                && link_local(address.ip) == link_local(peer_ip)
        })
        .min_by_key(|address| {
            (
                Reverse(interfaces.share_prefix(address, peer_ip)),
                self_assigned(address.ip),
                Reverse(is_open(address)),
                address.ip,
            )
        });
    match chosen {
        Some(address) => Ok(route(address.ip)),
        None => Err(of_system).context(NoRouteSnafu { peer }),
    }
}

/// The interface that has `ip`: of several, one that leads to other hosts, and
/// then the one with the lowest number.
fn holder(interfaces: &Interfaces, ip: IpAddr) -> Option<InterfaceIndex> {
    let holders = interfaces.holders(ip);
    let outward = holders
        .iter()
        .find(|holder| !is_loopback(interfaces, **holder));
    outward.or(holders.first()).copied()
}

fn is_loopback(interfaces: &Interfaces, index: InterfaceIndex) -> bool {
    interfaces.get(index).is_some_and(|facts| facts.loopback)
}

/// Whether `ip` is an IPv4 address that an interface gave itself for want of
/// another (169.254.0.0/16).
fn self_assigned(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests;
