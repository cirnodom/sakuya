//! The local addresses one by one, for systems where each has a socket.

use core::net::{IpAddr, SocketAddr};

use super::{Appearance, Attachment, Interfaces};
use crate::{driver::scoped, request::InterfaceIndex};

/// An address of this host on one interface, since it appeared there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalAddress {
    pub(crate) interface: InterfaceIndex,
    pub(crate) ip: IpAddr,
    pub(crate) appearance: Appearance,
}

impl LocalAddress {
    /// The address with `port`, and with the interface where it needs one.
    pub(crate) fn with_port(&self, port: u16) -> SocketAddr {
        scoped(self.ip, port, self.interface)
    }
}

impl Interfaces {
    /// The addresses of every interface, in the order of the interfaces'
    /// numbers. One that several interfaces have comes once for each.
    pub(crate) fn local_addresses(&self) -> impl Iterator<Item = LocalAddress> {
        self.interfaces.iter().flat_map(|(index, interface)| {
            interface.local.iter().map(|(ip, appearance)| LocalAddress {
                interface: *index,
                ip: *ip,
                appearance: *appearance,
            })
        })
    }

    /// Whether `address` has been on its interface ever since it appeared.
    pub(crate) fn still_has(&self, address: &LocalAddress) -> bool {
        self.presence(address.interface, address.ip) == Some(address.appearance)
    }

    /// Whether `peer` is in a prefix that `address` has on its interface.
    pub(crate) fn share_prefix(&self, address: &LocalAddress, peer: IpAddr) -> bool {
        self.interfaces
            .get(&address.interface)
            .is_some_and(|interface| {
                interface
                    .addresses
                    .keys()
                    .any(|known| known.local == address.ip && known.covers(peer))
            })
    }
}

impl Attachment {
    /// The local address of the link; `None` for one that no interface has.
    pub(crate) fn local_address(&self) -> Option<LocalAddress> {
        let (interface, ip, appearance) = self.address?;
        Some(LocalAddress {
            interface,
            ip,
            appearance,
        })
    }
}
