//! What the messages of the kernel mean for the interfaces, held against those
//! last read.
//!
//! Most messages only have everything read again. What a read cannot show is kept
//! here: that a connection was lost and is back, and that an address or an
//! interface was away.

use core::net::IpAddr;
use std::collections::BTreeMap;

use super::{network_events::NetworkEvent, routing_socket::RouteMessage};
use crate::{
    network::{InterfaceAddress, Report, Update},
    request::InterfaceIndex,
};

/// How much the count of an interface goes up when it loses a connection: more
/// than one, which an interface without a connection may go up by when it gets the
/// next.
const LOSS: u32 = 2;

/// Whether an interface with these flags counts as connected. Where the kernel
/// does not tell of links (`hears_links`), whether it runs may be read before it
/// does, with nothing to say so afterwards: then only being up counts.
pub(super) fn is_connected(up: bool, running: bool, hears_links: bool) -> bool {
    up && (running || !hears_links)
}

/// What was heard since it was last reported, and the interfaces as last read.
#[derive(Debug, Default)]
pub(super) struct NetworkChanges {
    known: BTreeMap<InterfaceIndex, Known>,
    /// What is gone, although a new read may find it again.
    gone: Vec<Update>,
    /// A new read shows something else than the last.
    outdated: bool,
}

/// An interface as last read.
#[derive(Debug, Default)]
struct Known {
    name: String,
    loopback: bool,
    addresses: Vec<InterfaceAddress>,
    /// Goes up by [`LOSS`] with each connection it lost.
    count: u32,
    /// It lost its connection, and has not been heard to have the next.
    disconnected: bool,
}

impl Known {
    fn lose_connection(&mut self) {
        self.count = self.count.wrapping_add(LOSS);
    }
}

impl NetworkChanges {
    pub(super) fn hear_event(&mut self, event: NetworkEvent) {
        self.outdated = true;
        match event {
            NetworkEvent::Disconnected(name) => {
                if let Some(interface) = self.named(&name) {
                    interface.lose_connection();
                    interface.disconnected = true;
                }
            }
            NetworkEvent::Connected(name) => {
                if let Some(interface) = self.named(&name)
                    && !core::mem::take(&mut interface.disconnected)
                {
                    // A driver can report the loss as a state it does not know,
                    // which the kernel passes on as a connection.
                    interface.lose_connection();
                }
            }
            NetworkEvent::InterfaceGone(name) => {
                if let Some(index) = self.index_of(&name) {
                    self.gone.push(Update::InterfaceGone(index));
                }
            }
            NetworkEvent::AddressGone(name, local) => {
                if let Some(index) = self.index_of(&name) {
                    self.lose_address(index, local);
                }
            }
            NetworkEvent::Changed => {}
        }
    }

    pub(super) fn hear_route(&mut self, message: RouteMessage) {
        self.outdated = true;
        match message {
            RouteMessage::InterfaceDown(index) => {
                if let Some(interface) = self.known.get_mut(&index) {
                    interface.lose_connection();
                }
            }
            RouteMessage::AddressGone(index, local) => self.lose_address(index, local),
            RouteMessage::Changed => {}
        }
    }

    /// Both sockets may tell of the same loss; the second time, the address is no
    /// longer known.
    fn lose_address(&mut self, index: InterfaceIndex, local: IpAddr) {
        let Some(interface) = self.known.get_mut(&index) else {
            return;
        };
        let addresses = &mut interface.addresses;
        if let Some(at) = addresses.iter().position(|address| address.local == local) {
            let address = addresses.remove(at);
            self.gone.push(Update::AddressGone(index, address));
        }
    }

    /// Messages may have been lost, and any of them may have said that a
    /// connection was lost. A loopback interface has none to lose.
    pub(super) fn suspect_all(&mut self) {
        self.outdated = true;
        for interface in self.known.values_mut().filter(|known| !known.loopback) {
            interface.lose_connection();
            interface.disconnected = false;
        }
    }

    /// What was heard: first what is gone, and then that everything has to be read
    /// again; `None` if there is nothing new.
    pub(super) fn report(&mut self) -> Option<Report> {
        if !self.gone.is_empty() {
            return Some(Report::Updates(core::mem::take(&mut self.gone)));
        }
        core::mem::take(&mut self.outdated).then_some(Report::Missed)
    }

    /// Takes over what a new read found, and gives each interface in it its count.
    pub(super) fn adopt(&mut self, read: &mut [Update]) {
        let mut before = core::mem::take(&mut self.known);
        for update in read {
            match update {
                Update::Interface(index, facts) => {
                    let known = before.remove(index).unwrap_or_default();
                    facts.times_connected = Some(known.count);
                    let known = Known {
                        name: facts.name.clone(),
                        loopback: facts.loopback,
                        addresses: Vec::new(),
                        ..known
                    };
                    self.known.insert(*index, known);
                }
                Update::Address {
                    interface, address, ..
                } => {
                    if let Some(known) = self.known.get_mut(interface) {
                        known.addresses.push(*address);
                    }
                }
                Update::InterfaceGone(_) | Update::AddressGone(..) => {}
            }
        }
    }

    fn index_of(&self, name: &str) -> Option<InterfaceIndex> {
        let mut known = self.known.iter();
        known
            .find(|(_, known)| known.name == name)
            .map(|(index, _)| *index)
    }

    fn named(&mut self, name: &str) -> Option<&mut Known> {
        self.known.values_mut().find(|known| known.name == name)
    }
}

#[cfg(test)]
mod tests;
