//! What a read of the adapters comes to, held against the read before.
//!
//! The tables of the system leave out what is only switched off, and tell an
//! address that is being checked from one that can be used. Neither may look like
//! a loss to those who depend on it.

use core::{hash::Hash, net::IpAddr};
use std::collections::{HashMap, HashSet};

use crate::{
    network::{InterfaceAddress, InterfaceFacts, Update},
    request::InterfaceIndex,
};

/// The MTU of an adapter without IP: every one takes the least of IPv6.
const LEAST_MTU: usize = 1280;

/// An adapter that is there. `K` names it for good, while its index can go to
/// another one.
pub(super) struct Adapter<K> {
    pub(super) id: K,
    pub(super) index: InterfaceIndex,
    pub(super) name: String,
    pub(super) loopback: bool,
    pub(super) connected: bool,
    pub(super) times_connected: u32,
}

/// One version of IP on an adapter. One that is disabled has none.
pub(super) struct IpInterface<K> {
    pub(super) adapter: K,
    pub(super) mtu: u32,
}

/// An address in the table of the system.
pub(super) struct Address<K> {
    pub(super) adapter: K,
    pub(super) ip: IpAddr,
    pub(super) prefix_length: u8,
    /// Whether the system lets anyone use it.
    pub(super) usable: bool,
    pub(super) created: i64,
}

/// The tables of the system.
pub(super) struct Tables<K> {
    pub(super) ip_interfaces: Vec<IpInterface<K>>,
    pub(super) addresses: Vec<Address<K>>,
}

/// What a read comes to.
pub(super) struct Reading {
    pub(super) updates: Vec<Update>,
    /// Another adapter has the index of one that was there. It is left out, so that
    /// what depends on the old one ends, and the next read has it.
    pub(super) index_passed_on: bool,
}

/// The adapters and addresses the last read gave.
pub(super) struct KnownAdapters<K> {
    adapters: HashMap<InterfaceIndex, K>,
    /// Each with when it was created: one that was taken away and put back is
    /// another one.
    addresses: HashSet<(K, IpAddr, i64)>,
}

impl<K> Default for KnownAdapters<K> {
    fn default() -> Self {
        Self {
            adapters: HashMap::new(),
            addresses: HashSet::new(),
        }
    }
}

impl<K: Copy + Eq + Hash> KnownAdapters<K> {
    /// The adapters to look at for a read of `tables`: those with IP, and those
    /// known from before, which can be there without it.
    pub(super) fn to_look_at(&self, tables: &Tables<K>) -> HashSet<K> {
        let with_ip = tables.ip_interfaces.iter().map(|ip| ip.adapter);
        with_ip.chain(self.adapters.values().copied()).collect()
    }

    /// Takes in a read: `adapters` are those of [`to_look_at`](Self::to_look_at)
    /// that are there.
    pub(super) fn take_in(&mut self, adapters: Vec<Adapter<K>>, tables: &Tables<K>) -> Reading {
        let before = core::mem::take(self);
        let mut indexes = HashMap::new();
        let mut updates = Vec::new();
        let mut index_passed_on = false;
        for adapter in adapters {
            let Adapter { id, index, .. } = adapter;
            if before.adapters.get(&index).is_some_and(|old| *old != id) {
                index_passed_on = true;
                continue;
            }
            self.adapters.insert(index, id);
            indexes.insert(id, index);
            // The two versions of IP can have different ones.
            let ip_interfaces = tables.ip_interfaces.iter().filter(|ip| ip.adapter == id);
            let mtu = ip_interfaces.map(|ip| ip.mtu).min();
            let facts = InterfaceFacts {
                name: adapter.name,
                mtu: mtu.map_or(LEAST_MTU, |mtu| usize::try_from(mtu).unwrap_or(usize::MAX)),
                loopback: adapter.loopback,
                running: adapter.connected && mtu.is_some(),
                times_connected: Some(adapter.times_connected),
            };
            updates.push(Update::Interface(index, facts));
        }
        for address in &tables.addresses {
            let Some(index) = indexes.get(&address.adapter) else {
                continue;
            };
            let known = (address.adapter, address.ip, address.created);
            // One that was usable stays for as long as it is there: that it is
            // checked again, as after the adapter was unplugged, is no loss.
            if !address.usable && !before.addresses.contains(&known) {
                continue;
            }
            self.addresses.insert(known);
            updates.push(Update::Address {
                interface: *index,
                address: InterfaceAddress {
                    local: address.ip,
                    prefix: address.ip,
                    prefix_length: address.prefix_length,
                },
                created: Some(address.created),
            });
        }
        Reading {
            updates,
            index_passed_on,
        }
    }
}

#[cfg(test)]
mod tests;
