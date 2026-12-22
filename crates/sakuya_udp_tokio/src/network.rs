//! The network of this host as the links need it: its interfaces, their MTUs
//! and their addresses, kept as the system reports changes.
//!
//! Nothing runs in the background. A [`Network`] takes in what the system has
//! reported whenever it is asked something, and a wait for a change reads the
//! reports itself, for every other wait too, as the receives of a binding do
//! with its socket.

use core::{
    net::IpAddr,
    num::NonZeroU32,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Mutex,
};

use futures_util::future::select;
use tokio::sync::{Notify, Semaphore};

use crate::{shared::lock, sys::NetworkWatch};

/// The number the kernel gave an interface: it names one interface while
/// that interface exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InterfaceIndex(NonZeroU32);

impl InterfaceIndex {
    /// `None` for zero, which stands for no interface.
    pub(crate) fn new(index: u32) -> Option<Self> {
        NonZeroU32::new(index).map(Self)
    }
}

/// An address of an interface. The same local address can be on an interface
/// more than once, with other prefixes or other ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InterfaceAddress {
    /// The address of this host.
    pub(crate) local: IpAddr,
    /// The address the prefix is of: the local one, or the other end of a
    /// point-to-point interface.
    pub(crate) prefix: IpAddr,
    pub(crate) prefix_length: u8,
}

/// What the system says of an interface itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceFacts {
    /// The largest IP packet it sends, in bytes.
    pub(crate) mtu: usize,
    pub(crate) loopback: bool,
}

/// A change the system reported, or one entry of a read of everything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Update {
    Interface(InterfaceIndex, InterfaceFacts),
    InterfaceGone(InterfaceIndex),
    Address(InterfaceIndex, InterfaceAddress),
    AddressGone(InterfaceIndex, InterfaceAddress),
}

#[derive(Debug, PartialEq, Eq)]
struct Interface {
    facts: InterfaceFacts,
    addresses: BTreeSet<InterfaceAddress>,
}

/// The interfaces of this host.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Interfaces(BTreeMap<InterfaceIndex, Interface>);

impl Interfaces {
    /// Takes in `update`; whether it changed anything.
    pub(crate) fn apply(&mut self, update: Update) -> bool {
        match update {
            Update::Interface(index, facts) => match self.0.get_mut(&index) {
                Some(interface) => core::mem::replace(&mut interface.facts, facts) != facts,
                None => {
                    let addresses = BTreeSet::new();
                    self.0.insert(index, Interface { facts, addresses });
                    true
                }
            },
            Update::InterfaceGone(index) => self.0.remove(&index).is_some(),
            // An address of an interface that is not known is of one that is
            // gone again, whose removal follows.
            Update::Address(index, address) => self
                .0
                .get_mut(&index)
                .is_some_and(|interface| interface.addresses.insert(address)),
            Update::AddressGone(index, address) => self
                .0
                .get_mut(&index)
                .is_some_and(|interface| interface.addresses.remove(&address)),
        }
    }

    /// The MTU of the interface that has `local`, the smallest one if several
    /// have it. A loopback interface has every address of its prefixes.
    fn mtu(&self, local: IpAddr) -> Option<usize> {
        let with = |has: fn(&Interface, IpAddr) -> bool| {
            self.0
                .values()
                .filter(|interface| has(interface, local))
                .map(|interface| interface.facts.mtu)
                .min()
        };
        with(Interface::has).or_else(|| with(Interface::loops_back))
    }
}

impl Interface {
    fn has(&self, local: IpAddr) -> bool {
        self.addresses.iter().any(|address| address.local == local)
    }

    fn loops_back(&self, local: IpAddr) -> bool {
        self.facts.loopback && self.addresses.iter().any(|address| address.covers(local))
    }
}

impl InterfaceAddress {
    fn covers(&self, ip: IpAddr) -> bool {
        let (differing, width) = match (self.prefix, ip) {
            (IpAddr::V4(prefix), IpAddr::V4(ip)) => {
                ((prefix.to_bits() ^ ip.to_bits()).leading_zeros(), 32)
            }
            (IpAddr::V6(prefix), IpAddr::V6(ip)) => {
                ((prefix.to_bits() ^ ip.to_bits()).leading_zeros(), 128)
            }
            _ => return false,
        };
        differing >= u32::from(self.prefix_length).min(width)
    }
}

/// The MTU for one local address, with the generation of the interfaces it
/// was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KnownMtu {
    pub(crate) generation: u64,
    /// `None`: no interface has the address.
    pub(crate) mtu: Option<usize>,
}

/// What the system has reported since it was last asked.
pub(crate) enum Report {
    Updates(Vec<Update>),
    /// Some reports were lost: only a new read of everything tells what the
    /// interfaces are now.
    Missed,
}

/// The interfaces of this host and the reports of their changes.
pub(crate) struct Network {
    watch: NetworkWatch,
    /// Held while reports are taken, so that they are taken in in order.
    interfaces: Mutex<Interfaces>,
    /// How many times the interfaces have changed; written under their lock.
    generation: AtomicU64,
    /// Reports were lost and the interfaces could not be read again yet;
    /// written under their lock.
    outdated: AtomicBool,
    changed: Notify,
    /// One permit: whoever holds it waits for reports for everyone.
    turn: Semaphore,
}

impl Network {
    /// Reads the interfaces, and has the system report their changes from
    /// then on.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let watch = NetworkWatch::open()?;
        let interfaces = Mutex::new(watch.read_all()?);
        Ok(Self {
            watch,
            interfaces,
            generation: AtomicU64::new(0),
            outdated: AtomicBool::new(false),
            changed: Notify::new(),
            turn: Semaphore::new(1),
        })
    }

    /// Takes in what the system has reported. It costs no system call while
    /// the runtime has seen no report arrive.
    pub(crate) fn refresh(&self) {
        if !self.watch.has_reports() && !self.outdated.load(Ordering::Relaxed) {
            return;
        }
        let changed = {
            let mut interfaces = lock(&self.interfaces);
            let mut missed = self.outdated.load(Ordering::Relaxed);
            let mut changed = false;
            while let Some(report) = self.watch.take() {
                match report {
                    Report::Updates(updates) => {
                        for update in updates {
                            changed |= interfaces.apply(update);
                        }
                    }
                    Report::Missed => missed = true,
                }
            }
            if missed {
                let read = self.watch.read_all();
                self.outdated.store(read.is_err(), Ordering::Relaxed);
                if let Ok(read) = read {
                    changed |= *interfaces != read;
                    *interfaces = read;
                }
            }
            if changed {
                self.generation.fetch_add(1, Ordering::Release);
            }
            changed
        };
        if changed {
            self.changed.notify_waiters();
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn mtu(&self, local: IpAddr) -> KnownMtu {
        let interfaces = lock(&self.interfaces);
        KnownMtu {
            generation: self.generation(),
            mtu: interfaces.mtu(local),
        }
    }

    /// Waits until the generation is no longer `seen`.
    pub(crate) async fn changed_from(&self, seen: u64) {
        loop {
            let mut changed = pin!(self.changed.notified());
            changed.as_mut().enable();
            self.refresh();
            if self.generation() != seen {
                return;
            }
            select(changed, pin!(self.read_reports(seen))).await;
        }
    }

    /// Reads the reports for every wait once it is this one's turn, until
    /// the generation is no longer `seen`.
    async fn read_reports(&self, seen: u64) {
        let _turn = self.turn.acquire().await;
        while self.generation() == seen {
            self.watch.readable().await;
            self.refresh();
        }
    }
}

#[cfg(test)]
mod tests;
