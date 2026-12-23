//! The network of this host as the links need it: its interfaces, their MTUs
//! and their addresses, kept as the system reports changes.
//!
//! Nothing runs in the background. A [`Network`] takes in what the system has
//! reported whenever it is asked something, and a wait on a binding or a link
//! reads the reports that arrive meanwhile, for everyone.

#[cfg(target_os = "linux")]
use core::net::SocketAddr;
use core::{
    future::Future,
    net::IpAddr,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::{
    io,
    sync::{Mutex, MutexGuard, Weak},
};

use futures_util::future::{Either, select};
use tokio::sync::Notify;

#[cfg(any(test, not(target_os = "linux")))]
pub(crate) use self::interfaces::LocalAddress;
pub(crate) use self::interfaces::{
    Attachment, Change, InterfaceAddress, InterfaceFacts, Interfaces, Loss, Tie, Update,
};
use crate::{request::InterfaceIndex, shared::lock, sys::NetworkWatch};

#[cfg(test)]
pub(crate) mod fixture;
mod interfaces;

/// What the system has reported since it was last asked.
pub(crate) enum Report {
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows has everything read again")
    )]
    Updates(Vec<Update>),
    /// Some reports were lost, or say only that something changed: a new read of
    /// everything tells what the interfaces are now.
    Missed,
}

/// Where the system sends datagrams for some peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) interface: InterfaceIndex,
    /// The local address they are sent from.
    pub(crate) source: IpAddr,
}

/// The MTU of one interface, with the generation of the interfaces it was
/// read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KnownMtu {
    pub(crate) generation: u64,
    /// `None`: the interface is gone.
    pub(crate) mtu: Option<usize>,
}

/// What hears of the changes of the network. It is called without a lock of the
/// network held.
pub(crate) trait NetworkListener {
    /// An interface, a connection of one, or an address is gone. Every listener
    /// hears of it before any hears that the network
    /// [changed](Self::network_changed): what one lets go of here, another can
    /// take there, like the port on an address that moved to another interface.
    fn something_lost(&self);

    /// Something is new, different or gone.
    fn network_changed(&self);
}

/// The interfaces of this host and the reports of their changes, with the
/// bindings that depend on them.
pub(crate) struct Network<L> {
    watch: NetworkWatch,
    /// Held while reports are taken, so that they are taken in in order.
    interfaces: Mutex<Interfaces>,
    /// How many times the interfaces have changed; written under their lock.
    generation: AtomicU64,
    /// The interfaces have to be read again and could not be yet;
    /// written under their lock.
    outdated: AtomicBool,
    changed: Notify,
    listeners: Mutex<Vec<Weak<L>>>,
}

impl<L: NetworkListener> Network<L> {
    /// Reads the interfaces, and has the system report their changes from
    /// then on.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let watch = NetworkWatch::open()?;
        let mut interfaces = Interfaces::default();
        interfaces.adopt(watch.read_all()?);
        let network = Self {
            watch,
            interfaces: Mutex::new(interfaces),
            generation: AtomicU64::new(0),
            outdated: AtomicBool::new(false),
            changed: Notify::new(),
            listeners: Mutex::new(Vec::new()),
        };
        // What changed during the read.
        network.catch_up();
        Ok(network)
    }

    /// Has `listener` hear of changes for as long as it lives.
    pub(crate) fn listen(&self, listener: Weak<L>) {
        let mut listeners = lock(&self.listeners);
        listeners.retain(|listener| listener.strong_count() > 0);
        listeners.push(listener);
    }

    /// Takes in what the system has reported. It costs no system call while
    /// the runtime has seen no report arrive, unless reports were lost and
    /// the interfaces could not be read again: then it tries that.
    pub(crate) fn refresh(&self) {
        if self.watch.has_reports() || self.outdated.load(Ordering::Relaxed) {
            self.take_reports(NetworkWatch::take);
        }
    }

    /// Takes in what the system has reported, also what the runtime has not
    /// seen arrive yet.
    pub(crate) fn catch_up(&self) {
        self.take_reports(NetworkWatch::take_now);
    }

    /// Reads everything again, whether or not a report says that something
    /// changed: for when a call shows what no report has told.
    #[cfg(any(test, not(target_os = "linux")))]
    pub(crate) fn read_again(&self) {
        {
            let _interfaces = self.interfaces();
            self.outdated.store(true, Ordering::Relaxed);
        }
        self.catch_up();
    }

    fn take_reports(&self, take: fn(&NetworkWatch) -> Option<Report>) {
        let change = {
            let mut interfaces = self.interfaces();
            let mut missed = self.outdated.load(Ordering::Relaxed);
            let mut change = Change::Nothing;
            let mut take = take;
            loop {
                while let Some(report) = take(&self.watch) {
                    match report {
                        Report::Updates(updates) => {
                            for update in updates {
                                change = change.max(interfaces.apply(update));
                            }
                        }
                        Report::Missed => missed = true,
                    }
                }
                if !missed {
                    break;
                }
                let Ok(read) = self.watch.read_all() else {
                    break;
                };
                change = change.max(interfaces.adopt(read));
                missed = false;
                // What changed during the read, before anything depends on it.
                take = NetworkWatch::take_now;
            }
            self.outdated.store(missed, Ordering::Relaxed);
            if change != Change::Nothing {
                self.generation.fetch_add(1, Ordering::Release);
            }
            change
        };
        if change != Change::Nothing {
            self.tell(change);
        }
    }

    /// Has the listeners hear of `change`, and then wakes those who wait for
    /// one.
    fn tell(&self, change: Change) {
        let listeners = lock(&self.listeners).clone();
        // A listener is held only while it is called, so that a binding that is
        // dropped meanwhile frees its port as soon as it can.
        if change == Change::Loss {
            for listener in listeners.iter().filter_map(Weak::upgrade) {
                listener.something_lost();
            }
        }
        for listener in listeners.iter().filter_map(Weak::upgrade) {
            listener.network_changed();
        }
        self.changed.notify_waiters();
    }

    /// The interfaces as last taken in.
    pub(crate) fn interfaces(&self) -> MutexGuard<'_, Interfaces> {
        lock(&self.interfaces)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn mtu(&self, interface: InterfaceIndex) -> KnownMtu {
        let interfaces = self.interfaces();
        KnownMtu {
            generation: self.generation(),
            mtu: interfaces.get(interface).map(|facts| facts.mtu),
        }
    }

    /// Where the system sends datagrams from `port` to `peer`, given the local
    /// address or the interface they are sent from.
    #[cfg(target_os = "linux")]
    pub(crate) fn route(
        &self,
        port: u16,
        peer: SocketAddr,
        source: Option<IpAddr>,
        interface: Option<InterfaceIndex>,
    ) -> io::Result<Route> {
        self.watch.route(port, peer, source, interface)
    }

    /// Whether a route leads from `port` to `peer` through `interface`; also
    /// `true` when the system does not say.
    #[cfg(target_os = "linux")]
    pub(crate) fn leads(&self, port: u16, peer: SocketAddr, interface: InterfaceIndex) -> bool {
        self.watch.leads(port, peer, interface).unwrap_or(true)
    }

    /// Waits until the generation is no longer `seen`.
    pub(crate) async fn changed_from(&self, seen: u64) {
        self.during(async {
            loop {
                let mut changed = pin!(self.changed.notified());
                changed.as_mut().enable();
                self.refresh();
                if self.generation() != seen {
                    return;
                }
                changed.await;
            }
        })
        .await;
    }

    /// Waits for `wait`, and takes in what is reported meanwhile.
    ///
    /// Each report wakes every wait, and the first to run takes it in. Were it
    /// one wait's turn to read for all, one that is held without being polled
    /// would keep the end of a link from the waits on every binding.
    pub(crate) async fn during<T>(&self, wait: impl Future<Output = T>) -> T {
        match select(pin!(wait), pin!(self.read_reports())).await {
            Either::Left((output, _)) => output,
            Either::Right((never, _)) => never,
        }
    }

    async fn read_reports(&self) -> ! {
        loop {
            self.refresh();
            self.watch.readable().await;
        }
    }
}

#[cfg(test)]
mod tests;
