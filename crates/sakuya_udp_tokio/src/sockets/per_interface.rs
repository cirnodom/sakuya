//! The sockets of a binding where a socket can be kept to one interface: one
//! for each interface in a binding of the whole host, and one in the others.
//! Beside the one of a specific IPv6 address, there is one for each interface
//! that only sends.

use core::net::SocketAddr;
use std::{
    collections::{HashMap, hash_map::Entry},
    io,
    sync::{Arc, Mutex},
};

use snafu::ResultExt;
use tokio::runtime::Handle;

use super::{Ready, Socket};
use crate::{
    BindError,
    driver::{Coverage, RegisterSnafu, link_local},
    network::Tie,
    request::{InterfaceIndex, IpVersions},
    shared::lock,
    sys::{self, SocketRequest},
};

/// How often a binding of the whole host looks for another port when the
/// system chose one that is taken on a further interface. Another program can
/// take a port on one interface alone, and the system chooses the port for the
/// first socket only.
const PORT_ATTEMPTS: usize = 16;

/// The sockets of one binding, all on one port.
pub(crate) struct Sockets {
    /// The address they are bound to; the unspecified one for a binding of more
    /// than one address.
    pub(crate) bound: SocketAddr,
    pub(crate) no_fragment_v4: bool,
    pub(crate) no_fragment_v6: bool,
    layout: Layout,
    /// The sockets of one interface each.
    by_interface: Mutex<HashMap<InterfaceIndex, Arc<Socket>>>,
    pub(super) ready: Arc<Ready>,
    /// The runtime of the sockets: one for a new interface is opened by
    /// whichever call takes in that the interface is there.
    runtime: Handle,
}

/// The socket of an interface.
enum Obtained {
    /// It was open.
    Open(Arc<Socket>),
    /// It has just been opened, and is not read yet.
    New(Arc<Socket>),
}

/// What became of the interfaces without a socket.
#[derive(Default)]
pub(crate) struct Reopened {
    pub(crate) sockets: Vec<Arc<Socket>>,
    /// Whether an interface is still without one.
    pub(crate) missing: bool,
}

enum Layout {
    /// One socket receives and sends everything.
    One(Arc<Socket>),
    /// One socket receives everything, and for each interface there is one that
    /// sends IPv6 ([`sys::open_sender`]), but for loopback ones.
    OneWithSenders(Arc<Socket>),
    /// Each interface has a socket that receives and sends.
    PerInterface { dual_stack: bool },
}

impl Sockets {
    /// Opens the sockets a binding of `coverage` needs on `interfaces`, with
    /// `port`, or one the system chooses for 0.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub(crate) fn open(
        coverage: &Coverage,
        port: u16,
        interfaces: &[InterfaceIndex],
    ) -> Result<Self, BindError> {
        let address = coverage.socket_address(port);
        let dual_stack = coverage.versions == IpVersions::Both;
        let device = match coverage.tie {
            Tie::Host => return Self::open_on_each(address, dual_stack, interfaces),
            Tie::Interface(interface, _) => Some(interface),
            Tie::Address(..) => None,
        };
        let opened = sys::open(&SocketRequest {
            address,
            dual_stack,
            device,
        })?;
        let ready = Arc::<Ready>::default();
        let socket = Socket::new(opened.socket, &ready).context(RegisterSnafu)?;
        socket.wait_for_more().context(RegisterSnafu)?;
        let needs_senders = match coverage.tie {
            Tie::Address(_, address, _) => address.is_ipv6() && !link_local(address),
            Tie::Host | Tie::Interface(..) => false,
        };
        Ok(Self {
            bound: opened.local,
            no_fragment_v4: opened.no_fragment_v4,
            no_fragment_v6: opened.no_fragment_v6,
            layout: if needs_senders {
                Layout::OneWithSenders(socket)
            } else {
                Layout::One(socket)
            },
            by_interface: Mutex::default(),
            ready,
            runtime: Handle::current(),
        })
    }

    fn open_on_each(
        address: SocketAddr,
        dual_stack: bool,
        interfaces: &[InterfaceIndex],
    ) -> Result<Self, BindError> {
        let mut attempts = 1;
        let opened = loop {
            match open_all(address, dual_stack, interfaces) {
                Err(BindError::PortInUse { .. })
                    if address.port() == 0 && attempts < PORT_ATTEMPTS =>
                {
                    attempts += 1;
                }
                result => break result?,
            }
        };
        let Some((_, first)) = opened.first() else {
            return Err(BindError::NoInterface);
        };
        let bound = first.local;
        let no_fragment_v4 = opened.iter().all(|(_, opened)| opened.no_fragment_v4);
        let no_fragment_v6 = opened.iter().all(|(_, opened)| opened.no_fragment_v6);
        let ready = Arc::<Ready>::default();
        let mut by_interface = HashMap::with_capacity(opened.len());
        for (interface, opened) in opened {
            let socket = Socket::new(opened.socket, &ready).context(RegisterSnafu)?;
            socket.wait_for_more().context(RegisterSnafu)?;
            by_interface.insert(interface, socket);
        }
        Ok(Self {
            bound,
            no_fragment_v4,
            no_fragment_v6,
            layout: Layout::PerInterface { dual_stack },
            by_interface: Mutex::new(by_interface),
            ready,
            runtime: Handle::current(),
        })
    }

    /// Opens the sockets that send IPv6 through `interfaces`, those that are
    /// not loopback ones, where this binding needs them: the process may later
    /// give up the privilege a low port needs. An interface may get its
    /// addresses later, and a link from the address the binding covers may be
    /// on another interface than the one that has it, so each gets a socket.
    pub(crate) fn open_senders(&self, interfaces: &[InterfaceIndex]) -> Result<(), BindError> {
        if !matches!(self.layout, Layout::OneWithSenders(_)) {
            return Ok(());
        }
        for &interface in interfaces {
            match self.on(interface) {
                Ok(_) => {}
                Err(error) if sys::is_gone(&error) => {}
                Err(source) => return Err(BindError::OpenSender { interface, source }),
            }
        }
        Ok(())
    }

    /// The socket that sends to `peer` through `interface`, which is a loopback
    /// one if `loopback` says so. One that is missing is opened.
    pub(crate) fn sender(
        &self,
        interface: InterfaceIndex,
        peer: SocketAddr,
        loopback: impl FnOnce() -> bool,
    ) -> io::Result<Arc<Socket>> {
        match &self.layout {
            Layout::One(socket) => Ok(Arc::clone(socket)),
            // The kernel keeps to the interface for a link-local peer.
            Layout::OneWithSenders(socket) if link_local(peer.ip()) || loopback() => {
                Ok(Arc::clone(socket))
            }
            Layout::OneWithSenders(_) | Layout::PerInterface { .. } => self.on(interface),
        }
    }

    /// Opens a socket on each of `interfaces` that has none, in a binding with
    /// one on each. The caller gives those it opened to
    /// [`start_reading`](Self::start_reading), without a lock held.
    pub(crate) fn open_missing(&self, interfaces: &[InterfaceIndex]) -> Reopened {
        let mut reopened = Reopened::default();
        if !matches!(self.layout, Layout::PerInterface { .. }) {
            return reopened;
        }
        for &interface in interfaces {
            match self.obtain(interface) {
                Ok(Obtained::Open(_)) => {}
                Ok(Obtained::New(socket)) => reopened.sockets.push(socket),
                Err(error) => reopened.missing |= !sys::is_gone(&error),
            }
        }
        reopened
    }

    /// Has the reader read `socket` too, which is new. It can wake the reader,
    /// so no lock may be held.
    pub(crate) fn start_reading(&self, socket: &Socket) {
        if matches!(self.layout, Layout::PerInterface { .. }) && socket.wait_for_more().is_err() {
            // The reader finds out what is wrong when it looks.
            socket.put_back();
            self.wake_reader();
        }
    }

    /// Closes the sockets of the interfaces that `there` does not have.
    pub(crate) fn keep(&self, there: impl Fn(InterfaceIndex) -> bool) {
        lock(&self.by_interface).retain(|interface, _| there(*interface));
    }

    /// The socket of `interface`, opened if there is none.
    fn on(&self, interface: InterfaceIndex) -> io::Result<Arc<Socket>> {
        Ok(match self.obtain(interface)? {
            Obtained::Open(socket) => socket,
            Obtained::New(socket) => {
                self.start_reading(&socket);
                socket
            }
        })
    }

    fn obtain(&self, interface: InterfaceIndex) -> io::Result<Obtained> {
        let mut sockets = lock(&self.by_interface);
        Ok(match sockets.entry(interface) {
            Entry::Occupied(socket) => Obtained::Open(Arc::clone(socket.get())),
            Entry::Vacant(place) => {
                let socket = self.open_one(interface)?;
                Obtained::New(Arc::clone(place.insert(socket)))
            }
        })
    }

    fn open_one(&self, interface: InterfaceIndex) -> io::Result<Arc<Socket>> {
        let socket = match self.layout {
            Layout::One(_) | Layout::OneWithSenders(_) => sys::open_sender(self.bound, interface)?,
            Layout::PerInterface { dual_stack } => {
                let opened = open_on(self.bound, dual_stack, interface)
                    .map_err(BindError::into_system_error)?;
                // The links report whether they are kept from fragmenting by
                // what the first sockets said.
                if self.no_fragment_v4 && !opened.no_fragment_v4
                    || self.no_fragment_v6 && !opened.no_fragment_v6
                {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                opened.socket
            }
        };
        let _in_runtime = self.runtime.enter();
        Socket::new(socket, &self.ready)
    }
}

#[cfg(test)]
impl Sockets {
    /// The socket of a binding with one.
    pub(crate) fn only(&self) -> &Socket {
        match &self.layout {
            Layout::One(socket) | Layout::OneWithSenders(socket) => socket,
            Layout::PerInterface { .. } => panic!("the binding has a socket on each interface"),
        }
    }
}

/// Opens the socket of one interface in a binding of the whole host.
fn open_on(
    address: SocketAddr,
    dual_stack: bool,
    interface: InterfaceIndex,
) -> Result<sys::Opened, BindError> {
    sys::open(&SocketRequest {
        address,
        dual_stack,
        device: Some(interface),
    })
}

/// Opens a socket on each of `interfaces` that is still there, all on the port
/// of `address`, or on the one the system chooses for the first.
fn open_all(
    mut address: SocketAddr,
    dual_stack: bool,
    interfaces: &[InterfaceIndex],
) -> Result<Vec<(InterfaceIndex, sys::Opened)>, BindError> {
    let mut all = Vec::with_capacity(interfaces.len());
    for &interface in interfaces {
        match open_on(address, dual_stack, interface) {
            Ok(opened) => {
                address.set_port(opened.local.port());
                all.push((interface, opened));
            }
            Err(BindError::BindToInterface { source, .. }) if sys::is_gone(&source) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(all)
}
