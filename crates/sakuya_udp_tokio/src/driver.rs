//! The driver: it reads the network of the host and gives bindings.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::{
    io,
    sync::{Arc, Mutex, Weak},
};

use nitori_clock::MonotonicClock;
use sakuya_link::BindingId;
use snafu::{OptionExt, ResultExt, Snafu};

use crate::{
    UdpBinding, UdpBindingConfig,
    network::{Interfaces, Network, Tie},
    request::{InterfaceIndex, InterfaceSelector, IpVersions, UdpBindingRequest, UdpBindingScope},
    shared::{Shared, lock},
    sys::{self, SocketRequest},
};

/// The interfaces of the host could not be read.
#[derive(Debug, Snafu)]
#[snafu(display("could not read the network interfaces"))]
pub struct ReadInterfacesError {
    source: io::Error,
}

/// A request a [`UdpLinkDriver`] could not give a binding for.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
#[non_exhaustive]
pub enum BindError {
    /// The address is not one a binding can have: it is the unspecified
    /// address, a broadcast or multicast one, or an IPv4 address mapped into
    /// IPv6. A binding of every address asks for
    /// [`Host`](UdpBindingScope::Host).
    #[snafu(display("{address} is not a specific unicast address"))]
    UnusableAddress {
        /// The address.
        address: IpAddr,
    },
    /// The address is not on this host, or not on the interface asked for.
    /// An IPv6 address the system still checks for duplicates is not there
    /// yet either.
    #[snafu(display("{address} is not an address of this host or interface"))]
    AddressNotLocal {
        /// The address.
        address: IpAddr,
    },
    /// The interface has to be given with the address: it is a link-local
    /// one, or several interfaces have it.
    #[snafu(display("the interface of {address} must be given"))]
    InterfaceRequired {
        /// The address.
        address: IpAddr,
    },
    /// There is no such interface.
    #[snafu(display("there is no interface {interface}"))]
    InterfaceNotFound {
        /// The interface asked for.
        interface: InterfaceSelector,
    },
    /// Another binding of this driver may cover the same address and port.
    /// One that has ended does so until it and all its links are dropped.
    #[snafu(display("another binding of the driver covers port {port} there"))]
    Overlap {
        /// The other binding.
        binding: BindingId,
        /// The port.
        port: u16,
    },
    /// Another socket of the system has the port.
    #[snafu(display("the port of {address} is in use"))]
    PortInUse {
        /// The address of the socket, unspecified for more than one.
        address: SocketAddr,
    },
    /// The socket could not be created.
    #[snafu(display("could not create the socket"))]
    Create {
        /// The error of the system.
        source: io::Error,
    },
    /// The IPv6 socket could not be set to take, or not to take, IPv4 too.
    #[snafu(display("could not set whether the IPv6 socket takes IPv4"))]
    DualStack {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be limited to the interface asked for.
    #[snafu(display("could not bind the socket to the interface"))]
    BindToInterface {
        /// The error of the system. Linux before 5.7 lets only a privileged
        /// process do this.
        source: io::Error,
    },
    /// The socket could not be made to report the local IPv4 address and
    /// the interface each datagram arrived at.
    #[snafu(display("could not ask for the local IPv4 address of arrivals"))]
    Ipv4PacketInfo {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be made to report the local IPv6 address and
    /// the interface each datagram arrived at.
    #[snafu(display("could not ask for the local IPv6 address of arrivals"))]
    Ipv6PacketInfo {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be bound for another reason than those above.
    #[snafu(display("could not bind to {address}"))]
    Bind {
        /// The address of the socket, unspecified for more than one.
        address: SocketAddr,
        /// The error of the system.
        source: io::Error,
    },
    /// The address the socket was bound to could not be read.
    #[snafu(display("could not read the bound address"))]
    LocalAddress {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket that sends IPv6 through one interface wherever the routes
    /// lead could not be opened.
    #[snafu(display("could not open the socket that sends through interface number {interface}"))]
    OpenSender {
        /// The interface.
        interface: InterfaceIndex,
        /// The error of the system.
        source: io::Error,
    },
    /// The socket could not be registered with the tokio runtime.
    #[snafu(display("could not register the socket with the runtime"))]
    Register {
        /// The error of tokio.
        source: io::Error,
    },
}

/// Gives [`UdpBinding`]s on this host, and ends them and their links when what
/// they stand on is gone.
///
/// It reads the interfaces and addresses of the host, and their changes, for
/// all its bindings. Nothing of it runs in the background: the waits on any of
/// its bindings and links take in the changes for all of them, and so do the
/// calls. The bindings and links keep working when the driver is dropped.
///
/// Its bindings report instants on `C`, the clock the endpoint composed with
/// them uses as well.
pub struct UdpLinkDriver<C: MonotonicClock + 'static> {
    clock: C,
    network: Arc<Network<Shared<C>>>,
    /// The bindings whose sockets may be open. Held through a bind, so that
    /// of two overlapping requests one sees the other.
    bindings: Mutex<Vec<Bound<C>>>,
}

/// A binding as later requests are compared with it.
struct Bound<C: MonotonicClock + 'static> {
    shared: Weak<Shared<C>>,
    id: BindingId,
    coverage: Coverage,
    port: u16,
}

/// What a request comes to on the interfaces there are.
pub(crate) struct Coverage {
    pub(crate) tie: Tie,
    pub(crate) versions: IpVersions,
}

impl<C: MonotonicClock + 'static> UdpLinkDriver<C> {
    /// Reads the interfaces of the host. The links of its bindings read
    /// `clock`.
    ///
    /// # Errors
    ///
    /// The interfaces could not be read.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub fn new(clock: C) -> Result<Self, ReadInterfacesError> {
        Ok(Self {
            clock,
            network: Arc::new(Network::open().context(ReadInterfacesSnafu)?),
            bindings: Mutex::new(Vec::new()),
        })
    }

    /// Binds what `request` asks for, with the limits of `config`.
    ///
    /// # Errors
    ///
    /// The request names something that is not there, overlaps another
    /// binding of this driver, or the system refuses the socket.
    ///
    /// # Sockets for IPv6
    ///
    /// To send IPv6 through the interface of each link, a binding of the whole
    /// host that covers IPv6, or of an IPv6 address that is not link-local,
    /// has one more socket on the same port for each interface of the host but
    /// loopback ones, whether that has an IPv6 address or not. Those for the
    /// interfaces there are open here, and the binding fails if one cannot be
    /// opened, for example because the process has too many files open.
    ///
    /// The socket for an interface that comes later is opened by the first
    /// send that needs it. If the process has meanwhile given up the privilege
    /// to bind a low port, or, with a binding of the whole host, become
    /// another user, the system refuses that socket and with it each IPv6 send
    /// through that interface but to link-local peers.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub fn bind(
        &self,
        request: &UdpBindingRequest,
        config: UdpBindingConfig,
    ) -> Result<UdpBinding<C>, BindError> {
        self.network.catch_up();
        let port = request.port;
        let (coverage, interface) = {
            let interfaces = self.network.interfaces();
            let coverage = cover(&interfaces, &request.scope)?;
            let interface = coverage.interface().and_then(|index| {
                let name = interfaces.get(index)?.name.clone();
                Some(BoundInterface { index, name })
            });
            (coverage, interface)
        };

        let mut bindings = lock(&self.bindings);
        bindings.retain(|bound| bound.shared.strong_count() > 0);
        if let Some(other) = bindings
            .iter()
            .find(|bound| bound.port == port && bound.coverage.overlaps(&coverage))
        {
            return OverlapSnafu {
                binding: other.id.clone(),
                port,
            }
            .fail();
        }
        let whole_interface = matches!(coverage.tie, Tie::Interface(..));
        let opened = sys::open(&SocketRequest {
            address: coverage.socket_address(port),
            dual_stack: coverage.versions == IpVersions::Both,
            device: interface
                .as_ref()
                .filter(|_| whole_interface)
                .map(|interface| interface.name.as_str()),
        })?;
        let port = opened.local.port();
        let (tie, versions) = (coverage.tie, coverage.versions);
        let shared = Shared::new(
            opened,
            config,
            self.clock.clone(),
            Arc::clone(&self.network),
            coverage,
        )
        .context(RegisterSnafu)?;
        let shared = Arc::new(shared);
        shared.open_senders()?;
        bindings.push(Bound {
            shared: Arc::downgrade(&shared),
            id: shared.id.clone(),
            coverage: Coverage { tie, versions },
            port,
        });
        drop(bindings);
        self.network.listen(Arc::downgrade(&shared));
        // What was lost before it listened.
        shared.end_what_was_lost();
        Ok(UdpBinding::new(shared, interface))
    }
}

/// The interface a [`UdpBinding`] follows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BoundInterface {
    /// Its number.
    pub index: InterfaceIndex,
    /// The name it had when the binding was made.
    pub name: String,
}

/// What `scope` comes to on `interfaces`.
fn cover(interfaces: &Interfaces, scope: &UdpBindingScope) -> Result<Coverage, BindError> {
    let find = |interface: &InterfaceSelector| {
        interfaces
            .find(interface)
            .with_context(|| InterfaceNotFoundSnafu {
                interface: interface.clone(),
            })
    };
    match scope {
        UdpBindingScope::Host { versions } => Ok(Coverage {
            tie: Tie::Host,
            versions: *versions,
        }),
        UdpBindingScope::Interface {
            interface,
            versions,
        } => {
            let index = find(interface)?;
            let tie = interfaces
                .tie_to_interface(index)
                .expect("an interface just found is there");
            Ok(Coverage {
                tie,
                versions: *versions,
            })
        }
        UdpBindingScope::Address { address, interface } => {
            let address = *address;
            if !usable(address) {
                return UnusableAddressSnafu { address }.fail();
            }
            let index = match interface {
                Some(interface) => find(interface)?,
                None if link_local(address) => {
                    return InterfaceRequiredSnafu { address }.fail();
                }
                None => match interfaces.holders(address)[..] {
                    [] => return AddressNotLocalSnafu { address }.fail(),
                    [index] => index,
                    _ => return InterfaceRequiredSnafu { address }.fail(),
                },
            };
            let tie = interfaces
                .tie_to_address(index, address)
                .context(AddressNotLocalSnafu { address })?;
            Ok(Coverage {
                tie,
                versions: IpVersions::of(address),
            })
        }
    }
}

fn usable(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(v4) => !v4.is_broadcast(),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_none(),
        }
}

/// Whether every interface can have `address`, so that it means something only
/// with one. IPv4 link-local addresses are kept apart by the system itself.
pub(crate) fn link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// `ip` and `port`, with the interface where the address needs it.
pub(crate) fn scoped(ip: IpAddr, port: u16, interface: InterfaceIndex) -> SocketAddr {
    match ip {
        IpAddr::V6(v6) if link_local(ip) => SocketAddrV6::new(v6, port, 0, interface.get()).into(),
        _ => SocketAddr::new(ip, port),
    }
}

impl Coverage {
    pub(crate) fn interface(&self) -> Option<InterfaceIndex> {
        match self.tie {
            Tie::Host => None,
            Tie::Interface(index, _) | Tie::Address(index, ..) => Some(index),
        }
    }

    fn socket_address(&self, port: u16) -> SocketAddr {
        match (self.tie, self.versions) {
            (Tie::Address(index, address, _), _) => scoped(address, port, index),
            (_, IpVersions::V4) => (Ipv4Addr::UNSPECIFIED, port).into(),
            (_, IpVersions::V6 | IpVersions::Both) => (Ipv6Addr::UNSPECIFIED, port).into(),
        }
    }

    /// Whether, on the same port, both may cover the same address. An
    /// address may come to be on any interface, so it overlaps a binding of
    /// one, except a link-local address, which stays apart on each.
    fn overlaps(&self, other: &Self) -> bool {
        let same_place = match (self.tie, other.tie) {
            (Tie::Host, _) | (_, Tie::Host) => true,
            (Tie::Interface(a, _), Tie::Interface(b, _)) => a == b,
            (Tie::Address(a, a_ip, _), Tie::Address(b, b_ip, _)) => {
                a_ip == b_ip && (a == b || !link_local(a_ip))
            }
            (Tie::Interface(a, _), Tie::Address(b, ip, _))
            | (Tie::Address(b, ip, _), Tie::Interface(a, _)) => a == b || !link_local(ip),
        };
        same_place && self.versions.overlap(other.versions)
    }
}

#[cfg(test)]
mod tests;
