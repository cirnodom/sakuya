//! What a binding is asked to cover.

use core::{fmt, net::IpAddr, num::NonZeroU32};

/// The number the kernel gave an interface: it names one interface while
/// that interface exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceIndex(NonZeroU32);

impl InterfaceIndex {
    /// The interface with the number `index`; `None` for zero, which stands for
    /// no interface.
    #[must_use]
    pub fn new(index: u32) -> Option<Self> {
        NonZeroU32::new(index).map(Self)
    }

    /// The number.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for InterfaceIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An interface as a request names it. The driver looks it up when it takes
/// the request; the binding then follows the interface found, whatever its
/// name becomes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum InterfaceSelector {
    /// The interface that has this name now. On Windows it is the name of the
    /// connection, which people see and can change: the `Name` that
    /// `Get-NetAdapter` shows, such as `Ethernet 2`.
    Name(String),
    /// The interface that has this number now.
    Index(InterfaceIndex),
}

impl fmt::Display for InterfaceSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => name.fmt(f),
            Self::Index(index) => write!(f, "number {index}"),
        }
    }
}

/// The IP versions a binding covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpVersions {
    /// Only IPv4.
    V4,
    /// Only IPv6.
    V6,
    /// Both, on one socket.
    Both,
}

impl IpVersions {
    /// The version of `address` alone.
    pub(crate) fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub(crate) fn include(self, address: IpAddr) -> bool {
        self.overlap(Self::of(address))
    }

    pub(crate) fn overlap(self, other: Self) -> bool {
        self == Self::Both || other == Self::Both || self == other
    }
}

/// Which local addresses a binding covers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum UdpBindingScope {
    /// One address. The binding ends when the address leaves its interface.
    Address {
        /// The address: a specific unicast one, not an IPv4 address mapped
        /// into IPv6.
        address: IpAddr,
        /// The interface that has the address. It can be left out when only
        /// one has it, but not for a link-local address, which every
        /// interface can have.
        interface: Option<InterfaceSelector>,
    },
    /// The addresses of one interface, as they come and go. The binding ends
    /// when the interface is gone. It takes what arrives on that interface alone,
    /// also where the system would give it what arrives for these addresses on
    /// others, as macOS does.
    Interface {
        /// The interface.
        interface: InterfaceSelector,
        /// The IP versions of the addresses.
        versions: IpVersions,
    },
    /// The addresses of every interface of the host, as interfaces and
    /// addresses come and go.
    Host {
        /// The IP versions of the addresses.
        versions: IpVersions,
    },
}

/// What a [`UdpLinkDriver`](crate::UdpLinkDriver) is asked to bind.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UdpBindingRequest {
    /// The local addresses.
    pub scope: UdpBindingScope,
    /// The local port; zero lets the system choose one. On macOS, one below 1024
    /// takes root.
    pub port: u16,
}

impl UdpBindingRequest {
    /// Asks for `address`, on the one interface that has it.
    #[must_use]
    pub fn address(address: IpAddr, port: u16) -> Self {
        Self {
            scope: UdpBindingScope::Address {
                address,
                interface: None,
            },
            port,
        }
    }

    /// Asks for the addresses of `interface`.
    #[must_use]
    pub fn interface(interface: InterfaceSelector, versions: IpVersions, port: u16) -> Self {
        Self {
            scope: UdpBindingScope::Interface {
                interface,
                versions,
            },
            port,
        }
    }

    /// Asks for the addresses of the whole host.
    #[must_use]
    pub fn host(versions: IpVersions, port: u16) -> Self {
        Self {
            scope: UdpBindingScope::Host { versions },
            port,
        }
    }
}
