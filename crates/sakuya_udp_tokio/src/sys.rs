//! The system calls of Linux: opening a socket with its options, and
//! receiving and sending a datagram or a GSO batch with control messages.
//! Reading the interfaces and routes is in [`rtnetlink`].

mod rtnetlink;

use std::{
    ffi::OsString,
    hash::{BuildHasher, RandomState},
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

use nix::{
    errno::Errno,
    libc,
    sys::socket::{
        AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockProtocol,
        SockType, SockaddrStorage, bind, getsockname, getsockopt, recvmsg, sendmsg, setsockopt,
        socket, sockopt,
    },
};
use rustix::net::{
    netdevice::{index_to_name, name_to_index},
    sockopt::{
        Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover, set_ipv6_freebind,
        set_ipv6_mtu_discover,
    },
};
use sakuya_link::EcnCodepoint;
use snafu::ResultExt;

pub(crate) use self::rtnetlink::NetworkWatch;
use crate::{
    driver::{
        BindError, CreateSnafu, DualStackSnafu, Ipv4PacketInfoSnafu, Ipv6PacketInfoSnafu,
        LocalAddressSnafu, link_local,
    },
    request::InterfaceIndex,
};

/// The most bytes one receive takes: a GRO batch is at most 64 KiB.
pub(crate) const RECEIVE_SIZE: usize = 1 << 16;

/// The most datagrams one GSO send carries (`UDP_MAX_SEGMENTS`).
pub(crate) const MAX_GSO_SEGMENTS: usize = 64;

/// The most bytes one GSO send carries: one UDP payload over IPv4.
pub(crate) const MAX_GSO_BYTES: usize = 65_507;

/// The receive buffer a socket asks for, in bytes, when the buffer it starts
/// with is smaller: room for bursts that arrive while the endpoint is still
/// handling the last batch.
///
/// A new Linux socket starts with `net.core.rmem_default`; a request is capped
/// at `net.core.rmem_max` and then doubled. With both at the common default of
/// 212 992 bytes the socket ends up with 425 984 bytes, with `rmem_max` at
/// 4 MiB with 8 MiB. Where `rmem_default` is more than twice `rmem_max` the
/// request shrinks the buffer. On a 1 Gbit/s, 80 ms path, with `rmem_max` at
/// 4 MiB, a client left at the 212 992-byte default dropped datagrams in its
/// socket in 17 of 30 runs and with this request in none.
const RECEIVE_BUFFER_REQUEST: usize = 4 << 20;

/// A socket a binding needs.
pub(crate) struct SocketRequest {
    /// The address to bind; the unspecified one for a binding of more than
    /// one address.
    pub(crate) address: SocketAddr,
    /// For the unspecified IPv6 address: take IPv4 too.
    pub(crate) dual_stack: bool,
    /// The one interface it sends and receives on.
    pub(crate) device: Option<InterfaceIndex>,
}

/// A socket just opened, with what its options turned out to allow.
pub(crate) struct Opened {
    pub(crate) socket: std::net::UdpSocket,
    pub(crate) local: SocketAddr,
    /// IPv4 datagrams leave with DF set and the kernel's PMTU ignored.
    pub(crate) no_fragment_v4: bool,
    /// IPv6 datagrams are never fragmented locally and the kernel's PMTU is
    /// ignored.
    pub(crate) no_fragment_v6: bool,
}

/// Opens a non-blocking UDP socket as `request` says.
///
/// Options that only improve what the socket reports, how it batches or how
/// much it holds are set when the kernel allows them and left otherwise: DF,
/// reading ECN, GRO, a larger receive buffer.
pub(crate) fn open(request: &SocketRequest) -> Result<Opened, BindError> {
    let address = request.address;
    let fd = match request.device {
        Some(interface) => create_on(address, interface)?,
        None => create(address)
            .map_err(io::Error::from)
            .context(CreateSnafu)?,
    };
    let takes_v6 = address.is_ipv6();
    let takes_v4 = !takes_v6 || request.dual_stack;
    if takes_v6 {
        setsockopt(&fd, sockopt::Ipv6V6Only, &!request.dual_stack)
            .map_err(io::Error::from)
            .context(DualStackSnafu)?;
    }

    let no_fragment_v4 = takes_v4 && set_ip_mtu_discover(&fd, Ipv4PathMtuDiscovery::PROBE).is_ok();
    let no_fragment_v6 =
        takes_v6 && set_ipv6_mtu_discover(&fd, Ipv6PathMtuDiscovery::PROBE).is_ok();
    if takes_v4 {
        let _ = setsockopt(&fd, sockopt::IpRecvTos, &true);
    }
    if takes_v6 {
        let _ = setsockopt(&fd, sockopt::Ipv6RecvTClass, &true);
    }
    if takes_v4 {
        setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv4PacketInfoSnafu)?;
    }
    if takes_v6 {
        setsockopt(&fd, sockopt::Ipv6RecvPacketInfo, &true)
            .map_err(io::Error::from)
            .context(Ipv6PacketInfoSnafu)?;
    }
    let _ = setsockopt(&fd, sockopt::UdpGroSegment, &true);
    if getsockopt(&fd, sockopt::RcvBuf).is_ok_and(|current| current < RECEIVE_BUFFER_REQUEST) {
        let _ = setsockopt(&fd, sockopt::RcvBuf, &RECEIVE_BUFFER_REQUEST);
    }

    bind(fd.as_raw_fd(), &SockaddrStorage::from(address)).map_err(|errno| match errno {
        Errno::EADDRINUSE => BindError::PortInUse { address },
        Errno::EADDRNOTAVAIL => BindError::AddressNotLocal {
            address: address.ip(),
        },
        errno => BindError::Bind {
            address,
            source: errno.into(),
        },
    })?;
    let local = getsockname::<SockaddrStorage>(fd.as_raw_fd())
        .map_err(io::Error::from)
        .context(LocalAddressSnafu)
        .map(|storage| socket_address(&storage).unwrap_or(address))?;
    Ok(Opened {
        socket: std::net::UdpSocket::from(fd),
        local,
        no_fragment_v4,
        no_fragment_v6,
    })
}

fn create(address: SocketAddr) -> Result<OwnedFd, Errno> {
    socket(
        match address {
            SocketAddr::V4(_) => AddressFamily::Inet,
            SocketAddr::V6(_) => AddressFamily::Inet6,
        },
        SockType::Datagram,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::Udp,
    )
}

/// Creates a socket for `address` that sends and receives on `interface` alone.
///
/// The kernel takes the interface by its name, which another one can get
/// meanwhile: the socket is used only if the name is still that interface's
/// afterwards. A process without privileges can give a socket an interface only
/// once, so each attempt has a new socket.
fn create_on(address: SocketAddr, interface: InterfaceIndex) -> Result<OwnedFd, BindError> {
    let failed = |source: io::Error| match source.kind() {
        io::ErrorKind::PermissionDenied => BindError::InterfaceNotPermitted { interface, source },
        _ => BindError::BindToInterface { interface, source },
    };
    loop {
        let fd = create(address)
            .map_err(io::Error::from)
            .context(CreateSnafu)?;
        let name = index_to_name(&fd, interface.get()).map_err(|errno| failed(errno.into()))?;
        match setsockopt(&fd, sockopt::BindToDevice, &OsString::from(&name)) {
            // The name is not in use any more: look for the new one.
            Err(Errno::ENODEV) => continue,
            result => result.map_err(|errno| failed(errno.into()))?,
        }
        if name_to_index(&fd, &name) == Ok(interface.get()) {
            return Ok(fd);
        }
    }
}

/// Whether `error`, of opening a socket on an interface, says that the interface
/// is gone.
pub(crate) fn is_gone(error: &io::Error) -> bool {
    error.raw_os_error() == Some(Errno::ENODEV as i32)
}

/// Opens a socket that sends for an IPv6 socket bound to the specific address
/// `bound`, from its port, and only through `interface`.
///
/// For a send with a given source address, the kernel takes an interface
/// given with it only as a preference: where a policy rule or a better route
/// leads elsewhere, the datagram leaves there. It keeps to the interface
/// only for a socket bound to it, which one becomes when it is bound to a
/// link-local address there.
///
/// Nothing arrives at this socket: its address is a random one that the
/// interface does not have. It is another address than `bound`, so both can have
/// the port.
pub(crate) fn open_sender(
    bound: SocketAddr,
    interface: InterfaceIndex,
) -> io::Result<std::net::UdpSocket> {
    let unused = RandomState::new().hash_one(interface);
    let unused = Ipv6Addr::from_bits((0xfe80 << 112) | u128::from(unused));
    let address = SocketAddrV6::new(unused, bound.port(), 0, interface.get());
    let address = SockaddrStorage::from(address);
    let fd = create(bound)?;
    setsockopt(&fd, sockopt::Ipv6V6Only, &true)?;
    set_ipv6_freebind(&fd, true)?;
    // Whether the main socket could be kept from fragmenting is what the
    // links report, so this one must be too.
    set_ipv6_mtu_discover(&fd, Ipv6PathMtuDiscovery::PROBE)?;
    bind(fd.as_raw_fd(), &address)?;
    Ok(fd.into())
}

/// What one receive gave: `len` bytes from `peer`, in segments of `stride`
/// bytes (the last may be shorter) when GRO joined several datagrams.
pub(crate) struct Received {
    pub(crate) len: usize,
    pub(crate) stride: usize,
    pub(crate) peer: SocketAddr,
    /// The local address the datagrams arrived at, and the interface.
    pub(crate) arrival: Option<(IpAddr, InterfaceIndex)>,
    /// The ECN codepoint of the datagrams' IP header, when the kernel
    /// reported it: GRO joins only datagrams with the same one.
    pub(crate) ecn: Option<EcnCodepoint>,
    /// The datagrams were sent to a broadcast or multicast address, not to
    /// the local address alone.
    pub(crate) to_group: bool,
}

impl Received {
    /// Whether a reply can go back: the datagrams came from a unicast
    /// address and port and were sent to this side alone.
    ///
    /// The kernel refuses to send to port 0, or from a broadcast or
    /// multicast address, with the same `EINVAL` that a socket gives when
    /// it cannot segment or mark ECN, so such datagrams get no link.
    pub(crate) fn replyable(&self) -> bool {
        !self.to_group && unicast(self.peer)
    }
}

/// Whether `address` is a unicast address and port a datagram can be sent
/// to.
fn unicast(address: SocketAddr) -> bool {
    let ip = address.ip();
    let group = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    address.port() != 0 && !ip.is_unspecified() && !group
}

/// The control message space one receive needs: the local address, the
/// traffic class or TOS, and the GRO segment size, with room to spare.
pub(crate) fn control_space() -> Vec<u8> {
    nix::cmsg_space!(
        libc::in6_pktinfo,
        libc::in_pktinfo,
        libc::c_int,
        libc::c_int,
        libc::c_int
    )
}

/// Receives once into `buffer`; `control` is the space for control
/// messages.
///
/// A receive whose control messages did not fit, which the space of
/// [`control_space`] does not allow, reports neither the local address nor
/// ECN.
pub(crate) fn receive(
    fd: BorrowedFd<'_>,
    buffer: &mut [u8],
    control: &mut [u8],
) -> Result<Received, Errno> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrStorage>(
        fd.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::empty(),
    )?;
    let peer = message
        .address
        .as_ref()
        .and_then(socket_address)
        .ok_or(Errno::EAFNOSUPPORT)?;
    let mut received = Received {
        len: message.bytes,
        stride: message.bytes,
        peer: canonical(peer),
        arrival: None,
        ecn: None,
        to_group: false,
    };
    let messages = message.cmsgs();
    // The space of `control_space` holds every control message the socket
    // asks for, so they are never truncated.
    debug_assert!(messages.is_ok(), "the control messages were truncated");
    if let Ok(messages) = messages {
        for control in messages {
            match control {
                ControlMessageOwned::Ipv4PacketInfo(info) => {
                    // The header's destination differs from the local
                    // address of the arrival for a broadcast or multicast.
                    let to = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
                    let local = Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
                    received.to_group |= to != local;
                    let interface = InterfaceIndex::new(info.ipi_ifindex.cast_unsigned());
                    received.arrival = interface.map(|interface| (IpAddr::V4(to), interface));
                }
                ControlMessageOwned::Ipv6PacketInfo(info) => {
                    let to = canonical_ip(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                    received.to_group |= to.is_multicast();
                    let interface = InterfaceIndex::new(info.ipi6_ifindex);
                    received.arrival = interface.map(|interface| (to, interface));
                }
                ControlMessageOwned::Ipv4Tos(tos) => received.ecn = Some(ecn_codepoint(tos)),
                ControlMessageOwned::Ipv6TClass(class) => {
                    received.ecn = Some(ecn_codepoint(class.to_le_bytes()[0]));
                }
                ControlMessageOwned::UdpGroSegments(size) => {
                    if let Ok(size @ 1..) = usize::try_from(size) {
                        received.stride = size;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(received)
}

/// One send: `payloads` in order to `peer`, as one datagram or, with
/// `segment`, as a GSO batch of datagrams of that size.
pub(crate) struct Send<'a> {
    pub(crate) payloads: &'a [IoSlice<'a>],
    pub(crate) peer: SocketAddr,
    /// The ECN bits to set; `None` leaves the TOS or traffic class alone.
    pub(crate) ecn: Option<u8>,
    /// The local address to send from.
    pub(crate) local_ip: IpAddr,
    /// The interface to send through.
    pub(crate) interface: InterfaceIndex,
    pub(crate) segment: Option<u16>,
    /// The socket is IPv6, so IPv4 peers are reached at their mapped
    /// address.
    pub(crate) ipv6_socket: bool,
}

/// Sends once.
pub(crate) fn send(fd: BorrowedFd<'_>, send: &Send<'_>) -> Result<(), Errno> {
    let v4_peer = send.peer.is_ipv4();
    let destination = match (send.peer, send.ipv6_socket) {
        (SocketAddr::V4(peer), true) => SocketAddr::V6(SocketAddrV6::new(
            peer.ip().to_ipv6_mapped(),
            peer.port(),
            0,
            0,
        )),
        (peer, _) => peer,
    };
    let tos = send.ecn.unwrap_or(0);
    let class = libc::c_int::from(tos);
    let segment = send.segment.unwrap_or(0);
    let v4_info = match send.local_ip {
        IpAddr::V4(ip) => Some(libc::in_pktinfo {
            ipi_ifindex: send.interface.get().cast_signed(),
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        }),
        IpAddr::V6(_) => None,
    };
    let v6_info = match send.local_ip {
        IpAddr::V6(ip) => Some(libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: ip.octets(),
            },
            ipi6_ifindex: send.interface.get(),
        }),
        IpAddr::V4(_) => None,
    };
    let mut controls = Vec::with_capacity(3);
    if send.ecn.is_some() {
        controls.push(if v4_peer {
            ControlMessage::Ipv4Tos(&tos)
        } else {
            ControlMessage::Ipv6TClass(&class)
        });
    }
    if let Some(info) = &v4_info {
        controls.push(ControlMessage::Ipv4PacketInfo(info));
    }
    if let Some(info) = &v6_info {
        controls.push(ControlMessage::Ipv6PacketInfo(info));
    }
    if send.segment.is_some() {
        controls.push(ControlMessage::UdpGsoSegments(&segment));
    }
    sendmsg(
        fd.as_raw_fd(),
        send.payloads,
        &controls,
        MsgFlags::empty(),
        Some(&SockaddrStorage::from(destination)),
    )
    .map(drop)
}

/// Whether an error of a socket call means the socket can do nothing more.
///
/// The rest are transient or concern one datagram: a full buffer, a
/// datagram too large, an ICMP error reported on the socket.
pub(crate) fn is_fatal(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::EBADF | Errno::ENOTSOCK | Errno::EFAULT | Errno::EOPNOTSUPP
    )
}

fn socket_address(storage: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = storage.as_sockaddr_in() {
        Some(SocketAddr::V4(SocketAddrV4::from(*v4)))
    } else {
        storage
            .as_sockaddr_in6()
            .map(|v6| SocketAddr::V6(SocketAddrV6::from(*v6)))
    }
}

/// An IPv4 address mapped into IPv6 as the IPv4 address it is. An IPv6
/// address keeps its scope if it is link-local, where the scope tells apart
/// the same address on different interfaces, and drops its flow label, which
/// does not name the peer.
pub(crate) fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => {
                let scope = if link_local(address.ip()) {
                    v6.scope_id()
                } else {
                    0
                };
                SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, scope))
            }
        },
        SocketAddr::V4(_) => address,
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn ecn_codepoint(tos: u8) -> EcnCodepoint {
    match tos & 0b11 {
        0b00 => EcnCodepoint::NotEct,
        0b01 => EcnCodepoint::Ect1,
        0b10 => EcnCodepoint::Ect0,
        _ => EcnCodepoint::Ce,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapped_address_is_the_ipv4_address_and_ipv6_keeps_its_scope() {
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
            443,
            7,
            0,
        ));
        assert_eq!(canonical(mapped), SocketAddr::from(([192, 0, 2, 1], 443)));
        let link_local = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        assert_eq!(
            canonical(SocketAddr::V6(link_local)),
            SocketAddr::V6(SocketAddrV6::new(*link_local.ip(), 443, 0, 3))
        );
        let global = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 7, 3);
        assert_eq!(
            canonical(SocketAddr::V6(global)),
            SocketAddr::V6(SocketAddrV6::new(*global.ip(), 443, 0, 0))
        );
    }

    fn received(peer: SocketAddr, to_group: bool) -> Received {
        Received {
            len: 0,
            stride: 0,
            peer,
            arrival: None,
            ecn: None,
            to_group,
        }
    }

    #[test]
    fn only_datagrams_from_a_unicast_peer_to_this_side_alone_can_be_replied_to() {
        let peer = SocketAddr::from(([192, 0, 2, 1], 4433));
        assert!(received(peer, false).replyable());
        assert!(!received(peer, true).replyable());
        for unreplyable in [
            SocketAddr::from(([192, 0, 2, 1], 0)),
            SocketAddr::from(([0, 0, 0, 0], 4433)),
            SocketAddr::from(([255, 255, 255, 255], 4433)),
            SocketAddr::from(([224, 0, 0, 1], 4433)),
            "[ff02::1]:4433".parse().unwrap(),
            "[::]:4433".parse().unwrap(),
        ] {
            assert!(!received(unreplyable, false).replyable(), "{unreplyable}");
        }
    }

    fn net_core(name: &str) -> Option<usize> {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    #[test]
    fn a_socket_asks_for_a_larger_receive_buffer_up_to_what_the_system_allows() {
        let opened = open(&SocketRequest {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            dual_stack: false,
            device: None,
        })
        .unwrap();
        let actual = getsockopt(&opened.socket, sockopt::RcvBuf).unwrap();
        // A new socket reports `rmem_default` as it is; after a request it
        // reports twice what was granted, the request capped at `rmem_max`.
        if let (Some(default), Some(max)) = (net_core("rmem_default"), net_core("rmem_max")) {
            if default < RECEIVE_BUFFER_REQUEST {
                let granted = 2 * RECEIVE_BUFFER_REQUEST.min(max);
                assert!(actual >= granted, "{actual} < {granted}");
            } else {
                assert_eq!(actual, default);
            }
        }
    }
}
