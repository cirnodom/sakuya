//! `SOCKADDR_INET` and the addresses of the standard library.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

/// `None` for a family other than IPv4 and IPv6.
///
/// # Safety
///
/// Every byte of `system` is initialized, as in a default one that the system
/// may have written to since.
pub(crate) unsafe fn from_system(system: &SOCKADDR_INET) -> Option<SocketAddr> {
    // SAFETY: the caller promises that the family and the address are there.
    let ip = unsafe { ip_from_system(system) }?;
    Some(match ip {
        IpAddr::V4(ip) => {
            // SAFETY: the bytes are initialized, and any are a port.
            let port = unsafe { system.Ipv4.sin_port };
            SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(port)))
        }
        IpAddr::V6(ip) => {
            // SAFETY: the bytes are initialized, and any are a value of it.
            let v6 = unsafe { system.Ipv6 };
            // SAFETY: both variants of the scope are the same four bytes.
            let scope = unsafe { v6.Anonymous.sin6_scope_id };
            SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                scope,
            ))
        }
    })
}

/// `None` for a family other than IPv4 and IPv6. Reads the family and the IP
/// address only: a report of a change need not have the rest set.
///
/// # Safety
///
/// The family is initialized, and so is the IP address of that family.
pub(crate) unsafe fn ip_from_system(system: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family is the first field of every variant, and the caller
    // promises that it is initialized.
    match unsafe { system.si_family } {
        AF_INET => {
            // SAFETY: the caller promises that these four bytes are
            // initialized; every variant of the address is the same four.
            let ip = unsafe { system.Ipv4.sin_addr.S_un.S_addr };
            Some(Ipv4Addr::from(ip.to_ne_bytes()).into())
        }
        AF_INET6 => {
            // SAFETY: the caller promises that these 16 bytes are initialized;
            // every variant of the address is the same 16.
            let ip = unsafe { system.Ipv6.sin6_addr.u.Byte };
            Some(Ipv6Addr::from(ip).into())
        }
        _ => None,
    }
}
