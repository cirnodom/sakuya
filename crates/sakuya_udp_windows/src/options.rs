//! The socket options the standard library and socket2 do not have.

use core::ptr;
use std::{
    io,
    os::windows::io::{AsRawSocket, BorrowedSocket},
};

use windows_sys::Win32::Networking::WinSock::{
    IP_MTU_DISCOVER, IP_PKTINFO, IP_PMTUDISC_PROBE, IP_RECVECN, IPPROTO_IP, IPPROTO_IPV6,
    IPPROTO_UDP, IPV6_MTU_DISCOVER, IPV6_PKTINFO, IPV6_RECVECN, SIO_UDP_CONNRESET,
    SIO_UDP_NETRESET, SO_EXCLUSIVEADDRUSE, SOCKET, SOL_SOCKET, UDP_SEND_MSG_SIZE, WSAGetLastError,
    WSAIoctl, getsockopt, setsockopt,
};

use crate::IpVersion;

/// Has no other socket bound to the same address and port as `socket`, whatever
/// options that one has. Must be set before the bind.
///
/// While `socket` is bound to one address, a socket without this option can still
/// be bound to the port on all addresses. It gets no datagram that is sent to
/// the address of `socket`.
///
/// # Errors
///
/// The error of the system.
pub fn set_exclusive_address_use(socket: BorrowedSocket<'_>) -> io::Result<()> {
    set(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)
}

/// Has the system refuse datagrams larger than the MTU of the interface
/// (`WSAEMSGSIZE`), and neither fragment them nor heed a path MTU it learned.
///
/// # Errors
///
/// The error of the system; one without the option says `WSAENOPROTOOPT` or
/// `WSAEINVAL`.
pub fn set_path_mtu_probe(socket: BorrowedSocket<'_>, version: IpVersion) -> io::Result<()> {
    let (level, name) = match version {
        IpVersion::V4 => (IPPROTO_IP, IP_MTU_DISCOVER),
        IpVersion::V6 => (IPPROTO_IPV6, IPV6_MTU_DISCOVER),
    };
    set(socket, level, name, IP_PMTUDISC_PROBE.cast_unsigned())
}

/// Has received datagrams tell their ECN codepoint, also when it is zero.
///
/// # Errors
///
/// The error of the system.
pub fn set_receive_ecn(socket: BorrowedSocket<'_>, version: IpVersion) -> io::Result<()> {
    match version {
        IpVersion::V4 => set(socket, IPPROTO_IP, IP_RECVECN, 1),
        IpVersion::V6 => set(socket, IPPROTO_IPV6, IPV6_RECVECN, 1),
    }
}

/// Has received datagrams tell the address and the interface they arrived at.
///
/// # Errors
///
/// The error of the system.
pub fn set_receive_packet_info(socket: BorrowedSocket<'_>, version: IpVersion) -> io::Result<()> {
    match version {
        IpVersion::V4 => set(socket, IPPROTO_IP, IP_PKTINFO, 1),
        IpVersion::V6 => set(socket, IPPROTO_IPV6, IPV6_PKTINFO, 1),
    }
}

/// Stops the system from failing a receive because an earlier datagram had an
/// ICMP error in answer (`WSAECONNRESET`, `WSAENETRESET`).
///
/// # Errors
///
/// The error of the system.
pub fn ignore_icmp_errors(socket: BorrowedSocket<'_>) -> io::Result<()> {
    for control in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let off = 0_u32;
        let mut returned = 0;
        // SAFETY: the socket is open while it is borrowed. The input is a BOOL
        // that outlives the call, there is no output, and without an
        // OVERLAPPED the call keeps no pointer.
        let result = unsafe {
            WSAIoctl(
                raw(socket),
                control,
                (&raw const off).cast(),
                4,
                ptr::null_mut(),
                0,
                &raw mut returned,
                ptr::null_mut(),
                None,
            )
        };
        check(result)?;
    }
    Ok(())
}

/// Whether the system can split one send into datagrams (`UDP_SEND_MSG_SIZE`).
#[must_use]
pub fn segments_sends(socket: BorrowedSocket<'_>) -> bool {
    get(socket, IPPROTO_UDP, UDP_SEND_MSG_SIZE).is_ok()
}

/// Reads an option whose value is a DWORD.
fn get(socket: BorrowedSocket<'_>, level: i32, name: i32) -> io::Result<u32> {
    let mut value = 0_u32;
    let mut length = 4;
    // SAFETY: the socket is open while it is borrowed; the value is four
    // writable bytes, as the length says, and both outlive the call.
    let result = unsafe {
        getsockopt(
            raw(socket),
            level,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    check(result).map(|()| value)
}

/// Sets an option whose value is a DWORD.
fn set(socket: BorrowedSocket<'_>, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: the socket is open while it is borrowed; the value is four
    // readable bytes, as the length says, and outlives the call.
    let result = unsafe { setsockopt(raw(socket), level, name, (&raw const value).cast(), 4) };
    check(result)
}

pub(crate) fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// The error of the Winsock call this thread made last.
pub(crate) fn last_error() -> io::Error {
    // SAFETY: it only reads a value of this thread.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub(crate) fn raw(socket: BorrowedSocket<'_>) -> SOCKET {
    // The same handle, and as wide: std has it as u64 on 64-bit systems.
    socket.as_raw_socket() as SOCKET
}

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket, os::windows::io::AsSocket};

    use super::*;

    #[test]
    fn the_options_of_either_version_are_set() {
        for (address, version, level, discover, ecn, info) in [
            (
                "127.0.0.1:0",
                IpVersion::V4,
                IPPROTO_IP,
                IP_MTU_DISCOVER,
                IP_RECVECN,
                IP_PKTINFO,
            ),
            (
                "[::1]:0",
                IpVersion::V6,
                IPPROTO_IPV6,
                IPV6_MTU_DISCOVER,
                IPV6_RECVECN,
                IPV6_PKTINFO,
            ),
        ] {
            let socket = UdpSocket::bind(address).unwrap();
            let socket = socket.as_socket();
            set_path_mtu_probe(socket, version).unwrap();
            set_receive_ecn(socket, version).unwrap();
            set_receive_packet_info(socket, version).unwrap();
            assert_eq!(
                get(socket, level, discover).unwrap(),
                IP_PMTUDISC_PROBE.cast_unsigned(),
                "{address}"
            );
            assert_eq!(get(socket, level, ecn).unwrap(), 1, "{address}");
            assert_eq!(get(socket, level, info).unwrap(), 1, "{address}");
        }
    }
}
