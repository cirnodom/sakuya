//! A socket with the receive function of its provider.

use core::{net::SocketAddr, ptr};
use std::{
    io,
    os::windows::io::{AsSocket, BorrowedSocket},
};

use snafu::{ResultExt, Snafu};
use tokio::{io::Interest, net::UdpSocket};
use windows_sys::{
    Win32::{
        Networking::WinSock::{
            LPFN_WSARECVMSG, LPWSAOVERLAPPED_COMPLETION_ROUTINE, MSG_BCAST, MSG_CTRUNC, MSG_MCAST,
            MSG_TRUNC, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR_INET, SOCKET, WSABUF,
            WSAEAFNOSUPPORT, WSAEMSGSIZE, WSAID_WSARECVMSG, WSAIoctl, WSAMSG,
        },
        System::IO::OVERLAPPED,
    },
    core::GUID,
};

use crate::{
    address::from_system,
    control::{Arrival, CONTROL_SPACE, ControlBuffer, Controls},
    options::{check, last_error, raw},
};

type ReceiveMessage = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

/// A socket could not be made a [`MessageSocket`].
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum AdoptSocketError {
    /// The socket could not be made non-blocking.
    #[snafu(display("could not make the socket non-blocking"))]
    Nonblocking {
        /// The error of the system.
        source: io::Error,
    },
    /// The provider of the socket has no `WSARecvMsg`.
    #[snafu(display("could not find the function that receives control messages"))]
    FindReceive {
        /// The error of the system.
        source: io::Error,
    },
    /// The runtime could not take the socket.
    #[snafu(display("could not register the socket with the runtime"))]
    Register {
        /// The error of the system.
        source: io::Error,
    },
}

/// A UDP socket that receives datagrams with their control messages.
#[derive(Debug)]
pub struct MessageSocket {
    socket: UdpSocket,
    /// `WSARecvMsg` of the provider of `socket`, and of no other one: a call
    /// with a socket of another provider is undefined. So the two are kept
    /// together, and nothing gives the socket out mutably.
    receive: ReceiveMessage,
}

/// One datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// How many bytes of the buffer it filled.
    pub length: usize,
    /// Who sent it.
    pub peer: SocketAddr,
    /// Where it arrived, if the socket was told to say.
    pub arrival: Option<Arrival>,
    /// The two ECN bits, if the socket was told to say.
    pub ecn: Option<u8>,
    /// It was sent to a broadcast or multicast address.
    pub to_group: bool,
}

impl MessageSocket {
    /// Registers `socket` with the runtime.
    ///
    /// # Errors
    ///
    /// See [`AdoptSocketError`].
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver enabled.
    pub fn from_std(socket: std::net::UdpSocket) -> Result<Self, AdoptSocketError> {
        socket.set_nonblocking(true).context(NonblockingSnafu)?;
        let receive = find_receive(socket.as_socket()).context(FindReceiveSnafu)?;
        let socket = UdpSocket::from_std(socket).context(RegisterSnafu)?;
        Ok(Self { socket, receive })
    }

    /// The socket, for everything but receiving.
    #[must_use]
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Receives one datagram into `buffer` if there is one. One that does not fit
    /// is lost, with the error `WSAEMSGSIZE`; if only its control messages do not
    /// fit, it is received without them.
    ///
    /// # Errors
    ///
    /// `WouldBlock` when there is none; otherwise the error of the system.
    pub fn try_receive(&self, buffer: &mut [u8]) -> io::Result<Received> {
        self.socket
            .try_io(Interest::READABLE, || self.receive(buffer))
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<Received> {
        let mut peer = SOCKADDR_INET::default();
        let mut control = ControlBuffer([0; CONTROL_SPACE]);
        let mut data = WSABUF {
            len: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
            buf: buffer.as_mut_ptr(),
        };
        let mut message = WSAMSG {
            name: (&raw mut peer).cast(),
            namelen: size_of::<SOCKADDR_INET>() as i32,
            lpBuffers: &raw mut data,
            dwBufferCount: 1,
            Control: WSABUF {
                len: CONTROL_SPACE as u32,
                buf: control.0.as_mut_ptr(),
            },
            dwFlags: 0,
        };
        let mut length = 0;
        // SAFETY: `receive` is the function of this socket's provider, and the
        // socket is open while `self` is. Each pointer in the message is to
        // memory that is writable for the length beside it and that nothing
        // else uses during the call; without an OVERLAPPED the call keeps none
        // of them. The control buffer is aligned for its headers.
        let result = unsafe {
            (self.receive)(
                raw(self.socket.as_socket()),
                &raw mut message,
                &raw mut length,
                ptr::null_mut(),
                None,
            )
        };
        let mut filled = usize::try_from(message.Control.len).unwrap_or(usize::MAX);
        if result != 0 {
            let error = last_error();
            let only_control = message.dwFlags & (MSG_CTRUNC | MSG_TRUNC) == MSG_CTRUNC;
            if error.raw_os_error() != Some(WSAEMSGSIZE) || !only_control {
                return Err(error);
            }
            filled = 0;
        }
        // The system writes the length it needed, which can be more than there
        // is.
        let controls = Controls::parse(&control.0[..filled.min(CONTROL_SPACE)]);
        // SAFETY: it was all zero, and the system wrote at most an address to it.
        let peer = unsafe { from_system(&peer) }
            .ok_or_else(|| io::Error::from_raw_os_error(WSAEAFNOSUPPORT))?;
        Ok(Received {
            length: usize::try_from(length)
                .unwrap_or(usize::MAX)
                .min(buffer.len()),
            peer,
            arrival: controls.arrival,
            ecn: controls.ecn,
            to_group: message.dwFlags & (MSG_BCAST | MSG_MCAST) != 0,
        })
    }
}

fn find_receive(socket: BorrowedSocket<'_>) -> io::Result<ReceiveMessage> {
    let wanted = WSAID_WSARECVMSG;
    let mut function: LPFN_WSARECVMSG = None;
    let mut returned = 0;
    // SAFETY: the socket is open while it is borrowed. The input is a GUID and
    // the output a nullable function pointer, both of the sizes given, and both
    // outlive the call; without an OVERLAPPED the call keeps no pointer. What
    // the system writes for this GUID is a function of the type of
    // LPFN_WSARECVMSG.
    let result = unsafe {
        WSAIoctl(
            raw(socket),
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const wanted).cast(),
            size_of::<GUID>() as u32,
            (&raw mut function).cast(),
            size_of::<LPFN_WSARECVMSG>() as u32,
            &raw mut returned,
            ptr::null_mut(),
            None,
        )
    };
    check(result)?;
    function.ok_or_else(|| io::ErrorKind::Unsupported.into())
}
