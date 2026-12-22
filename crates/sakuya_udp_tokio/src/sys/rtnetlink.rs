//! The kernel's routing socket (rtnetlink): reading the interfaces and their
//! addresses, and hearing of their changes.

use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    sync::Mutex,
};

use nix::{
    errno::Errno,
    libc,
    sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvmsg,
        send, socket,
    },
};
use tokio::io::{Interest, unix::AsyncFd};

use crate::{
    network::{InterfaceAddress, InterfaceFacts, InterfaceIndex, Interfaces, Report, Update},
    shared::lock,
};

/// The most bytes of messages one receive takes. The kernel sends reads of
/// everything in pieces of at most 32 KiB.
const RECEIVE_SIZE: usize = 1 << 16;

/// How many times a read of everything starts over because the interfaces
/// changed meanwhile.
const READ_ATTEMPTS: usize = 8;

const HEADER_SIZE: usize = size_of::<libc::nlmsghdr>();
const LINK_BODY_SIZE: usize = size_of::<libc::ifinfomsg>();
/// The size of the kernel's `struct ifaddrmsg`.
const ADDRESS_BODY_SIZE: usize = 8;
const ATTRIBUTE_HEADER_SIZE: usize = 4;

/// The kernel's reports of the changes of interfaces and addresses.
pub(crate) struct NetworkWatch {
    reports: AsyncFd<OwnedFd>,
    requests: Mutex<Requests>,
}

/// The socket on which everything is read.
struct Requests {
    socket: OwnedFd,
    sequence: u32,
}

impl NetworkWatch {
    /// # Panics
    ///
    /// Panics outside a tokio runtime with its IO driver on.
    pub(crate) fn open() -> io::Result<Self> {
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
        let reports = open_socket(groups.cast_unsigned())?;
        #[expect(
            deprecated,
            reason = "its replacement is unsafe, for types whose descriptor can change or \
                      close; an `OwnedFd` keeps the same one open until it is dropped"
        )]
        let reports = AsyncFd::with_interest(reports, Interest::READABLE)?;
        Ok(Self {
            reports,
            requests: Mutex::new(Requests {
                socket: open_socket(0)?,
                sequence: 0,
            }),
        })
    }

    /// Whether the runtime has seen reports arrive that [`take`](Self::take)
    /// has not used up.
    pub(crate) fn has_reports(&self) -> bool {
        self.reports.try_io(Interest::READABLE, |_| Ok(())).is_ok()
    }

    /// Waits until [`has_reports`](Self::has_reports). It never ends once the
    /// runtime shuts down.
    pub(crate) async fn readable(&self) {
        match self.reports.readable().await {
            Ok(mut ready) => ready.retain_ready(),
            Err(_) => core::future::pending().await,
        }
    }

    /// The next reports, or `None` once there are no more.
    pub(crate) fn take(&self) -> Option<Report> {
        self.reports
            .try_io(Interest::READABLE, |reports| {
                let mut buffer = vec![0; RECEIVE_SIZE];
                match receive(reports.as_fd(), &mut buffer) {
                    Ok(received) => Ok(Report::Updates(
                        Messages(&buffer[..received])
                            .filter_map(|message| message.update())
                            .collect(),
                    )),
                    Err(Errno::EINTR) => Ok(Report::Updates(Vec::new())),
                    // The socket had no room for some report, or the buffer
                    // for this one.
                    Err(Errno::ENOBUFS | Errno::EMSGSIZE) => Ok(Report::Missed),
                    // EAGAIN; no other error is known to occur.
                    Err(_) => Err(io::ErrorKind::WouldBlock.into()),
                }
            })
            .ok()
    }

    /// Reads every interface and address. The reports from before the read
    /// are used up: they would undo what it found.
    pub(crate) fn read_all(&self) -> io::Result<Interfaces> {
        let mut requests = lock(&self.requests);
        let mut buffer = vec![0; RECEIVE_SIZE];
        let mut attempt = 1;
        self.discard_reports(&mut buffer);
        loop {
            let mut interfaces = Interfaces::default();
            let whole = requests.read(libc::RTM_GETLINK, &mut buffer, &mut interfaces)?
                && requests.read(libc::RTM_GETADDR, &mut buffer, &mut interfaces)?;
            let changed = self.discard_reports(&mut buffer);
            if (whole && !changed) || attempt == READ_ATTEMPTS {
                return Ok(interfaces);
            }
            attempt += 1;
        }
    }

    /// Uses up the reports there are; whether there were any.
    fn discard_reports(&self, buffer: &mut [u8]) -> bool {
        let mut any = false;
        while matches!(
            receive(self.reports.as_fd(), buffer),
            Ok(_) | Err(Errno::EINTR | Errno::ENOBUFS | Errno::EMSGSIZE)
        ) {
            any = true;
        }
        any
    }
}

impl Requests {
    /// Asks for everything of one kind and puts it into `interfaces`; `false`
    /// when it changed while the kernel listed it.
    fn read(
        &mut self,
        kind: u16,
        buffer: &mut [u8],
        interfaces: &mut Interfaces,
    ) -> io::Result<bool> {
        self.sequence = self.sequence.wrapping_add(1);
        let request = dump_request(kind, self.sequence);
        send(self.socket.as_raw_fd(), &request, MsgFlags::empty())?;
        let mut whole = true;
        loop {
            // The kernel answers within the calls: there is always more to
            // receive until the message that ends the answer.
            let received = match receive(self.socket.as_fd(), buffer) {
                Err(Errno::EINTR) => continue,
                received => received?,
            };
            for message in Messages(&buffer[..received]) {
                if message.sequence != self.sequence {
                    continue;
                }
                whole &= message.flags & DUMP_INTERRUPTED == 0;
                match libc::c_int::from(message.kind) {
                    libc::NLMSG_DONE => return Ok(whole),
                    libc::NLMSG_ERROR => return Err(message.error().into()),
                    _ => {
                        if let Some(update) = message.update() {
                            interfaces.apply(update);
                        }
                    }
                }
            }
        }
    }
}

/// `NLM_F_DUMP_INTR` as the 16 bits it has in a header.
const DUMP_INTERRUPTED: u16 = 0x10;

/// A socket that gets the messages of `groups`.
fn open_socket(groups: u32) -> Result<OwnedFd, Errno> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))?;
    Ok(fd)
}

/// Receives messages of the kernel into `buffer` and gives their length.
/// Those another process sent count as none.
fn receive(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<usize, Errno> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<NetlinkAddr>(fd.as_raw_fd(), &mut slices, None, MsgFlags::empty())?;
    if message.flags.contains(MsgFlags::MSG_TRUNC) {
        return Err(Errno::EMSGSIZE);
    }
    let from_kernel = message.address.is_some_and(|address| address.pid() == 0);
    Ok(if from_kernel { message.bytes } else { 0 })
}

/// The request for everything of one kind: its header, and a body of zeros,
/// which asks for every interface and address family.
fn dump_request(kind: u16, sequence: u32) -> Vec<u8> {
    let body = if kind == libc::RTM_GETLINK {
        LINK_BODY_SIZE
    } else {
        ADDRESS_BODY_SIZE
    };
    let length = HEADER_SIZE + body;
    let flags = libc::NLM_F_REQUEST | libc::NLM_F_DUMP;
    let mut request = Vec::with_capacity(length);
    request.extend_from_slice(
        &u32::try_from(length)
            .expect("a short request")
            .to_ne_bytes(),
    );
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(
        &u16::try_from(flags)
            .expect("flags of 16 bits")
            .to_ne_bytes(),
    );
    request.extend_from_slice(&sequence.to_ne_bytes());
    request.resize(length, 0);
    request
}

/// The messages of one receive. What does not have the form of a message
/// ends them.
struct Messages<'a>(&'a [u8]);

struct Message<'a> {
    kind: u16,
    flags: u16,
    sequence: u32,
    body: &'a [u8],
}

impl<'a> Iterator for Messages<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Message<'a>> {
        let length = usize::try_from(read_u32(self.0, 0)?).ok()?;
        let message = Message {
            kind: read_u16(self.0, 4)?,
            flags: read_u16(self.0, 6)?,
            sequence: read_u32(self.0, 8)?,
            body: self.0.get(HEADER_SIZE..length)?,
        };
        self.0 = self.0.get(aligned(length)..).unwrap_or_default();
        Some(message)
    }
}

impl Message<'_> {
    /// The error a `NLMSG_ERROR` message carries.
    fn error(&self) -> Errno {
        let code = read_u32(self.body, 0).map_or(0, u32::cast_signed);
        Errno::from_raw(code.wrapping_neg())
    }

    /// The change of an interface or an address this message says, if it
    /// says one the links have a use for.
    fn update(&self) -> Option<Update> {
        match self.kind {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => self.link_update(),
            libc::RTM_NEWADDR | libc::RTM_DELADDR => self.address_update(),
            _ => None,
        }
    }

    /// Reads `struct ifinfomsg`: the family in byte 0, the index in bytes 4 to
    /// 7, the flags in bytes 8 to 11.
    fn link_update(&self) -> Option<Update> {
        // A bridge reports its ports in messages of its own family: one that
        // leaves the bridge is reported as removed, but is still there.
        if libc::c_int::from(*self.body.first()?) != libc::AF_UNSPEC {
            return None;
        }
        let index = InterfaceIndex::new(read_u32(self.body, 4)?)?;
        if self.kind == libc::RTM_DELLINK {
            return Some(Update::InterfaceGone(index));
        }
        let flags = read_u32(self.body, 8)?;
        let mtu = Attributes(self.body.get(LINK_BODY_SIZE..)?)
            .find(|attribute| attribute.kind == libc::IFLA_MTU)
            .and_then(|attribute| read_u32(attribute.value, 0))?;
        let facts = InterfaceFacts {
            mtu: usize::try_from(mtu).ok()?,
            loopback: flags & libc::IFF_LOOPBACK.cast_unsigned() != 0,
        };
        Some(Update::Interface(index, facts))
    }

    /// Reads `struct ifaddrmsg`: the family in byte 0, the prefix length in
    /// byte 1, the index in bytes 4 to 7.
    fn address_update(&self) -> Option<Update> {
        let family = libc::c_int::from(*self.body.first()?);
        let prefix_length = *self.body.get(1)?;
        let index = InterfaceIndex::new(read_u32(self.body, 4)?)?;
        let mut local = None;
        let mut prefix = None;
        for attribute in Attributes(self.body.get(ADDRESS_BODY_SIZE..)?) {
            match attribute.kind {
                libc::IFA_LOCAL => local = ip_address(family, attribute.value),
                libc::IFA_ADDRESS => prefix = ip_address(family, attribute.value),
                _ => {}
            }
        }
        // IPv4 always says the local address; IPv6 only where the other end
        // of the interface has an address of its own.
        let local = local.or(prefix)?;
        let address = InterfaceAddress {
            local,
            prefix: prefix.unwrap_or(local),
            prefix_length,
        };
        Some(if self.kind == libc::RTM_DELADDR {
            Update::AddressGone(index, address)
        } else {
            Update::Address(index, address)
        })
    }
}

/// The attributes that follow the body of a message.
struct Attributes<'a>(&'a [u8]);

struct Attribute<'a> {
    kind: u16,
    value: &'a [u8],
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Attribute<'a>> {
        let length = usize::from(read_u16(self.0, 0)?);
        let attribute = Attribute {
            kind: read_u16(self.0, 2)?,
            value: self.0.get(ATTRIBUTE_HEADER_SIZE..length)?,
        };
        self.0 = self.0.get(aligned(length)..).unwrap_or_default();
        Some(attribute)
    }
}

/// Messages and attributes start at multiples of 4 bytes.
fn aligned(length: usize) -> usize {
    length.next_multiple_of(4)
}

fn ip_address(family: libc::c_int, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        libc::AF_INET => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|bytes| Ipv4Addr::from(bytes).into()),
        libc::AF_INET6 => <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|bytes| Ipv6Addr::from(bytes).into()),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..at + 2)?;
    Some(u16::from_ne_bytes(bytes.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at + 4)?;
    Some(u32::from_ne_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests;
