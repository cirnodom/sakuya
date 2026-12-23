//! The messages of the kernel's routing socket about interfaces and addresses:
//! `struct if_msghdr` and `struct ifa_msghdr` of `<net/if.h>`, the second with
//! addresses after it.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::backlog::MessageRoom;
use crate::request::InterfaceIndex;

/// The room of messages: none about an interface or an address is longer than
/// 2048 bytes. Besides, each has the address it is said to come from. The two are
/// in up to 512, 512 and 2048 bytes of memory, an eighth of which is the least they
/// take.
pub(super) const ROOM: MessageRoom = MessageRoom {
    largest: 2048,
    besides: 16,
    least: (512 + 512 + 2048) / 8,
};

/// Where the kind is, in the header that all messages start with.
const KIND: usize = 3;
/// `RTM_NEWADDR`
const ADDRESS_NEW: u8 = 0xc;
/// `RTM_DELADDR`
const ADDRESS_GONE: u8 = 0xd;
/// `RTM_IFINFO`
const INTERFACE: u8 = 0xe;

/// Where a message about an interface or an address says which addresses follow,
/// its flags, and the number of the interface.
const PRESENT: usize = 4;
const FLAGS: usize = 8;
const INDEX: usize = 12;

/// Where the addresses of a message about an address start.
const ADDRESSES: usize = 20;
/// `RTAX_IFA`: the place of the interface's own address among them.
const OWN_ADDRESS: u32 = 5;

/// `IFF_UP`
const UP: u32 = 1;

/// The address families, and where a socket address of each has the address.
const INET: u8 = 2;
const INET_ADDRESS: usize = 4;
const INET6: u8 = 30;
const INET6_ADDRESS: usize = 8;

#[cfg(target_os = "macos")]
const _: () = {
    use core::mem::offset_of;

    use nix::libc;

    assert!(KIND == offset_of!(libc::rt_msghdr, rtm_type));
    assert!(ADDRESS_NEW as i32 == libc::RTM_NEWADDR);
    assert!(ADDRESS_GONE as i32 == libc::RTM_DELADDR);
    assert!(INTERFACE as i32 == libc::RTM_IFINFO);
    assert!(PRESENT == offset_of!(libc::ifa_msghdr, ifam_addrs));
    assert!(FLAGS == offset_of!(libc::if_msghdr, ifm_flags));
    assert!(INDEX == offset_of!(libc::if_msghdr, ifm_index));
    assert!(INDEX == offset_of!(libc::ifa_msghdr, ifam_index));
    assert!(ADDRESSES == size_of::<libc::ifa_msghdr>());
    assert!(OWN_ADDRESS as i32 == libc::RTAX_IFA);
    assert!(UP as i32 == libc::IFF_UP);
    assert!(INET as i32 == libc::AF_INET);
    assert!(INET_ADDRESS == offset_of!(libc::sockaddr_in, sin_addr));
    assert!(INET6 as i32 == libc::AF_INET6);
    assert!(INET6_ADDRESS == offset_of!(libc::sockaddr_in6, sin6_addr));
};

/// What a message says of the interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RouteMessage {
    /// An interface was taken down, or is down and something else about it is
    /// different.
    InterfaceDown(InterfaceIndex),
    /// An address left an interface.
    AddressGone(InterfaceIndex, IpAddr),
    /// Something that a new read of the interfaces shows.
    Changed,
}

impl RouteMessage {
    /// Reads one message; `None` for one that is not about an interface or its
    /// addresses. The socket also gets every change of a route, and the answers to
    /// what other processes ask about routes.
    pub(super) fn read(message: &[u8]) -> Option<Self> {
        let read = match *message.get(KIND)? {
            INTERFACE => interface_down(message),
            ADDRESS_GONE => address_gone(message),
            ADDRESS_NEW => None,
            _ => return None,
        };
        Some(read.unwrap_or(Self::Changed))
    }
}

fn interface_down(message: &[u8]) -> Option<RouteMessage> {
    let up = word(message, FLAGS)? & UP != 0;
    (!up).then_some(RouteMessage::InterfaceDown(index(message)?))
}

fn address_gone(message: &[u8]) -> Option<RouteMessage> {
    let present = word(message, PRESENT)?;
    let mut rest = message.get(ADDRESSES..)?;
    for place in 0..OWN_ADDRESS {
        if present & (1 << place) != 0 {
            // Each takes whole words, one that is empty too.
            let length = usize::from(*rest.first()?).max(1);
            rest = rest.get(length.next_multiple_of(4)..)?;
        }
    }
    if present & (1 << OWN_ADDRESS) == 0 {
        return None;
    }
    let own = rest.get(..usize::from(*rest.first()?))?;
    let address = match *own.get(1)? {
        INET => {
            let octets: [u8; 4] = *own.get(INET_ADDRESS..)?.first_chunk()?;
            Ipv4Addr::from(octets).into()
        }
        INET6 => {
            let octets: [u8; 16] = *own.get(INET6_ADDRESS..)?.first_chunk()?;
            without_scope(octets.into()).into()
        }
        _ => return None,
    };
    Some(RouteMessage::AddressGone(index(message)?, address))
}

/// `address` as the rest of the system writes it: the kernel keeps the number of
/// the interface inside a link-local one, in its second group.
pub(super) fn without_scope(address: Ipv6Addr) -> Ipv6Addr {
    let mut segments = address.segments();
    if address.is_unicast_link_local() {
        segments[1] = 0;
    }
    segments.into()
}

fn index(message: &[u8]) -> Option<InterfaceIndex> {
    let bytes = message.get(INDEX..)?.first_chunk()?;
    InterfaceIndex::new(u16::from_ne_bytes(*bytes).into())
}

fn word(message: &[u8], at: usize) -> Option<u32> {
    let bytes = message.get(at..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::fixture::index;

    /// A message of `kind` about interface 5.
    fn message(kind: u8, present: u32, flags: u32, addresses: &[&[u8]]) -> Vec<u8> {
        let mut message = vec![0, 0, 5, kind];
        message.extend_from_slice(&present.to_ne_bytes());
        message.extend_from_slice(&flags.to_ne_bytes());
        message.extend_from_slice(&5_u16.to_ne_bytes());
        message.resize(ADDRESSES, 0);
        for address in addresses {
            message.extend_from_slice(address);
        }
        message
    }

    fn v4(address: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![16, 2, 0, 0];
        bytes.extend_from_slice(&address);
        bytes.resize(16, 0);
        bytes
    }

    fn v6(address: &str) -> Vec<u8> {
        let mut bytes = vec![28, 30, 0, 0, 0, 0, 0, 0];
        let address: Ipv6Addr = address.parse().unwrap();
        bytes.extend_from_slice(&address.octets());
        bytes.resize(28, 0);
        bytes
    }

    /// The bits of a mask, the link and the own address, as the kernel gives them.
    const MASK_LINK_OWN: u32 = 0b11_0100;

    fn gone(own: &[u8]) -> Option<RouteMessage> {
        // A mask is cut after its last byte that is not zero, and the link is of
        // no whole number of words either.
        let mask = [7, 0, 0, 0, 255, 255, 255, 0];
        let mut link = vec![17, 18];
        link.resize(20, 0);
        let addresses: [&[u8]; 3] = [&mask, &link, own];
        RouteMessage::read(&message(0xd, MASK_LINK_OWN, 0, &addresses))
    }

    #[test]
    fn a_message_of_an_interface_says_whether_it_is_down() {
        let down = message(0xe, 0, 0x8842, &[]);
        assert_eq!(
            RouteMessage::read(&down),
            Some(RouteMessage::InterfaceDown(index(5)))
        );
        let up = message(0xe, 0, 0x8843, &[]);
        assert_eq!(RouteMessage::read(&up), Some(RouteMessage::Changed));
    }

    #[test]
    fn a_message_of_an_address_that_left_names_it() {
        for (own, address) in [
            (v4([192, 0, 2, 5]), "192.0.2.5"),
            (v6("2001:db8::5"), "2001:db8::5"),
        ] {
            let address = address.parse().unwrap();
            assert_eq!(
                gone(&own),
                Some(RouteMessage::AddressGone(index(5), address))
            );
        }
    }

    #[test]
    fn a_link_local_address_is_given_without_the_interface_the_kernel_keeps_in_it() {
        let address = "fe80::9".parse().unwrap();
        assert_eq!(
            gone(&v6("fe80:5::9")),
            Some(RouteMessage::AddressGone(index(5), address))
        );
        // The second group of any other is its own.
        for other in ["2001:db8::5", "fd77:5::9"] {
            let other: Ipv6Addr = other.parse().unwrap();
            assert_eq!(without_scope(other), other);
        }
    }

    #[test]
    fn an_empty_address_before_the_own_one_takes_a_word() {
        let own = v4([192, 0, 2, 5]);
        let read = RouteMessage::read(&message(0xd, 0b10_0100, 0, &[&[0; 4], &own]));
        let address = "192.0.2.5".parse().unwrap();
        assert_eq!(read, Some(RouteMessage::AddressGone(index(5), address)));
    }

    #[test]
    fn an_address_that_came_and_one_that_cannot_be_read_are_changes() {
        let own = v4([192, 0, 2, 5]);
        let came = message(0xc, 0b10_0000, 0, &[&own]);
        assert_eq!(RouteMessage::read(&came), Some(RouteMessage::Changed));
        // Of an unknown family, without an own address, and cut short.
        let mut strange = own.clone();
        strange[1] = 99;
        assert_eq!(gone(&strange), Some(RouteMessage::Changed));
        let without = message(0xd, 0b1_0000, 0, &[&own]);
        assert_eq!(RouteMessage::read(&without), Some(RouteMessage::Changed));
        let whole = message(0xd, 0b10_0000, 0, &[&own]);
        for length in KIND + 1..whole.len() {
            let read = RouteMessage::read(&whole[..length]);
            assert_eq!(read, Some(RouteMessage::Changed), "{length}");
        }
    }

    #[test]
    fn routes_and_the_answers_about_them_are_no_change_of_the_interfaces() {
        for kind in (0..=0x20).filter(|kind| !(0xc..=0xe).contains(kind)) {
            let message = message(kind, 0b10_0000, 0, &[&v4([192, 0, 2, 5])]);
            assert_eq!(RouteMessage::read(&message), None, "{kind}");
        }
        assert_eq!(RouteMessage::read(&[]), None);
    }
}
