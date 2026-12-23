//! The kernel's events about the data links and the addresses of interfaces:
//! `struct kern_event_msg` of `<sys/kern_event.h>`. In it is a `struct
//! net_event_data` of `<net/net_kev.h>`, followed for an address by the rest of
//! `struct kev_in_data` or `struct kev_in6_data`.

use core::net::{IpAddr, Ipv4Addr};

use super::{backlog::MessageRoom, routing_socket::without_scope};

/// The room of events. The kernel makes each fit one `mbuf` of at most 512 bytes,
/// an eighth of which is the least it takes.
pub(super) const ROOM: MessageRoom = MessageRoom {
    largest: 512,
    besides: 0,
    least: 512 / 8,
};

/// `KEV_VENDOR_APPLE` and `KEV_NETWORK_CLASS`
const NETWORK: (u32, u32) = (1, 1);

/// `KEV_INET_SUBCLASS`
const INET: u32 = 1;
/// `KEV_DL_SUBCLASS`
const DATA_LINK: u32 = 2;
/// `KEV_INET6_SUBCLASS`
const INET6: u32 = 6;

/// `KEV_INET_NEW_ADDR` and `KEV_INET6_NEW_USER_ADDR`
const ADDRESS_NEW: u32 = 1;
/// `KEV_INET_ADDR_DELETED` and `KEV_INET6_ADDR_DELETED`
const ADDRESS_DELETED: u32 = 3;
/// `KEV_INET_SIFBRDADDR` and `KEV_INET6_NEW_RTADV_ADDR`: the codes from
/// [`ADDRESS_NEW`] to this are about addresses.
const LAST_OF_ADDRESSES: u32 = 5;
/// `KEV_INET_SIFNETMASK`. For IPv6, this code is about a router.
const V4_MASK_SET: u32 = 6;

/// `KEV_DL_SIFFLAGS`
const FLAGS_SET: u32 = 1;
/// `KEV_DL_SIFMTU`
const MTU_SET: u32 = 3;
/// `KEV_DL_IF_ATTACHED`
const INTERFACE_ATTACHED: u32 = 9;
/// `KEV_DL_IF_DETACHING`
const INTERFACE_DETACHING: u32 = 10;
/// `KEV_DL_IF_DETACHED`
const INTERFACE_DETACHED: u32 = 11;
/// `KEV_DL_LINK_OFF`
const LINK_OFF: u32 = 12;
/// `KEV_DL_LINK_ON`
const LINK_ON: u32 = 13;

/// What an event says of the interface it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NetworkEvent {
    /// It lost its connection.
    Disconnected(String),
    /// It has a connection.
    Connected(String),
    /// It is going away.
    InterfaceGone(String),
    /// An address has left it.
    AddressGone(String, IpAddr),
    /// Something that a new read of the interfaces shows.
    Changed,
}

impl NetworkEvent {
    /// Reads one event; `None` for one that changes nothing the driver looks at.
    pub(super) fn read(message: &[u8]) -> Option<Self> {
        let length = usize::try_from(word(message, 0)?).ok()?;
        let message = message.get(..length)?;
        if (word(message, 4)?, word(message, 8)?) != NETWORK {
            return None;
        }
        let code = word(message, 20)?;
        match word(message, 12)? {
            DATA_LINK => Self::of_link(code, message),
            of_addresses @ (INET | INET6) => match code {
                ADDRESS_DELETED => {
                    Some(address_gone(of_addresses, message).unwrap_or(Self::Changed))
                }
                ADDRESS_NEW..=LAST_OF_ADDRESSES => Some(Self::Changed),
                V4_MASK_SET if of_addresses == INET => Some(Self::Changed),
                _ => None,
            },
            _ => None,
        }
    }

    fn of_link(code: u32, message: &[u8]) -> Option<Self> {
        let of_interface: fn(String) -> Self = match code {
            LINK_OFF => Self::Disconnected,
            LINK_ON => Self::Connected,
            INTERFACE_DETACHING => Self::InterfaceGone,
            FLAGS_SET | MTU_SET | INTERFACE_ATTACHED | INTERFACE_DETACHED => |_| Self::Changed,
            _ => return None,
        };
        Some(interface_name(message).map_or(Self::Changed, of_interface))
    }
}

fn address_gone(subclass: u32, message: &[u8]) -> Option<NetworkEvent> {
    let address = if subclass == INET {
        let octets: [u8; 4] = *message.get(48..)?.first_chunk()?;
        Ipv4Addr::from(octets).into()
    } else {
        // In a `struct sockaddr_in6`.
        let octets: [u8; 16] = *message.get(56..)?.first_chunk()?;
        without_scope(octets.into()).into()
    };
    Some(NetworkEvent::AddressGone(interface_name(message)?, address))
}

/// The name of the interface, which the event has as a family and a number.
fn interface_name(message: &[u8]) -> Option<String> {
    let unit = word(message, 28)?;
    let family = message.get(32..48)?.split(|byte| *byte == 0).next()?;
    Some(format!("{}{unit}", str::from_utf8(family).ok()?))
}

fn word(message: &[u8], at: usize) -> Option<u32> {
    let bytes = message.get(at..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An event about the link of the interface `unit` of `family`, with `code`.
    fn event(code: u32, family: &str, unit: u32) -> Vec<u8> {
        let ((vendor, class), subclass) = (NETWORK, DATA_LINK);
        let number = 7;
        let interface_family = 2;
        let words = [
            48,
            vendor,
            class,
            subclass,
            number,
            code,
            interface_family,
            unit,
        ];
        let mut message: Vec<u8> = words.into_iter().flat_map(u32::to_ne_bytes).collect();
        message.extend_from_slice(family.as_bytes());
        message.resize(48, 0);
        message
    }

    #[test]
    fn an_event_says_what_became_of_the_interface_it_names() {
        let name = || "en12".to_owned();
        for (code, expected) in [
            (12, Some(NetworkEvent::Disconnected(name()))),
            (13, Some(NetworkEvent::Connected(name()))),
            (10, Some(NetworkEvent::InterfaceGone(name()))),
            (1, Some(NetworkEvent::Changed)),
            (3, Some(NetworkEvent::Changed)),
            (9, Some(NetworkEvent::Changed)),
            (11, Some(NetworkEvent::Changed)),
            // Another link quality, among others.
            (20, None),
            (2, None),
        ] {
            assert_eq!(
                NetworkEvent::read(&event(code, "en", 12)),
                expected,
                "{code}"
            );
        }
    }

    /// An event about an address of `en12`, with `code` and what follows the name.
    fn address_event(subclass: u32, code: u32, data: &[u8]) -> Vec<u8> {
        let mut message = event(code, "en", 12);
        message[12..16].copy_from_slice(&subclass.to_ne_bytes());
        message.extend_from_slice(data);
        let length = u32::try_from(message.len()).unwrap();
        message[..4].copy_from_slice(&length.to_ne_bytes());
        message
    }

    #[test]
    fn an_address_that_was_deleted_is_gone_from_its_interface() {
        let v4 = address_event(1, 3, &[192, 0, 2, 5, 9, 9, 9, 9]);
        // Length, family, port and flow label, and the number of the interface in
        // the second group.
        let mut v6 = vec![28, 30, 0, 0, 0, 0, 0, 0];
        v6.extend([0xfe, 0x80, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        for (message, address) in [(v4, "192.0.2.5"), (address_event(6, 3, &v6), "fe80::5")] {
            let gone = NetworkEvent::AddressGone("en12".to_owned(), address.parse().unwrap());
            assert_eq!(NetworkEvent::read(&message), Some(gone));
        }
        for subclass in [1, 6] {
            let without_one = address_event(subclass, 3, &[]);
            assert_eq!(
                NetworkEvent::read(&without_one),
                Some(NetworkEvent::Changed)
            );
        }
    }

    #[test]
    fn an_address_that_is_new_or_different_is_a_change() {
        // The last IPv4 one is the network mask.
        for (subclass, codes) in [(1, &[1, 2, 4, 5, 6][..]), (6, &[1, 2, 4, 5])] {
            for &code in codes {
                let message = address_event(subclass, code, &[0; 28]);
                let read = NetworkEvent::read(&message);
                assert_eq!(read, Some(NetworkEvent::Changed), "{subclass} {code}");
            }
        }
        // An address in conflict, a router, and others.
        for (subclass, code) in [(1, 0), (1, 7), (6, 0), (6, 6), (6, 7)] {
            let message = address_event(subclass, code, &[0; 28]);
            assert_eq!(NetworkEvent::read(&message), None, "{subclass} {code}");
        }
    }

    #[test]
    fn a_family_name_can_fill_its_place() {
        let family = "a_family_of_size";
        assert_eq!(family.len(), 16);
        assert_eq!(
            NetworkEvent::read(&event(12, family, 0)),
            Some(NetworkEvent::Disconnected(format!("{family}0")))
        );
    }

    #[test]
    fn events_of_another_kind_say_nothing() {
        // The vendor, the class, and the subclass.
        for (at, by) in [(4, 1), (8, 1), (12, 1), (12, 5)] {
            let mut message = event(12, "en", 0);
            message[at] += by;
            assert_eq!(NetworkEvent::read(&message), None, "{at}");
        }
    }

    #[test]
    fn an_event_that_is_cut_short_says_nothing() {
        let message = event(12, "en", 0);
        for length in 0..message.len() {
            assert_eq!(NetworkEvent::read(&message[..length]), None, "{length}");
        }
    }

    #[test]
    fn an_event_without_a_readable_name_is_still_a_change() {
        let mut message = event(12, "en", 0);
        message[32] = 0xff;
        assert_eq!(NetworkEvent::read(&message), Some(NetworkEvent::Changed));
    }
}
