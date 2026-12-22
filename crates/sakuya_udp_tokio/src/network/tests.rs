//! The table of interfaces, from the changes the system reports.

use core::net::IpAddr;

use super::{InterfaceAddress, InterfaceFacts, InterfaceIndex, Interfaces, Update};

const LOOPBACK: InterfaceFacts = InterfaceFacts {
    mtu: 65_536,
    loopback: true,
};
const ETHERNET: InterfaceFacts = InterfaceFacts {
    mtu: 1500,
    loopback: false,
};
const TUNNEL: InterfaceFacts = InterfaceFacts {
    mtu: 1420,
    loopback: false,
};

fn index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn address(local: &str, prefix_length: u8) -> InterfaceAddress {
    InterfaceAddress {
        local: ip(local),
        prefix: ip(local),
        prefix_length,
    }
}

fn interfaces(updates: &[Update]) -> Interfaces {
    let mut interfaces = Interfaces::default();
    for update in updates {
        assert!(interfaces.apply(*update), "{update:?} changes something");
    }
    interfaces
}

#[test]
fn the_mtu_is_that_of_the_interface_with_the_address() {
    let mut interfaces = interfaces(&[
        Update::Interface(index(1), LOOPBACK),
        Update::Address(index(1), address("127.0.0.1", 8)),
        Update::Address(index(1), address("::1", 128)),
        Update::Interface(index(2), ETHERNET),
        Update::Address(index(2), address("192.0.2.5", 24)),
        Update::Interface(index(3), TUNNEL),
        Update::Address(index(3), address("2001:db8::5", 64)),
    ]);
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), Some(1500));
    assert_eq!(interfaces.mtu(ip("2001:db8::5")), Some(1420));
    assert_eq!(interfaces.mtu(ip("::1")), Some(65_536));
    // Only a loopback interface has the rest of its prefix too.
    assert_eq!(interfaces.mtu(ip("127.0.0.5")), Some(65_536));
    assert_eq!(interfaces.mtu(ip("192.0.2.6")), None);
    assert_eq!(interfaces.mtu(ip("::2")), None);

    assert!(interfaces.apply(Update::Interface(index(2), TUNNEL)));
    assert!(!interfaces.apply(Update::Interface(index(2), TUNNEL)));
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), Some(1420));

    assert!(interfaces.apply(Update::InterfaceGone(index(2))));
    assert!(!interfaces.apply(Update::InterfaceGone(index(2))));
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), None);
}

#[test]
fn an_address_on_an_interface_twice_is_there_until_both_are_gone() {
    let mut interfaces = interfaces(&[
        Update::Interface(index(2), ETHERNET),
        Update::Address(index(2), address("192.0.2.5", 24)),
        Update::Address(index(2), address("192.0.2.5", 32)),
    ]);
    assert!(interfaces.apply(Update::AddressGone(index(2), address("192.0.2.5", 24))));
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), Some(1500));
    assert!(interfaces.apply(Update::AddressGone(index(2), address("192.0.2.5", 32))));
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), None);
}

#[test]
fn an_address_on_two_interfaces_has_the_smaller_mtu() {
    let interfaces = interfaces(&[
        Update::Interface(index(2), ETHERNET),
        Update::Address(index(2), address("192.0.2.5", 24)),
        Update::Interface(index(3), TUNNEL),
        Update::Address(index(3), address("192.0.2.5", 32)),
    ]);
    assert_eq!(interfaces.mtu(ip("192.0.2.5")), Some(1420));
}

#[test]
fn changes_of_an_unknown_interface_change_nothing() {
    let mut interfaces = Interfaces::default();
    assert!(!interfaces.apply(Update::Address(index(7), address("192.0.2.5", 24))));
    assert!(!interfaces.apply(Update::AddressGone(index(7), address("192.0.2.5", 24))));
    assert_eq!(interfaces, Interfaces::default());
}
