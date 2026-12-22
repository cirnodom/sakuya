//! What requests come to, and which of them overlap.

use super::*;
use crate::network::{InterfaceAddress, InterfaceFacts, Update};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

/// Two interfaces, each with an address of its own, one they share, and the
/// same link-local address.
fn interfaces() -> Interfaces {
    let mut interfaces = Interfaces::default();
    for (number, own) in [(2, "192.0.2.5"), (3, "198.51.100.5")] {
        interfaces.apply(Update::Interface(
            index(number),
            InterfaceFacts {
                name: format!("eth{number}"),
                mtu: 1500,
                loopback: false,
                running: true,
                times_connected: Some(1),
            },
        ));
        for local in [own, "203.0.113.5", "fe80::5"] {
            interfaces.apply(Update::Address {
                interface: index(number),
                address: InterfaceAddress {
                    local: ip(local),
                    prefix: ip(local),
                    prefix_length: 24,
                },
                created: None,
            });
        }
    }
    interfaces
}

fn address(address: &str, interface: Option<u32>) -> UdpBindingScope {
    UdpBindingScope::Address {
        address: ip(address),
        interface: interface.map(|number| InterfaceSelector::Index(index(number))),
    }
}

fn interface(number: u32, versions: IpVersions) -> UdpBindingScope {
    UdpBindingScope::Interface {
        interface: InterfaceSelector::Index(index(number)),
        versions,
    }
}

fn host(versions: IpVersions) -> UdpBindingScope {
    UdpBindingScope::Host { versions }
}

fn covered(scope: &UdpBindingScope) -> Result<Coverage, BindError> {
    cover(&interfaces(), scope)
}

#[test]
fn an_address_is_covered_on_the_one_interface_that_has_it() {
    let coverage = covered(&address("192.0.2.5", None)).unwrap();
    assert_eq!(coverage.interface(), Some(index(2)));
    assert_eq!(
        coverage.socket_address(443),
        "192.0.2.5:443".parse().unwrap()
    );
    let coverage = covered(&address("fe80::5", Some(3))).unwrap();
    assert_eq!(
        coverage.socket_address(443),
        SocketAddrV6::new("fe80::5".parse().unwrap(), 443, 0, 3).into()
    );
}

#[test]
fn a_request_for_what_is_not_there_says_what_is_wrong() {
    for unusable in [
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "::ffff:192.0.2.5",
    ] {
        assert!(
            matches!(
                covered(&address(unusable, None)),
                Err(BindError::UnusableAddress { .. })
            ),
            "{unusable}"
        );
    }
    for (scope, wanted) in [
        (address("192.0.2.6", None), "not local"),
        (address("192.0.2.5", Some(3)), "not local"),
        (address("203.0.113.5", None), "interface required"),
        (address("fe80::5", None), "interface required"),
        (address("192.0.2.5", Some(9)), "no interface"),
        (interface(9, IpVersions::Both), "no interface"),
    ] {
        let error = match covered(&scope) {
            Err(BindError::AddressNotLocal { .. }) => "not local",
            Err(BindError::InterfaceRequired { .. }) => "interface required",
            Err(BindError::InterfaceNotFound { .. }) => "no interface",
            _ => "another outcome",
        };
        assert_eq!(error, wanted, "{scope:?}");
    }
}

#[test]
fn requests_overlap_when_they_may_cover_the_same_address() {
    use IpVersions::{Both, V4, V6};
    for (a, b, overlap) in [
        (host(Both), address("192.0.2.5", None), true),
        (host(V6), address("192.0.2.5", None), false),
        (host(V4), host(V6), false),
        (host(V4), host(Both), true),
        (host(V4), interface(2, V4), true),
        (interface(2, V4), interface(2, Both), true),
        (interface(2, V4), interface(2, V6), false),
        (interface(2, Both), interface(3, Both), false),
        (interface(2, V4), address("192.0.2.5", None), true),
        // The address can come to be on the other interface.
        (interface(3, V4), address("192.0.2.5", None), true),
        (interface(2, V6), address("fe80::5", Some(2)), true),
        (interface(3, V6), address("fe80::5", Some(2)), false),
        (
            address("fe80::5", Some(2)),
            address("fe80::5", Some(3)),
            false,
        ),
        (
            address("203.0.113.5", Some(2)),
            address("203.0.113.5", Some(3)),
            true,
        ),
        (
            address("192.0.2.5", None),
            address("198.51.100.5", None),
            false,
        ),
    ] {
        let (first, second) = (covered(&a).unwrap(), covered(&b).unwrap());
        assert_eq!(first.overlaps(&second), overlap, "{a:?} and {b:?}");
        assert_eq!(second.overlaps(&first), overlap, "{b:?} and {a:?}");
    }
}
