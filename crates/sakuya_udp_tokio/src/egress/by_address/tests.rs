//! The interface of a link, by who has its local address.

use super::*;
use crate::network::fixture::{index, interfaces};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// `text` with a port, and with an interface where it names one.
fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A loopback interface with an address the host serves on the others, and two
/// others that have one address in common and the same link-local one.
fn host() -> Interfaces {
    interfaces(&[
        (
            1,
            &[
                "127.0.0.1/8",
                "::1/128",
                "203.0.113.9/32",
                "198.51.100.7/32",
            ],
        ),
        (
            2,
            &[
                "192.0.2.5/24",
                "203.0.113.5/32",
                "fe80::5/64",
                "2001:db8:2::5/64",
            ],
        ),
        (
            3,
            &[
                "198.51.100.5/24",
                "198.51.100.7/24",
                "203.0.113.5/32",
                "fe80::5/64",
            ],
        ),
    ])
}

fn no_way() -> io::Error {
    io::ErrorKind::NetworkUnreachable.into()
}

fn no_socket(_: &LocalAddress) -> bool {
    false
}

fn found(interface: u32, source: &str) -> Route {
    Route {
        interface: index(interface),
        source: ip(source),
    }
}

/// The kind of error that there is no route for.
fn refused<T: core::fmt::Debug>(result: Result<T, ConnectError>) -> io::ErrorKind {
    match result {
        Err(ConnectError::NoRoute { source, .. }) => source.kind(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_binding_of_one_interface_takes_only_what_arrives_there() {
    let interfaces = host();
    let one = interfaces.tie_to_interface(index(2)).unwrap();
    assert!(admits(&one, index(2)));
    assert!(!admits(&one, index(3)));
    let address = interfaces
        .tie_to_address(index(2), ip("192.0.2.5"))
        .unwrap();
    for tie in [Tie::Host, address] {
        assert!(admits(&tie, index(2)));
        assert!(admits(&tie, index(3)));
    }
}

#[test]
fn a_datagram_to_an_address_of_the_interface_it_arrived_on_is_answered_there() {
    let interfaces = host();
    assert_eq!(replying(&interfaces, ip("192.0.2.5"), index(2)), index(2));
    // Another one has it as well, with a lower number.
    assert_eq!(replying(&interfaces, ip("203.0.113.5"), index(3)), index(3));
    assert_eq!(replying(&interfaces, ip("127.0.0.1"), index(1)), index(1));
}

#[test]
fn a_datagram_to_an_address_of_another_interface_is_answered_from_that_one() {
    let interfaces = host();
    assert_eq!(replying(&interfaces, ip("192.0.2.5"), index(3)), index(2));
    // The loopback interface has it too, but nothing leaves through that.
    assert_eq!(
        replying(&interfaces, ip("198.51.100.7"), index(2)),
        index(3)
    );
}

#[test]
fn a_datagram_to_an_address_of_the_loopback_interface_is_answered_where_it_arrived() {
    let interfaces = host();
    assert_eq!(replying(&interfaces, ip("203.0.113.9"), index(3)), index(3));
}

#[test]
fn only_a_link_from_a_loopback_address_to_another_host_leaves_by_the_routes() {
    let interfaces = host();
    for (local, holder, peer, by_routes) in [
        ("203.0.113.9", 1, "192.0.2.77:443", true),
        ("203.0.113.9", 1, "127.0.0.1:443", false),
        ("203.0.113.9", 1, "192.0.2.5:443", false),
        ("192.0.2.5", 2, "192.0.2.77:443", false),
        ("192.0.2.5", 2, "198.51.100.77:443", false),
        ("2001:db8:1::9", 1, "[2001:db8::9]:443", true),
        // It is an address of that interface alone.
        ("fe80::1", 1, "[2001:db8::9]:443", false),
    ] {
        assert_eq!(
            leaves_by_routes(&interfaces, ip(local), index(holder), at(peer)),
            by_routes,
            "{local} on {holder} to {peer}"
        );
    }
}

#[test]
fn a_link_to_a_peer_is_on_the_interface_with_the_address_the_system_sends_from() {
    let interfaces = host();
    for (peer, source, interface) in [
        ("192.0.2.77:443", "192.0.2.5:0", 2),
        ("198.51.100.77:443", "198.51.100.5:0", 3),
        ("127.0.0.1:443", "127.0.0.1:0", 1),
        // Not the loopback interface, which has it as well.
        ("198.51.100.77:443", "198.51.100.7:0", 3),
        ("[fe80::9%3]:443", "[fe80::5%3]:0", 3),
        ("[fe80::9%2]:443", "[fe80::5%2]:0", 2),
    ] {
        let route = outgoing(&interfaces, at(peer), Ok(at(source))).unwrap();
        assert_eq!(route, found(interface, &at(source).ip().to_string()));
    }
}

#[test]
fn a_peer_cannot_be_reached_from_an_address_that_no_interface_has() {
    let interfaces = host();
    let peer = at("192.0.2.77:443");
    let gone = outgoing(&interfaces, peer, Ok(at("192.0.2.6:0")));
    assert_eq!(refused(gone), io::ErrorKind::AddrNotAvailable);
    let elsewhere = outgoing(&interfaces, at("[fe80::9%1]:443"), Ok(at("[fe80::5%1]:0")));
    assert_eq!(refused(elsewhere), io::ErrorKind::AddrNotAvailable);
    let nowhere = outgoing(&interfaces, peer, Err(no_way()));
    assert_eq!(refused(nowhere), io::ErrorKind::NetworkUnreachable);
}

/// The address chosen of those of interface 2, which are `addresses`, for a link
/// to `peer` that the system would send from elsewhere. `open` has a socket.
fn chosen(addresses: &[&str], peer: &str, open: &str) -> Option<IpAddr> {
    let interfaces = interfaces(&[(2, addresses), (3, &["198.51.100.5/24"])]);
    let elsewhere = Ok(at("198.51.100.5:0"));
    let is_open = |address: &LocalAddress| address.ip == ip(open);
    let route = outgoing_through(&interfaces, at(peer), index(2), elsewhere, is_open);
    route.ok().map(|route| {
        assert_eq!(route.interface, index(2));
        route.source
    })
}

#[test]
fn a_link_kept_to_an_interface_leaves_from_the_address_the_system_says_if_it_is_there() {
    let interfaces = interfaces(&[(2, &["192.0.2.5/24", "203.0.113.5/24"])]);
    let source = Ok(at("203.0.113.5:0"));
    let route = outgoing_through(
        &interfaces,
        at("192.0.2.77:443"),
        index(2),
        source,
        no_socket,
    );
    assert_eq!(route.unwrap(), found(2, "203.0.113.5"));
}

#[test]
fn a_link_kept_to_an_interface_finds_an_address_when_the_system_knows_no_way() {
    let interfaces = interfaces(&[(2, &["192.0.2.5/24"])]);
    let peer = at("203.0.113.77:443");
    let route = outgoing_through(&interfaces, peer, index(2), Err(no_way()), no_socket);
    assert_eq!(route.unwrap(), found(2, "192.0.2.5"));
}

#[test]
fn an_address_in_the_prefix_of_the_peer_goes_before_any_other() {
    let addresses = ["192.0.2.5/24", "169.254.7.7/16"];
    let of = |peer| chosen(&addresses, peer, "192.0.2.5");
    assert_eq!(of("169.254.1.1:443"), Some(ip("169.254.7.7")));
    assert_eq!(of("192.0.2.77:443"), Some(ip("192.0.2.5")));
}

#[test]
fn an_address_the_interface_gave_itself_comes_after_the_others() {
    let addresses = ["169.254.7.7/16", "192.0.2.5/24"];
    let chosen = chosen(&addresses, "203.0.113.77:443", "169.254.7.7");
    assert_eq!(chosen, Some(ip("192.0.2.5")));
}

#[test]
fn an_address_with_a_socket_goes_before_one_without() {
    let addresses = ["192.0.2.5/24", "192.0.2.6/24"];
    let of = |open| chosen(&addresses, "203.0.113.77:443", open);
    assert_eq!(of("192.0.2.6"), Some(ip("192.0.2.6")));
    assert_eq!(of("192.0.2.5"), Some(ip("192.0.2.5")));
}

#[test]
fn of_addresses_that_are_alike_the_lowest_is_chosen() {
    // As text, the first would be the higher one.
    let addresses = ["192.0.2.9/24", "192.0.2.10/24"];
    let chosen = chosen(&addresses, "203.0.113.77:443", "127.0.0.1");
    assert_eq!(chosen, Some(ip("192.0.2.9")));
}

#[test]
fn a_link_local_address_is_only_for_a_link_local_peer() {
    let addresses = ["fe80::5/64", "2001:db8:2::5/64", "192.0.2.5/24"];
    let of = |addresses, peer| chosen(addresses, peer, "fe80::5");
    assert_eq!(of(&addresses[..], "[fe80::9%2]:443"), Some(ip("fe80::5")));
    assert_eq!(
        of(&addresses[..], "[2001:db8:9::9]:443"),
        Some(ip("2001:db8:2::5"))
    );
    assert_eq!(of(&["fe80::5/64"], "[2001:db8:9::9]:443"), None);
    assert_eq!(of(&["2001:db8:2::5/64"], "[fe80::9%2]:443"), None);
}

#[test]
fn an_interface_without_an_address_for_the_peer_has_no_way_to_it() {
    let interfaces = interfaces(&[(2, &["192.0.2.5/24"]), (3, &["2001:db8:3::5/64"])]);
    let peer = at("[2001:db8:9::9]:443");
    let through = |source| outgoing_through(&interfaces, peer, index(2), source, no_socket);
    let elsewhere = through(Ok(at("[2001:db8:3::5]:0")));
    assert_eq!(refused(elsewhere), io::ErrorKind::AddrNotAvailable);
    assert_eq!(
        refused(through(Err(no_way()))),
        io::ErrorKind::NetworkUnreachable
    );
}
