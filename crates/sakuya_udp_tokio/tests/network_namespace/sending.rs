//! Through which interface links send, and to which peers.

use core::{
    fmt,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    pin::pin,
    time::Duration,
};
use std::os::fd::AsRawFd;

use nitori_clock_tokio::TokioClock;
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrStorage, bind as bind_socket, setsockopt, socket,
    sockopt,
};
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_udp_tokio::{
    ConnectError, InterfaceIndex, IpVersions, LinkEndedError, UdpBindingRequest, UdpLink,
};

use crate::harness::{
    Host, Interface, address, bind, connect, disconnected, driver, ip, limit, named, poll_once,
    run, settle, takes, within,
};

/// Sends through `link` and checks that `through` sent it and `other` did not.
async fn leaves_through(
    link: &UdpLink<TokioClock>,
    through: &Interface,
    other: &Interface,
    case: &dyn fmt::Display,
) {
    let before = (through.sent(), other.sent());
    for _ in 0..20 {
        assert!(takes(link, 1000).await, "{case}");
    }
    let sent = (through.sent() - before.0, other.sent() - before.1);
    assert!(sent.0 > 20_000, "{case}: the interface sent {sent:?}");
    assert!(sent.1 < 10_000, "{case}: the other one sent {sent:?}");
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_sends_through_its_interface_wherever_the_routes_lead() {
    run(async {
        let physical = Interface::dummy("physical", &["192.0.2.5/24", "2001:db8:1::5/64"]);
        let vpn = Interface::dummy("vpn", &["198.51.100.5/24", "2001:db8:2::5/64"]);
        for version in ["-4", "-6"] {
            ip(&format!(
                "{version} route add default dev physical metric 200"
            ));
            ip(&format!("{version} route add default dev vpn metric 50"));
        }
        let driver = driver();
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let interface = bind(
            &driver,
            &UdpBindingRequest::interface(named("physical"), IpVersions::Both, 0),
        );
        let v4 = bind(&driver, &address("192.0.2.5", 0));
        let v6 = bind(&driver, &address("2001:db8:1::5", 0));
        let far = ["203.0.113.9:9", "[2001:db8:9::9]:9"];
        for policy in [false, true] {
            if policy {
                // As WireGuard's tools route everything into a tunnel.
                for version in ["-4", "-6"] {
                    ip(&format!("{version} route add default dev vpn table 51820"));
                    ip(&format!("{version} rule add not fwmark 51820 table 51820"));
                    ip(&format!(
                        "{version} rule add table main suppress_prefixlength 0"
                    ));
                }
            }
            for (binding, peer) in [(&v4, far[0]), (&v6, far[1])] {
                let link = connect(binding, peer).await;
                leaves_through(&link, &physical, &vpn, &format!("{peer} from an address")).await;
            }
            for (near, peer) in [("192.0.2.9:9", far[0]), ("[2001:db8:1::9]:9", far[1])] {
                let link = connect(&interface, peer).await;
                let case = format!("{peer} from an interface, policy {policy}");
                leaves_through(&link, &physical, &vpn, &case).await;
                // The whole host goes where the routes lead, but beside a
                // link it stays on the interface of that.
                let link = connect(&host, peer).await;
                let case = format!("{peer} from the host, policy {policy}");
                leaves_through(&link, &vpn, &physical, &case).await;
                drop(link);
                let near = connect(&host, near).await;
                let beside = near.connect_beside(peer.parse().unwrap()).unwrap();
                let beside = within(beside).await.unwrap();
                assert_eq!(beside.id().local, near.id().local);
                let case = format!("{peer} beside {near:?}, policy {policy}");
                leaves_through(&beside, &physical, &vpn, &case).await;
            }
        }
        for version in ["-4", "-6"] {
            ip(&format!("{version} rule del not fwmark 51820 table 51820"));
            ip(&format!(
                "{version} rule del table main suppress_prefixlength 0"
            ));
        }

        // The ports are still the bindings' own.
        for binding in [&host, &v6] {
            let bound = binding.local_address();
            for shared_port in [true, false] {
                let other = socket(
                    AddressFamily::Inet6,
                    SockType::Datagram,
                    SockFlag::empty(),
                    None,
                )
                .unwrap();
                if shared_port {
                    setsockopt(&other, sockopt::ReusePort, &true).unwrap();
                } else {
                    setsockopt(&other, sockopt::ReuseAddr, &true).unwrap();
                }
                let taken = bind_socket(other.as_raw_fd(), &SockaddrStorage::from(bound));
                assert_eq!(taken, Err(nix::errno::Errno::EADDRINUSE), "{bound}");
            }
        }
    });
}

/// How many IPv6 UDP sockets are on `port`.
fn sockets_on(port: u16) -> usize {
    let table = std::fs::read_to_string("/proc/thread-self/net/udp6").unwrap();
    let port = format!(":{port:04X}");
    table
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter(|local| local.ends_with(&port))
        .count()
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_sockets_of_the_interfaces_are_open_from_the_start_and_follow_no_name() {
    run(async {
        let physical = Interface::dummy("physical", &["2001:db8:1::5/64"]);
        let vpn = Interface::dummy("vpn", &["2001:db8:2::5/64"]);
        ip("-6 route add default dev vpn metric 50");
        // It has no IPv6 yet.
        let later = Interface::dummy("later", &[]);
        let ipv6_off = "/proc/sys/net/ipv6/conf/later/disable_ipv6";
        std::fs::write(ipv6_off, "1").unwrap();
        ip("address add 2001:db8:4::5/128 dev lo nodad");
        let driver = driver();
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let one = bind(&driver, &address("2001:db8:1::5", 0));
        let service = bind(&driver, &address("2001:db8:4::5", 0));
        // A process that has bound a low port may not bind it again later, so
        // each interface has its socket by now. For one address, the socket that
        // receives stands in for that of the loopback interface.
        let table = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let interfaces = table.lines().filter(|line| line.contains(':')).count();
        assert!(interfaces >= 4);
        for binding in [&host, &one, &service] {
            assert_eq!(sockets_on(binding.local_address().port()), interfaces);
        }
        std::fs::write(ipv6_off, "0").unwrap();
        later.add("2001:db8:5::5/64");
        let link = connect(&host, "[2001:db8:5::9]:9").await;
        leaves_through(&link, &later, &vpn, &"an interface that got IPv6 later").await;
        assert_eq!(sockets_on(host.local_address().port()), interfaces);
        ip("address del 2001:db8:4::5/128 dev lo");

        // Another interface takes the name before anything looks.
        let late = Interface::dummy("late", &["2001:db8:3::5/64"]);
        settle().await;
        ip("link set late down");
        ip("link set late name moved");
        ip("link set moved up");
        ip("address add 2001:db8:3::5/64 dev moved nodad");
        ip("link set physical down");
        ip("link set physical name late");
        ip("link set late up");
        ip("address add 2001:db8:1::6/64 dev late nodad");
        let moved = Interface("moved");
        let link = connect(&host, "[2001:db8:3::9]:9").await;
        leaves_through(&link, &moved, &vpn, &"a renamed interface").await;
        drop((late, physical));
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_binding_connects_to_an_address_of_its_own_host() {
    run(async {
        let _lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8:1::5/64"]);
        let driver = driver();
        let server = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let port = server.local_address().port();
        for local in ["192.0.2.5", "2001:db8:1::5"] {
            let to = SocketAddr::new(local.parse().unwrap(), port).to_string();
            for request in [
                UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
                UdpBindingRequest::host(IpVersions::Both, 0),
                address(local, 0),
            ] {
                let client = bind(&driver, &request);
                let link = connect(&client, &to).await;
                assert!(takes(&link, 100).await, "{to} from {request:?}");
                let accepted = within(server.accept()).await.unwrap();
                assert_eq!(accepted.id().peer, link.id().local);
                assert!(takes(&accepted, 100).await);
                assert_eq!(within(link.recv()).await.unwrap().payload().len(), 100);
            }
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_goes_only_to_a_peer_and_from_an_address_the_binding_has() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8:1::5/64", "fe80::5/64"]);
        let _other = Interface::dummy("other", &["198.51.100.5/24"]);
        let driver = driver();
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        // Which interface is meant is not said.
        assert!(matches!(
            within(host.connect("[fe80::9]:9".parse().unwrap())).await,
            Err(ConnectError::Unreachable { .. })
        ));
        // An interface given with another address says nothing.
        let given = SocketAddrV6::new("2001:db8:1::9".parse().unwrap(), 9, 0, lan.index().get());
        let link = within(host.connect(given.into())).await.unwrap();
        assert_eq!(link.id().peer, "[2001:db8:1::9]:9".parse().unwrap());

        // The host takes this address without an interface that has it.
        ip("route add local 198.51.100.7 dev lo");
        ip("route add 192.0.2.128/25 dev lan src 198.51.100.7");
        assert!(matches!(
            within(host.connect("192.0.2.200:9".parse().unwrap())).await,
            Err(ConnectError::NoRoute { .. })
        ));
        ip("route del local 198.51.100.7 dev lo");

        ip("route add 203.0.113.0/24 dev lan src 198.51.100.5");
        let interface = bind(
            &driver,
            &UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
        );
        assert!(matches!(
            within(interface.connect("203.0.113.9:9".parse().unwrap())).await,
            Err(ConnectError::NoRoute { .. })
        ));
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_peer_gets_replies_from_the_address_and_through_the_interface_it_reached() {
    run(async {
        let _lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8:1::5/64"]);
        let bridge = Interface::pair("bridge", "inside", &["10.5.0.1/24", "2001:db8:5::1/64"]);
        let guest = Host::new("guest");
        ip("link set inside netns guest");
        guest.ip("link set inside up");
        guest.ip("address add 10.5.0.2/24 dev inside");
        guest.ip("address add 2001:db8:5::2/64 dev inside nodad");
        guest.ip("route add default via 10.5.0.1");
        guest.ip("route add default via 2001:db8:5::1");
        // Wait for the carrier, and for the link-local addresses to be usable.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let driver = driver();
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let on_bridge = bind(
            &driver,
            &UdpBindingRequest::interface(named("bridge"), IpVersions::Both, 0),
        );
        let v4 = bind(&driver, &address("192.0.2.5", 0));
        let v6 = bind(&driver, &address("2001:db8:1::5", 0));
        // The guest reaches the host's address on another interface too.
        for (binding, at) in [
            (&host, "10.5.0.1"),
            (&host, "192.0.2.5"),
            (&host, "2001:db8:5::1"),
            (&host, "2001:db8:1::5"),
            (&on_bridge, "10.5.0.1"),
            (&on_bridge, "2001:db8:5::1"),
            (&v4, "192.0.2.5"),
            (&v6, "2001:db8:1::5"),
        ] {
            let at: IpAddr = at.parse().unwrap();
            let child = guest.ping(SocketAddr::new(at, binding.local_address().port()));
            let link = within(binding.accept()).await.unwrap();
            assert_eq!(link.id().local.ip(), at);
            assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"ping");
            let reply = [OutgoingDatagram {
                payload: b"pong",
                ecn: EcnMarking::NotEct,
            }];
            within(link.send(&reply)).await.unwrap();
            let output = child.wait_with_output().unwrap();
            assert_eq!(output.stdout, b"pong", "{at}");
        }

        // A binding of the interface does not take the address of another.
        let port = on_bridge.local_address().port();
        let mut child = guest.ping(SocketAddr::new("192.0.2.5".parse().unwrap(), port));
        let mut accept = pin!(on_bridge.accept());
        assert!(
            tokio::time::timeout(Duration::from_millis(300), accept.as_mut())
                .await
                .is_err()
        );
        child.kill().unwrap();
        child.wait().unwrap();

        // The connection of the bridge is lost with its other end.
        let link = connect(&host, "10.5.0.2:9").await;
        drop(guest);
        assert_eq!(
            within(link.ended()).await,
            disconnected(link_interface(&link, &bridge))
        );
    });
}

/// The number of `interface`, which may be gone, as the reason of `link` says it.
fn link_interface(link: &UdpLink<TokioClock>, interface: &Interface) -> InterfaceIndex {
    match link.max_datagram_size() {
        Err(LinkEndedError::Disconnected { interface }) => interface,
        other => panic!("a link on {} gives {other:?}", interface.0),
    }
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_from_an_address_of_the_loopback_interface_goes_where_the_routes_lead() {
    run(async {
        ip("address add 203.0.113.1/32 dev lo");
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &address("203.0.113.1", 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(limit(&link).await, 1500 - 28);
        let beside = link.connect_beside("192.0.2.7:9".parse().unwrap()).unwrap();
        assert_eq!(limit(&within(beside).await.unwrap()).await, 1500 - 28);
        let index = lan.index();
        lan.set("down");
        assert_eq!(within(link.ended()).await, disconnected(index));
        assert!(poll_once(pin!(binding.ended())).is_pending());
        ip("address del 203.0.113.1/32 dev lo");
        within(binding.ended()).await;
    });
}
