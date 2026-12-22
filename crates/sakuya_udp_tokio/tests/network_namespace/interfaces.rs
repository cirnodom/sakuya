//! A binding of the whole host has a socket on each interface, as they come and
//! go.

use core::{future::Future, net::SocketAddr, pin::pin, time::Duration};
use std::{
    ffi::OsString,
    os::fd::{AsRawFd, OwnedFd},
};

use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrStorage, bind as bind_socket, setsockopt, socket,
    sockopt,
};
use sakuya_link::{AcceptingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram};
use sakuya_udp_tokio::{BindError, IpVersions, SendDatagramError, UdpBindingRequest};

use crate::harness::{
    Binding, Host, Interface, Setting, bind, connect, disconnected, driver, ip, poll_once, refused,
    run, settle, sockets_on, takes, within,
};

/// `EADDRINUSE`.
const ADDRESS_IN_USE: i32 = 98;

/// A socket of another program: on `port` of every address, on `interface`
/// alone.
fn taken_on(interface: &str, port: u16) -> OwnedFd {
    let taken = socket(
        AddressFamily::Inet6,
        SockType::Datagram,
        SockFlag::empty(),
        None,
    )
    .unwrap();
    setsockopt(&taken, sockopt::BindToDevice, &OsString::from(interface)).unwrap();
    let everything = SocketAddr::from(([0_u16; 8], port));
    bind_socket(taken.as_raw_fd(), &SockaddrStorage::from(everything)).unwrap();
    taken
}

/// A guest with 10.`subnet`.0.2, at the other end of `name` with 10.`subnet`.0.1.
fn guest_on(name: &'static str, guest: &'static str, subnet: u8) -> (Interface, Host) {
    let inside = format!("in{guest}");
    let interface = Interface::pair(name, &inside, &[&format!("10.{subnet}.0.1/24")]);
    let guest = Host::new(guest);
    ip(&format!("link set {inside} netns {}", guest.0));
    guest.ip(&format!("link set {inside} up"));
    guest.ip(&format!("address add 10.{subnet}.0.2/24 dev {inside}"));
    (interface, guest)
}

/// Whether `accept` is still waiting after `time`. It is dropped then: a wait
/// that is held without being polled can keep the others from receiving.
async fn accepts_nothing_in<T>(time: Duration, accept: impl Future<Output = T>) -> bool {
    tokio::time::timeout(time, accept).await.is_err()
}

/// Has `guest` send to 10.`subnet`.0.1, and answers on the link that makes.
async fn answers(binding: &Binding, guest: &Host, subnet: u8) {
    let to = SocketAddr::from(([10, subnet, 0, 1], binding.local_address().port()));
    let child = guest.ping(to);
    let link = within(binding.accept()).await.unwrap();
    assert_eq!(link.id().local, to);
    let reply = [OutgoingDatagram {
        payload: b"pong",
        ecn: EcnMarking::NotEct,
    }];
    within(link.send(&reply)).await.unwrap();
    assert_eq!(child.wait_with_output().unwrap().stdout, b"pong");
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_new_interface_receives_once_a_wait_has_opened_its_socket() {
    run(async {
        let driver = driver();
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let to = SocketAddr::from(([10, 6, 0, 1], host.local_address().port()));
        let (_late, guest) = guest_on("late", "first", 6);

        // Nothing has looked at the network since: the interface has no socket,
        // and what arrives there is lost.
        let child = guest.ping(to);
        std::thread::sleep(Duration::from_millis(500));
        assert!(accepts_nothing_in(Duration::from_millis(300), host.accept()).await);
        assert_eq!(child.wait_with_output().unwrap().stdout, b"");

        // That wait has opened it.
        answers(&host, &guest, 6).await;

        // One that comes during a wait gets its socket from that wait alone.
        let mut accept = Box::pin(host.accept());
        assert!(poll_once(accept.as_mut()).is_pending());
        let (_later, another) = guest_on("later", "second", 7);
        assert!(accepts_nothing_in(Duration::from_millis(300), accept).await);
        answers(&host, &another, 7).await;

        // Nothing need be lost for that.
        let port = host.local_address().port();
        let sockets = sockets_on(port);
        let mut accept = Box::pin(host.accept());
        assert!(poll_once(accept.as_mut()).is_pending());
        ip("link add last type dummy");
        let _last = Interface("last");
        assert!(accepts_nothing_in(Duration::from_millis(300), accept).await);
        assert_eq!(sockets_on(port), sockets + 1);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_socket_that_could_not_be_opened_is_tried_again_while_nothing_changes() {
    run(async {
        let host = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let port = host.local_address().port();
        let open = sockets_on(port);
        ip("link add quiet type dummy");
        let _quiet = Interface("quiet");
        let taken = taken_on("quiet", port);
        // What there was to report of the interface has been by then.
        assert!(accepts_nothing_in(Duration::from_millis(1500), host.accept()).await);
        assert_eq!(sockets_on(port), open + 1);
        drop(taken);
        assert_eq!(sockets_on(port), open);
        assert!(accepts_nothing_in(Duration::from_secs(6), host.accept()).await);
        assert_eq!(sockets_on(port), open + 1);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn datagrams_on_several_interfaces_are_received_by_one_wait_after_another() {
    run(async {
        let (_one, first) = guest_on("one", "first", 6);
        let (_two, second) = guest_on("two", "second", 7);
        for versions in [IpVersions::V4, IpVersions::Both] {
            let host = bind(&driver(), &UdpBindingRequest::host(versions, 0));
            let port = host.local_address().port();
            let at = [6, 7].map(|subnet| SocketAddr::from(([10, subnet, 0, 1], port)));
            let children = [first.ping(at[0]), second.ping(at[1])];
            // Both are there before anything is received.
            std::thread::sleep(Duration::from_millis(500));
            let mut locals = Vec::new();
            for _ in 0..2 {
                let link = within(host.accept()).await.unwrap();
                assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"ping");
                let reply = [OutgoingDatagram {
                    payload: b"pong",
                    ecn: EcnMarking::NotEct,
                }];
                within(link.send(&reply)).await.unwrap();
                locals.push(link.id().local);
            }
            locals.sort();
            assert_eq!(locals, at);
            for child in children {
                assert_eq!(child.wait_with_output().unwrap().stdout, b"pong");
            }
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_interface_where_the_port_is_taken_is_done_without_and_tried_again() {
    run(async {
        let driver = driver();
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let port = host.local_address().port();
        let on_lan = connect(&host, "192.0.2.9:9").await;
        let (_late, guest) = guest_on("late", "first", 6);
        let taken = taken_on("late", port);

        let on_late = connect(&host, "10.6.0.2:9").await;
        let batch = [OutgoingDatagram {
            payload: b"refused",
            ecn: EcnMarking::NotEct,
        }];
        let Err(SendDatagramError::Refused { source }) = within(on_late.send(&batch)).await else {
            panic!("the interface has no socket");
        };
        assert_eq!(source.raw_os_error(), Some(ADDRESS_IN_USE));
        assert!(takes(&on_lan, 100).await);
        assert!(poll_once(pin!(host.ended())).is_pending());
        assert!(poll_once(pin!(on_late.ended())).is_pending());

        // A send tries it again.
        drop(taken);
        assert!(takes(&on_late, 100).await);
        answers(&host, &guest, 6).await;
        drop(lan);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_interface_that_comes_once_the_port_needs_a_privilege_is_done_without() {
    run(async {
        // As for a program that gives its privileges up after it has bound: the
        // tests run without the one for these ports.
        let first_free = "/proc/sys/net/ipv4/ip_unprivileged_port_start";
        let _restored = Setting::new(first_free, "500");
        let _lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 500));
        std::fs::write(first_free, "1024").unwrap();
        let _late = Interface::dummy("late", &["198.51.100.5/24"]);

        let on_late = connect(&binding, "198.51.100.9:9").await;
        let batch = [OutgoingDatagram {
            payload: b"refused",
            ecn: EcnMarking::NotEct,
        }];
        let Err(SendDatagramError::Refused { source }) = within(on_late.send(&batch)).await else {
            panic!("the interface has no socket");
        };
        assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        let on_lan = connect(&binding, "192.0.2.9:9").await;
        assert!(takes(&on_lan, 100).await);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_port_that_one_interface_lacks_is_refused_and_not_chosen() {
    run(async {
        let _lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let driver = driver();
        // The system chooses the port for the first socket, on the loopback
        // interface, where both are free.
        let range = "/proc/sys/net/ipv4/ip_local_port_range";
        let _restored = Setting::new(range, "40000 40001");
        let _taken = taken_on("lan", 40000);
        for versions in [IpVersions::V4, IpVersions::V6, IpVersions::Both] {
            for _ in 0..8 {
                let host = bind(&driver, &UdpBindingRequest::host(versions, 0));
                assert_eq!(host.local_address().port(), 40001);
            }
            assert!(matches!(
                refused(&driver, &UdpBindingRequest::host(versions, 40000)),
                BindError::PortInUse { .. }
            ));
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_interface_with_the_number_of_one_that_is_gone_gets_a_socket_of_its_own() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let index = lan.index();
        let host = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let old = connect(&host, "192.0.2.9:9").await;
        assert!(takes(&old, 100).await);
        drop(lan);
        assert_eq!(within(old.ended()).await, disconnected(index));

        ip(&format!("link add again index {} type dummy", index.get()));
        let again = Interface("again").with(&["192.0.2.5/24"]);
        assert_eq!(again.index(), index);
        settle().await;
        // The link that has ended is still held.
        let link = connect(&host, "192.0.2.9:9").await;
        assert_ne!(link.id(), old.id());
        let before = again.sent();
        assert!(takes(&link, 1000).await);
        assert!(again.sent() > before);
    });
}
