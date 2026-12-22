//! Bindings and links while interfaces and addresses change.
//!
//! These tests change the network they run in, so they run only in a network
//! namespace of their own: `scripts/test_network_namespace.sh` makes one and
//! runs them.

#![cfg(target_os = "linux")]

use core::{
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
};

use nitori_clock_tokio::TokioClock;
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrStorage, bind as bind_socket, setsockopt, socket,
    sockopt,
};
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_udp_tokio::{
    BindError, BindingEndedError, ConnectError, InterfaceIndex, InterfaceSelector, IpVersions,
    LinkEndedError, SendDatagramError, UdpBinding, UdpBindingConfig, UdpBindingRequest,
    UdpBindingScope, UdpLink, UdpLinkDriver,
};

/// `EMSGSIZE`.
const MESSAGE_TOO_LONG: i32 = 90;

type Driver = UdpLinkDriver<TokioClock>;
type Binding = UdpBinding<TokioClock>;

fn run(test: impl Future<Output = ()>) {
    assert!(
        std::env::var_os("SAKUYA_NETWORK_NAMESPACE").is_some(),
        "run these tests with scripts/test_network_namespace.sh"
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

/// Runs `ip` with the words of `arguments`.
fn ip(arguments: &str) {
    let status = Command::new("ip")
        .args(arguments.split_whitespace())
        .status()
        .expect("ip runs");
    assert!(status.success(), "ip {arguments}");
}

/// An interface, removed when the test is done.
struct Interface(&'static str);

impl Interface {
    /// One without another end: what it sends is gone.
    fn dummy(name: &'static str, addresses: &[&str]) -> Self {
        ip(&format!("link add {name} type dummy"));
        Self(name).with(addresses)
    }

    /// One with another end, named `peer`.
    fn pair(name: &'static str, peer: &str, addresses: &[&str]) -> Self {
        ip(&format!("link add {name} type veth peer name {peer}"));
        ip(&format!("link set {peer} up"));
        Self(name).with(addresses)
    }

    fn with(self, addresses: &[&str]) -> Self {
        ip(&format!("link set {} up", self.0));
        for address in addresses {
            self.add(address);
        }
        self
    }

    fn add(&self, address: &str) {
        let nodad = if address.contains(':') { "nodad" } else { "" };
        ip(&format!("address add {address} dev {} {nodad}", self.0));
    }

    fn remove(&self, address: &str) {
        ip(&format!("address del {address} dev {}", self.0));
    }

    fn set(&self, what: &str) {
        ip(&format!("link set {} {what}", self.0));
    }

    fn index(&self) -> InterfaceIndex {
        InterfaceIndex::new(nix::net::if_::if_nametoindex(self.0).unwrap()).unwrap()
    }

    /// How many bytes it has sent.
    fn sent(&self) -> u64 {
        let table = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let prefix = format!("{}:", self.0);
        table
            .lines()
            .find_map(|line| line.trim_start().strip_prefix(&prefix))
            .and_then(|counters| counters.split_whitespace().nth(8)?.parse().ok())
            .expect("the interface has a counter of bytes sent")
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", self.0])
            .stderr(Stdio::null())
            .status();
    }
}

/// A host behind an interface: another network namespace.
struct Host(&'static str);

impl Host {
    fn new(name: &'static str) -> Self {
        ip(&format!("netns add {name}"));
        Self(name)
    }

    fn ip(&self, arguments: &str) {
        ip(&format!("-n {} {arguments}", self.0));
    }

    /// Has it send "ping" to `to` and print the four bytes of the reply.
    fn ping(&self, to: SocketAddr) -> Child {
        let script = "exec 3<>/dev/udp/$0/$1; printf ping >&3; timeout 3 head -c 4 <&3";
        Command::new("ip")
            .args(["netns", "exec", self.0, "bash", "-c", script])
            .args([to.ip().to_string(), to.port().to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .expect("ip runs")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", self.0]).status();
    }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Lets the runtime see the reports of the changes made before.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

fn driver() -> Driver {
    UdpLinkDriver::new(TokioClock).expect("the interfaces are read")
}

fn bind(driver: &Driver, request: &UdpBindingRequest) -> Binding {
    driver
        .bind(request, UdpBindingConfig::default())
        .unwrap_or_else(|error| panic!("{request:?}: {error}"))
}

fn refused(driver: &Driver, request: &UdpBindingRequest) -> BindError {
    match driver.bind(request, UdpBindingConfig::default()) {
        Ok(_) => panic!("{request:?} is not refused"),
        Err(error) => error,
    }
}

fn address(text: &str, port: u16) -> UdpBindingRequest {
    UdpBindingRequest::address(text.parse().unwrap(), port)
}

fn address_on(text: &str, interface: &str, port: u16) -> UdpBindingRequest {
    UdpBindingRequest {
        scope: UdpBindingScope::Address {
            address: text.parse().unwrap(),
            interface: Some(named(interface)),
        },
        port,
    }
}

fn named(name: &str) -> InterfaceSelector {
    InterfaceSelector::Name(name.to_owned())
}

async fn connect(binding: &Binding, peer: &str) -> UdpLink<TokioClock> {
    within(binding.connect(peer.parse().unwrap()))
        .await
        .unwrap_or_else(|error| panic!("{peer}: {error:?}"))
}

/// Whether the system takes one datagram of `size` bytes; `false` when it is too
/// large.
async fn takes(link: &UdpLink<TokioClock>, size: usize) -> bool {
    let payload = vec![0; size];
    let batch = [OutgoingDatagram {
        payload: &payload,
        ecn: EcnMarking::NotEct,
    }];
    match within(link.send(&batch)).await {
        Ok(_) => true,
        Err(SendDatagramError::Refused { source }) => {
            assert_eq!(source.raw_os_error(), Some(MESSAGE_TOO_LONG));
            false
        }
        Err(error) => panic!("{error}"),
    }
}

/// The size limit of `link`, which is exactly what the system takes.
async fn limit(link: &UdpLink<TokioClock>) -> usize {
    let limit = link.max_datagram_size().unwrap();
    assert!(takes(link, limit).await, "{limit} bytes are sent");
    assert!(!takes(link, limit + 1).await, "{limit} + 1 bytes are not");
    limit
}

fn disconnected(interface: InterfaceIndex) -> LinkEndedError {
    LinkEndedError::Disconnected { interface }
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_what_the_interface_takes_and_follows_its_mtu() {
    run(async {
        let tunnel = Interface::dummy("tunnel", &["192.0.2.5/24", "2001:db8::5/64"]);
        tunnel.set("mtu 1420");
        let binding = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        let v4 = connect(&binding, "192.0.2.9:9").await;
        let v6 = connect(&binding, "[2001:db8::9]:9").await;
        assert_eq!(limit(&v4).await, 1420 - 28);
        assert_eq!(limit(&v6).await, 1420 - 48);

        // A wait made before the change reports it.
        let mut waiting = pin!(v4.max_datagram_size_changed());
        let unpolled = v6.max_datagram_size_changed();
        assert!(poll_once(waiting.as_mut()).is_pending());
        tunnel.set("mtu 1500");
        within(waiting).await;
        within(unpolled).await;
        assert_eq!(limit(&v4).await, 1500 - 28);
        assert_eq!(limit(&v6).await, 1500 - 48);

        // Reading follows a change without any wait for one. An MTU below what
        // QUIC needs is reported as it is.
        tunnel.set("mtu 1280");
        settle().await;
        assert_eq!(limit(&v6).await, 1280 - 48);
        tunnel.set("mtu 1200");
        settle().await;
        assert_eq!(limit(&v4).await, 1200 - 28);
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_right_after_more_reports_than_the_socket_holds() {
    run(async {
        let _tunnel = Interface::dummy("tunnel", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &address("192.0.2.5", 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(limit(&link).await, 1500 - 28);
        // Nothing is read meanwhile: the reports go past the receive buffer
        // of the socket they are read from, and the last ones are lost.
        let mut batch = String::new();
        for round in 0..2000 {
            batch.push_str(&format!("link set tunnel mtu {}\n", 1300 + round % 100));
        }
        batch.push_str("link set tunnel mtu 1460\n");
        let file = std::env::temp_dir().join(format!("sakuya-reports-{}", std::process::id()));
        std::fs::write(&file, batch).unwrap();
        ip(&format!("-batch {}", file.display()));
        std::fs::remove_file(&file).unwrap();
        settle().await;
        assert_eq!(limit(&link).await, 1460 - 28);
    });
}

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
fn the_sockets_that_send_ipv6_are_open_from_the_start_and_follow_no_name() {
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
        // each interface but the loopback one has its socket by now, beside
        // the one that receives.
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

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_wait_that_is_not_polled_again_keeps_nothing_from_the_others() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let binding = bind(&driver(), &address("192.0.2.5", 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        let mut stalled = pin!(link.max_datagram_size_changed());
        assert!(poll_once(stalled.as_mut()).is_pending());
        let other = tokio::spawn(link.max_datagram_size_changed());
        settle().await;
        lan.set("mtu 1420");
        within(other).await.unwrap();
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_disconnected_interface_ends_its_links_and_not_the_binding() {
    run(async {
        let lan = Interface::pair("lan", "cable", &["192.0.2.5/24"]);
        let other = Interface::dummy("other", &["198.51.100.5/24"]);
        let index = lan.index();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let driver = driver();
        let binding = bind(&driver, &address("192.0.2.5", 0));
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::V4, 0));
        let link = connect(&binding, "192.0.2.9:9").await;
        let on_lan = connect(&host, "192.0.2.9:9").await;
        let on_other = connect(&host, "198.51.100.9:9").await;
        let mut limit_changed = pin!(link.max_datagram_size_changed());
        assert!(poll_once(limit_changed.as_mut()).is_pending());
        let mut receive = pin!(link.recv());
        assert!(poll_once(receive.as_mut()).is_pending());

        ip("link set cable down");
        assert_eq!(within(link.ended()).await, disconnected(index));
        within(limit_changed).await;
        assert_eq!(within(receive).await.err(), Some(disconnected(index)));
        assert_eq!(link.max_datagram_size(), Err(disconnected(index)));
        let batch = [OutgoingDatagram {
            payload: b"late",
            ecn: EcnMarking::NotEct,
        }];
        assert!(matches!(
            within(link.send(&batch)).await,
            Err(SendDatagramError::Ended { source }) if source == disconnected(index)
        ));
        assert!(
            link.connect_beside("192.0.2.7:9".parse().unwrap())
                .is_none()
        );
        // On the other binding too, but only there on that interface.
        assert_eq!(within(on_lan.ended()).await, disconnected(index));
        assert!(poll_once(pin!(on_other.ended())).is_pending());
        assert!(takes(&on_other, 100).await);
        assert!(poll_once(pin!(binding.ended())).is_pending());

        ip("link set cable up");
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The same two ends, and another link.
        let again = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(again.id().local, link.id().local);
        assert_ne!(again.id(), link.id());
        assert!(takes(&again, 100).await);
        assert_eq!(within(link.ended()).await, disconnected(index));

        // Down and up again before anything looks.
        ip("link set cable down");
        std::thread::sleep(Duration::from_millis(300));
        ip("link set cable up");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(within(again.ended()).await, disconnected(index));

        drop(other);
        assert!(within(on_other.ended()).await != disconnected(index));
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_address_that_leaves_ends_its_binding_and_elsewhere_its_links() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "192.0.2.6/24", "2001:db8::5/64"]);
        let gone: IpAddr = "192.0.2.6".parse().unwrap();
        let driver = driver();
        let binding = bind(&driver, &address("192.0.2.6", 0));
        let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let interface = bind(
            &driver,
            &UdpBindingRequest::interface(named("lan"), IpVersions::V4, 0),
        );
        let link = connect(&binding, "192.0.2.9:9").await;
        ip("route add 192.0.2.128/25 dev lan src 192.0.2.6");
        let (from_host, from_interface) = (
            connect(&host, "192.0.2.200:9").await,
            connect(&interface, "192.0.2.200:9").await,
        );
        assert_eq!(from_host.id().local.ip(), gone);
        assert_eq!(from_interface.id().local.ip(), gone);
        let stays = connect(&host, "192.0.2.9:9").await;

        // Gone and back before anything looks.
        lan.remove("192.0.2.6/24");
        lan.add("192.0.2.6/24");
        let ended = BindingEndedError::AddressGone { address: gone };
        assert_eq!(within(binding.ended()).await, ended);
        assert_eq!(
            within(link.ended()).await,
            LinkEndedError::BindingEnded {
                source: ended.clone()
            }
        );
        assert!(matches!(
            within(binding.connect("192.0.2.9:9".parse().unwrap())).await,
            Err(ConnectError::Ended { source }) if source == ended
        ));
        for link in [from_host, from_interface] {
            assert_eq!(
                within(link.ended()).await,
                LinkEndedError::AddressGone { address: gone }
            );
        }
        assert!(poll_once(pin!(stays.ended())).is_pending());
        assert!(poll_once(pin!(host.ended())).is_pending());
        assert!(poll_once(pin!(interface.ended())).is_pending());
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn an_address_is_used_and_its_loss_noticed_from_the_moment_it_is_there() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24", "2001:db8::5/64"]);
        let driver = driver();
        for scope in [
            UdpBindingRequest::host(IpVersions::Both, 0),
            UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
        ] {
            let binding = bind(&driver, &scope);
            for (added, peer) in [
                ("198.51.100.5/24", "198.51.100.9:9"),
                ("2001:db8:1::5/64", "[2001:db8:1::9]:9"),
            ] {
                let address: IpAddr = added.split('/').next().unwrap().parse().unwrap();
                settle().await;
                // Nothing lets the runtime see the report before the connect.
                lan.add(added);
                let link = connect(&binding, peer).await;
                assert_eq!(link.id().local.ip(), address);
                lan.remove(added);
                assert_eq!(
                    within(link.ended()).await,
                    LinkEndedError::AddressGone { address },
                    "{scope:?}"
                );
            }
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_binding_of_an_interface_follows_it_through_a_new_name_until_it_is_gone() {
    run(async {
        let lan = Interface::dummy("lan", &["192.0.2.5/24"]);
        let index = lan.index();
        let driver = driver();
        let binding = bind(
            &driver,
            &UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0),
        );
        let bound = binding.interface().unwrap();
        assert_eq!((bound.index, bound.name.as_str()), (index, "lan"));
        lan.set("name renamed");
        // An address that comes later is covered as well.
        ip("address add 192.0.2.6/24 dev renamed");
        settle().await;
        let link = connect(&binding, "192.0.2.9:9").await;
        assert!(takes(&link, 100).await);
        assert!(matches!(
            refused(
                &driver,
                &UdpBindingRequest::interface(named("lan"), IpVersions::Both, 0)
            ),
            BindError::InterfaceNotFound { .. }
        ));

        ip("link del renamed");
        let _another = Interface::dummy("lan", &["192.0.2.5/24"]);
        assert_eq!(
            within(binding.ended()).await,
            BindingEndedError::InterfaceGone { interface: index }
        );
        assert!(matches!(
            within(link.ended()).await,
            LinkEndedError::BindingEnded { .. } | LinkEndedError::Disconnected { .. }
        ));
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn requests_are_refused_with_what_is_wrong() {
    run(async {
        let link_local = "fe80::5";
        let first = Interface::dummy("first", &["192.0.2.5/24", "203.0.113.5/32", "fe80::5/64"]);
        let second = Interface::dummy("second", &["203.0.113.5/32", "fe80::5/64"]);
        let driver = driver();
        assert!(matches!(
            refused(&driver, &address("192.0.2.77", 0)),
            BindError::AddressNotLocal { .. }
        ));
        for ambiguous in ["203.0.113.5", link_local] {
            assert!(matches!(
                refused(&driver, &address(ambiguous, 0)),
                BindError::InterfaceRequired { .. }
            ));
        }

        // The same link-local address and port on two interfaces.
        let on_first = bind(&driver, &address_on(link_local, "first", 0));
        let port = on_first.local_address().port();
        let on_second = bind(&driver, &address_on(link_local, "second", port));
        for (binding, interface) in [(&on_first, &first), (&on_second, &second)] {
            let local = SocketAddrV6::new(
                link_local.parse().unwrap(),
                port,
                0,
                interface.index().get(),
            );
            assert_eq!(binding.local_address(), local.into());
            let link = connect(binding, "[fe80::9]:9").await;
            assert_eq!(link.id().local, local.into());
            let SocketAddr::V6(peer) = link.id().peer else {
                panic!("the peer is an IPv6 one");
            };
            assert_eq!(peer.scope_id(), interface.index().get());
            assert!(takes(&link, 100).await);
        }
        let elsewhere = SocketAddrV6::new("fe80::9".parse().unwrap(), 9, 0, second.index().get());
        assert!(matches!(
            within(on_first.connect(elsewhere.into())).await,
            Err(ConnectError::Unreachable { .. })
        ));

        // The same port on two interfaces, each with all of its addresses.
        let whole = |name| UdpBindingRequest::interface(named(name), IpVersions::Both, 4433);
        let interface = bind(&driver, &whole("first"));
        let _other = bind(&driver, &whole("second"));
        let BindError::Overlap {
            binding,
            port: 4433,
        } = refused(&driver, &address("192.0.2.5", 4433))
        else {
            panic!("the address is covered already");
        };
        assert_eq!(&binding, interface.id());

        // A binding that has ended has its port until its links are gone.
        let link = connect(&interface, "192.0.2.9:9").await;
        interface.end();
        drop(interface);
        let again = refused(&driver, &whole("first"));
        assert!(matches!(again, BindError::Overlap { .. }));
        drop(link);
        bind(&driver, &whole("first"));

        // A socket that is not of this driver.
        let taken = std::net::UdpSocket::bind("192.0.2.5:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        for request in [
            address("192.0.2.5", port),
            UdpBindingRequest::host(IpVersions::V4, port),
        ] {
            assert!(matches!(
                refused(&driver, &request),
                BindError::PortInUse { .. }
            ));
        }
    });
}
