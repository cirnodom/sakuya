//! Which interface a link sends through that a request made, where requests and
//! replies take different ways.

use core::{net::SocketAddr, pin::pin, time::Duration};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{AcceptingLinkBinding, EcnMarking, Link, OutgoingDatagram};
use sakuya_udp_tokio::{IpVersions, UdpBindingRequest, UdpLink};

use crate::harness::{
    Binding, Host, Interface, address, bind, disconnected, driver, ip, poll_once, run, within,
};

/// Addresses in both IP versions.
type Both = [&'static str; 2];

const ON_A: Both = ["192.0.2.5", "2001:db8:a::5"];
const ON_B: Both = ["198.51.100.5", "2001:db8:b::5"];
/// One that is on neither, but where a test puts it.
const SERVICE: Both = ["203.0.113.1", "2001:db8:f::1"];

/// This host with two interfaces to a router, and a client behind that.
struct Networks {
    a: Interface,
    b: Interface,
    router: Host,
    client: Host,
}

impl Networks {
    fn new() -> Self {
        let a = Interface::pair("net-a", "ra", &["192.0.2.5/24", "2001:db8:a::5/64"]);
        let b = Interface::pair("net-b", "rb", &["198.51.100.5/24", "2001:db8:b::5/64"]);
        let (router, client) = (Host::new("router"), Host::new("client"));
        for end in ["ra", "rb"] {
            ip(&format!("link set {end} netns router"));
        }
        router.ip("link add rc type veth peer name c");
        router.ip("link set c netns client");
        for (end, addresses) in [
            ("ra", ["192.0.2.1/24", "2001:db8:a::1/64"]),
            ("rb", ["198.51.100.1/24", "2001:db8:b::1/64"]),
            ("rc", ["198.18.0.1/24", "2001:db8:c::1/64"]),
        ] {
            router.ip(&format!("link set {end} up"));
            router.ip(&format!("address add {} dev {end}", addresses[0]));
            router.ip(&format!("address add {} dev {end} nodad", addresses[1]));
        }
        client.ip("link set c up");
        client.ip("address add 198.18.0.2/24 dev c");
        client.ip("address add 2001:db8:c::2/64 dev c nodad");
        client.ip("route add default via 198.18.0.1");
        client.ip("route add default via 2001:db8:c::1");
        router.run("echo 1 >/proc/sys/net/ipv4/ip_forward");
        router.run("echo 1 >/proc/sys/net/ipv6/conf/all/forwarding");
        router.run(UNFILTERED);
        unfiltered();
        Self {
            a,
            b,
            router,
            client,
        }
    }

    /// Has the router send what is for `to` through its end of a or b.
    fn arrives_by(&self, to: Both, by: Both) {
        for (to, by) in to.iter().zip(by) {
            self.router.ip(&format!("route replace {to} via {by}"));
        }
    }

    /// Lets the interfaces come up, with their link-local addresses.
    async fn ready(&self) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    /// Checks that the client gets replies at each of `at`, from a binding of
    /// that address and one of the whole host.
    async fn are_served(&self, at: &[&str], case: &str) {
        self.ready().await;
        let driver = driver();
        for at in at {
            let host = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
            let one = bind(&driver, &address(at, 0));
            for (binding, kind) in [(&one, "one address"), (&host, "the whole host")] {
                let mut client = Client::new(&self.client, at, binding);
                let link = client.exchange(binding, None).await;
                assert!(link.is_some(), "{case}: {at} with a binding of {kind}");
            }
        }
    }
}

/// Lets a packet in by another interface than the one its reply leaves by.
const UNFILTERED: &str = "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 >$f; done";

fn unfiltered() {
    let status = Command::new("bash").args(["-ec", UNFILTERED]).status();
    assert!(status.unwrap().success());
}

/// Has routes of this host lead everywhere through net-a or net-b.
fn default_by(network: &str, metric: u32) {
    let subnet = if network == "a" {
        "192.0.2"
    } else {
        "198.51.100"
    };
    ip(&format!(
        "route add default via {subnet}.1 dev net-{network} metric {metric}"
    ));
    ip(&format!(
        "route add default via 2001:db8:{network}::1 dev net-{network} metric {metric}"
    ));
}

/// Puts the service address on `interface`.
fn service_on(interface: &str) {
    ip(&format!("address add 203.0.113.1/32 dev {interface}"));
    ip(&format!(
        "address add 2001:db8:f::1/128 dev {interface} nodad"
    ));
}

/// One socket of the client's.
struct Client {
    program: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Client {
    fn new(on: &Host, to: &str, binding: &Binding) -> Self {
        // Each line has it send "ping" and print what comes back within a
        // second, or nothing.
        let script = "exec 3<>/dev/udp/$0/$1
            while read -r; do printf ping >&3; timeout 1 head -c 4 <&3 || true; echo; done";
        let to = SocketAddr::new(to.parse().unwrap(), binding.local_address().port());
        let mut program = Command::new("ip")
            .args(["netns", "exec", on.0, "bash", "-c", script])
            .args([to.ip().to_string(), to.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("ip runs");
        let input = program.stdin.take().unwrap();
        let output = BufReader::new(program.stdout.take().unwrap());
        Self {
            program,
            input,
            output,
        }
    }

    /// Asks once and has `link`, or the link that makes, reply. The link if the
    /// client got the reply.
    async fn exchange(
        &mut self,
        binding: &Binding,
        link: Option<UdpLink<TokioClock>>,
    ) -> Option<UdpLink<TokioClock>> {
        writeln!(self.input).unwrap();
        let link = match link {
            Some(link) => link,
            None => within(binding.accept()).await.unwrap(),
        };
        assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"ping");
        let reply = [OutgoingDatagram {
            payload: b"pong",
            ecn: EcnMarking::NotEct,
        }];
        let sent = within(link.send(&reply)).await;
        let mut heard = String::new();
        self.output.read_line(&mut heard).unwrap();
        (sent.is_ok() && heard == "pong\n").then_some(link)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_request_is_replied_to_by_the_routes_where_its_interface_has_none() {
    run(async {
        // In by a, and out by b, which alone has a route to the client.
        let networks = Networks::new();
        default_by("b", 100);
        networks.are_served(&ON_A, "an address of a").await;

        networks.arrives_by(ON_B, ON_A);
        networks.are_served(&ON_B, "an address of b").await;

        networks.arrives_by(SERVICE, ON_A);
        service_on("lo");
        networks.are_served(&SERVICE, "an address of lo").await;
        for address in ["203.0.113.1/32", "2001:db8:f::1/128"] {
            ip(&format!("address del {address} dev lo"));
        }

        let _dummy = Interface::dummy("service", &[]);
        service_on("service");
        networks
            .are_served(&SERVICE, "an address of an interface without a peer")
            .await;
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_request_out_of_a_tunnel_is_replied_to_beside_it() {
    run(async {
        // As a server behind a balancer that tunnels the requests to it.
        let networks = Networks::new();
        default_by("a", 100);
        ip("link add tunnel type ipip local 192.0.2.5");
        let _tunnel = Interface("tunnel").with(&["203.0.113.1/32"]);
        unfiltered();
        networks
            .router
            .ip("link add tunnel type ipip local 192.0.2.1 remote 192.0.2.5");
        networks.router.ip("link set tunnel up");
        networks.router.ip("route add 203.0.113.1/32 dev tunnel");
        networks.are_served(&SERVICE[..1], "a tunnel").await;
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_request_is_replied_to_through_its_interface_where_that_has_a_route() {
    run(async {
        let networks = Networks::new();
        // The routes prefer b.
        default_by("a", 200);
        default_by("b", 50);
        networks.ready().await;
        let driver = driver();
        for at in ON_A {
            let binding = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
            let mut client = Client::new(&networks.client, at, &binding);
            let link = client.exchange(&binding, None).await.expect(at);
            let before = (networks.a.sent(), networks.b.sent());
            let batch = [OutgoingDatagram {
                payload: &[0; 1000],
                ecn: EcnMarking::NotEct,
            }];
            for _ in 0..20 {
                within(link.send(&batch)).await.unwrap();
            }
            assert!(networks.a.sent() - before.0 > 20_000, "{at}");
            assert!(networks.b.sent() - before.1 < 10_000, "{at}");
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_has_its_limit_and_its_end_from_the_interface_it_sends_through() {
    run(async {
        let networks = Networks::new();
        default_by("b", 100);
        networks.b.set("mtu 1400");
        networks.ready().await;
        let (a, b) = (networks.a.index(), networks.b.index());
        assert_ne!(a, b);
        let driver = driver();
        let binding = bind(&driver, &UdpBindingRequest::host(IpVersions::Both, 0));
        let mut links = Vec::new();
        for (at, limit) in [(ON_A[0], 1400 - 28), (ON_A[1], 1400 - 48)] {
            let mut client = Client::new(&networks.client, at, &binding);
            let link = client.exchange(&binding, None).await.expect(at);
            assert_eq!(link.max_datagram_size(), Ok(limit));
            links.push(link);
        }
        networks.router.ip("link set ra down");
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The address a request was sent to stays on a while that has no
        // connection.
        for link in &links {
            assert!(poll_once(pin!(link.ended())).is_pending());
        }
        networks.router.ip("link set rb down");
        for link in &links {
            assert_eq!(within(link.ended()).await, disconnected(b));
        }
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn a_link_keeps_to_its_interface_when_the_ways_change_later() {
    run(async {
        let networks = Networks::new();
        service_on("lo");
        networks.arrives_by(SERVICE, ON_A);
        default_by("a", 100);
        networks.ready().await;
        let driver = driver();
        let mut held = Vec::new();
        for at in SERVICE {
            let binding = bind(&driver, &address(at, 0));
            let mut client = Client::new(&networks.client, at, &binding);
            let link = client.exchange(&binding, None).await.expect(at);
            held.push((at, binding, client, link));
        }
        // Everything moves to b, while a stays connected.
        networks.arrives_by(SERVICE, ON_B);
        ip("-4 route del default dev net-a");
        ip("-6 route del default dev net-a");
        default_by("b", 100);
        for (at, binding, client, link) in &mut held {
            let replied = client.exchange(binding, Some(link.clone())).await;
            assert!(replied.is_none(), "{at}: the link still sends through a");
            // Another link goes the new way.
            let mut another = Client::new(&networks.client, at, binding);
            assert!(another.exchange(binding, None).await.is_some(), "{at}");
        }
        for address in ["203.0.113.1/32", "2001:db8:f::1/128"] {
            ip(&format!("address del {address} dev lo"));
        }
    });
}
