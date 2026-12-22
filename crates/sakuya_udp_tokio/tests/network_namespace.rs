//! Bindings and links while interfaces and addresses change.
//!
//! These tests change the network they run in, so they run only in a network
//! namespace of their own: `scripts/test_network_namespace.sh` makes one and
//! runs them.

#![cfg(target_os = "linux")]

use core::{
    future::Future,
    net::{Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::process::Command;

use nitori_clock_tokio::TokioClock;
use sakuya_link::{ConnectingLinkBinding, EcnMarking, Link, OutgoingDatagram};
use sakuya_udp_tokio::{
    MaxDatagramSizeError, SendDatagramError, UdpBinding, UdpBindingConfig, UdpLink,
};

/// `EMSGSIZE`.
const MESSAGE_TOO_LONG: i32 = 90;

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

/// An interface without another end, removed when the test is done.
struct Dummy(&'static str);

impl Dummy {
    fn new(name: &'static str, mtu: usize, addresses: &[&str]) -> Self {
        ip(&format!("link add {name} mtu {mtu} type dummy"));
        let dummy = Self(name);
        ip(&format!("link set {name} up"));
        for address in addresses {
            dummy.add(address);
        }
        dummy
    }

    fn add(&self, address: &str) {
        let nodad = if address.contains(':') { "nodad" } else { "" };
        ip(&format!("address add {address} dev {} {nodad}", self.0));
    }

    fn remove(&self, address: &str) {
        ip(&format!("address del {address} dev {}", self.0));
    }

    fn set_mtu(&self, mtu: usize) {
        ip(&format!("link set {} mtu {mtu}", self.0));
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", self.0]).status();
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

async fn connect(binding: &UdpBinding<TokioClock>, peer: &str) -> UdpLink<TokioClock> {
    let peer: SocketAddr = peer.parse().unwrap();
    within(binding.connect(peer)).await.unwrap()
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

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_what_the_interface_takes_and_follows_its_mtu() {
    run(async {
        let tunnel = Dummy::new("tunnel", 1420, &["192.0.2.5/24", "2001:db8::5/64"]);
        let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        let binding = UdpBinding::bind(UdpBindingConfig::new(address), TokioClock).unwrap();
        let v4 = connect(&binding, "192.0.2.9:9").await;
        let v6 = connect(&binding, "[2001:db8::9]:9").await;
        assert_eq!(limit(&v4).await, 1420 - 28);
        assert_eq!(limit(&v6).await, 1420 - 48);

        // A wait made before the change reports it.
        let mut waiting = pin!(v4.max_datagram_size_changed());
        let unpolled = v6.max_datagram_size_changed();
        assert!(poll_once(waiting.as_mut()).is_pending());
        tunnel.set_mtu(1500);
        within(waiting).await;
        within(unpolled).await;
        assert_eq!(limit(&v4).await, 1500 - 28);
        assert_eq!(limit(&v6).await, 1500 - 48);

        // Reading follows a change without any wait for one. An MTU below what
        // QUIC needs is reported as it is.
        tunnel.set_mtu(1280);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(limit(&v6).await, 1280 - 48);
        tunnel.set_mtu(1200);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(limit(&v4).await, 1200 - 28);

        // An address that is on no interface has no MTU.
        tunnel.remove("192.0.2.5/24");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            v4.max_datagram_size(),
            Err(MaxDatagramSizeError::NoInterface {
                local: [192, 0, 2, 5].into(),
            })
        );
    });
}

#[test]
#[ignore = "needs a network namespace of its own"]
fn the_size_limit_is_right_after_more_reports_than_the_socket_holds() {
    run(async {
        let tunnel = Dummy::new("tunnel", 1420, &["192.0.2.5/24"]);
        let address: SocketAddr = "192.0.2.5:0".parse().unwrap();
        let binding = UdpBinding::bind(UdpBindingConfig::new(address), TokioClock).unwrap();
        let link = connect(&binding, "192.0.2.9:9").await;
        assert_eq!(limit(&link).await, 1420 - 28);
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
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(limit(&link).await, 1460 - 28);
        drop(tunnel);
    });
}
