//! What a user other than root can do.

use core::{net::SocketAddr, time::Duration};
use std::{io, net::UdpSocket};

use nitori_clock_tokio::TokioClock;
use sakuya_udp_tokio::{BindError, UdpBindingRequest, UdpLinkDriver};

use crate::harness::{HOW_TO_RUN, Interface, is_root, parsed, refused};

#[test]
#[ignore = "takes a user other than root"]
fn a_port_below_1024_is_not_permitted_at_a_specific_address() {
    assert!(!is_root(), "{HOW_TO_RUN}");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    let _in_runtime = runtime.enter();
    let driver = UdpLinkDriver::new(TokioClock).expect("the interfaces are read");
    for ip in ["127.0.0.1", "::1"] {
        let error = refused(&driver, &UdpBindingRequest::address(parsed(ip), 443));
        assert!(
            matches!(
                &error,
                BindError::Bind { address, source }
                    if *address == SocketAddr::new(parsed(ip), 443)
                        && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "{ip}: {error:?}"
        );
    }
}

/// Only prints what the system does. It refuses what a user who has not been given
/// the local network sends there, and this shows whether the socket is of use for
/// other peers afterwards.
#[test]
#[ignore = "changes interfaces, which takes sudo, as a user other than root"]
fn what_a_socket_can_send_after_the_local_network_was_refused() {
    assert!(!is_root(), "{HOW_TO_RUN}");
    let lan = Interface::first(&["10.77.0.1/24", "fd77::1/64"]);
    for (own, neighbor, loopback) in [
        ("10.77.0.1", "10.77.0.2", "127.0.0.1"),
        ("0.0.0.0", "10.77.0.2", "127.0.0.1"),
        ("fd77::1", "fd77::2", "::1"),
        ("::", "fd77::2", "::1"),
    ] {
        let receiver = UdpSocket::bind((loopback, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let here = receiver.local_addr().unwrap();
        let socket = UdpSocket::bind(lan.at(own, 0)).unwrap();
        let neighbor = SocketAddr::new(parsed(neighbor), 9);
        for (what, peer) in [
            ("first", here),
            ("then", neighbor),
            ("then", here),
            ("then", neighbor),
            ("then", here),
        ] {
            let sent = socket.send_to(b"question", peer);
            print!("ANSWER from {own}, {what} to {peer}: {sent:?}");
            if peer == here {
                let got = receiver.recv_from(&mut [0; 100]);
                print!(", received: {got:?}");
            }
            println!(", error of the socket: {:?}", socket.take_error());
        }
    }
}
