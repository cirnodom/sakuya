//! What the socket options change.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::windows::io::AsSocket,
    time::Duration,
};

use sakuya_udp_windows::{ignore_icmp_errors, segments_sends};
use windows_sys::Win32::Networking::WinSock::{
    IPPROTO_UDP, UDP_SEND_MSG_SIZE, WSAEACCES, WSAEADDRINUSE, WSAECONNRESET,
};

use crate::harness::{
    ControlMessage, LOCALHOSTS, bind_exclusive, next, on_each_localhost, receiver, send_with,
    within_time,
};

#[test]
fn one_send_can_be_split_into_datagrams() {
    on_each_localhost(async |address| {
        let receiver = receiver(address);
        let to = receiver.socket().local_addr().unwrap();
        let sender = UdpSocket::bind(address).unwrap();
        assert!(segments_sends(sender.as_socket()));
        let segments = ControlMessage {
            level: IPPROTO_UDP,
            kind: UDP_SEND_MSG_SIZE,
            value: 1200,
        };
        let sent = send_with(&sender, &[7; 2500], to, &segments).unwrap();
        assert_eq!(sent, 2500);
        for length in [1200, 1200, 100] {
            let received = next(&receiver, &mut [0; 4096]).await.unwrap();
            assert_eq!(received.length, length);
        }
    });
}

#[test]
fn an_address_and_port_are_for_one_exclusive_socket() {
    within_time(|| {
        for address in LOCALHOSTS {
            let localhost: SocketAddr = address.parse().unwrap();
            let everywhere: IpAddr = if localhost.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            };
            let refusal = |address| bind_exclusive(address).unwrap_err().raw_os_error();

            let one = bind_exclusive(localhost).unwrap();
            let taken = one.local_addr().unwrap();
            assert_eq!(refusal(taken), Some(WSAEADDRINUSE), "{taken} twice");
            let all = SocketAddr::new(everywhere, taken.port());
            assert_eq!(refusal(all), Some(WSAEADDRINUSE), "{all} after {taken}");

            let all = bind_exclusive(SocketAddr::new(everywhere, 0)).unwrap();
            let port = all.local_addr().unwrap().port();
            let one = SocketAddr::new(localhost.ip(), port);
            assert_eq!(refusal(one), Some(WSAEACCES), "{one} after all");
        }
    });
}

#[test]
fn an_exclusive_socket_takes_its_address_from_one_bound_to_all() {
    on_each_localhost(async |address| {
        let everywhere: IpAddr = if address.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let all = UdpSocket::bind((everywhere, 0)).unwrap();
        all.set_nonblocking(true).unwrap();
        let to = SocketAddr::new(address.ip(), all.local_addr().unwrap().port());
        let one = bind_exclusive(to).unwrap();
        one.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        UdpSocket::bind(address)
            .unwrap()
            .send_to(b"one", to)
            .unwrap();
        assert_eq!(one.recv_from(&mut [0; 16]).unwrap().0, 3);
        let error = all.recv_from(&mut [0; 16]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock, "{error}");
    });
}

#[test]
fn a_closed_port_fails_a_receive_unless_that_is_ignored() {
    on_each_localhost(async |address| {
        // The system gives no socket this port unless it asks for it.
        let closed = SocketAddr::new(address.ip(), 1);
        let ignoring = receiver(address);
        ignore_icmp_errors(ignoring.socket().as_socket()).unwrap();
        let failing = receiver(address);
        // The one that ignores it sends first: when the other has its error, the
        // answer to both was there.
        ignoring.socket().send_to(b"lost", closed).await.unwrap();
        failing.socket().send_to(b"lost", closed).await.unwrap();
        let error = next(&failing, &mut [0; 16]).await.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(WSAECONNRESET), "{error}");

        let to = ignoring.socket().local_addr().unwrap();
        let sender = UdpSocket::bind(address).unwrap();
        sender.send_to(b"kept", to).unwrap();
        let received = next(&ignoring, &mut [0; 16]).await.unwrap();
        assert_eq!(received.peer, sender.local_addr().unwrap());
    });
}
