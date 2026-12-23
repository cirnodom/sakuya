//! Receiving with `MessageSocket`.

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

use sakuya_udp_windows::{Arrival, Received, unicast_addresses};
use tokio::time::sleep;
use windows_sys::Win32::Networking::WinSock::{
    IP_ECN, IPPROTO_IP, IPPROTO_IPV6, IPV6_ECN, WSAEMSGSIZE,
};

use crate::harness::{ControlMessage, next, on_each_localhost, receiver, send_with};

fn codepoint(to: SocketAddr, ecn: u32) -> ControlMessage {
    let (level, kind) = if to.is_ipv4() {
        (IPPROTO_IP, IP_ECN)
    } else {
        (IPPROTO_IPV6, IPV6_ECN)
    };
    ControlMessage {
        level,
        kind,
        value: ecn,
    }
}

#[test]
fn a_datagram_tells_its_codepoint_and_where_it_arrived() {
    on_each_localhost(async |address| {
        let interface = unicast_addresses()
            .unwrap()
            .into_iter()
            .find(|known| known.address == address.ip())
            .unwrap()
            .index;
        let receiver = receiver(address);
        let to = receiver.socket().local_addr().unwrap();
        let sender = UdpSocket::bind(address).unwrap();
        for ecn in [None, Some(0), Some(1), Some(2)] {
            let sent = match ecn {
                None => sender.send_to(&[7; 100], to),
                Some(ecn) => send_with(&sender, &[7; 100], to, &codepoint(to, ecn)),
            };
            assert_eq!(sent.unwrap(), 100);
            let mut buffer = [0; 256];
            let received = next(&receiver, &mut buffer).await.unwrap();
            assert_eq!(
                received,
                Received {
                    length: 100,
                    peer: sender.local_addr().unwrap(),
                    arrival: Some(Arrival {
                        address: to.ip(),
                        interface,
                    }),
                    // One without a mark says so, and is not unknown.
                    ecn: Some(ecn.unwrap_or(0).try_into().unwrap()),
                    to_group: false,
                },
                "{ecn:?}"
            );
            assert_eq!(buffer[..100], [7; 100]);
        }
    });
}

#[test]
fn a_socket_that_was_read_until_empty_wakes_again() {
    on_each_localhost(async |address| {
        let receiver = receiver(address);
        let to = receiver.socket().local_addr().unwrap();
        for round in 0..40_u8 {
            let empty = receiver.try_receive(&mut [0; 16]).unwrap_err();
            assert_eq!(empty.kind(), io::ErrorKind::WouldBlock, "{round}");
            let sender = UdpSocket::bind(address).unwrap();
            let sending = tokio::spawn(async move {
                // In half of the rounds the wait has begun by then.
                if round % 2 == 1 {
                    sleep(Duration::from_millis(5)).await;
                }
                sender.send_to(&[round], to).unwrap();
            });
            if round % 2 == 0 {
                sending.await.unwrap();
            }
            let mut buffer = [0; 16];
            assert_eq!(next(&receiver, &mut buffer).await.unwrap().length, 1);
            assert_eq!(buffer[0], round);
        }
    });
}

#[test]
fn a_datagram_that_does_not_fit_is_lost_alone() {
    on_each_localhost(async |address| {
        let receiver = receiver(address);
        let to = receiver.socket().local_addr().unwrap();
        let sender = UdpSocket::bind(address).unwrap();
        for space in [0, 10, 99] {
            sender.send_to(&[1; 100], to).unwrap();
            sender.send_to(b"the next one", to).unwrap();
            let error = next(&receiver, &mut vec![0; space]).await.unwrap_err();
            assert_eq!(error.raw_os_error(), Some(WSAEMSGSIZE), "{space}: {error}");
            let mut buffer = [0; 64];
            let received = next(&receiver, &mut buffer).await.unwrap();
            assert_eq!(&buffer[..received.length], b"the next one", "{space}");
            // The error does not keep the socket from waking.
            let empty = receiver.try_receive(&mut buffer).unwrap_err();
            assert_eq!(empty.kind(), io::ErrorKind::WouldBlock, "{space}");
        }
        sender.send_to(&[1; 100], to).unwrap();
        let received = next(&receiver, &mut [0; 100]).await.unwrap();
        assert_eq!(received.length, 100);
    });
}
