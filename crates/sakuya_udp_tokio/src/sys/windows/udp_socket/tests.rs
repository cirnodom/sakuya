//! Sockets on the loopback addresses, and what the error codes mean.

use core::{
    future::{Future, poll_fn},
    task::Waker,
    time::Duration,
};
use std::{
    io::IoSlice,
    net::{Ipv4Addr, Ipv6Addr},
};

use sakuya_link::EcnCodepoint;
use tokio::time::timeout;

use super::*;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(async {
            timeout(Duration::from_secs(60), test)
                .await
                .expect("the test ends in time");
        });
}

fn loopback() -> [SocketAddr; 2] {
    [
        (Ipv4Addr::LOCALHOST, 0).into(),
        (Ipv6Addr::LOCALHOST, 0).into(),
    ]
}

/// A socket on the runtime, which knows that it has room to send, with the address
/// it is bound to and its limits.
async fn open(address: SocketAddr) -> (IoSocket, SocketAddr, SendLimits) {
    let opened = open_at(address).unwrap_or_else(|error| panic!("{address}: {error:?}"));
    let (local, limits) = (opened.local, opened.limits);
    let socket = IoSocket::from_std(opened.socket).unwrap();
    timeout(Duration::from_secs(10), socket.writable())
        .await
        .expect("there is room to send")
        .unwrap();
    (socket, local, limits)
}

/// Receives the next datagram; its bytes and what the system said of it.
async fn receive(socket: &IoSocket) -> (Vec<u8>, Received) {
    let mut buffer = vec![0; 1 << 16];
    let next = async {
        loop {
            poll_fn(|cx| socket.poll_recv_ready(cx)).await.unwrap();
            match socket.try_receive(&mut buffer, &mut ControlSpace::default()) {
                Ok(received) => return received,
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error:?}"),
            }
        }
    };
    let received = timeout(Duration::from_secs(10), next)
        .await
        .expect("a datagram arrives");
    buffer.truncate(received.len);
    (buffer, received)
}

fn send(
    socket: &IoSocket,
    peer: SocketAddr,
    ecn: Option<u8>,
    segment: Option<u16>,
    payload: &[u8],
) -> io::Result<()> {
    socket.try_send(&Send {
        payloads: &[IoSlice::new(payload)],
        peer,
        ecn,
        segment,
    })
}

#[test]
fn each_error_code_of_a_receive_or_send_has_its_meaning_and_the_rest_pass() {
    let known = [
        (6, Failure::Fatal),
        (10004, Failure::Interrupted),
        (10009, Failure::Fatal),
        (10014, Failure::Fatal),
        (10022, Failure::SendOption),
        (10038, Failure::Fatal),
        (10040, Failure::TooLarge),
        (10042, Failure::SendOption),
        (10045, Failure::SendOption),
        (10049, Failure::AddressGone),
        (10093, Failure::Fatal),
        // These are among the rest, and must not end a binding.
        (10013, Failure::Passing),
        (10050, Failure::Passing),
        (10051, Failure::Passing),
        (10052, Failure::Passing),
        (10054, Failure::Passing),
        (10055, Failure::Passing),
        (10065, Failure::Passing),
    ];
    for code in (1..100).chain(10000..10200) {
        let expected = known
            .iter()
            .find(|(of, _)| *of == code)
            .map_or(Failure::Passing, |(_, failure)| *failure);
        let error = io::Error::from_raw_os_error(code);
        assert_eq!(failure(&error), expected, "{error}");
    }
}

#[test]
fn an_error_without_a_code_does_not_end_the_socket() {
    assert_eq!(failure(&io::Error::other("no code")), Failure::Passing);
}

#[test]
fn a_receive_goes_past_the_errors_of_earlier_sends_but_not_forever() {
    let mut calls = 0;
    let received = past_earlier_sends(|| {
        calls += 1;
        match calls {
            1 => Err(io::Error::from_raw_os_error(10054)),
            2 => Err(io::Error::from_raw_os_error(10052)),
            _ => Ok("datagram"),
        }
    });
    assert_eq!((received.unwrap(), calls), ("datagram", 3));

    let mut calls = 0;
    let endless = past_earlier_sends(|| {
        calls += 1;
        Err::<(), _>(io::Error::from_raw_os_error(10054))
    });
    assert_eq!(failure(&endless.unwrap_err()), Failure::Interrupted);
    assert_eq!(calls, ERRORS_PER_RECEIVE);

    let mut calls = 0;
    let other = past_earlier_sends(|| {
        calls += 1;
        Err::<(), _>(io::Error::from_raw_os_error(10055))
    });
    assert_eq!(other.unwrap_err().raw_os_error(), Some(10055));
    assert_eq!(calls, 1);
}

#[test]
fn a_datagram_arrives_although_earlier_ones_found_nobody() {
    run(async {
        for address in loopback() {
            // One without the option that keeps ICMP errors out.
            let socket = std::net::UdpSocket::bind(address).unwrap();
            let local = socket.local_addr().unwrap();
            let socket = IoSocket::from_std(socket).unwrap();
            socket.writable().await.unwrap();
            let nobody = std::net::UdpSocket::bind(address)
                .unwrap()
                .local_addr()
                .unwrap();
            for _ in 0..3 {
                send(&socket, nobody, None, None, b"lost").unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let peer = std::net::UdpSocket::bind(address).unwrap();
            peer.send_to(b"hello", local).unwrap();
            assert_eq!(receive(&socket).await.0, b"hello");
        }
    });
}

#[test]
fn a_socket_read_empty_waits_for_more() {
    run(async {
        for address in loopback() {
            let (socket, local, _) = open(address).await;
            let peer = std::net::UdpSocket::bind(address).unwrap();
            for payload in [b"one", b"two"] {
                peer.send_to(payload, local).unwrap();
                assert_eq!(receive(&socket).await.0, payload);

                let empty = socket.try_receive(&mut [0; 16], &mut ControlSpace::default());
                let error = empty.err().expect("there is no other");
                assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error:?}");
                let mut cx = Context::from_waker(Waker::noop());
                assert!(socket.poll_recv_ready(&mut cx).is_pending());
            }
        }
    });
}

#[test]
fn an_address_that_is_taken_and_one_that_is_not_there_are_told_apart() {
    for address in loopback() {
        let opened = open_at(address).unwrap();
        assert_ne!(opened.local.port(), 0);
        let again = open_at(opened.local).err();
        assert!(
            matches!(
                again,
                Some(BindError::PortInUse { address }) if address == opened.local
            ),
            "{again:?}"
        );
    }
    // Of ranges for documentation, which no host has.
    for absent in ["192.0.2.5:0", "[2001:db8::5]:0"] {
        let absent: SocketAddr = absent.parse().unwrap();
        let refused = open_at(absent).err();
        assert!(
            matches!(
                refused,
                Some(BindError::AddressNotLocal { address }) if address == absent.ip()
            ),
            "{refused:?}"
        );
    }
}

#[test]
fn a_datagram_says_where_it_came_from_and_where_it_arrived() {
    run(async {
        for address in loopback() {
            let (from, peer, _) = open(address).await;
            let (to, local, _) = open(address).await;
            send(&from, local, None, None, b"hello").unwrap();
            let (payload, received) = receive(&to).await;
            assert_eq!(payload, b"hello");
            assert_eq!(received.stride, received.len);
            assert_eq!(received.peer, peer);
            let (arrived_at, _) = received.arrival.expect("it says where it arrived");
            assert_eq!(arrived_at, local.ip());
            assert!(!received.to_group);
        }
    });
}

#[test]
fn a_datagram_has_the_mark_it_was_sent_with() {
    run(async {
        for address in loopback() {
            let (from, _, _) = open(address).await;
            let (to, local, _) = open(address).await;
            for (ecn, expected) in [
                (None, EcnCodepoint::NotEct),
                (Some(0b00), EcnCodepoint::NotEct),
                (Some(0b01), EcnCodepoint::Ect1),
                (Some(0b10), EcnCodepoint::Ect0),
            ] {
                send(&from, local, ecn, None, b"marked").unwrap();
                let (_, received) = receive(&to).await;
                assert_eq!(received.ecn, Some(expected), "{ecn:?} to {local}");
            }
        }
    });
}

#[test]
fn a_segmented_send_arrives_as_datagrams_with_its_mark() {
    run(async {
        for address in loopback() {
            let (from, _, _) = open(address).await;
            let (to, local, _) = open(address).await;
            assert!(from.segments);
            let payload = vec![7; 2 * 1200 + 100];
            send(&from, local, Some(0b10), Some(1200), &payload).unwrap();
            for expected in [1200, 1200, 100] {
                let (_, received) = receive(&to).await;
                assert_eq!((received.len, received.stride), (expected, expected));
                assert_eq!(received.ecn, Some(EcnCodepoint::Ect0));
            }
        }
    });
}

#[test]
fn a_socket_that_cannot_segment_refuses_to_and_sends_nothing() {
    run(async {
        let (mut from, _, _) = open(loopback()[0]).await;
        from.segments = false;
        let (to, local, _) = open(loopback()[0]).await;
        let refused = send(&from, local, None, Some(3), b"onetwo").unwrap_err();
        assert_eq!(failure(&refused), Failure::SendOption);
        send(&from, local, None, None, b"whole").unwrap();
        assert_eq!(receive(&to).await.0, b"whole");
    });
}

#[test]
fn the_largest_datagram_goes_out_whole_and_a_larger_one_is_too_large() {
    run(async {
        for address in loopback() {
            let (socket, local, limits) = open(address).await;
            let largest = limits
                .largest_unfragmented(address.ip())
                .expect("the socket does not fragment");
            let payload = vec![7; largest + 1];
            for ecn in [None, Some(0b10)] {
                send(&socket, local, ecn, None, &payload[..largest])
                    .unwrap_or_else(|error| panic!("{largest} bytes to {local}: {error:?}"));
                let (received, _) = receive(&socket).await;
                assert_eq!(received.len(), largest);
            }
            let error = send(&socket, local, None, None, &payload).unwrap_err();
            assert_eq!(failure(&error), Failure::TooLarge, "{error:?}");
        }
    });
}
