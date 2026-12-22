//! What the reading retains of a first flight is bounded.

use super::*;
use sakuya_connection::{
    error::ConnectionErrorOf,
    v1::{first_flight::DEFAULT_MAX_RETAINED_BYTES, input::LogicalPathDatagramReceiver as _},
};

/// Polls one reading that takes the ordered bytes into `read` until it has
/// `wanted` of them.
fn poll_reading(
    outer: &Outer,
    state: &mut FirstFlightReadState<ServerChoices>,
    receiver: &mut <ServerChoices as sakuya_connection::v1::MakerChoices>::Receiver,
    read: &mut Vec<u8>,
    wanted: usize,
) -> Poll<Result<(), ReadFirstFlightError<ConnectionErrorOf<Parts>>>> {
    outer.poll(&mut pin!(read_initial_with_for::<
        ServerChoices,
        Parts,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
    >(
        state,
        V1,
        [],
        receiver,
        |mut input, cx| {
            while read.len() < wanted {
                let mut chunk = [0; 64];
                let Poll::Ready(n) = input.poll_read(cx, &mut &mut chunk[..]) else {
                    return Poll::Pending;
                };
                read.extend_from_slice(&chunk[..n]);
            }
            Poll::Ready(())
        },
    )))
}

fn ping(number: u32, keys: &PacketKeys) -> Bytes {
    padded_initial(number, &[0x01], &keys.client_initial)
}

#[test]
fn a_client_that_never_completes_its_client_hello_stops_the_reading() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    for keep_layout in [false, true] {
        let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
        let mut state = state();
        if keep_layout {
            state.keep_layout();
        }
        let stopped = (0..400).find(|&number| {
            routing.deliver(ping(number, &keys), &source);
            match poll_reading(&outer, &mut state, &mut receiver, &mut Vec::new(), 1) {
                Poll::Pending => false,
                Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                    retained_bytes,
                    max_retained_bytes,
                })) => {
                    assert_eq!(max_retained_bytes, DEFAULT_MAX_RETAINED_BYTES);
                    // One datagram passes the limit, and no other is read.
                    assert!(retained_bytes > max_retained_bytes);
                    assert!(retained_bytes < max_retained_bytes + 2 * MIN_DATAGRAM_SIZE);
                    true
                }
                Poll::Ready(result) => panic!("unexpected end: {result:?}"),
            }
        });
        let stopped = stopped.expect("the reading never stops");
        // The plaintext of each packet is kept for the events.
        assert!((180..=218).contains(&stopped), "{stopped}");
    }
}

#[test]
fn a_reading_stopped_at_the_limit_goes_on_once_it_is_raised() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    let hello = client_hello();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    state.keep_layout();
    state.set_max_retained_bytes(MIN_DATAGRAM_SIZE);
    let mut read = Vec::new();
    let packet = |number, offset, bytes: &[u8]| {
        padded_initial(number, &crypto(offset, bytes), &keys.client_initial)
    };
    routing.deliver(packet(0, 0, &hello[..20]), &source);
    let rest = packet(1, 20, &hello[20..]);
    for _ in 0..2 {
        // Repeating the call without raising the limit takes nothing more.
        let result = poll_reading(&outer, &mut state, &mut receiver, &mut read, hello.len());
        assert!(matches!(
            result,
            Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded { .. }))
        ));
        assert_eq!(read, &hello[..20]);
        if receiver.lock().is_empty() {
            routing.deliver(rest.clone(), &source);
        }
    }
    assert_eq!(receiver.lock().front().unwrap().bytes(), rest.as_ref());

    // The message completes with a datagram that passes the limit again:
    // nothing more is needed, so the reading ends well.
    state.set_max_retained_bytes(2 * MIN_DATAGRAM_SIZE);
    let result = poll_reading(&outer, &mut state, &mut receiver, &mut read, hello.len());
    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    assert_eq!(read, hello);
    assert_eq!(state.layout().unwrap().datagrams().len(), 2);
}

#[test]
fn empty_crypto_frames_count_as_the_ranges_they_leave() {
    let keys = PacketKeys::new();
    let source = link();
    let outer = Outer::new();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let mut state = state();
    state.keep_layout();
    let frames = crypto(0, &[]).repeat(380);
    let mut number = 0;
    let retained = loop {
        assert!(number < 400, "the reading never stops");
        let packet = padded_initial(number, &frames, &keys.client_initial);
        assert_eq!(packet.len(), MIN_DATAGRAM_SIZE);
        routing.deliver(packet, &source);
        number += 1;
        match poll_reading(&outer, &mut state, &mut receiver, &mut Vec::new(), 1) {
            Poll::Pending => {}
            Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                retained_bytes,
                ..
            })) => break retained_bytes,
            Poll::Ready(result) => panic!("unexpected end: {result:?}"),
        }
    };
    let ranges: usize = state
        .layout()
        .unwrap()
        .datagrams()
        .iter()
        .flat_map(|datagram| datagram.packets())
        .map(|packet| match packet {
            PacketLayout::Initial(initial) => initial.crypto().len(),
            PacketLayout::ZeroRtt(_) => 0,
        })
        .sum();
    assert_eq!(ranges, 380 * number as usize);
    // The ranges alone are most of what is retained, and all of it stays
    // within a packet's worth of the limit.
    let ranges = ranges * size_of::<core::ops::Range<u64>>();
    assert!(ranges > DEFAULT_MAX_RETAINED_BYTES / 2, "{ranges}");
    assert!(ranges < retained, "{ranges} of {retained}");
    assert!(retained < DEFAULT_MAX_RETAINED_BYTES + 8 * MIN_DATAGRAM_SIZE);
}
