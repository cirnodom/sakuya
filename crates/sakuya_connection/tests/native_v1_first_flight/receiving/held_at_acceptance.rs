//! A preread packet keeps its place. New arrivals on the original path
//! share the limits supplied when the server accepts the connection.

use super::*;

struct Limits {
    inputs: usize,
    bytes: usize,
}

struct Change {
    preread: Limits,
    accepted: Limits,
    new_packets: usize,
}

fn queued(driver: &mut Server) -> usize {
    driver
        .operate(&Path::at(SoleLogicalPath), |mut view| {
            ViewField::<PathInput<ServerChoices>>::field_mut(&mut view).receive_area_held_bytes()
        })
        .unwrap()
        .unwrap()
}

fn check(change: impl FnOnce(usize, usize) -> Change) {
    advance_to(ms(0));
    let keys = PacketKeys::new();
    let first = padded_initial(0, &crypto(0, &client_hello()), &keys.client_initial);
    let early = zero_rtt(&[0x01, 0x00, 0x00], &keys.client_initial);
    let early_size = early.len();
    let (later, packet_size) = two_waiting_handshake_packets(&keys);
    // A replacement of the old packet by a new one would change the
    // byte count even if the number of held packets stayed the same.
    assert_ne!(early_size, packet_size);
    let Change {
        preread,
        accepted,
        new_packets,
    } = change(early_size, packet_size);
    let mut state = preread::state_holding(preread.inputs, preread.bytes);
    let datagram = Bytes::from([first.as_ref(), early.as_ref()].concat());
    let link = link();
    let (routing, mut receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    assert!(matches!(
        Outer::new().poll(&mut pin!(read_first_flight::<
            ServerChoices,
            Parts,
            _,
            _,
            _,
            _,
        >(
            &mut state,
            [arrived(datagram, &link)],
            &mut receiver,
            MessageLimits::default(),
        ))),
        Poll::Ready(Ok(()))
    ));
    assert!(state.first_client_hello().is_some());

    let mut args = server_args(FirstFlight::Read(state), receiver, &routing);
    args.max_held_inputs = accepted.inputs;
    args.max_held_input_bytes = accepted.bytes;
    let mut driver = build_server(args, &link);
    assert_eq!(held(&mut driver), 1);
    assert_eq!(held_bytes(&mut driver), early_size);

    // The registration publishes to the same receiver that was just
    // moved into this driver. Confirm both arrival and consumption.
    advance_to(ms(5));
    routing.deliver(later, &link);
    assert!(queued(&mut driver) > 0);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(queued(&mut driver), 0);
    assert_eq!(received(), [(EncryptionLevel::Initial, 0)]);
    assert_eq!(held(&mut driver), 1 + new_packets);
    assert_eq!(
        held_bytes(&mut driver),
        early_size + new_packets * packet_size
    );

    let limits = driver
        .operate(&Path::at(SoleLogicalPath), |view| {
            ViewField::<PathInput<ServerChoices>>::field(&view).limits()
        })
        .unwrap()
        .unwrap();
    assert_eq!(limits.max_held_inputs, accepted.inputs);
    assert_eq!(limits.max_held_input_bytes, accepted.bytes);
}

#[test]
fn lowering_the_count_to_zero_preserves_only_the_preread_packet() {
    check(|early, size| Change {
        preread: Limits {
            inputs: 3,
            bytes: early + 2 * size,
        },
        accepted: Limits {
            inputs: 0,
            bytes: early + 2 * size,
        },
        new_packets: 0,
    });
}

#[test]
fn lowering_bytes_below_current_use_leaves_no_room_even_with_free_slots() {
    check(|early, size| Change {
        preread: Limits {
            inputs: 3,
            bytes: early + 2 * size,
        },
        accepted: Limits {
            inputs: 3,
            bytes: early - 1,
        },
        new_packets: 0,
    });
}

#[test]
fn raising_the_count_gives_the_next_packet_only_the_remaining_slot() {
    check(|early, size| Change {
        preread: Limits {
            inputs: 1,
            bytes: early + 2 * size,
        },
        accepted: Limits {
            inputs: 2,
            bytes: early + 2 * size,
        },
        new_packets: 1,
    });
}

#[test]
fn raising_bytes_gives_the_next_packet_exactly_the_remaining_space() {
    check(|early, size| Change {
        preread: Limits {
            inputs: 3,
            bytes: early,
        },
        accepted: Limits {
            inputs: 3,
            bytes: early + size,
        },
        new_packets: 1,
    });
}
