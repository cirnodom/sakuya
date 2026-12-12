use super::*;

fn seal_handshake(
    accounts: &mut Accounts,
    batch: &mut Batch,
    journals: &mut Journals,
    keys: &DirectionKeys<AwsLcBackend>,
    summary: &'static str,
) {
    let mut datagram = accounts.start(batch, Role::Server, 1500, 1500, false);
    let packet = datagram
        .start_handshake_packet(journals.start_attempt(()), keys, None, scid())
        .unwrap();
    let mut open = packet.open::<InFlightClass>();
    open.write_frame(crypto(b"handshake flight"), Summary::Frame(summary))
        .unwrap();
    drop(open);
    assert!(datagram.finish().is_some());
}

#[test]
fn empty_and_unwound_attempts_leave_no_packet_number_or_summary_in_the_batch() {
    let keys = handshake_keys();
    let mut journals = Journals::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::new(3).unwrap());

    seal_handshake(&mut accounts, &mut batch, &mut journals, &keys, "first");
    seal_handshake(&mut accounts, &mut batch, &mut journals, &keys, "second");
    let next = PacketNumber::new(2).unwrap();
    assert_eq!(journals.next_packet_number(), next);
    assert_eq!(batch.len(), 2);

    let mut empty = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
    let packet = empty
        .start_handshake_packet(journals.start_attempt(()), &keys, None, scid())
        .unwrap();
    drop(packet.open::<InFlightClass>());
    assert_eq!(empty.finish(), None);
    assert_eq!(journals.next_packet_number(), next);
    assert_eq!(batch.len(), 2);

    struct FrameSourcePanicked;
    let unwound = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1500, 1500, false);
        let packet = datagram
            .start_handshake_packet(journals.start_attempt(()), &keys, None, scid())
            .unwrap();
        let mut open = packet.open::<InFlightClass>();
        open.write_frame(crypto(b"discarded flight"), Summary::Frame("discarded"))
            .unwrap();
        std::panic::panic_any(FrameSourcePanicked);
    }));
    assert!(unwound.unwrap_err().is::<FrameSourcePanicked>());
    assert_eq!(journals.next_packet_number(), next);
    assert_eq!(batch.len(), 2);

    seal_handshake(
        &mut accounts,
        &mut batch,
        &mut journals,
        &keys,
        "after unwind",
    );
    assert_eq!(journals.next_packet_number(), PacketNumber::new(3).unwrap());
    assert_eq!(batch.datagrams().count(), 3);
    let mut sent = batch.take_accepted(usize::MAX);
    for (number, expected) in [(0, "first"), (1, "second"), (2, "after unwind")] {
        let packet = sent.next().unwrap().handshake.unwrap();
        let sealed = record(&mut journals, packet.sealed);
        assert_eq!(sealed.number, PacketNumber::new(number).unwrap());
        assert_eq!(sealed.summaries[..], [Summary::Frame(expected)]);
    }
    assert!(sent.next().is_none());
}
