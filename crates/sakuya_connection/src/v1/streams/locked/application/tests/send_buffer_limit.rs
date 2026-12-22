//! The send buffer limit of the locked set as the congestion window changes.

use super::*;

/// Twice the window, from 100 to 1 000 bytes.
fn scaled() -> SendBufferLimit {
    SendBufferLimit::CongestionScaled(
        CongestionScaledSendBufferLimit::new(
            NonZeroUsize::new(2).unwrap(),
            NonZeroUsize::new(100).unwrap(),
            NonZeroUsize::new(1_000).unwrap(),
        )
        .unwrap(),
    )
}

/// What [`filled`] gives: the set, the first stream's writer, and the
/// second stream's writer with what is left of its input and the wakes of
/// its waker. The tests keep it whole: dropping the first writer gives its
/// bytes back and wakes the second.
struct Filled {
    set: Set,
    _layer: Layer,
    _intake: Intake,
    _publish: Publish,
    _writer_a: Writer,
    writer_b: Writer,
    input_b: Bytes,
    wakes_b: Arc<Wakes>,
    waker_b: Waker,
}

/// A set with `limit` whose first stream filled 100 bytes of the budget,
/// and whose second stream's writer waits on it.
fn filled(limit: SendBufferLimit) -> Filled {
    let (set, layer, intake, publish) = client_with_budget(10_000, 10_000, limit);
    let (writer_a, _) = layer.try_open_bi().expect("stream A");
    let (writer_b, _) = layer.try_open_bi().expect("stream B");
    let mut writer_a = writer_a.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut writer_b = writer_b.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut input_a = Bytes::from(vec![1; 100]);
    assert_eq!(
        poll_write(&mut writer_a, &mut input_a, Waker::noop()),
        Poll::Ready(100)
    );
    let (wakes_b, waker_b) = counting();
    let mut input_b = Bytes::from(vec![2; 50]);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Pending
    );
    Filled {
        set,
        _layer: layer,
        _intake: intake,
        _publish: publish,
        _writer_a: writer_a,
        writer_b,
        input_b,
        wakes_b,
        waker_b,
    }
}

#[test]
fn a_larger_congestion_window_raises_the_limit_and_wakes_the_writer_held_back() {
    let mut filled = filled(scaled());
    assert_eq!(filled.wakes_b.count(), 0);
    assert_eq!(
        filled.set.shared.send_buffer_budget.limit(),
        NonZeroUsize::new(100)
    );

    lent(&mut filled.set).update_congestion_window(300);
    assert_eq!(
        filled.set.shared.send_buffer_budget.limit(),
        NonZeroUsize::new(600)
    );
    assert_eq!(filled.wakes_b.count(), 1);
    assert_eq!(
        poll_write(&mut filled.writer_b, &mut filled.input_b, &filled.waker_b),
        Poll::Ready(50)
    );
}

#[test]
fn fixed_and_unbounded_limits_ignore_the_congestion_window() {
    let mut filled = filled(fixed(100));
    lent(&mut filled.set).update_congestion_window(10_000);
    assert_eq!(
        filled.set.shared.send_buffer_budget.limit(),
        NonZeroUsize::new(100)
    );
    assert_eq!(filled.wakes_b.count(), 0);
    assert_eq!(
        poll_write(&mut filled.writer_b, &mut filled.input_b, &filled.waker_b),
        Poll::Pending
    );

    let (mut set, _layer, _intake, _publish) =
        client_with_budget(10_000, 10_000, SendBufferLimit::Unbounded);
    lent(&mut set).update_congestion_window(10_000);
    assert_eq!(set.shared.send_buffer_budget.limit(), None);
}

/// No DATA_BLOCKED or STREAM_DATA_BLOCKED among the `published` keys:
/// waiting on the local send buffer says nothing of the peer's flow control.
fn assert_no_blocked(published: &[StreamIntentKey]) {
    assert!(
        !published.iter().any(|key| matches!(
            key,
            StreamIntentKey::DataBlocked | StreamIntentKey::StreamDataBlocked(_)
        )),
        "waiting on the local send buffer must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {published:?}"
    );
}

/// The STREAM frame of stream 0 that `set` writes into `room` bytes of
/// frames, as its feedback summary.
fn sent_a(set: &mut Set, room: usize) -> StreamSummary {
    use super::super::super::tests::{Read, written};

    let read = written(set, StreamIntentKey::Stream(id(0)), room, false);
    let [
        Read::Stream {
            stream,
            offset,
            len,
            fin,
        },
    ] = read[..]
    else {
        panic!("one STREAM frame written: {read:?}");
    };
    assert_eq!(stream, id(0));
    StreamSummary {
        stream_id: stream,
        offset,
        len,
        fin,
    }
}

#[test]
fn a_smaller_congestion_window_holds_writers_until_acks_bring_use_below_the_limit() {
    let (mut set, layer, intake, mut publish) = client_with_budget(10_000, 10_000, scaled());
    let (writer_a, _) = layer.try_open_bi().expect("stream A");
    let (writer_b, _) = layer.try_open_bi().expect("stream B");
    let mut writer_a = writer_a.with_send_options(Urgency::default(), AnyActiveLinkPath);
    let mut writer_b = writer_b.with_send_options(Urgency::default(), AnyActiveLinkPath);

    // A window of 300 allows 600 bytes; stream A buffers 500 of them.
    lent(&mut set).update_congestion_window(300);
    assert_eq!(
        set.shared.send_buffer_budget.limit(),
        NonZeroUsize::new(600)
    );
    let mut input_a = Bytes::from(vec![1; 500]);
    assert_eq!(
        poll_write(&mut writer_a, &mut input_a, Waker::noop()),
        Poll::Ready(500)
    );
    assert_eq!(
        set.shared.send_buffer_budget.used(),
        500 + SharedSendBufferBudget::PIECE_OVERHEAD
    );

    // A window of 250 allows 500 bytes, below what is kept with its overhead:
    // stream B's writer waits, and nothing already buffered is taken back.
    lent(&mut set).update_congestion_window(250);
    assert_eq!(
        set.shared.send_buffer_budget.limit(),
        NonZeroUsize::new(500)
    );
    assert_eq!(
        set.shared.send_buffer_budget.used(),
        500 + SharedSendBufferBudget::PIECE_OVERHEAD
    );
    let (wakes_b, waker_b) = counting();
    let mut input_b = Bytes::from(vec![2; 50]);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Pending
    );
    assert_eq!(wakes_b.count(), 0);
    assert_no_blocked(&intake.published());

    // The buffered data still goes out, and the wait sends no blocked frame.
    let first = sent_a(&mut set, 154);
    assert_eq!(first.offset, v(0));
    assert!(first.len > 0 && first.len < 300);
    assert_no_blocked(&intake.published());
    assert_eq!(
        set.shared.send_buffer_budget.used(),
        500 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD
    );

    // Sending split it, and delivering the first part gives back that
    // piece; the rest leaves no room for another write: the writer is
    // still held (a wake for it to look again is allowed).
    lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(first));
    let used = 500 + SharedSendBufferBudget::PIECE_OVERHEAD - first.len;
    assert!(used + SharedSendBufferBudget::PIECE_OVERHEAD >= 500);
    assert_eq!(set.shared.send_buffer_budget.used(), used);
    assert_eq!(
        poll_write(&mut writer_b, &mut input_b, &waker_b),
        Poll::Pending
    );
    let woken = wakes_b.count();

    // Delivering the second part makes room for a write: the writer is woken
    // and takes what is left of the 500 bytes beside its overhead.
    let second = sent_a(&mut set, 210);
    assert_eq!(second.offset.get(), first.len as u64);
    lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(second));
    let used = 500 + SharedSendBufferBudget::PIECE_OVERHEAD - (first.len + second.len);
    assert!(used + SharedSendBufferBudget::PIECE_OVERHEAD < 500);
    assert_eq!(set.shared.send_buffer_budget.used(), used);
    assert_eq!(wakes_b.count(), woken + 1);
    let mut more_b = Bytes::from(vec![2; 100]);
    assert_eq!(
        poll_write(&mut writer_b, &mut more_b, &waker_b),
        Poll::Ready(500 - SharedSendBufferBudget::PIECE_OVERHEAD - used)
    );
    assert_eq!(
        poll_write(&mut writer_b, &mut more_b, &waker_b),
        Poll::Pending
    );
    assert_no_blocked(&intake.published());
}
