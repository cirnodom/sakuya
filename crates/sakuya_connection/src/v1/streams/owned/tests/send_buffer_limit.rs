//! The send buffer limit of the owned set as the congestion window changes.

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

/// A set with `limit` whose first stream filled 100 bytes of the budget,
/// and whose second stream's writer waits on it.
fn filled(limit: SendBufferLimit) -> (TestSet, Watched, StreamWriterCredential, Arc<Wakes>) {
    let mut set = client_set_with_budget(10_000, 10_000, limit);
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");
    let held_a = StreamWriterCredential::new(stream_a);
    let held_b = StreamWriterCredential::new(stream_b);
    assert_eq!(
        write(&mut set, &mut watched, &held_a, 100, Waker::noop()),
        Poll::Ready(100)
    );
    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 50, &waker_b),
        Poll::Pending
    );
    (set, watched, held_b, wakes_b)
}

#[test]
fn a_larger_congestion_window_raises_the_limit_and_wakes_the_writer_held_back() {
    let (mut set, mut watched, held_b, wakes_b) = filled(scaled());
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(100));

    lent(&mut set).update_congestion_window(300);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(600));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 50, Waker::noop()),
        Poll::Ready(50)
    );
}

#[test]
fn fixed_and_unbounded_limits_ignore_the_congestion_window() {
    let (mut set, mut watched, held_b, wakes_b) = filled(fixed(100));
    lent(&mut set).update_congestion_window(10_000);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(100));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 50, Waker::noop()),
        Poll::Pending
    );

    let mut set = client_set_with_budget(10_000, 10_000, SendBufferLimit::Unbounded);
    lent(&mut set).update_congestion_window(10_000);
    assert_eq!(set.send_buffer_budget.limit(), None);
}

/// No DATA_BLOCKED or STREAM_DATA_BLOCKED in `seen`: waiting on the local
/// send buffer says nothing of the peer's flow control.
fn assert_no_blocked(seen: &[Seen]) {
    assert!(
        !seen.iter().any(|s| matches!(
            s,
            Seen::Published(
                StreamIntent::DataBlocked { .. } | StreamIntent::StreamDataBlocked { .. }
            )
        )),
        "waiting on the local send buffer must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {seen:?}"
    );
}

#[test]
fn a_smaller_congestion_window_holds_writers_until_acks_bring_use_below_the_limit() {
    let mut set = client_set_with_budget(10_000, 10_000, scaled());
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");
    let held_a = StreamWriterCredential::new(stream_a);
    let held_b = StreamWriterCredential::new(stream_b);

    // A window of 300 allows 600 bytes; stream A buffers 500 of them.
    lent(&mut set).update_congestion_window(300);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(600));
    assert_eq!(
        write(&mut set, &mut watched, &held_a, 500, Waker::noop()),
        Poll::Ready(500)
    );
    assert_eq!(set.send_buffer_budget.used(), 500);

    // A window of 100 allows 200 bytes, below what is buffered: stream B's
    // writer waits, and nothing already buffered is taken back.
    lent(&mut set).update_congestion_window(100);
    assert_eq!(set.send_buffer_budget.limit(), NonZeroUsize::new(200));
    assert_eq!(set.send_buffer_budget.used(), 500);
    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 50, &waker_b),
        Poll::Pending
    );
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
    assert_no_blocked(&watched.seen());

    // The buffered data still goes out, and the wait sends no blocked frame.
    let first = sent_stream(&mut set, &mut watched.publisher, stream_a, 154, false);
    assert_eq!(first.offset, v(0));
    assert!(first.len > 0 && first.len < 300);
    assert_no_blocked(&watched.seen());
    assert_eq!(set.send_buffer_budget.used(), 500);

    // Delivering the first part leaves 500 - first.len >= 200 in use: the
    // writer is still held (a wake for it to look again is allowed).
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(first));
    let used = 500 - first.len;
    assert!(used >= 200);
    assert_eq!(set.send_buffer_budget.used(), used);
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 50, &waker_b),
        Poll::Pending
    );
    let woken = wakes_b.0.load(Ordering::Relaxed);

    // Delivering the second part brings the use below the limit: the writer
    // is woken and takes what is left of the 200 bytes.
    let second = sent_stream(&mut set, &mut watched.publisher, stream_a, 210, false);
    assert_eq!(second.offset.get(), first.len as u64);
    lent(&mut set).on_frame_delivered(
        &mut watched.publisher,
        StreamSetFrameSummary::Stream(second),
    );
    let used = 500 - (first.len + second.len);
    assert!(used < 200);
    assert_eq!(set.send_buffer_budget.used(), used);
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), woken + 1);
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 100, &waker_b),
        Poll::Ready(200 - used)
    );
    assert_eq!(
        write(&mut set, &mut watched, &held_b, 10, &waker_b),
        Poll::Pending
    );
    assert_no_blocked(&watched.seen());
}
