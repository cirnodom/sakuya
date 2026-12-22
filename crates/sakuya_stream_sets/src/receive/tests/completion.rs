//! Reception completes from the data that arrived without a gap while the
//! buffer kept it.
use super::*;
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_stream_v1::receive::stop::{StopError, StopNotNeededReason};

fn completed<T: ReceiveTerminationPolicy>(receiver: &Receiver<T>) -> usize {
    receiver.parts().count(TerminationEvent::DataComplete)
}

/// The reader is gone and the buffer destroyed before the rest arrives: nobody
/// waits for it, and the request asks the peer to stop.
#[test]
fn data_arriving_after_destruction_completes_nothing() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver
        .on_stream_frame(stream(0, 50, false).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    assert!(receiver.parts().buffer.is_destroyed());
    assert_eq!(receiver.pending_stop(), Some(c(9)));
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 0);
    assert_eq!(completed(&receiver), 0);
    assert_eq!(receiver.pending_stop(), Some(c(9)));
}

/// The reader is dropped once everything arrived: no request is needed.
#[test]
fn a_reader_dropped_after_all_data_needs_no_request() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    assert_eq!(receiver.pending_stop(), None);
    assert!(receiver.is_terminal());
    assert_eq!(
        receiver.stop(c(1)),
        Err(StopError::StopNotNeeded {
            reason: StopNotNeededReason::DataComplete,
        })
    );
}

/// Payload cut at the acceptance limit does not complete the stream; it ends
/// when the application reads that there is no more.
#[test]
fn data_cut_at_the_acceptance_limit_does_not_count() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => {
            restrict(BoundaryUpdate::Fix(v(100)), BoundaryUpdate::Keep, "cut")
        }
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(1)).unwrap();
    receiver.on_stop_sent().unwrap();
    receiver
        .on_stream_frame(stream(200, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 0);
    receiver
        .on_stream_frame(stream(100, 100, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 100);
    assert_eq!(completed(&receiver), 0);
    assert!(!receiver.is_terminal());
    let (read, outcome) = read_all(&mut receiver);
    assert_eq!(read, data(0, 100));
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(receiver.is_terminal());
}

/// Payload above a delivery limit is not kept, so it does not complete the
/// stream either.
#[test]
fn data_arriving_above_a_delivery_limit_does_not_count() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::StopSent => restrict(
            BoundaryUpdate::Keep,
            BoundaryUpdate::Fix(v(200)),
            "released",
        ),
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 500, false).lent(), &mut connection)
        .unwrap();
    receiver.stop(c(1)).unwrap();
    receiver.on_stop_sent().unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 200);
    receiver
        .on_stream_frame(stream(500, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.held_len(), 200);
    assert_eq!(completed(&receiver), 0);
    let (read, outcome) = read_all(&mut receiver);
    assert_eq!(read, data(0, 200));
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(receiver.is_terminal());
}

/// Delivered bytes are received bytes.
#[test]
fn delivered_data_counts() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 100, false).lent(), &mut connection)
        .unwrap();
    let (read, _) = read_all(&mut receiver);
    assert_eq!(read, data(0, 100));
    receiver
        .on_stream_frame(stream(100, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

/// Out of order, overlapping and repeated frames merge into the ranges that
/// complete the stream exactly when the last gap closes.
#[test]
fn out_of_order_overlapping_and_repeated_frames_merge() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    let frames = [
        stream(300, 50, true),
        stream(0, 100, false),
        stream(200, 100, false),
        stream(50, 100, false),
        stream(0, 100, false),
        stream(300, 50, true),
        stream(50, 100, false),
        stream(190, 20, false),
    ];
    for frame in frames {
        receiver
            .on_stream_frame(frame.lent(), &mut connection)
            .unwrap();
        assert_eq!(completed(&receiver), 0, "[150, 190) is still missing");
    }
    // Adjacent to both neighbours on each side.
    receiver
        .on_stream_frame(stream(150, 40, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

#[test]
fn a_gap_of_one_byte_keeps_the_stream_incomplete() {
    let (mut receiver, mut connection) = new_receiver(keep_all());
    receiver
        .on_stream_frame(stream(0, 99, false).lent(), &mut connection)
        .unwrap();
    receiver
        .on_stream_frame(stream(100, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 0);
    receiver
        .on_stream_frame(stream(99, 1, false).lent(), &mut connection)
        .unwrap();
    assert_eq!(completed(&receiver), 1);
}

/// A frame that violates the protocol leaves no data: had its data been
/// kept, the stream below would be complete when the connection closes.
#[test]
fn a_violating_frame_leaves_no_data() {
    let violating = [
        // Beyond the final size of 100.
        stream(0, 150, false),
        // Changes the final size.
        stream(0, 60, true),
    ];
    for frame in violating {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        receiver
            .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
            .unwrap();
        assert!(
            receiver
                .on_stream_frame(frame.lent(), &mut connection)
                .is_err()
        );
        receiver.layer_ended(LayerEnd::ConnectionClosed(close_reason()));
        let (event, view) = receiver.parts().events.last().unwrap();
        assert_eq!(*event, TerminationEvent::ConnectionClosed);
        assert!(!view.fully_received);
        assert_eq!(completed(&receiver), 0);
    }
}

/// What arrives once the reader is gone can no longer complete the stream: it
/// ends with the final size instead, however the ranges lie.
#[test]
fn a_dropped_reader_ends_the_stream_with_the_final_size() {
    for dropped_before in [true, false] {
        let (mut receiver, mut connection) = new_receiver(keep_all());
        if dropped_before {
            receiver.reader_dropped();
        }
        for index in 0..40 {
            receiver
                .on_stream_frame(stream(index * 20, 10, false).lent(), &mut connection)
                .unwrap();
        }
        receiver.reader_dropped();
        assert!(!receiver.is_terminal());
        receiver
            .on_stream_frame(stream(800, 10, true).lent(), &mut connection)
            .unwrap();
        assert!(receiver.is_terminal());
        assert_eq!(completed(&receiver), 0);
        assert_eq!(connection.released(), connection.used());
    }
}

/// The request a dropped reader leaves is still sent once with the final size
/// known, and the stream ends with it.
#[test]
fn a_waiting_request_holds_the_stream_until_it_is_sent() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    receiver.reader_dropped();
    assert_eq!(receiver.pending_stop(), Some(c(9)));
    assert!(!receiver.is_terminal());
    receiver.on_stop_sent().unwrap();
    assert!(receiver.is_terminal());
    receiver.on_stop_lost();
    assert_eq!(receiver.pending_stop(), None);
    assert!(receiver.is_terminal());
}

/// A lost request is sent again only while the final size is not known.
#[test]
fn a_lost_request_waits_again_until_the_final_size_is_known() {
    let (mut receiver, mut connection) = new_receiver(FollowingTermination::new(c(9)));
    receiver.reader_dropped();
    receiver.on_stop_sent().unwrap();
    receiver.on_stop_lost();
    assert_eq!(receiver.pending_stop(), Some(c(9)));
    receiver.on_stop_sent().unwrap();
    receiver
        .on_stream_frame(stream(50, 50, true).lent(), &mut connection)
        .unwrap();
    assert!(receiver.is_terminal());
    receiver.on_stop_lost();
    assert_eq!(receiver.pending_stop(), None);
}

/// A release after everything arrived takes nothing back.
#[test]
fn data_released_after_it_arrived_stays_received() {
    let (mut receiver, mut connection) = new_receiver(scripted(|event, _| match event {
        TerminationEvent::RemoteReset => fix_both(10, "cut"),
        _ => TerminationDecision::keep(),
    }));
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    receiver
        .on_reset_stream(reset(3, 100), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.contiguous_end(), v(10));
    assert!(receiver.fully_received());
    // sent again, what was released is not kept
    receiver
        .on_stream_frame(stream(0, 100, true).lent(), &mut connection)
        .unwrap();
    assert_eq!(receiver.parts().buffer.contiguous_end(), v(10));
    assert!(receiver.fully_received());
    assert_eq!(completed(&receiver), 1);
}
