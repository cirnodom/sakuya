//! The handles the set gives, over a layer that lends the set and its
//! publisher.

use alloc::rc::Rc;
use core::{cell::RefCell, future::Future, pin::Pin};

use kasen_handshake::role;
use nitori_hetero::position::In;
use nitori_io::ReadChunkHostExt as _;
use sakuya_wire_v1::frame::max_streams::MaxStreamsFrame;

use super::{
    super::ends::{AcceptUni, LentStreamReceive, LentStreamSend, OpenUni},
    *,
};
use crate::v1::application_handles::{
    layer_call::{LayerCall, LayerLender, LayerOperation},
    stream::{AbortReading, ResetStream, StopStream, StreamIdAccess, StreamWrite, StreamWriter},
    stream_layer::ApplicationStreams,
};

struct Lent {
    set: TestSet,
    watched: Watched,
    end: Option<LayerEnd<()>>,
}

#[derive(Clone)]
struct Layer(Rc<RefCell<Lent>>);

impl LayerLender for Layer {
    type Set = TestSet;
    type Publisher = TestPublisher;
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut TestSet, &mut TestPublisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let lent = &mut *self.0.borrow_mut();
        match &lent.end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(op(&mut lent.set, &mut lent.watched.publisher)),
        }
    }
}

/// The stream intents are the first of the first part of the intents.
type Place = (In<0>, In<0>);
type Writer = StreamWriter<LentStreamSend<Layer, Place>>;
type Reader<Ro = role::Client> = LentStreamReceive<Layer, Place, Ro>;

impl Layer {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(Lent {
            set: client_set(500, 1000),
            watched: Watched::new(),
            end: None,
        })))
    }

    fn call<Op: LayerOperation<Self>>(&self, operation: Op) -> LayerCall<Self, Op> {
        LayerCall::new(self.clone(), operation)
    }

    fn accept_uni(&self) -> LayerCall<Self, AcceptUni<Place, role::Client>> {
        self.call(<TestSet as ApplicationStreams<Self, Place, role::Client>>::accept_uni())
    }

    fn open_uni(&self) -> LayerCall<Self, OpenUni<Place>> {
        self.call(<TestSet as ApplicationStreams<Self, Place, role::Client>>::open_uni())
    }

    /// The next bidirectional stream the peer opened, on the side `Ro`.
    fn accepted_bi<Ro>(&self) -> (Writer, Reader<Ro>) {
        let mut accept = self.call(<TestSet as ApplicationStreams<Self, Place, Ro>>::accept_bi());
        let Poll::Ready(Ok(ends)) = poll(&mut accept, Waker::noop()) else {
            panic!("the peer opened a stream");
        };
        ends
    }

    /// A bidirectional stream of this side, if the peer's limit allows one.
    fn try_open_bi(&self) -> Result<(Writer, Reader), TryOpenStreamError<()>> {
        self.with(|set, publish| {
            <TestSet as ApplicationStreams<Self, Place, role::Client>>::try_open_bi(
                set, publish, self,
            )
        })?
    }

    /// The intents published and withdrawn since the last call.
    fn seen(&self) -> Vec<Seen> {
        self.0.borrow_mut().watched.seen()
    }

    /// The peer allows this side `streams` unidirectional streams.
    fn allow_uni(&self, streams: u64) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_max_streams(
                &mut lent.watched.publisher,
                MaxStreamsFrame::new(
                    Directionality::Unidirectional,
                    VarIntField::shortest(count(streams)),
                ),
            )
            .expect("a valid limit");
    }

    /// `len` bytes of the peer on `stream`.
    fn data(&self, stream: u32, len: usize, fin: bool) {
        self.data_at(EncryptionLevel::OneRtt, stream, len, fin);
    }

    /// As [`data`](Self::data), in a packet of `level`.
    fn data_at(&self, level: EncryptionLevel, stream: u32, len: usize, fin: bool) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_stream_frame(
                &mut lent.watched.publisher,
                level,
                stream_frame(stream, len, fin),
            )
            .expect("within the limits");
    }

    fn end(&self, end: LayerEnd<()>) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set).layer_ended(&mut lent.watched.publisher, end.clone());
        lent.end = Some(end);
    }

    fn is_reclaimed(&self, stream: u32) -> bool {
        self.0.borrow().set.set.ledger.is_reclaimed(id(stream))
    }
}

fn poll<F: Future + Unpin>(future: &mut F, waker: &Waker) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(waker))
}

#[test]
fn an_accepted_reader_reads_its_stream_and_gives_it_back_when_dropped() {
    let layer = Layer::new();
    let (wakes, waker) = counting();
    let mut accept = layer.accept_uni();
    assert!(poll(&mut accept, &waker).is_pending());
    layer.data(3, 4, true);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(mut reader)) = poll(&mut accept, &waker) else {
        panic!("the peer opened a stream");
    };
    let maximum = NonZeroUsize::new(64).unwrap();
    let mut read = core::pin::pin!(reader.read_chunk_unpin(maximum));
    let Poll::Ready(Ok(Some(segment))) =
        read.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the data is there");
    };
    assert_eq!(segment.chunk.as_ref(), [7; 4]);
    assert!(!layer.is_reclaimed(3), "the end was not read");
    drop(reader);
    assert!(layer.is_reclaimed(3), "nobody reads it any more");
}

/// The first of two waits was woken for the stream and is given up: the
/// second is woken for it.
#[test]
fn a_dropped_accept_leaves_its_stream_to_the_next() {
    let layer = Layer::new();
    let ((_, first), (wakes, second)) = (counting(), counting());
    let mut given_up = layer.accept_uni();
    let mut next = layer.accept_uni();
    assert!(poll(&mut given_up, &first).is_pending());
    assert!(poll(&mut next, &second).is_pending());
    layer.data(3, 4, false);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    drop(given_up);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut next, &second).is_ready());
}

#[test]
fn the_end_of_the_layer_ends_an_accept_and_a_read() {
    let layer = Layer::new();
    layer.data(3, 4, false);
    let Poll::Ready(Ok(mut reader)) = poll(&mut layer.accept_uni(), Waker::noop()) else {
        panic!("the peer opened a stream");
    };
    let mut accept = layer.accept_uni();
    assert!(poll(&mut accept, Waker::noop()).is_pending());
    layer.end(LayerEnd::ZeroRttRejected);
    assert!(matches!(
        poll(&mut accept, Waker::noop()),
        Poll::Ready(Err(_))
    ));
    let maximum = NonZeroUsize::new(64).unwrap();
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum))
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
}

/// Of this side's streams the peer allows two of a type at first.
#[test]
fn an_open_waits_for_the_peers_limit_and_one_dropped_leaves_it_to_the_next() {
    let layer = Layer::new();
    let _opened = [(); 2].map(|()| {
        let Poll::Ready(Ok(writer)) = poll(&mut layer.open_uni(), Waker::noop()) else {
            panic!("within the limit");
        };
        writer
    });
    let ((_, first), (wakes, second)) = (counting(), counting());
    let (mut given_up, mut next) = (layer.open_uni(), layer.open_uni());
    assert!(poll(&mut given_up, &first).is_pending());
    assert!(poll(&mut next, &second).is_pending());
    layer.allow_uni(3);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    drop(given_up);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let Poll::Ready(Ok(writer)) = poll(&mut next, &second) else {
        panic!("the peer allows a third stream");
    };
    assert_eq!(writer.stream_id(), id(10));
}

#[test]
fn a_try_to_open_fails_at_the_peers_limit_and_reports_it() {
    let layer = Layer::new();
    let _opened = [(); 2].map(|()| layer.try_open_bi().expect("within the limit"));
    layer.seen();
    assert!(matches!(
        layer.try_open_bi(),
        Err(TryOpenStreamError::AtLimit)
    ));
    assert!(
        matches!(&layer.seen()[..], [Seen::Published(_)]),
        "STREAMS_BLOCKED is to be sent"
    );
}

/// Both ends of an accepted stream name it; the writer writes and closes, and
/// one dropped before it closed resets.
#[test]
fn an_accepted_writer_writes_closes_and_gives_up_when_dropped() {
    let layer = Layer::new();
    layer.data(5, 1, false);
    let (mut writer, reader) = layer.accepted_bi::<role::Client>();
    assert_eq!((writer.stream_id(), reader.stream_id()), (id(1), id(1)));
    layer.seen();
    let mut input = Bytes::from_static(&[1; 4]);
    let written = writer.poll_write_with(
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &Urgency::default(),
        &AnyActiveLinkPath,
    );
    assert!(matches!(written, Poll::Ready(Ok(report)) if report.new_bytes == v(4)));
    assert!(matches!(&layer.seen()[..], [Seen::Published(_)]));
    writer.close().expect("open");
    writer.reset(code(3)).expect("not acknowledged yet");
    assert!(writer.close().is_err(), "it was reset");

    let (writer, _reader) = layer.accepted_bi::<role::Client>();
    layer.seen();
    drop(writer);
    assert!(
        matches!(&layer.seen()[..], [Seen::Published(intent)] if intent.key() == StreamIntentKey::ResetStream(id(5))),
        "the stream is given up"
    );
}

#[test]
fn a_reader_stops_and_abandons_reading() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_writer, mut reader) = layer.accepted_bi::<role::Client>();
    layer.seen();
    reader.stop(code(3)).expect("the stream goes on");
    assert_eq!(layer.seen().len(), 1, "STOP_SENDING is to be sent");
    reader.abort_reading(code(4));
    let maximum = NonZeroUsize::new(64).unwrap();
    let read = core::pin::pin!(reader.read_chunk_unpin(maximum))
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::Abandoned { code: given })) if given == code(4)
    ));
}

/// What was found of 0-RTT data stays once the layer ended, as the ID does.
#[test]
fn a_servers_reader_tells_of_zero_rtt_data_also_after_the_layer() {
    let layer = Layer::new();
    layer.data_at(EncryptionLevel::ZeroRtt, 1, 4, false);
    layer.data(5, 4, false);
    let (mut writer, early) = layer.accepted_bi::<role::Server>();
    let (_writer, late) = layer.accepted_bi::<role::Server>();
    layer.end(LayerEnd::ZeroRttRejected);
    assert!(early.received_zero_rtt());
    assert!(!late.received_zero_rtt());
    assert_eq!((writer.stream_id(), early.stream_id()), (id(1), id(1)));
    assert!(matches!(
        writer.close(),
        Err(sakuya_stream_v1::send::finish::CloseError::LayerEnded { .. })
    ));
    let acknowledged = core::pin::pin!(writer.all_acknowledged());
    assert!(
        acknowledged
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}
