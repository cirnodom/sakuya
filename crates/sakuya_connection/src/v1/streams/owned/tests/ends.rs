//! The readers the set gives, over a layer that lends the set and its
//! publisher.

use alloc::rc::Rc;
use core::{cell::RefCell, future::Future, pin::Pin};

use kasen_handshake::role;
use nitori_hetero::position::In;
use nitori_io::ReadChunkHostExt as _;

use super::*;
use crate::v1::application_handles::{
    layer_call::{LayerCall, LayerLender},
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
type Accept =
    LayerCall<Layer, <TestSet as ApplicationStreams<Layer, Place, role::Client>>::AcceptUni>;

impl Layer {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(Lent {
            set: client_set(500, 1000),
            watched: Watched::new(),
            end: None,
        })))
    }

    fn accept_uni(&self) -> Accept {
        LayerCall::new(
            self.clone(),
            <TestSet as ApplicationStreams<Self, Place, role::Client>>::accept_uni(),
        )
    }

    /// `len` bytes of the peer on `stream`.
    fn data(&self, stream: u32, len: usize, fin: bool) {
        let lent = &mut *self.0.borrow_mut();
        super::lent(&mut lent.set)
            .on_stream_frame(
                &mut lent.watched.publisher,
                EncryptionLevel::OneRtt,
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
