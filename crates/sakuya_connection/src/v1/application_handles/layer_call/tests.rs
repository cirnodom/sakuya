//! The call over a component of its own: a queue of numbers, which its
//! operation takes one from.

use alloc::{collections::VecDeque, sync::Arc, task::Wake, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use sakuya_stream_v1::connection::LayerEnd;

use super::*;

#[derive(Default)]
struct Numbers {
    ready: VecDeque<u32>,
    /// Who waits, with the number of the registration.
    waiting: Vec<(usize, Waker)>,
    registered: usize,
    cancelled: usize,
    ended: bool,
}

impl Numbers {
    fn push(&mut self, number: u32) -> Option<Waker> {
        self.ready.push_back(number);
        self.next()
    }

    fn next(&mut self) -> Option<Waker> {
        (!self.waiting.is_empty()).then(|| self.waiting.remove(0).1)
    }
}

type Layer = Arc<Mutex<Numbers>>;

impl LayerLender for Layer {
    type Set = Numbers;
    type Publisher = ();
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Numbers, &mut ()) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        let mut numbers = self.lock().unwrap();
        if numbers.ended {
            return Err(LayerEndedError::new(LayerEnd::ZeroRttRejected));
        }
        Ok(op(&mut numbers, &mut ()))
    }
}

struct Take;

impl LayerOperation<Layer> for Take {
    type Output = u32;
    type WaitRegistration = usize;

    fn poll(
        &mut self,
        numbers: &mut Numbers,
        (): &mut (),
        _: &Layer,
        wait: &mut Option<usize>,
        waker: &Waker,
    ) -> Poll<u32> {
        if let Some(wait) = wait.take() {
            numbers.waiting.retain(|(kept, _)| *kept != wait);
        }
        if let Some(number) = numbers.ready.pop_front() {
            return Poll::Ready(number);
        }
        numbers.registered += 1;
        numbers.waiting.push((numbers.registered, waker.clone()));
        *wait = Some(numbers.registered);
        Poll::Pending
    }

    fn cancel_wait(numbers: &mut Numbers, wait: usize) -> Option<Waker> {
        numbers.cancelled += 1;
        let before = numbers.waiting.len();
        numbers.waiting.retain(|(kept, _)| *kept != wait);
        // woken already: what it was woken for goes to the next
        (numbers.waiting.len() == before && !numbers.ready.is_empty())
            .then(|| numbers.next())
            .flatten()
    }
}

/// A waker that counts how often it is woken, and how often the layer was
/// borrowed then.
struct Probe {
    layer: Layer,
    wakes: AtomicUsize,
    while_borrowed: AtomicUsize,
}

impl Probe {
    fn new(layer: &Layer) -> Arc<Self> {
        Arc::new(Self {
            layer: Arc::clone(layer),
            wakes: AtomicUsize::new(0),
            while_borrowed: AtomicUsize::new(0),
        })
    }

    fn poll(self: &Arc<Self>, call: &mut LayerCall<Layer, Take>) -> Poll<Option<u32>> {
        let waker = Waker::from(Arc::clone(self));
        Pin::new(call)
            .poll(&mut Context::from_waker(&waker))
            .map(Result::ok)
    }

    fn wakes(&self) -> usize {
        assert_eq!(self.while_borrowed.load(Ordering::SeqCst), 0);
        self.wakes.load(Ordering::SeqCst)
    }
}

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        if self.layer.try_lock().is_err() {
            self.while_borrowed.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn push(layer: &Layer, number: u32) {
    let next = layer.lock().unwrap().push(number);
    if let Some(next) = next {
        next.wake();
    }
}

#[test]
fn a_call_waits_for_its_result_and_then_lets_the_layer_go() {
    let layer = Layer::default();
    let task = Probe::new(&layer);
    let mut call = LayerCall::new(Arc::clone(&layer), Take);
    assert!(task.poll(&mut call).is_pending());
    push(&layer, 7);
    assert_eq!(task.wakes(), 1);
    let entries = Arc::strong_count(&layer);
    assert_eq!(task.poll(&mut call), Poll::Ready(Some(7)));
    assert_eq!(Arc::strong_count(&layer), entries - 1);
    drop(call);
    assert_eq!(layer.lock().unwrap().cancelled, 0);
}

/// The first of two waits is woken and given up: the second gets what the
/// first was woken for, and is woken once the layer is let go.
#[test]
fn a_dropped_call_withdraws_its_wait_and_wakes_the_next() {
    let layer = Layer::default();
    let (first, second) = (Probe::new(&layer), Probe::new(&layer));
    let mut given_up = LayerCall::new(Arc::clone(&layer), Take);
    let mut next = LayerCall::new(Arc::clone(&layer), Take);
    assert!(first.poll(&mut given_up).is_pending());
    assert!(second.poll(&mut next).is_pending());
    push(&layer, 7);
    assert_eq!((first.wakes(), second.wakes()), (1, 0));
    drop(given_up);
    assert_eq!((first.wakes(), second.wakes()), (1, 1));
    assert_eq!(second.poll(&mut next), Poll::Ready(Some(7)));
}

#[test]
fn a_call_that_was_never_polled_withdraws_nothing() {
    let layer = Layer::default();
    drop(LayerCall::new(Arc::clone(&layer), Take));
    assert_eq!(layer.lock().unwrap().cancelled, 0);
}

#[test]
fn the_end_of_the_layer_ends_the_call_and_its_registration() {
    let layer = Layer::default();
    let task = Probe::new(&layer);
    let mut call = LayerCall::new(Arc::clone(&layer), Take);
    assert!(task.poll(&mut call).is_pending());
    layer.lock().unwrap().ended = true;
    assert_eq!(task.poll(&mut call), Poll::Ready(None));
    layer.lock().unwrap().ended = false;
    drop(call);
    assert_eq!(layer.lock().unwrap().cancelled, 0);
}

#[test]
#[should_panic(expected = "polled after it gave its result")]
fn a_call_that_gave_its_result_is_not_polled_again() {
    let layer = Layer::default();
    push(&layer, 7);
    let task = Probe::new(&layer);
    let mut call = LayerCall::new(layer, Take);
    assert_eq!(task.poll(&mut call), Poll::Ready(Some(7)));
    let _ = task.poll(&mut call);
}
