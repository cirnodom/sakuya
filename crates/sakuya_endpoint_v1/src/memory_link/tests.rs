use core::{
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::{net::SocketAddr, sync::Arc, task::Wake};

use sakuya_link::{AcceptingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram};
use sakuya_test_support::measure::Counted;

use super::{
    AcceptError, BindingEndedError, DialingBinding, LinkEndedError, MemoryBinding, MemoryLink,
};

struct Probe;

impl Wake for Probe {
    fn wake(self: Arc<Self>) {
        panic!("no input arrived while the task was registered");
    }
}

/// Neither a superseded waker nor a cancelled future should keep a task alive.
fn check_cancellation<F: Future>(future: F) {
    let mut task = Box::pin(future);
    let mut register = || {
        let probe = Arc::new(Probe);
        let weak = Arc::downgrade(&probe);
        let waker = Waker::from(probe);
        assert!(
            task.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        weak
    };
    let first = register();
    assert!(first.upgrade().is_some());
    let second = register();
    assert!(first.upgrade().is_none());
    assert!(second.upgrade().is_some());
    drop(task);
    assert!(second.upgrade().is_none());
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Poll once and require a wake before checking the result.
fn pending<F: Future>(future: F) -> impl FnOnce() -> F::Output {
    let (mut task, reader) = Counted::new(future);
    assert!(poll_once(Pin::new(&mut task)).is_pending());
    let before = reader.counts();
    move || {
        assert!(reader.counts().wakes > before.wakes);
        ready(task)
    }
}

/// What a future that is ready gives.
fn ready<F: Future>(future: F) -> F::Output {
    match poll_once(pin!(future)) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future is ready"),
    }
}

fn peer(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], port))
}

fn binding_ended() -> LinkEndedError {
    LinkEndedError::BindingEnded {
        source: BindingEndedError::Requested,
    }
}

#[test]
fn a_binding_that_is_ended_is_ready_with_the_same_reason_every_time() {
    let binding = MemoryBinding::new();
    let finish_ended = pending(binding.ended());
    check_cancellation(binding.ended());

    binding.end();
    assert_eq!(finish_ended(), BindingEndedError::Requested);
    binding.end();
    assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
    assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
}

#[test]
fn the_links_a_memory_binding_gave_end_with_it_and_say_the_binding_ended() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(1), binding.id());
    far.send(b"queued");
    binding.offer(link.clone());
    let finish_waiting = pending(link.ended());
    let batch = [OutgoingDatagram {
        payload: b"queued",
        ecn: EcnMarking::NotEct,
    }];
    let finish_send = pending(link.send(&batch));
    check_cancellation(link.ended());
    check_cancellation(link.send(&batch));

    binding.end();

    assert_eq!(finish_waiting(), binding_ended());
    assert_eq!(finish_send().err(), Some(binding_ended()));
    assert_eq!(ready(link.send(&batch)).err(), Some(binding_ended()));
    assert_eq!(ready(link.ended()), binding_ended());
    // The datagram that was queued is not delivered: the link has ended.
    assert_eq!(ready(link.recv()).err(), Some(binding_ended()));
    assert_eq!(ready(link.recv()).err(), Some(binding_ended()));
}

#[test]
fn an_ended_memory_binding_does_not_accept() {
    let binding = MemoryBinding::new();
    let (link, _far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.offer(link);
    binding.end();

    let accepted = ready(binding.accept());
    assert_eq!(
        accepted.err(),
        Some(AcceptError::Ended {
            source: BindingEndedError::Requested
        })
    );
}

#[test]
fn a_pending_accept_gets_the_end() {
    let binding = MemoryBinding::new();
    let other = binding.clone();
    let finish_accept = pending(binding.accept());
    let finish_other = pending(other.accept());
    check_cancellation(other.accept());
    binding.end();
    assert_eq!(
        finish_other().err(),
        Some(AcceptError::Ended {
            source: BindingEndedError::Requested
        })
    );
    assert_eq!(
        finish_accept().err(),
        Some(AcceptError::Ended {
            source: BindingEndedError::Requested
        })
    );
}

#[test]
fn dropping_a_memory_binding_does_not_end_its_links() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.offer(link.clone());
    let mut ended = pin!(link.ended());
    drop(binding);

    assert_eq!(poll_once(ended.as_mut()), Poll::Pending);
    far.send(b"still");
    let datagram = ready(link.recv()).expect("the link has not ended");
    assert_eq!(&**datagram.payload(), b"still");
}

#[test]
fn a_link_beside_has_the_local_end_of_the_link_and_the_peer_given() {
    let binding = MemoryBinding::new();
    let (link, _far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.offer(link.clone());

    let beside = ready(link.connect_beside(peer(2)).expect("a live link gives one")).unwrap();
    assert_eq!(beside.id().local, 4433);
    assert_eq!(beside.id().peer, peer(2));
    assert_eq!(&beside.id().binding, binding.id());
    assert_ne!(beside.id(), link.id());

    // Its far end is the binding's to give, and what it sends arrives.
    let far = binding.peer_of(4433, peer(2)).expect("the link is live");
    far.send(b"over");
    let datagram = ready(beside.recv()).expect("the link has not ended");
    assert_eq!(&**datagram.payload(), b"over");
}

#[test]
fn for_the_same_two_ends_a_link_beside_is_a_clone_of_the_live_link() {
    let binding = MemoryBinding::new();
    let (link, _far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.offer(link.clone());

    let beside = ready(link.connect_beside(peer(2)).unwrap()).unwrap();
    let again = ready(link.connect_beside(peer(2)).unwrap()).unwrap();
    assert_eq!(again.id(), beside.id());
    let from_beside = ready(beside.connect_beside(peer(2)).unwrap()).unwrap();
    assert_eq!(from_beside.id(), beside.id());
    // Beside the link's own peer is the link itself.
    let itself = ready(link.connect_beside(peer(1)).unwrap()).unwrap();
    assert_eq!(itself.id(), link.id());
}

#[test]
fn no_link_can_be_got_beside_a_link_that_has_ended_or_was_not_given() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(1), binding.id());
    // not given by a binding yet
    assert!(link.connect_beside(peer(2)).is_none());
    binding.offer(link.clone());
    assert!(link.connect_beside(peer(2)).is_some());

    far.end();
    assert!(link.connect_beside(peer(2)).is_none());
}

#[test]
fn no_link_can_be_got_beside_a_link_whose_binding_ended() {
    let binding = MemoryBinding::new();
    let (link, _far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.offer(link.clone());
    let beside = ready(link.connect_beside(peer(2)).unwrap()).unwrap();

    binding.end();

    assert!(link.connect_beside(peer(3)).is_none());
    assert!(beside.connect_beside(peer(1)).is_none());
    // and the one that was got ended with the binding
    assert_eq!(ready(beside.ended()), binding_ended());
}

#[test]
fn a_dialing_binding_ends_the_links_admitted_and_gets_links_beside_them() {
    let binding = DialingBinding::new();
    let (link, _far) = MemoryLink::new(4433, peer(1), binding.id());
    binding.admit(&link);
    let beside = ready(link.connect_beside(peer(2)).unwrap()).unwrap();
    assert_eq!(beside.id().local, 4433);
    assert_eq!(beside.id().peer, peer(2));
    let far = binding.peer_of(4433, peer(2)).expect("the link is live");
    far.send(b"over");
    assert!(ready(beside.recv()).is_ok());
    let finish_ended = pending(binding.ended());
    check_cancellation(binding.ended());
    let finish_recv = pending(beside.recv());
    let finish_link = pending(beside.ended());

    binding.end();

    assert_eq!(finish_ended(), BindingEndedError::Requested);
    assert_eq!(finish_recv().err(), Some(binding_ended()));
    assert_eq!(finish_link(), binding_ended());
    assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
    assert_eq!(ready(link.ended()), binding_ended());
    assert_eq!(ready(beside.recv()).err(), Some(binding_ended()));
    assert!(link.connect_beside(peer(3)).is_none());
    // A link admitted after the end ends at once.
    let (late, _) = MemoryLink::new(4433, peer(4), binding.id());
    binding.admit(&late);
    assert_eq!(ready(late.ended()), binding_ended());
}

#[test]
fn concurrent_receives_release_cancelled_tasks_and_deliver_each_datagram_once() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::<()>::new(4433, peer(1), binding.id());
    binding.offer(link.clone());
    let first = pending(link.recv());
    let second = pending(link.recv());
    check_cancellation(link.recv());

    far.send(b"one");
    far.send(b"two");

    assert_eq!(&**first().unwrap().payload(), b"one");
    assert_eq!(&**second().unwrap().payload(), b"two");
    let first = pending(link.recv());
    let second = pending(link.recv());
    check_cancellation(link.recv());
    binding.end();
    assert_eq!(first().err(), Some(binding_ended()));
    assert_eq!(second().err(), Some(binding_ended()));
}
