use core::{
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::net::SocketAddr;

use sakuya_link::{AcceptingLinkBinding, Link, LinkBinding};

use super::{
    AcceptError, BindingEndedError, DialingBinding, LinkEndedError, MemoryBinding, MemoryLink,
};

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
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
    let mut ended = pin!(binding.ended());
    assert_eq!(poll_once(ended.as_mut()), Poll::Pending);

    binding.end();
    assert_eq!(poll_once(ended), Poll::Ready(BindingEndedError::Requested));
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
    let mut waiting = pin!(link.ended());
    assert_eq!(poll_once(waiting.as_mut()), Poll::Pending);

    binding.end();

    assert_eq!(poll_once(waiting), Poll::Ready(binding_ended()));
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
    let mut accept = pin!(binding.accept());
    assert!(poll_once(accept.as_mut()).is_pending());
    binding.end();
    assert_eq!(
        poll_once(accept).map(|accepted| accepted.err()),
        Poll::Ready(Some(AcceptError::Ended {
            source: BindingEndedError::Requested
        }))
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
    let mut ended = pin!(binding.ended());
    assert_eq!(poll_once(ended.as_mut()), Poll::Pending);

    binding.end();

    assert_eq!(poll_once(ended), Poll::Ready(BindingEndedError::Requested));
    assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
    assert_eq!(ready(link.ended()), binding_ended());
    assert_eq!(ready(beside.recv()).err(), Some(binding_ended()));
    assert!(link.connect_beside(peer(3)).is_none());
    // A link admitted after the end ends at once.
    let (late, _) = MemoryLink::new(4433, peer(4), binding.id());
    binding.admit(&late);
    assert_eq!(ready(late.ended()), binding_ended());
}
