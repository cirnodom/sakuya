//! A link and a binding over in-memory queues, and generic code that
//! receives over them as a link's receiver does.

use core::{
    cell::{Cell, RefCell},
    future::{Future, Pending},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{collections::VecDeque, rc::Rc};

use super::*;
use crate::{AcceptingLinkBinding, BindingId, LinkBinding};

/// What the link has: datagrams not yet received, and its end once it has
/// ended.
#[derive(Default)]
struct Queue {
    datagrams: VecDeque<Vec<u8>>,
    end: Option<&'static str>,
}

#[derive(Clone)]
struct QueueLink {
    id: LinkId<(), ()>,
    queue: Rc<RefCell<Queue>>,
}

/// A receive: it borrows the clone it came from.
struct QueueRecv<'a>(&'a QueueLink);

impl Future for QueueRecv<'_> {
    type Output = Result<ReceivedDatagram<Box<[u8]>, QueueLink>, &'static str>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let mut queue = self.0.queue.borrow_mut();
        match (queue.datagrams.pop_front(), queue.end) {
            (Some(payload), _) => {
                let arrival = ArrivalFacts::new(self.0.clone(), Duration::ZERO, None);
                Poll::Ready(Ok(ReceivedDatagram::new(payload.into(), arrival)))
            }
            (None, Some(end)) => Poll::Ready(Err(end)),
            (None, None) => Poll::Pending,
        }
    }
}

/// The end of a link: it holds a handle to the queue, not the link.
struct QueueEnded(Rc<RefCell<Queue>>);

impl Future for QueueEnded {
    type Output = &'static str;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<&'static str> {
        self.0.borrow().end.map_or(Poll::Pending, Poll::Ready)
    }
}

impl Link for QueueLink {
    type Local = ();
    type Peer = ();
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = &'static str;
    type Recv<'a> = QueueRecv<'a>;
    type Ended = QueueEnded;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<(), ()> {
        &self.id
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(MIN_DATAGRAM_SIZE)
    }

    fn recv(&self) -> QueueRecv<'_> {
        QueueRecv(self)
    }

    fn ended(&self) -> QueueEnded {
        QueueEnded(Rc::clone(&self.queue))
    }

    fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        core::future::pending()
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        core::future::pending()
    }
}

/// A binding that gives one link, then waits forever. Its end is the end
/// of the queue of the link it gives.
struct OneLinkBinding {
    id: BindingId,
    link: RefCell<Option<QueueLink>>,
    queue: Rc<RefCell<Queue>>,
    end: Rc<Cell<Option<&'static str>>>,
}

impl OneLinkBinding {
    fn new(link: QueueLink) -> Self {
        Self {
            id: link.id.binding.clone(),
            queue: Rc::clone(&link.queue),
            link: RefCell::new(Some(link)),
            end: Rc::default(),
        }
    }
}

/// The end of a binding: it holds a handle to the reason, not the binding.
struct BindingEnded(Rc<Cell<Option<&'static str>>>);

impl Future for BindingEnded {
    type Output = &'static str;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<&'static str> {
        self.0.get().map_or(Poll::Pending, Poll::Ready)
    }
}

impl LinkBinding for OneLinkBinding {
    type Link = QueueLink;
    type EndReason = &'static str;
    type Ended = BindingEnded;

    fn id(&self) -> &BindingId {
        &self.id
    }

    fn local(&self) -> &() {
        &()
    }

    fn ended(&self) -> BindingEnded {
        BindingEnded(Rc::clone(&self.end))
    }

    fn end(&self) {
        if self.end.get().is_none() {
            self.end.set(Some("held to end"));
            self.queue.borrow_mut().end.get_or_insert("binding ended");
        }
    }
}

impl AcceptingLinkBinding for OneLinkBinding {
    type AcceptError = !;
    type Accept<'a> = core::future::Ready<Result<QueueLink, !>>;

    fn accept(&self) -> Self::Accept<'_> {
        let link = self.link.borrow_mut().take().expect("a test accepts once");
        core::future::ready(Ok(link))
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Receives until the link ends, as a link's receiver does: what it
/// received, copied out of the lent payloads, and why the link ended.
fn receive_all<L: Link>(link: &L) -> (Vec<Vec<u8>>, L::RecvError) {
    let mut received = Vec::new();
    loop {
        match poll_once(pin!(link.recv())) {
            Poll::Ready(Ok(datagram)) => {
                assert_eq!(datagram.link().id(), link.id());
                received.push(datagram.payload().to_vec());
            }
            Poll::Ready(Err(end)) => return (received, end),
            Poll::Pending => panic!("a test's link has datagrams or has ended"),
        }
    }
}

#[test]
fn a_link_from_a_binding_delivers_until_it_ends_and_ended_gives_the_same_reason() {
    let binding_id = BindingId::new();
    let queue = Rc::new(RefCell::new(Queue::default()));
    let link = QueueLink {
        id: LinkId::new::<QueueLink>((), (), &binding_id),
        queue: Rc::clone(&queue),
    };
    let binding = OneLinkBinding::new(link);
    let Poll::Ready(Ok(link)) = poll_once(pin!(binding.accept())) else {
        panic!("the binding gives its link");
    };
    assert_eq!(&link.id().binding, binding.id());

    // Ended borrows nothing: it is kept while the link's clone is received on.
    let mut ended = pin!(link.ended());
    assert_eq!(poll_once(ended.as_mut()), Poll::Pending);
    queue.borrow_mut().datagrams.extend([vec![1], vec![]]);
    queue.borrow_mut().end = Some("socket failed");

    let (received, end) = receive_all(&link.clone());
    assert_eq!(received, [vec![1], vec![]]);
    assert_eq!(poll_once(ended), Poll::Ready(end));
    assert_eq!(
        poll_once(pin!(link.recv())).map(|r| r.err()),
        Poll::Ready(Some(end))
    );
}

#[test]
fn a_binding_that_ends_ends_its_links_and_ended_gives_the_same_reason() {
    let binding_id = BindingId::new();
    let link = QueueLink {
        id: LinkId::new::<QueueLink>((), (), &binding_id),
        queue: Rc::default(),
    };
    let binding = OneLinkBinding::new(link);
    let Poll::Ready(Ok(link)) = poll_once(pin!(binding.accept())) else {
        panic!("the binding gives its link");
    };

    // Ended borrows nothing: it is kept after the binding is gone.
    let mut ended = pin!(binding.ended());
    assert_eq!(poll_once(ended.as_mut()), Poll::Pending);
    binding.end();
    assert_eq!(poll_once(ended), Poll::Ready("held to end"));
    // after the end, again and from the start, the same reason
    binding.end();
    assert_eq!(poll_once(pin!(binding.ended())), Poll::Ready("held to end"));
    assert_eq!(poll_once(pin!(binding.ended())), Poll::Ready("held to end"));

    // the link given ends with it, and says so
    assert_eq!(
        poll_once(pin!(link.recv())).map(|r| r.err()),
        Poll::Ready(Some("binding ended"))
    );
    assert_eq!(poll_once(pin!(link.ended())), Poll::Ready("binding ended"));
}

#[test]
fn a_link_has_no_connect_beside_unless_it_says_so() {
    let link = QueueLink {
        id: LinkId::new::<QueueLink>((), (), &BindingId::new()),
        queue: Rc::default(),
    };
    assert!(link.connect_beside(()).is_none());
}
