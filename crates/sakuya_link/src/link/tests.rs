//! A link and a binding over in-memory queues, and generic code that
//! receives over them as a link's receiver does.

use core::{
    cell::RefCell,
    future::{Future, Pending, Ready, ready},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    collections::VecDeque,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use super::*;
use crate::{AcceptingLinkBinding, BindingId, LinkBinding};

/// What the link has: datagrams not yet received, and its end once it has
/// ended.
#[derive(Default)]
struct Queue {
    datagrams: VecDeque<Vec<u8>>,
    end: Ended,
}

impl Queue {
    fn finish(queue: &RefCell<Self>, reason: &'static str) {
        let end = {
            let mut queue = queue.borrow_mut();
            queue.datagrams.clear();
            queue.end.clone()
        };
        end.finish(reason);
    }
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

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut queue = self.0.queue.borrow_mut();
        if let Some(reason) = queue.end.0.borrow().reason {
            return Poll::Ready(Err(reason));
        }
        match queue.datagrams.pop_front() {
            Some(payload) => {
                let arrival = ArrivalFacts::new(self.0.clone(), Duration::ZERO, None);
                Poll::Ready(Ok(ReceivedDatagram::new(payload.into(), arrival)))
            }
            None => Pin::new(&mut queue.end).poll(cx).map(Err),
        }
    }
}

#[derive(Default)]
struct EndState {
    reason: Option<&'static str>,
    waiters: Vec<Waker>,
}

/// Each clone observes the same end without borrowing the link or binding.
#[derive(Clone, Default)]
struct Ended(Rc<RefCell<EndState>>);

impl Ended {
    fn finish(&self, reason: &'static str) {
        let mut state = self.0.borrow_mut();
        if state.reason.is_some() {
            return;
        }
        state.reason = Some(reason);
        let waiters = core::mem::take(&mut state.waiters);
        drop(state);
        waiters.into_iter().for_each(Waker::wake);
    }
}

impl Future for Ended {
    type Output = &'static str;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.borrow_mut();
        if let Some(reason) = state.reason {
            return Poll::Ready(reason);
        }
        if !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            state.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// This receive-only link holds a send until it ends.
struct QueueSend(Ended);

impl Future for QueueSend {
    type Output = Result<SendAcceptance<Duration>, &'static str>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(Err)
    }
}

impl Link for QueueLink {
    type Local = ();
    type Peer = ();
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = &'static str;
    type Recv<'a> = QueueRecv<'a>;
    type Ended = Ended;
    type MaxDatagramSizeError = !;
    type SendError = &'static str;
    type Send<'a> = QueueSend;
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

    fn ended(&self) -> Ended {
        self.queue.borrow().end.clone()
    }

    fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        QueueSend(self.ended())
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        core::future::pending()
    }
}

/// A binding that gives one link. Ending the binding also ends that link.
struct OneLinkBinding {
    id: BindingId,
    link: RefCell<Option<QueueLink>>,
    queue: Rc<RefCell<Queue>>,
    end: Ended,
}

impl OneLinkBinding {
    fn new(link: QueueLink) -> Self {
        Self {
            id: link.id.binding.clone(),
            queue: Rc::clone(&link.queue),
            link: RefCell::new(Some(link)),
            end: Ended::default(),
        }
    }
}

impl LinkBinding for OneLinkBinding {
    type Link = QueueLink;
    type EndReason = &'static str;
    type Ended = Ended;

    fn id(&self) -> &BindingId {
        &self.id
    }

    fn ended(&self) -> Ended {
        self.end.clone()
    }

    fn end(&self) {
        Queue::finish(&self.queue, "binding ended");
        self.end.finish("held to end");
    }
}

impl AcceptingLinkBinding for OneLinkBinding {
    type AcceptError = &'static str;
    type Accept<'a> = Ready<Result<QueueLink, Self::AcceptError>>;

    fn accept(&self) -> Self::Accept<'_> {
        if let Some(reason) = self.end.0.borrow().reason {
            return ready(Err(reason));
        }
        ready(self.link.borrow_mut().take().ok_or("no more links"))
    }
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn pending<F: Future>(future: Pin<&mut F>) -> Arc<WakeFlag> {
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(Arc::clone(&flag));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    assert!(!flag.0.load(Ordering::Relaxed));
    flag
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Receives a datagram and copies the lent payload before the next receive.
fn receive<L: Link>(link: &L) -> Vec<u8> {
    let Poll::Ready(Ok(datagram)) = poll_once(pin!(link.recv())) else {
        panic!("a datagram is queued");
    };
    assert_eq!(datagram.link().id(), link.id());
    datagram.payload().to_vec()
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
    let wake = pending(ended.as_mut());
    queue
        .borrow_mut()
        .datagrams
        .extend([vec![1], vec![], vec![2]]);
    let other = link.clone();
    assert_eq!(receive(&other), [1]);
    assert!(receive(&other).is_empty());

    Queue::finish(&queue, "socket failed");
    assert!(wake.0.load(Ordering::Relaxed));
    assert!(queue.borrow().datagrams.is_empty());
    assert_eq!(poll_once(ended), Poll::Ready("socket failed"));
    assert_eq!(
        poll_once(pin!(link.recv())).map(|r| r.err()),
        Poll::Ready(Some("socket failed"))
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
    let wake = pending(ended.as_mut());
    let mut receiving = pin!(link.recv());
    let recv_wake = pending(receiving.as_mut());
    let batch = [OutgoingDatagram {
        payload: b"queued",
        ecn: EcnMarking::NotEct,
    }];
    let mut sending = pin!(link.send(&batch));
    let send_wake = pending(sending.as_mut());
    let mut link_end = pin!(link.ended());
    let link_wake = pending(link_end.as_mut());
    binding.end();
    assert!(wake.0.load(Ordering::Relaxed));
    assert!(recv_wake.0.load(Ordering::Relaxed));
    assert!(send_wake.0.load(Ordering::Relaxed));
    assert!(link_wake.0.load(Ordering::Relaxed));
    assert_eq!(poll_once(ended), Poll::Ready("held to end"));
    assert_eq!(
        poll_once(pin!(binding.accept())).map(|r| r.err()),
        Poll::Ready(Some("held to end"))
    );
    // after the end, again and from the start, the same reason
    binding.end();
    assert_eq!(poll_once(pin!(binding.ended())), Poll::Ready("held to end"));
    assert_eq!(poll_once(pin!(binding.ended())), Poll::Ready("held to end"));

    // the link given ends with it, and says so
    assert_eq!(
        poll_once(receiving).map(|r| r.err()),
        Poll::Ready(Some("binding ended"))
    );
    assert_eq!(poll_once(link_end), Poll::Ready("binding ended"));
    assert_eq!(
        poll_once(sending).map(|r| r.err()),
        Poll::Ready(Some("binding ended"))
    );
}

#[test]
fn a_link_has_no_connect_beside_unless_it_says_so() {
    let link = QueueLink {
        id: LinkId::new::<QueueLink>((), (), &BindingId::new()),
        queue: Rc::default(),
    };
    assert!(link.connect_beside(()).is_none());
}
