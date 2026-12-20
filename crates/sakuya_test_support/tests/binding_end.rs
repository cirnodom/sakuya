//! The end of a binding of the network in memory, and the links beside a
//! link.

use core::{
    future::Future,
    net::SocketAddr,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::{sync::Arc, task::Wake};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_test_support::measure::Counted;
use sakuya_test_support::network::{
    BindingEndedError, ConnectError, Direction, DropCause, Impairments, MemoryBinding, MemoryLink,
    MemoryNetwork, SendDatagramError,
};

type Binding = MemoryBinding<TokioClock>;
type Link_ = MemoryLink<TokioClock>;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

fn network() -> MemoryNetwork<TokioClock> {
    MemoryNetwork::new(TokioClock, 1, address(443), Impairments::default())
}

fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], port))
}

fn client_address() -> SocketAddr {
    SocketAddr::from(([198, 51, 100, 1], 5000))
}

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

fn send(link: &Link_, payload: &'static [u8]) -> Result<(), SendDatagramError> {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    ready(link.send(&batch)).map(|_| ())
}

/// A link of `client` to `server`, and the link `server` accepts from it.
fn linked(client: &Binding, server: &Binding) -> (Link_, Link_) {
    let to_server = ready(client.connect(server.local_address())).unwrap();
    send(&to_server, b"first").unwrap();
    let accepted = ready(server.accept()).unwrap();
    (to_server, accepted)
}

#[test]
fn a_binding_that_is_ended_is_ready_with_the_same_reason_every_time() {
    run(async {
        let binding = network().bind(client_address());
        let finish_ended = pending(binding.ended());
        check_cancellation(binding.ended());

        binding.end();
        assert_eq!(finish_ended(), BindingEndedError::Requested);
        binding.end();
        assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
        assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
    });
}

#[test]
fn a_link_end_survives_its_link_binding_and_network() {
    run(async {
        let binding = network().bind(client_address());
        let link = ready(binding.connect(address(443))).unwrap();
        let finish = pending(link.ended());
        check_cancellation(link.ended());
        let unpolled = link.ended();
        binding.end();
        drop(link);
        drop(binding);

        assert_eq!(finish(), BindingEndedError::Requested);
        assert_eq!(ready(unpolled), BindingEndedError::Requested);
    });
}

#[test]
fn changing_the_limit_wakes_each_remaining_waiter() {
    run(async {
        let network = network();
        let binding = network.bind(client_address());
        let link = ready(binding.connect(address(443))).unwrap();
        let first = pending(link.max_datagram_size_changed());
        let second = pending(link.max_datagram_size_changed());
        check_cancellation(link.max_datagram_size_changed());

        network.set_max_datagram_size(client_address(), 1280);

        first();
        second();
        assert_eq!(link.max_datagram_size(), Ok(1280));
        check_cancellation(link.max_datagram_size_changed());
    });
}

#[test]
fn the_datagram_limit_changes_to_an_error_once_at_the_end() {
    run(async {
        let binding = network().bind(client_address());
        let link = ready(binding.connect(address(443))).unwrap();
        let finish = pending(link.max_datagram_size_changed());
        check_cancellation(link.max_datagram_size_changed());
        let unpolled = link.max_datagram_size_changed();
        assert!(link.max_datagram_size().is_ok());

        binding.end();

        finish();
        ready(unpolled);
        assert_eq!(link.max_datagram_size(), Err(BindingEndedError::Requested));
        let mut after = pin!(link.max_datagram_size_changed());
        binding.end();
        assert!(poll_once(after.as_mut()).is_pending());
    });
}

#[test]
fn the_links_a_binding_gave_end_with_it_and_say_the_binding_ended() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let server = network.bind(address(443));
        let (connected, accepted) = linked(&client, &server);
        let finish_waiting = pending(connected.ended());
        let finish_receiving = pending(connected.recv());

        client.end();

        assert_eq!(finish_waiting(), BindingEndedError::Requested);
        assert_eq!(finish_receiving().err(), Some(BindingEndedError::Requested));
        assert_eq!(ready(connected.ended()), BindingEndedError::Requested);
        assert_eq!(
            send(&connected, b"late"),
            Err(SendDatagramError::Ended {
                source: BindingEndedError::Requested
            })
        );
        assert_eq!(
            connected.max_datagram_size(),
            Err(BindingEndedError::Requested)
        );
        // The other binding is not touched.
        assert!(poll_once(pin!(accepted.ended())).is_pending());
        assert!(poll_once(pin!(server.ended())).is_pending());
        assert!(accepted.max_datagram_size().is_ok());
    });
}

#[test]
fn an_ended_binding_does_not_accept_a_queued_link() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let server = network.bind(address(443));
        let to_server = ready(client.connect(server.local_address())).unwrap();
        send(&to_server, b"first").unwrap();

        server.end();

        assert_eq!(
            ready(server.accept()).err(),
            Some(BindingEndedError::Requested)
        );
    });
}

#[test]
fn an_ended_binding_neither_accepts_nor_connects() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let other = network.bind(address(443));
        client.end();

        assert_eq!(
            ready(client.accept()).err(),
            Some(BindingEndedError::Requested)
        );
        assert_eq!(
            ready(client.connect(other.local_address())).err(),
            Some(ConnectError::Ended {
                source: BindingEndedError::Requested
            })
        );
    });
}

#[test]
fn a_pending_accept_gets_the_end() {
    run(async {
        let binding = network().bind(client_address());
        let other = binding.clone();
        let finish_accept = pending(binding.accept());
        let finish_other = pending(other.accept());
        check_cancellation(other.accept());
        binding.end();
        assert_eq!(finish_accept().err(), Some(BindingEndedError::Requested));
        assert_eq!(finish_other().err(), Some(BindingEndedError::Requested));
    });
}

#[test]
fn datagrams_to_an_ended_binding_go_nowhere() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let server = network.bind(address(443));
        let (connected, _accepted) = linked(&client, &server);

        server.end();
        send(&connected, b"into the void").unwrap();

        let fates = network.fates(Direction::ToServer);
        assert_eq!(fates.len(), 2);
        assert_eq!(fates[1].dropped, Some(DropCause::NoDestination));
    });
}

#[test]
fn dropping_a_binding_does_not_end_its_links() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let server = network.bind(address(443));
        let (connected, _accepted) = linked(&client, &server);
        let mut ended = pin!(connected.ended());
        drop(client);

        assert!(poll_once(ended.as_mut()).is_pending());
        let beside = ready(connected.connect_beside(address(444)).unwrap()).unwrap();
        assert_eq!(beside.id().binding, connected.id().binding);
        send(&connected, b"still").unwrap();
    });
}

#[test]
fn a_link_beside_has_the_local_address_of_the_link_and_the_peer_given() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let first = network.bind(address(443));
        let second = network.bind(address(444));
        let (original, _) = linked(&client, &first);

        let beside = ready(
            original
                .connect_beside(second.local_address())
                .expect("a live link gives one beside it"),
        )
        .unwrap();
        assert_eq!(beside.id().local, original.id().local);
        assert_eq!(beside.id().peer, second.local_address());
        assert_eq!(&beside.id().binding, client.id());
        assert_ne!(beside.id(), original.id());

        // What it sends leaves from the local address of the first.
        send(&beside, b"over").unwrap();
        let accepted = ready(second.accept()).unwrap();
        assert_eq!(accepted.id().peer, client_address());
    });
}

#[test]
fn for_the_same_two_ends_a_link_beside_is_a_clone_of_the_live_link() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let first = network.bind(address(443));
        let second = network.bind(address(444));
        let (original, _) = linked(&client, &first);

        let beside = ready(original.connect_beside(second.local_address()).unwrap()).unwrap();
        let again = ready(original.connect_beside(second.local_address()).unwrap()).unwrap();
        assert_eq!(again.id(), beside.id());
        let from_beside = ready(beside.connect_beside(second.local_address()).unwrap()).unwrap();
        assert_eq!(from_beside.id(), beside.id());
        let connected = ready(client.connect(second.local_address())).unwrap();
        assert_eq!(connected.id(), beside.id());
        // Beside the link's own peer is the link itself.
        let itself = ready(original.connect_beside(first.local_address()).unwrap()).unwrap();
        assert_eq!(itself.id(), original.id());
    });
}

#[test]
fn no_link_can_be_got_beside_a_link_whose_binding_ended() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let first = network.bind(address(443));
        let second = network.bind(address(444));
        let (original, _) = linked(&client, &first);
        let beside = ready(original.connect_beside(second.local_address()).unwrap()).unwrap();

        client.end();

        assert!(original.connect_beside(second.local_address()).is_none());
        assert!(beside.connect_beside(first.local_address()).is_none());
    });
}

#[test]
fn no_link_is_got_beside_for_a_peer_of_the_other_ip_version() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let first = network.bind(address(443));
        let (original, _) = linked(&client, &first);
        let peer = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 443));

        assert!(original.connect_beside(peer).is_none());
    });
}

#[test]
fn concurrent_receives_release_cancelled_tasks_and_deliver_each_datagram_once() {
    run(async {
        let network = network();
        let binding = network.bind(address(443));
        let link = ready(binding.connect(client_address())).unwrap();
        let first = pending(link.recv());
        let second = pending(link.recv());
        check_cancellation(link.recv());

        network.inject(client_address(), address(443), b"one");
        network.inject(client_address(), address(443), b"two");

        assert_eq!(&first().unwrap().payload()[..], b"one");
        assert_eq!(&second().unwrap().payload()[..], b"two");
        let first = pending(link.recv());
        let second = pending(link.recv());
        check_cancellation(link.recv());
        binding.end();
        assert_eq!(first().err(), Some(BindingEndedError::Requested));
        assert_eq!(second().err(), Some(BindingEndedError::Requested));
    });
}

#[test]
fn connecting_takes_the_queued_link_and_leaves_no_clone_for_accept() {
    run(async {
        let network = network();
        let server = network.bind(address(443));
        let beside = ready(server.connect(address(444))).unwrap();
        for peer in [client_address(), address(445)] {
            network.inject(peer, address(443), b"first");
            let link = if peer == client_address() {
                ready(server.connect(peer)).unwrap()
            } else {
                ready(beside.connect_beside(peer).unwrap()).unwrap()
            };
            assert_eq!(&ready(link.recv()).unwrap().payload()[..], b"first");
            assert!(poll_once(pin!(link.recv())).is_pending());
            let old = link.id().clone();
            drop(link);

            let accept = pending(server.accept());
            network.inject(peer, address(443), b"next");
            let fresh = accept().unwrap();
            assert_ne!(fresh.id(), &old);
            assert_eq!(&ready(fresh.recv()).unwrap().payload()[..], b"next");
        }
    });
}

#[test]
fn observing_the_old_link_does_not_keep_it_open_for_the_next_datagram() {
    run(async {
        let network = network();
        let server = network.bind(address(443));
        let peer = client_address();
        network.inject(peer, server.local_address(), b"first");
        let old = ready(server.accept()).unwrap();
        let id = old.id().clone();
        let ended = pending(old.ended());
        let unpolled_end = old.ended();
        let changed = pending(old.max_datagram_size_changed());
        let unpolled_change = old.max_datagram_size_changed();
        drop(old);

        let accept = pending(server.accept());
        network.inject(peer, server.local_address(), b"next");
        let fresh = accept().unwrap();
        assert_ne!(fresh.id(), &id);
        assert_eq!(fresh.id().peer, peer);
        assert_eq!(&ready(fresh.recv()).unwrap().payload()[..], b"next");

        server.end();
        let mut after = pin!(fresh.max_datagram_size_changed());
        let waker = Waker::from(Arc::new(Probe));
        let mut cx = Context::from_waker(&waker);
        assert!(after.as_mut().poll(&mut cx).is_pending());
        network.set_max_datagram_size(server.local_address(), 1280);
        assert!(poll_once(after).is_pending());
        assert_eq!(fresh.max_datagram_size(), Err(BindingEndedError::Requested));
        drop(fresh);
        drop(server);
        drop(network);

        assert_eq!(ended(), BindingEndedError::Requested);
        assert_eq!(ready(unpolled_end), BindingEndedError::Requested);
        changed();
        ready(unpolled_change);
    });
}
