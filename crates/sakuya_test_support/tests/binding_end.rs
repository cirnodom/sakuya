//! The end of a binding of the network in memory, and the links beside a
//! link.

use core::{
    future::Future,
    net::SocketAddr,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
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
        let mut ended = pin!(binding.ended());
        assert!(poll_once(ended.as_mut()).is_pending());

        binding.end();
        assert_eq!(poll_once(ended), Poll::Ready(BindingEndedError::Requested));
        binding.end();
        assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
        assert_eq!(ready(binding.ended()), BindingEndedError::Requested);
    });
}

#[test]
fn the_links_a_binding_gave_end_with_it_and_say_the_binding_ended() {
    run(async {
        let network = network();
        let client = network.bind(client_address());
        let server = network.bind(address(443));
        let (connected, accepted) = linked(&client, &server);
        let mut waiting = pin!(connected.ended());
        let mut receiving = pin!(connected.recv());
        assert!(poll_once(waiting.as_mut()).is_pending());
        assert!(poll_once(receiving.as_mut()).is_pending());

        client.end();

        assert_eq!(
            poll_once(waiting),
            Poll::Ready(BindingEndedError::Requested)
        );
        assert_eq!(
            poll_once(receiving).map(|received| received.err()),
            Poll::Ready(Some(BindingEndedError::Requested))
        );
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
fn the_links_not_yet_accepted_end_too() {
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
        let mut accept = pin!(binding.accept());
        assert!(poll_once(accept.as_mut()).is_pending());
        binding.end();
        assert_eq!(
            poll_once(accept).map(|accepted| accepted.err()),
            Poll::Ready(Some(BindingEndedError::Requested))
        );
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
