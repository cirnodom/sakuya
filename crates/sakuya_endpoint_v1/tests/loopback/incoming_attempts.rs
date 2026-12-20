//! Which datagrams belong to the attempt of an incoming connection, on the
//! loopback interface.

use super::*;
use sakuya_endpoint_v1::incoming::AcceptIncomingError;

#[test]
fn closing_the_endpoint_keeps_only_the_accepted_attempt_in_the_handshake() {
    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
                .unwrap();
        let client_reflow = tokio::task::spawn_local(reflow);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);

        let (first_client, first_task) = connect!(handle, server.address);
        let first = next_incoming!(incoming);
        let (second_client, second_task) = connect!(handle, server.address);
        let second = next_incoming!(incoming);
        assert!(!first.facts().born_from_zero_rtt);
        assert!(!second.facts().born_from_zero_rtt);

        // No server connection has been polled when the endpoint closes.
        let accepted = first.accept().unwrap();
        server.endpoint.close();
        let Err(AcceptIncomingError::EndpointClosed { half, .. }) = second.accept() else {
            panic!("taking the second attempt did not accept it");
        };
        let connection = Rc::new(RefCell::new(accepted));
        let first_server = ConnectionHandle::new(connection.clone());
        let server_task = tokio::task::spawn_local(SharedConnectionDriver::new(connection));
        assert_refusable(half).await;
        within("the two clients see different outcomes", async {
            assert!(matches!(
                second_client.closed().await,
                CloseReason::Peer(ImmediateClose::Transport(close))
                    if close.code == TransportErrorCode::CONNECTION_REFUSED
            ));
            first_client.handshake_completed().await.unwrap();
            first_server.handshake_completed().await.unwrap();
            first_client.close(AppClose(7));
            first_client.closed().await;
            first_server.closed().await;
            first_task.await.unwrap();
            second_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;

        drop(incoming);
        client.close();
        let (server_reflow, server_driver) = server.drivers;
        within("both endpoints stop", async {
            server_reflow.await.unwrap();
            server_driver.await.unwrap();
            client_reflow.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

/// Check the wake before polling again, with no intervening executor turn.
#[track_caller]
pub(super) fn close_and_check_waker_release<F: Future>(
    future: F,
    close: impl FnOnce(),
) -> F::Output {
    use core::{
        sync::atomic::AtomicUsize,
        task::{Context, Poll, Waker},
    };
    use std::task::Wake;

    #[derive(Default)]
    struct Signal(AtomicUsize);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let signal = Arc::<Signal>::default();
    let task = Arc::downgrade(&signal);
    let result = {
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        assert!(future.as_mut().poll(&mut cx).is_pending());
        let before = signal.0.load(Ordering::Relaxed);
        close();
        assert!(
            signal.0.load(Ordering::Relaxed) > before,
            "close did not wake the wait"
        );
        let Poll::Ready(result) = future.poll(&mut cx) else {
            panic!("the wait did not end on close");
        };
        result
    };
    // The caller's waker and the completed future are gone. Keep the
    // returned half alive: its receive area must not retain the task.
    drop(signal);
    assert!(
        task.upgrade().is_none(),
        "the returned half retained the waiting task"
    );
    result
}

#[test]
fn closing_returns_incoming_connections_waiting_for_their_initial() {
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::incoming::{InitialInputError, ReadClientHelloError};

    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        send_on(&link, long_packet(false, &[0x17; 8], &[0x51; 4], 120)).await;
        let waiting = next_incoming!(incoming);
        let other = bind();
        let other_link = within("a second link", other.connect(server.address))
            .await
            .unwrap();
        send_on(&other_link, long_packet(false, &[0x18; 8], &[0x52; 4], 180)).await;
        let unpolled = next_incoming!(incoming);
        let first = waiting.facts().clone();
        let second = unpolled.facts().clone();
        assert!(first.born_from_zero_rtt && second.born_from_zero_rtt);
        assert_ne!(first.peer, second.peer);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 2);

        let error =
            close_and_check_waker_release(waiting.initial_arrived(), || server.endpoint.close())
                .unwrap_err();
        assert!(matches!(
            error.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(error.half.facts(), &first);
        let after = unpolled
            .initial_arrived()
            .now_or_never()
            .expect("a wait started after close must not suspend")
            .unwrap_err();
        assert!(matches!(
            after.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(after.half.facts(), &second);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 120 + 180);
        // Starting a preread on the returned half would also need an
        // Initial. A closed endpoint cannot leave that wait pending.
        let Some(Err(ReadClientHelloError::InitialInput {
            half,
            source: InitialInputError::EndpointClosed { .. },
        })) = after.half.read_client_hello().now_or_never()
        else {
            panic!("a preread started after close must return its half immediately");
        };
        assert_eq!(half.facts(), &second);
        drop(half);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 120);
        assert_refusable(error.half).await;
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 0);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        let (reflow, driver) = server.drivers;
        within("the server stops", async {
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

/// How long a datagram that is not taken is given to show that it is not.
const QUIET: Duration = Duration::from_millis(300);

/// Polls `future` for [`QUIET`], and panics if it completes.
async fn quiet<T>(what: &str, future: impl Future<Output = T>) {
    if tokio::time::timeout(QUIET, future).await.is_ok() {
        panic!("{what} within {QUIET:?}");
    }
}

#[test]
fn without_a_receiver_an_initial_from_another_link_does_not_complete_the_wait() {
    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let victim = bind();
        let victim = within("a link to the server", victim.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        send_on(&victim, long_packet(false, &dcid, &scid, 100)).await;
        let Some(Incoming::Terminable(half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        assert!(half.facts().born_from_zero_rtt);
        // No receiver is left, so no datagram makes a new incoming
        // connection, and this one is given each datagram for its
        // destination connection ID.
        drop(incoming);
        let mut arrived = pin!(half.initial_arrived());

        // The same destination and source connection IDs from another link
        // are not this attempt's: they do not join its first flight.
        let other = bind();
        let other = within("another link to the server", other.connect(server.address))
            .await
            .unwrap();
        send_on(&other, long_packet(false, &dcid, &scid, 100)).await;
        send_on(&other, long_packet(true, &dcid, &scid, 1200)).await;
        quiet(
            "the Initial from another link completes the wait",
            arrived.as_mut(),
        )
        .await;

        send_on(&victim, long_packet(true, &dcid, &scid, 1200)).await;
        let half = within("the client's Initial arrives", arrived)
            .await
            .unwrap();
        assert_eq!(half.facts().token, ReturnedToken::Absent);
    });
}

#[test]
fn more_zero_rtt_of_the_attempt_makes_no_other_incoming_connection() {
    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        send_on(&link, long_packet(false, &dcid, &scid, 100)).await;
        let Some(Incoming::Terminable(half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        let mut arrived = pin!(half.initial_arrived());

        // More 0-RTT of the same attempt than the first flight takes: each
        // is claimed by this incoming connection, and none makes another.
        for _ in 0..20 {
            send_on(&link, long_packet(false, &dcid, &scid, 100)).await;
        }
        quiet(
            "more 0-RTT makes another incoming connection",
            futures_util::future::select(arrived.as_mut(), incoming.next()),
        )
        .await;

        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        let half = within("the client's Initial arrives", arrived)
            .await
            .unwrap();
        assert!(half.facts().born_from_zero_rtt);
        assert_eq!(
            server
                .endpoint
                .dropped_input_counts()
                .zero_rtt_incoming_limit_reached,
            0
        );
    });
}

#[test]
fn stopping_new_admissions_leaves_incoming_connections_waiting_for_their_own_initials() {
    use core::{future::poll_fn, task::Poll};

    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let before = [0x0a; 8];
        let after = [0x0b; 8];
        send_on(&link, long_packet(false, &before, &scid, 100)).await;
        let mut first = pin!(next_incoming!(incoming).initial_arrived());
        send_on(&link, long_packet(false, &after, &scid, 100)).await;
        let second = next_incoming!(incoming);
        assert!(
            poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let (reflow, driver) = server.drivers;
        reflow.abort();
        assert!(
            within("admissions stop", reflow)
                .await
                .unwrap_err()
                .is_cancelled()
        );
        assert!(within("no new admissions", incoming.next()).await.is_none());
        let mut second = pin!(second.initial_arrived());
        assert!(
            poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        // Complete the later wait first, then the earlier one.
        send_on(&link, long_packet(true, &after, &scid, 1200)).await;
        let checked = within("Initial after shutdown", second).await.unwrap();
        assert!(checked.facts().born_from_zero_rtt);
        assert!(
            poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(checked.accept().unwrap());
        send_on(&link, long_packet(true, &before, &scid, 1200)).await;
        let checked = within("Initial for a previous waiter", first)
            .await
            .unwrap();
        assert!(checked.facts().born_from_zero_rtt);
        server.endpoint.close();
        assert!(matches!(
            checked.accept(),
            Err(AcceptIncomingError::EndpointClosed { .. })
        ));
        within("binding ends", driver).await.unwrap();
    });
}

#[test]
fn the_rest_of_a_first_flight_goes_to_its_incoming_connection_without_a_retry() {
    run(async {
        // Any waiting incoming connection makes the policy answer a further
        // new attempt without a token with a Retry.
        let mut config = server_config();
        config.retry_policy = LoadStatelessRetryPolicy::new(
            CapacityFraction::new(0, std::num::NonZeroU32::MIN).unwrap(),
        );
        let (endpoint, reflow) =
            Endpoint::<Udp, Server, NoClient>::new(endpoint_config(config, ())).unwrap();
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let _driver = tokio::task::spawn_local(driver);
        let mut incoming = endpoint.incoming();
        let peer = bind();
        let link = within("a link to the server", peer.connect(address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        // A first flight in two datagrams. The reflow driver runs only once
        // both were routed, so both found no incoming connection.
        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        tokio::time::sleep(QUIET).await;
        let _reflow = tokio::task::spawn_local(reflow);
        let Some(Incoming::Terminable(half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        assert!(!half.facts().born_from_zero_rtt);

        // The second goes to the incoming connection the first made: it is
        // not answered with a Retry, and makes no other incoming connection.
        quiet("an answer to the second datagram", link.recv()).await;
        quiet("another incoming connection", incoming.next()).await;
        drop(half);
    });
}

#[test]
fn dropping_the_last_incoming_stream_clears_queued_halves_and_zero_rtt_count() {
    run(async {
        let mut config = server_config();
        config.quotas.zero_rtt_incoming_limit = 1;
        let server = server_on(config);
        let incoming = server.endpoint.incoming();

        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        send_on(&link, long_packet(true, &[0x11; 8], &scid, 1200)).await;
        send_on(&link, long_packet(false, &[0x22; 8], &scid, 100)).await;

        // Wait until both halves are queued without polling `incoming`.
        #[cfg(feature = "test-util")]
        within("both halves are queued", async {
            while server.endpoint.quota_used_bytes().incoming < 1300 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        #[cfg(not(feature = "test-util"))]
        tokio::time::sleep(QUIET).await;

        drop(incoming);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);

        // Re-subscribing must not yield the stale queued halves, and the
        // cleared 0-RTT counter must admit a fresh 0-RTT attempt.
        let mut incoming = server.endpoint.incoming();
        quiet("no stale queued half is delivered", incoming.next()).await;

        send_on(&link, long_packet(false, &[0x33; 8], &scid, 100)).await;
        let Some(Incoming::Terminable(half)) =
            within("fresh 0-RTT attempt arrives", incoming.next()).await
        else {
            panic!("the server endpoint ends before the fresh 0-RTT attempt");
        };
        assert!(half.facts().born_from_zero_rtt);
        assert_eq!(
            server
                .endpoint
                .dropped_input_counts()
                .zero_rtt_incoming_limit_reached,
            0
        );
        drop(half);
    });
}
