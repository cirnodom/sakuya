//! When the endpoint counts a NEW_TOKEN token as accepted, on the loopback
//! interface.

use super::*;
use nitori_hetero::sum::inject;
use sakuya_endpoint_v1::address_token::{NewTokenAddress, NewTokenIssuer as _};

use sakuya_endpoint_v1::unmatched::{
    admission::{Admission, InitialDisposition, ServerLoad},
    queue::{InitialQueue, queued},
};

// These cases must inspect the admission decision before registering.
pub(super) fn manual_input() -> (Endpoint<Udp>, InitialQueue<Udp>) {
    let queues = queued::<Udp>(NonZeroUsize::MIN);
    let receiver = queues.receiver;
    #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
    let receiver = host_queue::unobserved(receiver);
    let endpoint = Endpoint::new(endpoint_config(), Default::default(), receiver).unwrap();
    (endpoint, queues.initials)
}

#[cfg(feature = "test-util")]
#[test]
fn a_single_incoming_connection_takes_the_whole_flight_routed_before_registration() {
    run(async {
        let tokens = aead_tokens();
        let Listening {
            endpoint,
            attempts: mut incoming,
            service,
            ..
        } = listen(endpoint_config(), server_config_with(tokens.clone()));
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);

        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(address))
            .await
            .unwrap();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        let flight = [
            long_packet(false, &dcid, &scid, 120),
            long_packet(false, &dcid, &scid, 180),
            initial_with_token(&dcid, &scid, &token, 1200),
        ];
        let bytes: usize = flight.iter().map(Bytes::len).sum();
        for datagram in flight {
            send_on(&link, datagram).await;
        }

        // No service task is running yet. Even the last datagram must have
        // missed the registration before we let the first one create it.
        within("all datagrams await a receiver", async {
            while endpoint.quota_used_bytes().unclaimed < bytes {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let waiting = endpoint.quota_used_bytes();
        assert_eq!(waiting.unclaimed, bytes);
        assert_eq!(waiting.incoming, 0);
        let service = tokio::task::spawn_local(service);
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let input = within(
            "the same attempt receives its Initial",
            input.initial_arrived(),
        )
        .await
        .unwrap();
        assert_eq!(
            input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let held = endpoint.quota_used_bytes();
        assert_eq!(held.incoming, bytes);
        assert_eq!(held.unclaimed, 0);
        assert_eq!(endpoint.dropped_input_counts(), Default::default());
        // Every byte belongs to this one incoming connection.
        drop(input);
        assert_eq!(endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        endpoint.close();
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[cfg(feature = "test-util")]
#[test]
fn a_late_initial_uses_its_new_token_only_when_the_incoming_connection_keeps_it() {
    use core::{future::poll_fn, task::Poll};

    run(async {
        const EARLY: usize = 120;
        const INITIAL: usize = 1200;
        const FOLLOWING: usize = 180;
        const BLOCK: usize = 16 * 1024;

        let tokens = aead_tokens();
        let mut config = server_config_with(tokens.clone());
        // Enough for one receive block even after both 0-RTT datagrams
        // have been taken, but not for an Initial beside that block.
        config.routing.incoming_byte_capacity = EARLY + FOLLOWING + BLOCK;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(server.address))
            .await
            .unwrap();
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();
        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        let initial = initial_with_token(&dcid, &scid, &token, INITIAL);
        send_on(&link, long_packet(false, &dcid, &scid, EARLY)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let mut arrived = pin!(input.initial_arrived());

        // Wait for each arrival in order. Routing keeps an unclaimed
        // copy of each datagram until the incoming connection claims it.
        send_on(&link, initial.clone()).await;
        within("the Initial is queued first", async {
            while server.endpoint.quota_used_bytes().unclaimed < INITIAL {
                tokio::task::yield_now().await;
            }
        })
        .await;
        send_on(&link, long_packet(false, &dcid, &scid, FOLLOWING)).await;
        within("both datagrams are queued", async {
            while server.endpoint.quota_used_bytes().unclaimed < INITIAL + FOLLOWING {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let queued = server.endpoint.quota_used_bytes();
        assert_eq!(queued.unclaimed, INITIAL + FOLLOWING);
        assert_eq!(queued.incoming, EARLY + BLOCK);
        assert_eq!(server.endpoint.dropped_input_counts(), Default::default());

        // Taking the Initial leaves the block charged for the trailing
        // 0-RTT. Taking that last datagram then releases the whole block.
        assert!(
            poll_fn(|cx| Poll::Ready(arrived.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let dropped = server.endpoint.dropped_input_counts();
        assert_eq!(dropped.incoming_queue_bytes_full, 1);
        let held = server.endpoint.quota_used_bytes();
        assert_eq!(held.incoming, EARLY + FOLLOWING);
        assert_eq!(held.unclaimed, 0);

        send_on(&link, initial).await;
        let input = within("the retransmitted Initial fits", arrived)
            .await
            .unwrap();
        assert_eq!(
            input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert_eq!(
            server.endpoint.quota_used_bytes().incoming,
            EARLY + FOLLOWING + INITIAL
        );

        // An ordinary Initial for a different attempt consults the same record.
        send_on(
            &link,
            initial_with_token(&[0x43; 8], &scid, &token, INITIAL),
        )
        .await;
        let other = registered(&mut incoming).await;
        assert!(!other.facts().born_from_zero_rtt);
        assert_eq!(other.facts().token, ReturnedToken::InvalidNewToken);
        assert_eq!(server.endpoint.dropped_input_counts(), dropped);
        drop((input, other));
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        server.endpoint.close();
        let (service, driver) = server.drivers;
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[cfg(feature = "test-util")]
#[test]
fn a_late_invalid_retry_token_returns_a_close_without_first_flight_space() {
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::incoming::{InitialArrivedError, InitialInputError};
    use sakuya_wire_v1::header::VERSION;

    run(async {
        const EARLY: usize = 120;
        const INITIAL: usize = 1200;
        const FOLLOWING: usize = 180;
        const BLOCK: usize = 16 * 1024;

        let tokens = aead_tokens();
        let mut config = server_config_with(tokens.clone());
        config.routing.incoming_byte_capacity = EARLY + FOLLOWING + BLOCK;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(server.address))
            .await
            .unwrap();

        // A genuine Retry token for another UDP port does not validate
        // for the peer that returns it.
        let other_socket = bind();
        let other: PeerOf<Udp> = inject(other_socket.local_address());
        let original_dcid = ConnectionId::new(&[0x41; 8]).unwrap();
        let now = UtcDateTime::now();
        let token = tokens
            .issue_retry(&other, &original_dcid, VERSION, now)
            .unwrap();
        assert_eq!(
            tokens.validate(&token, &peer, VERSION, now),
            TokenOutcome::InvalidRetry
        );

        let dcid = [0x42; 8];
        let scid = [0x5c; 4];
        send_on(&link, long_packet(false, &dcid, &scid, EARLY)).await;
        let input = registered(&mut incoming).await;
        let facts = input.facts().clone();
        assert!(facts.born_from_zero_rtt);
        send_on(&link, initial_with_token(&dcid, &scid, &token, INITIAL)).await;
        within("the Initial is queued first", async {
            while server.endpoint.quota_used_bytes().unclaimed < INITIAL {
                tokio::task::yield_now().await;
            }
        })
        .await;
        send_on(&link, long_packet(false, &dcid, &scid, FOLLOWING)).await;
        within("both datagrams are queued", async {
            while server.endpoint.quota_used_bytes().unclaimed < INITIAL + FOLLOWING {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let queued = server.endpoint.quota_used_bytes();
        assert_eq!(queued.unclaimed, INITIAL + FOLLOWING);
        assert_eq!(queued.incoming, EARLY + BLOCK);
        let before = server.endpoint.dropped_input_counts();
        assert_eq!(before, Default::default());

        // The trailing 0-RTT keeps the block charged. The rejected
        // Initial needs no space in the first flight to produce a close.
        let Some(Err(InitialArrivedError {
            input,
            source: InitialInputError::InvalidRetryToken { response },
        })) = input.initial_arrived().now_or_never()
        else {
            panic!(
                "expected the registered input and its close in one poll, held {:?}, drops {:?}",
                server.endpoint.quota_used_bytes(),
                server.endpoint.dropped_input_counts()
            );
        };
        assert_eq!(input.facts(), &facts);
        let held = server.endpoint.quota_used_bytes();
        assert_eq!(held.unclaimed, FOLLOWING);
        assert_eq!(held.incoming, EARLY + BLOCK);
        assert_eq!(server.endpoint.dropped_input_counts(), before);

        // The next wait takes only the remaining 0-RTT, releasing the
        // block. Even after cancellation the response can still be sent.
        {
            let mut waiting = pin!(input.initial_arrived());
            assert!(waiting.as_mut().now_or_never().is_none());
            let drained = server.endpoint.quota_used_bytes();
            assert_eq!(drained.unclaimed, 0);
            assert_eq!(drained.incoming, EARLY + FOLLOWING);
        }
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        assert_eq!(server.endpoint.dropped_input_counts(), before);
        let expected = response.payload.clone();
        within("send the close", response.send()).await.unwrap();
        let received = within("the close arrives", link.recv()).await.unwrap();
        assert_eq!(&received.payload()[..], &expected[..]);

        drop(incoming);
        server.endpoint.close();
        let (service, driver) = server.drivers;
        within("the endpoint stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn a_new_token_of_an_initial_dropped_on_a_full_queue_is_accepted_later() {
    run(async {
        let tokens = aead_tokens();
        let plan = server_config_with(tokens.clone());
        let (endpoint, mut inputs) = manual_input();
        let address = bind();
        let local = address.local_address();
        let (_, driver) = endpoint
            .add_accepting_binding(address, BindingDeclarations::default())
            .unwrap();
        let task = tokio::task::spawn_local(driver);
        let admission = Admission::<Udp, _>::new(plan.tokens, plan.limits.used_new_tokens_capacity);
        let capacity = NonZeroUsize::new(2).unwrap();
        let (send, mut incoming) = tokio::sync::mpsc::channel(capacity.get());
        let load = || ServerLoad {
            waiting: capacity.get() - send.capacity(),
            capacity,
        };
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(local))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();

        // Fill the host queue. The next tokenless Initial gets a Retry.
        for id in [1, 2] {
            send_on(&link, long_packet(true, &[id; 8], &scid, 1200)).await;
            let input = within("queued Initial", inputs.next())
                .await
                .unwrap()
                .take();
            let InitialDisposition::Continue(registered) =
                admission.process(input, &plan.policy, load()).unwrap()
            else {
                panic!("the first two attempts fit");
            };
            send.try_send(registered).unwrap();
        }
        assert_eq!(send.capacity(), 0);
        send_on(&link, long_packet(true, &[0x0f; 8], &scid, 1200)).await;
        let input = within("tokenless Initial", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Reply(retry) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("full load should trigger Retry");
        };
        within("send Retry", retry.send()).await.unwrap();
        let received = within("receive Retry", link.recv()).await.unwrap();
        read_retry(received.payload(), &ConnectionId::new(&[0x0f; 8]).unwrap());

        // A valid token passes the policy, but no host slot is available.
        // Decline before registration so this token remains unused.
        let with_token = initial_with_token(&[0x03; 8], &scid, &token, 1200);
        send_on(&link, with_token.clone()).await;
        let input = within("first token presentation", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Continue(checked) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("a valid token should not be retried");
        };
        assert_eq!(
            checked.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert!(matches!(
            send.try_reserve(),
            Err(tokio::sync::mpsc::error::TrySendError::Full(()))
        ));
        drop(checked);

        let first = registered(&mut incoming).await;
        send_on(&link, with_token).await;
        let input = within("retransmitted token", inputs.next())
            .await
            .unwrap()
            .take();
        let InitialDisposition::Continue(checked) =
            admission.check(input, &plan.policy, load()).unwrap()
        else {
            panic!("there is room now");
        };
        let slot = send.try_reserve().unwrap();
        slot.send(checked.register().unwrap().unwrap());
        let second = registered(&mut incoming).await;
        let final_input = registered(&mut incoming).await;
        assert_eq!(second.facts().token, ReturnedToken::Absent);
        assert_eq!(
            final_input.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        drop((first, second, final_input));
        endpoint.close();
        within("binding ends", task).await.unwrap();
    });
}
