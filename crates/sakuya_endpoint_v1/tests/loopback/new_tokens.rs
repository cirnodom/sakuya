//! When the endpoint counts a NEW_TOKEN token as accepted, on the loopback
//! interface.

use super::*;
use nitori_hetero::sum::inject;
use sakuya_endpoint_v1::address_token::{NewTokenAddress, NewTokenIssuer as _};

#[cfg(feature = "test-util")]
#[test]
fn a_single_incoming_connection_takes_the_whole_flight_routed_before_registration() {
    run(async {
        let tokens = aead_tokens();
        let (endpoint, reflow) = Endpoint::<Udp, Server, NoClient>::new(endpoint_config(
            server_config_with(tokens.clone()),
            (),
        ))
        .unwrap();
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let mut incoming = endpoint.incoming();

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

        // No reflow task is running yet. Even the last datagram must have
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
        let reflow = tokio::task::spawn_local(reflow);
        let half = next_incoming!(incoming);
        assert!(half.facts().born_from_zero_rtt);
        let half = within(
            "the same attempt receives its Initial",
            half.initial_arrived(),
        )
        .await
        .unwrap();
        assert_eq!(
            half.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let held = endpoint.quota_used_bytes();
        assert_eq!(held.incoming, bytes);
        assert_eq!(held.unclaimed, 0);
        assert_eq!(held.late_initial, 0);
        assert_eq!(endpoint.dropped_input_counts(), Default::default());
        // Every byte belongs to this one incoming connection.
        drop(half);
        assert_eq!(endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        endpoint.close();
        within("the endpoint stops", async {
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn a_new_token_of_an_initial_dropped_on_a_full_queue_is_accepted_later() {
    run(async {
        let tokens = aead_tokens();
        let mut config = server_config_with(tokens.clone());
        config.quotas.incoming_queue_capacity = NonZeroUsize::new(2).unwrap();
        let server = server_on(config);
        let mut incoming = server.endpoint.incoming();
        let socket = bind();
        let peer: PeerOf<Udp> = inject(socket.local_address());
        let link = within("a link to the server", socket.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let token = AddressTokens::<PeerOf<Udp>>::new_token_issuer(&tokens)
            .issue(&peer, sakuya_wire_v1::header::VERSION, UtcDateTime::now())
            .unwrap();

        // Two incoming connections fill the queue; a Retry to an Initial
        // without a token shows that both wait.
        send_on(&link, long_packet(true, &[0x01; 8], &scid, 1200)).await;
        send_on(&link, long_packet(true, &[0x02; 8], &scid, 1200)).await;
        within("the queue is full", async {
            loop {
                send_on(&link, long_packet(true, &[0x0f; 8], &scid, 1200)).await;
                if tokio::time::timeout(Duration::from_millis(100), link.recv())
                    .await
                    .is_ok()
                {
                    break;
                }
            }
        })
        .await;

        // The Initial with the token is admitted, then dropped on the full
        // queue.
        let with_token = initial_with_token(&[0x03; 8], &scid, &token, 1200);
        send_on(&link, with_token.clone()).await;
        within("the Initial is dropped on the full queue", async {
            while server.endpoint.dropped_input_counts().incoming_queue_full == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        // The client sends its Initial again once there is room: the
        // dropped one did not use the token.
        let Some(Incoming::Terminable(first)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        send_on(&link, with_token).await;
        let mut halves = Vec::new();
        for _ in 0..2 {
            let Some(Incoming::Terminable(half)) =
                within("an incoming connection", incoming.next()).await
            else {
                panic!("the server endpoint ends before a connection comes");
            };
            halves.push(half);
        }
        assert_eq!(halves[0].facts().token, ReturnedToken::Absent);
        assert_eq!(
            halves[1].facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        drop((first, halves));
    });
}
