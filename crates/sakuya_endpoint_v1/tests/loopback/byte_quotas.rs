//! The byte quotas of the datagrams that wait for the endpoint and for the
//! application, on the loopback interface: each fills exactly, drops and
//! counts the datagram past it, and gives the room back when what held it
//! goes.

use super::*;
use futures_util::future::{Either, select};
use sakuya_endpoint_v1::dropped_input::DroppedInputCounts;

/// The length of the Initial datagrams of these tests, the smallest a client
/// sends (RFC 9000 §14.1).
const INITIAL: usize = 1200;
/// The block a receive area allocates for its first record.
const BLOCK: usize = 16 * 1024;
/// More than a receive area counts for one record besides its block.
const RECORD: usize = 512;
/// How long a datagram that is not taken is given to show that it is not.
const QUIET: Duration = Duration::from_millis(300);

/// Polls `future` for [`QUIET`], and panics if it completes.
async fn quiet<T>(what: &str, future: impl Future<Output = T>) {
    if tokio::time::timeout(QUIET, future).await.is_ok() {
        panic!("{what} within {QUIET:?}");
    }
}

/// Waits until the endpoint's `count` of what it dropped is `expected`.
async fn counted(
    server: &Endpoint<Udp>,
    count: impl Fn(&DroppedInputCounts) -> u64,
    expected: u64,
) {
    within("the drop is counted", async {
        while count(&server.dropped_input_counts()) != expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // and it is not counted twice
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(count(&server.dropped_input_counts()), expected);
}

#[test]
fn incoming_connections_hold_no_more_bytes_than_their_quota_allows() {
    run(async {
        let mut config = server_config();
        // exactly two first datagrams
        config.routing.incoming_byte_capacity = 2 * INITIAL;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        send_on(&link, long_packet(true, &[0x01; 8], &scid, INITIAL)).await;
        let first = registered(&mut incoming).await;
        send_on(&link, long_packet(true, &[0x02; 8], &scid, INITIAL)).await;
        let second = registered(&mut incoming).await;
        counted(&server.endpoint, |c| c.incoming_queue_bytes_full, 0).await;

        // one more does not fit: it is dropped, and counted apart from the
        // number of incoming connections
        send_on(&link, long_packet(true, &[0x03; 8], &scid, INITIAL)).await;
        quiet("a third incoming connection", incoming.recv()).await;
        counted(&server.endpoint, |c| c.incoming_queue_bytes_full, 1).await;
        assert!(incoming.capacity() > 0, "the host queue still has room");

        // what an incoming connection held is given back when it goes
        drop((first, second));
        send_on(&link, long_packet(true, &[0x03; 8], &scid, INITIAL)).await;
        let third = registered(&mut incoming).await;
        send_on(&link, long_packet(true, &[0x04; 8], &scid, INITIAL)).await;
        let fourth = registered(&mut incoming).await;
        counted(&server.endpoint, |c| c.incoming_queue_bytes_full, 1).await;
        drop((third, fourth));
    });
}

#[test]
fn the_datagrams_queued_for_an_incoming_connection_count_in_the_same_quota() {
    run(async {
        let mut config = server_config();
        // the first datagram, and a receive area's first block and record
        config.routing.incoming_byte_capacity = INITIAL + BLOCK + RECORD;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        send_on(&link, long_packet(true, &[0x01; 8], &scid, INITIAL)).await;
        let first = registered(&mut incoming).await;
        // a later datagram of the attempt queues in the receiver
        send_on(&link, long_packet(true, &[0x01; 8], &scid, INITIAL)).await;
        // another attempt no longer fits
        send_on(&link, long_packet(true, &[0x02; 8], &scid, INITIAL)).await;
        quiet("a second incoming connection", incoming.recv()).await;
        counted(&server.endpoint, |c| c.incoming_queue_bytes_full, 1).await;

        // once the first goes, the room is back
        drop(first);
        send_on(&link, long_packet(true, &[0x02; 8], &scid, INITIAL)).await;
        let second = registered(&mut incoming).await;
        counted(&server.endpoint, |c| c.incoming_queue_bytes_full, 1).await;
        drop(second);
    });
}

#[test]
fn the_same_incoming_quota_bounds_late_initials_at_the_receiver() {
    run(async {
        const EARLY: usize = 100;
        for (byte_capacity, fits) in [(EARLY + BLOCK + RECORD, true), (EARLY + BLOCK, false)] {
            let mut config = server_config();
            config.routing.incoming_byte_capacity = byte_capacity;
            let server = server_on(config);
            let mut incoming = server.attempts;
            let peer = bind();
            let link = within("a link to the server", peer.connect(server.address))
                .await
                .unwrap();
            let dcid = [0x0d; 8];
            let scid = [0x5c; 4];
            send_on(&link, long_packet(false, &dcid, &scid, EARLY)).await;
            let input = registered(&mut incoming).await;
            // With new admissions stopped, refusal at this receiver
            // cannot start a second attempt.
            drop(incoming);
            let mut arrived = pin!(input.initial_arrived());
            send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
            if fits {
                let input = within("the Initial arrives", arrived).await.unwrap();
                assert_eq!(server.endpoint.dropped_input_counts(), Default::default());
                drop(input);
            } else {
                let dropped = pin!(counted(
                    &server.endpoint,
                    |c| c.incoming_queue_bytes_full,
                    1
                ));
                let Either::Right(_) = select(arrived.as_mut(), dropped).await else {
                    panic!("the Initial that does not fit completed the wait");
                };
            }
        }
    });
}

#[test]
fn copies_for_the_service_driver_hold_no_more_bytes_than_their_quota_allows() {
    run(async {
        for (byte_capacity, fits) in [(INITIAL, true), (INITIAL - 1, false)] {
            let mut config = server_config();
            config.routing.unclaimed_byte_capacity = byte_capacity;
            let server = server_on(config);
            let mut incoming = server.attempts;
            let peer = bind();
            let link = within("a link to the server", peer.connect(server.address))
                .await
                .unwrap();
            let scid = [0x5c; 4];
            send_on(&link, long_packet(true, &[0x01; 8], &scid, INITIAL)).await;
            if fits {
                let first = registered(&mut incoming).await;
                // the copy is released as the datagram moves into the
                // incoming connection: another attempt fits the same room
                send_on(&link, long_packet(true, &[0x02; 8], &scid, INITIAL)).await;
                let second = registered(&mut incoming).await;
                counted(&server.endpoint, |c| c.unclaimed_bytes_full, 0).await;
                drop((first, second));
            } else {
                // no copy is made, and nothing claims the datagram
                quiet("an incoming connection", incoming.recv()).await;
                counted(&server.endpoint, |c| c.unclaimed_bytes_full, 1).await;
                assert_eq!(
                    server
                        .endpoint
                        .dropped_input_counts()
                        .incoming_queue_bytes_full,
                    0
                );
            }
        }
    });
}

#[test]
fn a_copy_declined_while_another_waits_for_its_claim_is_counted_when_nothing_claims() {
    run(async {
        let mut config = server_config();
        // room for one copy
        config.routing.unclaimed_byte_capacity = INITIAL;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let dcid = [0x01; 8];
        send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        let first = registered(&mut incoming).await;
        // The attempt's two later datagrams wait in its receiver, each with
        // a candidate that decides when the incoming connection reads: the
        // first has its copy, the second finds the room taken.
        send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        quiet("another incoming connection", incoming.recv()).await;
        counted(&server.endpoint, |c| c.unclaimed_bytes_full, 0).await;

        // Dropping the incoming connection drops what waited: the second
        // datagram has no copy and nobody claimed it.
        drop(first);
        counted(&server.endpoint, |c| c.unclaimed_bytes_full, 1).await;
        // the first one's copy went to the service driver, which makes a new
        // incoming connection of it
        let again = registered(&mut incoming).await;
        drop(again);
    });
}

#[test]
fn a_receive_area_that_cannot_hold_a_datagram_counts_it() {
    run(async {
        let mut config = server_config();
        // one block and its records: 13 datagrams of 1200 bytes fit in it, a
        // 14th would need a second
        config.routing.receive_queue_byte_capacity = BLOCK + 14 * RECORD;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let dcid = [0x01; 8];
        send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        let input = registered(&mut incoming).await;
        for _ in 0..13 {
            send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        }
        quiet("another incoming connection", incoming.recv()).await;
        counted(&server.endpoint, |c| c.connection_receive_area_full, 0).await;
        for _ in 0..2 {
            send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        }
        counted(&server.endpoint, |c| c.connection_receive_area_full, 2).await;
        drop(input);
    });
}

#[test]
fn unclaimed_datagrams_are_bounded_by_their_byte_quota_not_incoming_queue_capacity() {
    run(async {
        let mut config = server_config();
        // Smaller than the batch queued before the host starts admitting.
        config.limits.incoming_queue_capacity = NonZeroUsize::new(2).unwrap();
        config.routing.unclaimed_byte_capacity = 5 * INITIAL;
        let Listening {
            endpoint: server,
            attempts: mut incoming,
            service: server_service,
            ..
        } = listen(endpoint_config(), config);
        let socket = bind();
        let address = socket.local_address();
        let (_handle, server_driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(server_driver);

        let peer = bind();
        let link = within("a link to the server", peer.connect(address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        for id in 1_u8..=5 {
            send_on(&link, long_packet(true, &[id; 8], &scid, INITIAL)).await;
        }
        // A 6th datagram exceeds `unclaimed_byte_capacity` and is counted there.
        send_on(&link, long_packet(true, &[0x06; 8], &scid, INITIAL)).await;
        within("the sixth copy was refused", async {
            while server.dropped_input_counts().unclaimed_bytes_full == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;

        let server_service = tokio::task::spawn_local(server_service);
        // The first two Initials enter `incoming`; once `incoming` exceeds half
        // of `incoming_queue_capacity = 2`, the load-based Retry policy answers
        // the remaining three queued Initials with stateless Retry packets
        // instead of dropping them before admission.
        let first = registered(&mut incoming).await;
        let second = registered(&mut incoming).await;
        for _ in 0..3 {
            let reply = within("a stateless Retry reply", link.recv())
                .await
                .unwrap();
            assert_eq!(reply.payload()[0] & 0xf0, 0xf0);
        }
        quiet("a fourth stateless Retry", link.recv()).await;
        assert_eq!(server.dropped_input_counts().unclaimed_bytes_full, 1);
        assert!(incoming.is_empty());

        drop((first, second));
        drop(incoming);
        server.close();
        within("server service ends", server_service).await.unwrap();
        within("server driver ends", server_driver).await.unwrap();
    });
}

/// What a receive area counts for one record of an attempt besides its
/// block.
#[cfg(feature = "test-util")]
async fn record_overhead() -> usize {
    let server = server();
    let mut incoming = server.attempts;
    let peer = bind();
    let link = within("a link to the server", peer.connect(server.address))
        .await
        .unwrap();
    let (dcid, scid) = ([0x0d; 8], [0x5c; 4]);
    send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
    let input = registered(&mut incoming).await;
    send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
    let queued = within("the second datagram is queued", async {
        loop {
            let used = server.endpoint.quota_used_bytes().incoming;
            if used > INITIAL {
                return used;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    drop(input);
    queued - INITIAL - BLOCK
}

#[cfg(feature = "test-util")]
#[test]
fn zero_rtt_past_the_limit_before_initial_does_not_count_incoming_quota_refusals() {
    run(async {
        const ZERO_RTT: usize = 100;
        let mut config = server_config();
        // Holds 16 0-RTT datagrams in `flight` plus one 16 KiB receive block
        // with 17 records.
        config.routing.incoming_byte_capacity =
            16 * ZERO_RTT + BLOCK + 17 * record_overhead().await;
        let server = server_on(config);
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];

        // The first 0-RTT creates the incoming connection (1 of 16).
        send_on(&link, long_packet(false, &dcid, &scid, ZERO_RTT)).await;
        let input = registered(&mut incoming).await;

        // Queue 17 more 0-RTTs (2..=18) into the receiver's single block before
        // polling `initial_arrived`. When the 17th is read, the 18th still pins
        // the block so the incoming quota is completely full.
        for _ in 0..17 {
            send_on(&link, long_packet(false, &dcid, &scid, ZERO_RTT)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut arrived = pin!(input.initial_arrived());
        quiet(
            "waiting for Initial after 18 0-RTT datagrams",
            arrived.as_mut(),
        )
        .await;
        assert_eq!(
            server
                .endpoint
                .dropped_input_counts()
                .incoming_queue_bytes_full,
            0
        );

        // Once the block freed, the real Initial still fits and completes.
        send_on(&link, long_packet(true, &dcid, &scid, INITIAL)).await;
        let input = within("the Initial arrives", arrived).await.unwrap();
        assert_eq!(
            server
                .endpoint
                .dropped_input_counts()
                .incoming_queue_bytes_full,
            0
        );
        drop(input);
    });
}
