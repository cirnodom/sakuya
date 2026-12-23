//! Isolation of attempts registered from 0-RTT in
//! `initial_arrived` (audit #55), including sole-candidate delivery.

use super::*;
use core::cell::Cell;

use sakuya_wire::header::codec::read_long_header;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};

#[path = "zero_rtt_initial_claims/initial_drops.rs"]
mod initial_drops;

use initial_drops::{RecordingServer, dropped_initials, recording_server_config};

const QUIET: Duration = Duration::from_millis(250);

async fn quiet<T>(what: &str, future: impl Future<Output = T>) {
    if tokio::time::timeout(QUIET, future).await.is_ok() {
        panic!("{what} within {QUIET:?}");
    }
}

fn parse_first_long_cids(mut datagram: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let header = read_long_header(&mut datagram).ok()?;
    let dcid = ConnectionId::try_from(*header.dcid()).ok()?;
    let scid = ConnectionId::try_from(*header.scid()).ok()?;
    Some((dcid.as_bytes().to_vec(), scid.as_bytes().to_vec()))
}

struct InitialHoldRelay {
    relay_addr: SocketAddr,
    inject_tx: mpsc::UnboundedSender<Bytes>,
    release_initial: Arc<Notify>,
    /// Forwards what the server sends.
    replies: tokio::task::AbortHandle,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl InitialHoldRelay {
    /// Loses what the server sends from now on, so that the client never
    /// answers it.
    fn lose_replies(&self) {
        self.replies.abort();
    }

    fn abort(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

async fn spawn_initial_hold_relay(
    server_addr: SocketAddr,
) -> (InitialHoldRelay, oneshot::Receiver<(Vec<u8>, Vec<u8>)>) {
    let client_facing = Arc::new(
        UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap(),
    );
    let server_facing = Arc::new(
        UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap(),
    );
    let relay_addr = client_facing.local_addr().unwrap();
    server_facing.connect(server_addr).await.unwrap();

    let (first_initial_tx, first_initial_rx) = oneshot::channel::<(Vec<u8>, Vec<u8>)>();
    let (inject_tx, mut inject_rx) = mpsc::unbounded_channel::<Bytes>();
    let release_initial = Arc::new(Notify::new());
    let client_addr = Rc::new(Cell::new(None::<SocketAddr>));
    let held_client = Rc::new(RefCell::new(Some(Vec::<Vec<u8>>::new())));
    let first_tx = Rc::new(RefCell::new(Some(first_initial_tx)));

    let c2s = {
        let cf = Arc::clone(&client_facing);
        let sf = Arc::clone(&server_facing);
        let addr = Rc::clone(&client_addr);
        let held = Rc::clone(&held_client);
        let tx_cell = Rc::clone(&first_tx);
        tokio::task::spawn_local(async move {
            let mut cbuf = vec![0u8; 4096];
            while let Ok((n, peer)) = cf.recv_from(&mut cbuf).await {
                addr.set(Some(peer));
                let pkt = cbuf[..n].to_vec();
                let should_send = {
                    let mut guard = held.borrow_mut();
                    if let Some(q) = guard.as_mut() {
                        if q.is_empty()
                            && let Some(tx) = tx_cell.borrow_mut().take()
                            && let Some(cids) = parse_first_long_cids(&pkt)
                        {
                            let _ = tx.send(cids);
                        }
                        q.push(pkt.clone());
                        false
                    } else {
                        true
                    }
                };
                if should_send {
                    let _ = sf.send(&pkt).await;
                }
            }
        })
    };

    let flusher = {
        let sf = Arc::clone(&server_facing);
        let wait = Arc::clone(&release_initial);
        let held = Rc::clone(&held_client);
        tokio::task::spawn_local(async move {
            wait.notified().await;
            let pending = held.borrow_mut().take();
            if let Some(pkts) = pending {
                for pkt in pkts {
                    let _ = sf.send(&pkt).await;
                }
            }
        })
    };

    let injector = {
        let sf = Arc::clone(&server_facing);
        tokio::task::spawn_local(async move {
            while let Some(pkt) = inject_rx.recv().await {
                let _ = sf.send(&pkt).await;
            }
        })
    };

    let s2c = {
        let cf = Arc::clone(&client_facing);
        let sf = Arc::clone(&server_facing);
        let addr = Rc::clone(&client_addr);
        tokio::task::spawn_local(async move {
            let mut sbuf = vec![0u8; 4096];
            while let Ok(n) = sf.recv(&mut sbuf).await {
                if let Some(peer) = addr.get() {
                    let _ = cf.send_to(&sbuf[..n], peer).await;
                }
            }
        })
    };

    (
        InitialHoldRelay {
            relay_addr,
            replies: s2c.abort_handle(),
            inject_tx,
            release_initial,
            tasks: vec![c2s, flusher, injector, s2c],
        },
        first_initial_rx,
    )
}

#[test]
fn an_attempt_registered_from_zero_rtt_rejects_foreign_scid_and_link_then_completes_with_real_initial()
 {
    run(async {
        for keep_open in [true, false] {
            let server = server();
            let mut incoming = server.attempts;
            let (relay, first_initial_rx) = spawn_initial_hold_relay(server.address).await;

            let labels = Arc::new(RecordedLabels::default());
            let client = client_endpoint(endpoint_config());
            let settings = client_config(&labels);
            let (client_handle, client_driver) = client
                .add_connect_only_binding(bind(), BindingDeclarations::default())
                .unwrap();
            let client_driver = tokio::task::spawn_local(client_driver);

            let (client_conn, client_task) =
                connect!(Client, settings, client_handle, relay.relay_addr);
            let (dcid, scid) = within("captured client Initial CIDs", first_initial_rx)
                .await
                .unwrap();

            // Register the 0-RTT attempt on the exact relay->server link with
            // the client's real DCID and SCID.
            relay
                .inject_tx
                .send(long_packet(false, &dcid, &scid, 100))
                .unwrap();
            let input = registered(&mut incoming).await;
            assert!(input.facts().born_from_zero_rtt);

            let mut foreign_scid = scid.clone();
            foreign_scid[0] ^= 0xff;
            let other_peer = bind();
            let other_link = within("other link", other_peer.connect(server.address))
                .await
                .unwrap();

            if !keep_open {
                // Close `incoming` so the router switches to sole-candidate (`LastTakes`)
                // delivery with no reflow fallback.
                drop(incoming);
                let mut arrived = pin!(input.initial_arrived());

                // Same link, foreign SCID (0-RTT and Initial).
                relay
                    .inject_tx
                    .send(long_packet(false, &dcid, &foreign_scid, 100))
                    .unwrap();
                relay
                    .inject_tx
                    .send(long_packet(true, &dcid, &foreign_scid, 1200))
                    .unwrap();
                // Foreign link, same SCID (0-RTT and Initial).
                send_on(&other_link, long_packet(false, &dcid, &scid, 100)).await;
                send_on(&other_link, long_packet(true, &dcid, &scid, 1200)).await;

                quiet(
                    "sole-candidate foreign Initial/0-RTT must not complete initial_arrived",
                    arrived.as_mut(),
                )
                .await;

                relay.release_initial.notify_one();
                let input = within("real Initial completes wait", arrived)
                    .await
                    .unwrap();
                assert!(input.facts().born_from_zero_rtt);
                let (server_conn, server_task) = start_server!(input, server.connection);
                within(
                    "client handshake completes",
                    client_conn.handshake_completed(),
                )
                .await
                .expect("client handshake completes");
                within(
                    "server handshake completes",
                    server_conn.handshake_completed(),
                )
                .await
                .expect("server handshake completes");

                client_conn.close(AppClose(7));
                within("client close", client_conn.closed()).await;
                within("server close", server_conn.closed()).await;
                within("client task ends", client_task).await.unwrap();
                within("server task ends", server_task).await.unwrap();
            } else {
                // With new admissions enabled, this 0-RTT attempt is the only candidate
                // for `dcid`: foreign packets must not be claimed by `input`, so they reflow
                // into their own incoming connections while `arrived` keeps waiting.
                let mut arrived = pin!(input.initial_arrived());

                let cases = [
                    (true, false, true, "same-link foreign-SCID 0-RTT"),
                    (true, true, false, "same-link foreign-SCID Initial"),
                    (false, false, true, "foreign-link same-SCID 0-RTT"),
                    (false, true, false, "foreign-link same-SCID Initial"),
                ];
                for (same_link, is_initial, expect_zero_rtt, label) in cases {
                    let pkt_scid = if same_link { &foreign_scid } else { &scid };
                    let pkt_len = if is_initial { 1200 } else { 100 };
                    let pkt = long_packet(is_initial, &dcid, pkt_scid, pkt_len);
                    if same_link {
                        relay.inject_tx.send(pkt).unwrap();
                    } else {
                        send_on(&other_link, pkt).await;
                    }
                    let futures_util::future::Either::Right((Some(other), _)) = within(
                        label,
                        futures_util::future::select(arrived.as_mut(), Box::pin(incoming.recv())),
                    )
                    .await
                    else {
                        panic!("{label} completed initial_arrived or ended incoming");
                    };
                    assert_eq!(other.facts().born_from_zero_rtt, expect_zero_rtt);
                    drop(other);
                }

                quiet("initial_arrived must still wait", arrived.as_mut()).await;

                relay.release_initial.notify_one();
                let input = within("real Initial completes wait", arrived)
                    .await
                    .unwrap();
                assert!(input.facts().born_from_zero_rtt);
                let (server_conn, server_task) = start_server!(input, server.connection);
                within(
                    "client handshake completes",
                    client_conn.handshake_completed(),
                )
                .await
                .expect("client handshake completes");
                within(
                    "server handshake completes",
                    server_conn.handshake_completed(),
                )
                .await
                .expect("server handshake completes");

                client_conn.close(AppClose(7));
                within("client close", client_conn.closed()).await;
                within("server close", server_conn.closed()).await;
                within("client task ends", client_task).await.unwrap();
                within("server task ends", server_task).await.unwrap();
                drop(incoming);
            }

            relay.abort();
            server.endpoint.close();
            client.close();
            let (server_service, server_driver) = server.drivers;
            within("server admission ends", server_service)
                .await
                .unwrap();
            within("server driver ends", server_driver).await.unwrap();
            within("client driver ends", client_driver).await.unwrap();
        }
    });
}

#[test]
fn a_server_can_read_the_client_hello_and_start_after_it_stops_new_admissions() {
    use core::{future::poll_fn, task::Poll};

    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let (relay, first_initial) = spawn_initial_hold_relay(server.address).await;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let (client_conn, client_task) = connect!(Client, settings, handle, relay.relay_addr);
        let (dcid, scid) = within("held Initial", first_initial).await.unwrap();
        relay
            .inject_tx
            .send(long_packet(false, &dcid, &scid, 100))
            .unwrap();
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let mut reading = pin!(async {
            let ready = input.initial_arrived().await.unwrap();
            read_client_hello!(ready).await
        });
        assert!(
            poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let (service, server_driver) = server.drivers;
        service.abort();
        assert!(
            within("the server stops new admissions", service)
                .await
                .unwrap_err()
                .is_cancelled()
        );
        assert!(
            within("the admission stream ends", incoming.recv())
                .await
                .is_none()
        );
        assert!(
            poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx)))
                .await
                .is_pending()
        );

        relay.release_initial.notify_one();
        let input = within("ClientHello after stopping admissions", reading)
            .await
            .unwrap();
        let hello = input.first_client_hello().unwrap();
        assert_eq!(
            hello
                .client_hello()
                .server_name()
                .map(|name| name.host_name().as_ref()),
            Some(&b"example.com"[..])
        );
        let (server_conn, server_task) = start_read_server!(input, server.connection);
        within("the connection handshakes and closes", async {
            client_conn.handshake_completed().await.unwrap();
            server_conn.handshake_completed().await.unwrap();
            client_conn.close(AppClose(7));
            client_conn.closed().await;
            server_conn.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        relay.abort();
        server.endpoint.close();
        client.close();
        within("both endpoints stop", async {
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn a_late_initial_opens_another_attempt_once_the_connection_reads_none() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let (relay, first_initial_rx) = spawn_initial_hold_relay(server.address).await;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let (client_conn, client_task) =
            connect!(Client, settings, client_handle, relay.relay_addr);
        let (dcid, scid) = within("captured client Initial CIDs", first_initial_rx)
            .await
            .unwrap();
        relay.release_initial.notify_one();
        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, server.connection);
        within(
            "client handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("client handshake completes");
        within(
            "server handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("server handshake completes");

        // The server processed a Handshake packet, which discarded its Initial
        // keys, and there was no 0-RTT.
        relay
            .inject_tx
            .send(long_packet(true, &dcid, &scid, 1200))
            .unwrap();
        let late = registered(&mut incoming).await;
        assert!(!late.facts().born_from_zero_rtt);
        drop(late);

        // The connection itself goes on under the IDs it issued.
        client_conn.close(AppClose(7));
        within("client close", client_conn.closed()).await;
        within("server close", server_conn.closed()).await;
        within("client task ends", client_task).await.unwrap();
        within("server task ends", server_task).await.unwrap();
        drop(incoming);
        relay.abort();
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("server admission ends", server_service)
            .await
            .unwrap();
        within("server driver ends", server_driver).await.unwrap();
        within("client driver ends", client_driver).await.unwrap();
    });
}

#[test]
fn draining_server_claims_same_scid_initial_and_reflows_foreign_scid() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let (relay, first_initial_rx) = spawn_initial_hold_relay(server.address).await;

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) =
            connect!(Client, settings, client_handle, relay.relay_addr);
        let (dcid, scid) = within("captured client Initial CIDs", first_initial_rx)
            .await
            .unwrap();
        relay.lose_replies();
        relay.release_initial.notify_one();

        let input = registered(&mut incoming).await;
        let input = within("the Initial arrives", input.initial_arrived())
            .await
            .unwrap();
        let config = recording_server_config();
        let (server_conn, server_task) = start_server!(input, config, RecordingServer);

        // The attempt has started, so its Initial is the connection's from any
        // address, for as long as the connection reads Initial packets.
        let moved = bind();
        let elsewhere = within("another link to the server", moved.connect(server.address))
            .await
            .unwrap();
        let dropped = dropped_initials();
        send_on(&elsewhere, long_packet(true, &dcid, &scid, 1200)).await;
        // It reads the datagram, whose Initial its keys do not open.
        within("the connection reads the Initial", async {
            while dropped_initials() == dropped {
                tokio::task::yield_now().await;
            }
        })
        .await;
        quiet(
            "same-SCID Initial from another address reflowed",
            incoming.recv(),
        )
        .await;

        // Peer close puts the server into draining while its connection remains
        // alive, before it processed a Handshake packet: it still had its
        // Initial keys, and keeps the registration.
        client_conn.close(AppClose(7));
        within("client close", client_conn.closed()).await;
        within("server close", server_conn.closed()).await;

        // Same InitialDcid + same SCID: claimed by the draining server connection (no reflow).
        relay
            .inject_tx
            .send(long_packet(true, &dcid, &scid, 1200))
            .unwrap();
        quiet(
            "late same-SCID Initial reflowed during draining",
            incoming.recv(),
        )
        .await;

        // Same InitialDcid + foreign SCID: unclaimed by the draining server and reflows.
        let mut foreign_scid = scid.clone();
        foreign_scid[0] ^= 0xff;
        relay
            .inject_tx
            .send(long_packet(true, &dcid, &foreign_scid, 1200))
            .unwrap();
        let Some(other) = within(
            "foreign-SCID Initial reflows during draining",
            incoming.recv(),
        )
        .await
        else {
            panic!("server ended before foreign-SCID Initial reflowed");
        };
        assert!(!other.facts().born_from_zero_rtt);
        drop(other);

        drop(incoming);
        relay.abort();
        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("server admission ends", server_service)
            .await
            .unwrap();
        within("server driver ends", server_driver).await.unwrap();
        within("client driver ends", client_driver).await.unwrap();
    });
}
