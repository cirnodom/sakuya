//! Start both real UDP connections with only the Initial window. The
//! external readers grant the later levels when installing their keys.

use std::task::{Context, Poll, Waker};

use kasen_handshake::engine::CryptoLevel::{self, Handshake, Initial, OneRtt};
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        crypto::{
            CryptoCapacityError, CryptoWindowError,
            CryptoWindowState::{Pending, Refused},
            HandshakeWindow, OneRttWindow,
        },
        handshake::transport::{HandshakeOperationError, ServerEarlyLayer},
    },
};
use sakuya_connection_handshake::quic;
use sakuya_endpoint_v1::config::EndpointRole;

use super::*;

fn staged_client(
    starts: ClientStarts,
) -> Configured<ClientConfig<ClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    let initial = InitialWindow::client_message_requirement(&starts.limits());
    Configured::new(
        starts,
        ClientConfig::new_initial(
            initial,
            thresholds(),
            list![v1_config!(ClientChoices)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

// Drive the supplied flow, including its ticket work, alongside the transport.
// The usual spawn_connection! constructs a flow for already-open windows.
macro_rules! run_with_windows {
    ($driver:expr, $flow:expr) => {{
        let connection = Rc::new(RefCell::new($driver));
        let driver = SharedConnectionDriver::new(connection.clone());
        let handle = ConnectionHandle::new(connection);
        let reader = handle.clone();
        let mut flow = $flow;
        let task = tokio::task::spawn_local(async move {
            let (_, result) = futures_util::future::join(driver, flow.run_shared(&reader)).await;
            result.unwrap();
        });
        (handle, task)
    }};
}

#[test]
fn initial_only_connections_complete_the_handshake_and_receive_a_ticket() {
    initial_only(None);
}

#[test]
fn a_client_can_correct_both_later_grants_before_sending_its_hello() {
    initial_only(Some(EndpointRole::Client));
}

#[test]
fn a_server_can_correct_its_initial_grant_before_reading_the_hello() {
    initial_only(Some(EndpointRole::Server));
}

fn assert_short<E>(
    result: Poll<Result<(), quic::HandshakeRunError<E>>>,
    expected: CryptoCapacityError,
) {
    let Poll::Ready(Err(quic::HandshakeRunError::Capacity { source })) = result else {
        panic!("expected a local window error for {:?}", expected.level);
    };
    assert_eq!(source, expected);
}

fn initial_only(retry: Option<EndpointRole>) {
    run(async {
        let starts = ServerStarts::new(false);
        let server_need = InitialWindow::server_message_requirement(&starts.limits());
        // The configuration holds to QUIC's minimum, not to the engine's.
        let server_initial = if retry == Some(EndpointRole::Server) {
            server_need - 1
        } else {
            server_need
        };
        let connection = Configured::new(
            starts,
            ServerConnectionConfig::new_initial(
                server_initial,
                thresholds(),
                list![v1_config!(ServerChoices)],
            )
            .unwrap(),
        );
        let server_windows = connection.checked_crypto_receive();
        assert_eq!(server_windows.window_state(Handshake), Pending);
        assert_eq!(server_windows.window_state(OneRtt), Refused);
        let mut server = server_on(HostPlan::new(
            connection,
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        ));

        let starts = ClientStarts::new(&Arc::default());
        let mut stored = starts.tickets.stored.subscribe();
        let settings = staged_client(starts);
        let client_windows = settings.checked_crypto_receive();
        assert_eq!(client_windows.window_state(Handshake), Pending);
        assert_eq!(client_windows.window_state(OneRtt), Pending);
        let engine = settings
            .handshake()
            .start(&ServerTarget::from_host_name("example.com").unwrap());
        let limits = settings.handshake().limits();
        let need = ClientCryptoReceiveCapacities {
            initial: settings.initial_capacity(),
            handshake: HandshakeWindow::client_message_requirement(&limits),
            one_rtt: OneRttWindow::client_message_requirement(&limits),
        };
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);
        let outgoing = within("take the client link", binding.connect_link(server.address))
            .await
            .unwrap()
            .configure::<Client>(
                settings.config,
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let mut started = outgoing.start().unwrap();
        let initial = client_windows.initial_window();
        let handshake = HandshakeWindow::check(need.handshake, need.handshake).unwrap();
        let tickets = OneRttWindow::check(need.one_rtt, need.one_rtt).unwrap();
        let mut client_flow = quic::ClientHandshake::with_windows(
            started.handshake,
            engine,
            limits,
            initial,
            if retry == Some(EndpointRole::Client) {
                HandshakeWindow::check(need.handshake - 1, 0).unwrap()
            } else {
                handshake
            },
            tickets,
        );
        if retry == Some(EndpointRole::Client) {
            let mut cx = Context::from_waker(Waker::noop());
            assert_short(
                client_flow.poll(&mut started.driver, &mut cx),
                CryptoCapacityError {
                    level: Handshake,
                    capacity: need.handshake - 1,
                    minimum: need.handshake,
                },
            );
            let short = OneRttWindow::check(need.one_rtt - 1, 0).unwrap();
            client_flow.set_windows(initial, handshake, short).unwrap();
            assert_short(
                client_flow.poll(&mut started.driver, &mut cx),
                CryptoCapacityError {
                    level: OneRtt,
                    capacity: need.one_rtt - 1,
                    minimum: need.one_rtt,
                },
            );
            client_flow
                .set_windows(initial, handshake, tickets)
                .unwrap();
            assert!(client_flow.poll(&mut started.driver, &mut cx).is_pending());
            assert!(matches!(
                client_flow.set_windows(initial, handshake, short),
                Err(quic::HandshakeAlreadyStartedError)
            ));
        }
        let (client_conn, client_task) = run_with_windows!(started.driver, client_flow);

        let mut started = ready(&mut server.attempts)
            .await
            .start::<Server>(server.connection.clone())
            .unwrap();
        let initial = server_windows.initial_window();
        let handshake = HandshakeWindow::check(4096, 0).unwrap();
        let starts = server.connection.handshake();
        let mut server_flow = quic::ServerHandshake::with_windows(
            started.handshake,
            starts.start(),
            starts.limits(),
            initial,
            handshake,
            ServerEarlyLayer::Enable,
        );
        if retry == Some(EndpointRole::Server) {
            let mut cx = Context::from_waker(Waker::noop());
            assert_short(
                server_flow.poll(&mut started.driver, &mut cx),
                CryptoCapacityError {
                    level: Initial,
                    capacity: server_need - 1,
                    minimum: server_need,
                },
            );
            let initial = InitialWindow::check(server_need, server_need).unwrap();
            server_flow
                .set_windows(initial, handshake, ServerEarlyLayer::Enable)
                .unwrap();
            assert!(server_flow.poll(&mut started.driver, &mut cx).is_pending());
            assert!(matches!(
                server_flow.set_windows(initial, handshake, ServerEarlyLayer::Enable),
                Err(quic::HandshakeAlreadyStartedError)
            ));
        }
        let (server_conn, server_task) = run_with_windows!(started.driver, server_flow);

        within("client handshake", client_conn.handshake_completed())
            .await
            .unwrap();
        within("server handshake", server_conn.handshake_completed())
            .await
            .unwrap();
        within("read a 1-RTT ticket", stored.wait_for(|count| *count > 0))
            .await
            .unwrap();
        client_conn.close(AppClose(1));
        within("client transport and reader", client_task)
            .await
            .unwrap();
        within("server transport and reader", server_task)
            .await
            .unwrap();
        server.endpoint.close();
        client.close();
        within("server admission", server.drivers.0).await.unwrap();
        within("server binding", server.drivers.1).await.unwrap();
        within("client binding", binding_task).await.unwrap();
    });
}

#[test]
fn an_open_handshake_window_that_is_too_small_cannot_be_corrected() {
    short_client_window(Handshake, true);
}

#[test]
fn an_open_ticket_window_that_is_too_small_cannot_be_corrected() {
    short_client_window(OneRtt, true);
}

#[test]
fn a_later_window_that_is_not_open_can_be_corrected() {
    short_client_window(Handshake, false);
    short_client_window(OneRtt, false);
}

/// Start a client whose window for `level` holds QUIC's minimum but not its
/// engine's messages. When `open`, the connection has the window from its
/// configuration, and no other grant lets the flow start. Otherwise only the
/// flow has it, and a larger grant sends the first flight. The peer is a
/// plain socket, so it shows whatever the client sends.
fn short_client_window(level: CryptoLevel, open: bool) {
    use futures_util::future::{Either, select};

    const SHORT: usize = 4096;

    run(async move {
        let starts = ClientStarts::new(&Arc::default());
        let limits = starts.limits();
        let need = ClientCryptoReceiveCapacities {
            initial: InitialWindow::client_message_requirement(&limits),
            handshake: HandshakeWindow::client_message_requirement(&limits),
            one_rtt: OneRttWindow::client_message_requirement(&limits),
        };
        let mut short = need;
        let (window, minimum) = match level {
            Handshake => (&mut short.handshake, need.handshake),
            OneRtt => (&mut short.one_rtt, need.one_rtt),
            Initial => unreachable!("an open Initial window can be enlarged"),
        };
        *window = SHORT;
        let expected = CryptoCapacityError {
            level,
            capacity: SHORT,
            minimum,
        };
        let settings = if open {
            Configured::new(
                starts,
                ClientConfig::<ClientChoices, Parts, _, _>::new(
                    short,
                    thresholds(),
                    list![v1_config!(ClientChoices)],
                    ClientTokens::new(),
                    ContinueOnRetry,
                )
                .expect("the configuration holds to QUIC's minimum"),
            )
        } else {
            staged_client(starts)
        };
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let engine = settings.handshake().start(&target);
        let initial = settings.checked_crypto_receive().initial_window();

        let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);
        let mut started = within(
            "take the client link",
            binding.connect_link(peer.local_addr().unwrap()),
        )
        .await
        .unwrap()
        .configure::<Client>(settings.config, target)
        .start()
        .unwrap();

        let mut flow: quic::ClientHandshake<ClientComposition, _> = if open {
            quic::ClientHandshake::new(started.handshake, engine, limits)
        } else {
            quic::ClientHandshake::with_windows(
                started.handshake,
                engine,
                limits,
                initial,
                HandshakeWindow::check(short.handshake, 0).unwrap(),
                OneRttWindow::check(short.one_rtt, 0).unwrap(),
            )
        };
        let mut cx = Context::from_waker(Waker::noop());
        assert_short(flow.poll(&mut started.driver, &mut cx), expected);

        let mut packet = [0; 2048];
        for _ in 0..2 {
            flow.set_windows(
                initial,
                HandshakeWindow::check(need.handshake, need.handshake).unwrap(),
                OneRttWindow::check(need.one_rtt, need.one_rtt).unwrap(),
            )
            .unwrap();
            let result = flow.poll(&mut started.driver, &mut cx);
            if !open {
                assert!(result.is_pending());
                break;
            }
            let Poll::Ready(Err(quic::HandshakeRunError::Operation {
                source:
                    HandshakeOperationError::Window {
                        source: CryptoWindowError::Insufficient { source },
                    },
            })) = result
            else {
                panic!("the open window took a larger grant");
            };
            assert_eq!(source, expected);
        }
        let received = pin!(peer.recv_from(&mut packet));
        let sent = select(&mut started.driver, received);
        if open {
            let quiet = tokio::time::timeout(Duration::from_millis(200), sent).await;
            assert!(quiet.is_err(), "the client sent something or stopped");
        } else {
            let Either::Right((received, _)) = within("the first flight", sent).await else {
                panic!("the client stopped before it sent its first flight");
            };
            received.unwrap();
        }

        drop((flow, started.driver));
        client.close();
        within("client binding", binding_task).await.unwrap();
    });
}

#[test]
fn defer_waits_for_establishment_unless_the_server_accepts_early_data() {
    use futures_util::{
        FutureExt as _,
        future::{Either, select},
    };

    run(async {
        let mut server = server_on(resuming_server_config(
            ServerStarts::new(true),
            aead_tokens(),
            16 << 20,
        ));
        let windows = server.connection.checked_crypto_receive();
        let starts = ClientStarts::new(&Arc::default());
        let mut stored = starts.tickets.stored.subscribe();
        let settings = resuming_client_config(starts);
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);

        for resume in [false, true] {
            let link = within("take the client link", binding.connect_link(server.address))
                .await
                .unwrap();
            let outgoing = link.configure::<Client>(
                settings.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
            let shared =
                share_with_limits(outgoing.start().unwrap(), client_tls!(settings), |driver| {
                    Rc::new(RefCell::new(driver))
                });
            let client_conn = ConnectionHandle::new(shared.connection);

            // Pause the client after its first flight. It cannot return a
            // Finished while we inspect the server's early-layer decision.
            let incoming = pin!(ready(&mut server.attempts));
            let Either::Left((input, client_driver)) =
                within("first flight", select(incoming, shared.driver)).await
            else {
                panic!("the client stopped before its first flight arrived");
            };
            let started = input.start::<Server>(server.connection.clone()).unwrap();
            let starts = server.connection.handshake();
            let flow = quic::ServerHandshake::with_windows(
                started.handshake,
                starts.start(),
                starts.limits(),
                windows.initial_window(),
                HandshakeWindow::check(windows.capacity(Handshake).unwrap(), 0).unwrap(),
                ServerEarlyLayer::Defer,
            );
            let (server_conn, server_task) = run_with_windows!(started.driver, flow);
            let early = within("early decision before Finished", server_conn.early())
                .await
                .unwrap();
            assert_eq!(early.is_some(), resume);
            assert!(server_conn.handshake_completed().now_or_never().is_none());
            assert!(server_conn.established().now_or_never().is_none());

            let client_task = tokio::task::spawn_local(client_driver);
            let (requester, responder) = if resume {
                let requester = within("client early layer", client_conn.early())
                    .await
                    .unwrap()
                    .expect("the ticket allows early data");
                (requester, early.expect("the server accepted early data"))
            } else {
                let requester = within("client layer", client_conn.established())
                    .await
                    .unwrap();
                let responder = within("deferred layer", server_conn.established())
                    .await
                    .unwrap();
                (requester, responder)
            };
            let exchange =
                tokio::task::spawn_local(async move { request_and_read_answer!(requester) });
            assert_eq!(read_request_and_answer!(responder), EARLY_REQUEST);
            assert_eq!(within("answer", exchange).await.unwrap(), EARLY_ANSWER);

            let facts = within("client handshake", client_conn.handshake_completed())
                .await
                .unwrap();
            let peer = within("server handshake", server_conn.handshake_completed())
                .await
                .unwrap();
            assert_eq!(peer.resumed, resume);
            if resume {
                assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
            } else {
                assert_eq!(facts.early_data, EarlyDataOutcome::NotOffered);
                assert!(matches!(server_conn.early().now_or_never(), Some(Ok(None))));
                within("ticket for resumption", stored.wait_for(|count| *count > 0))
                    .await
                    .unwrap();
            }
            client_conn.close(AppClose(1));
            within("client transport and reader", client_task)
                .await
                .unwrap();
            within("server transport and reader", server_task)
                .await
                .unwrap();
        }

        server.endpoint.close();
        client.close();
        within("server admission", server.drivers.0).await.unwrap();
        within("server binding", server.drivers.1).await.unwrap();
        within("client binding", binding_task).await.unwrap();
    });
}
