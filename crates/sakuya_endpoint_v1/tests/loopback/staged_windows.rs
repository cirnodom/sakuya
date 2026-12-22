//! Start both real UDP connections with only the Initial window. The
//! external readers grant the later levels when installing their keys.

use std::task::{Context, Poll, Waker};

use kasen_handshake::engine::CryptoLevel::{Handshake, OneRtt};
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
use sakuya_endpoint_v1::config::{EndpointRole, InvalidEndpointConfigError};

use super::*;

fn staged_client(
    starts: ClientStarts,
) -> ClientConfig<ClientChoices, Parts, ClientStarts, ClientTokens, ContinueOnRetry> {
    let initial = starts.crypto_requirements().initial;
    ClientConfig::new_initial(
        starts,
        initial,
        thresholds(),
        list![v1_config!(ClientChoices)],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap()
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
fn a_server_can_correct_its_grant_before_reading_the_hello() {
    initial_only(Some(EndpointRole::Server));
}

// The same engine, with a larger receive requirement declared by its host.
// The ordinary fixture needs only Finished, below the QUIC minimum.
#[derive(Clone)]
struct ServerReader(ServerStarts);

const SERVER_HANDSHAKE_MINIMUM: usize = 8192;

impl ServerHandshakeConfig for ServerReader {
    type Start = ServerEngine;

    fn start(&self) -> Self::Start {
        self.0.start()
    }

    fn crypto_requirements(&self) -> ServerCryptoReceiveCapacities {
        ServerCryptoReceiveCapacities {
            handshake: SERVER_HANDSHAKE_MINIMUM,
            ..self.0.crypto_requirements()
        }
    }
}

fn assert_short<E>(
    result: Poll<Result<(), quic::HandshakeRunError<E>>>,
    expected: CryptoCapacityError,
) {
    // The flow checks the messages its engine reads. The transport checks
    // what the connection's configuration declares besides.
    let Poll::Ready(Err(
        quic::HandshakeRunError::Capacity { source }
        | quic::HandshakeRunError::Operation {
            source:
                HandshakeOperationError::Window {
                    source: CryptoWindowError::Insufficient { source },
                },
        },
    )) = result
    else {
        panic!("expected a local window error for {:?}", expected.level);
    };
    assert_eq!(source, expected);
}

fn initial_only(retry: Option<EndpointRole>) {
    run(async {
        let starts = ServerStarts::new(false);
        let server_need = starts.crypto_requirements();
        let connection = ServerConnectionConfig::new_initial(
            starts,
            server_need.initial,
            thresholds(),
            list![v1_config!(ServerChoices)],
        )
        .unwrap();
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
        let client_need = settings.handshake().crypto_requirements();
        let client_windows = settings.checked_crypto_receive();
        assert_eq!(client_windows.window_state(Handshake), Pending);
        assert_eq!(client_windows.window_state(OneRtt), Pending);
        let engine = settings
            .handshake()
            .start(&ServerTarget::from_host_name("example.com").unwrap());
        let limits = settings.handshake().limits();
        let client = client_endpoint(endpoint_config());
        let (binding, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let binding_task = tokio::task::spawn_local(driver);
        let outgoing = within("take the client link", binding.connect_link(server.address))
            .await
            .unwrap()
            .configure::<Client>(
                settings,
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let mut started = outgoing.start().unwrap();
        let initial = client_windows.initial_window();
        let handshake =
            HandshakeWindow::check(client_need.handshake, client_need.handshake).unwrap();
        let tickets = OneRttWindow::check(client_need.one_rtt, client_need.one_rtt).unwrap();
        let mut client_flow = quic::ClientHandshake::with_windows(
            started.handshake,
            engine,
            limits,
            initial,
            if retry == Some(EndpointRole::Client) {
                HandshakeWindow::check(client_need.handshake - 1, 0).unwrap()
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
                    capacity: client_need.handshake - 1,
                    minimum: client_need.handshake,
                },
            );
            let short = OneRttWindow::check(client_need.one_rtt - 1, 0).unwrap();
            client_flow.set_windows(initial, handshake, short).unwrap();
            assert_short(
                client_flow.poll(&mut started.driver, &mut cx),
                CryptoCapacityError {
                    level: OneRtt,
                    capacity: client_need.one_rtt - 1,
                    minimum: client_need.one_rtt,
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

        let mut started = if retry == Some(EndpointRole::Server) {
            type Reserved = AcceptingServer<
                ServerComposition,
                Parts,
                ServerReader,
                AeadAddressTokens<AwsLcBackend>,
            >;
            let config = ServerConnectionConfig::new_initial(
                ServerReader(server.connection.handshake().clone()),
                server_need.initial,
                thresholds(),
                list![v1_config!(ServerChoices)],
            )
            .unwrap();
            let input = registered(&mut server.attempts).await;
            within("server receives Initial", input.initial_arrived())
                .await
                .unwrap()
                .start::<Reserved>(config)
                .unwrap()
        } else {
            ready(&mut server.attempts)
                .await
                .start::<Server>(server.connection.clone())
                .unwrap()
        };
        let initial = server_windows.initial_window();
        let ordinary = HandshakeWindow::check(4096, server_need.handshake).unwrap();
        let starts = server.connection.handshake();
        let mut server_flow = quic::ServerHandshake::with_windows(
            started.handshake,
            starts.start(),
            starts.limits(),
            initial,
            ordinary,
            ServerEarlyLayer::Enable,
        );
        if retry == Some(EndpointRole::Server) {
            let mut cx = Context::from_waker(Waker::noop());
            assert_short(
                server_flow.poll(&mut started.driver, &mut cx),
                CryptoCapacityError {
                    level: Handshake,
                    capacity: ordinary.capacity(),
                    minimum: SERVER_HANDSHAKE_MINIMUM,
                },
            );
            let corrected =
                HandshakeWindow::check(SERVER_HANDSHAKE_MINIMUM, SERVER_HANDSHAKE_MINIMUM).unwrap();
            server_flow
                .set_windows(initial, corrected, ServerEarlyLayer::Enable)
                .unwrap();
            assert!(server_flow.poll(&mut started.driver, &mut cx).is_pending());
            assert!(matches!(
                server_flow.set_windows(initial, ordinary, ServerEarlyLayer::Enable),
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
fn later_windows_cover_the_reader_requirement_even_above_the_quic_minimum() {
    let mut settings = staged_client(ClientStarts::new(&Arc::default()));
    let before = settings.checked_crypto_receive();
    let required = settings.handshake().crypto_requirements();
    for (level, minimum) in [(Handshake, required.handshake), (OneRtt, required.one_rtt)] {
        let capacity = minimum - 1;
        assert!(capacity >= 4096);
        let mut grant = required;
        let error = if level == Handshake {
            grant.handshake = capacity;
            HandshakeWindow::check(capacity, minimum).unwrap_err()
        } else {
            grant.one_rtt = capacity;
            OneRttWindow::check(capacity, minimum).unwrap_err()
        };
        assert_eq!(
            error,
            CryptoCapacityError {
                level,
                capacity,
                minimum
            }
        );
        let Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Client,
            source,
        }) = settings.set_crypto_receive(grant)
        else {
            panic!("the endpoint must also reject the short {level:?} window");
        };
        assert_eq!(source, error);
        assert_eq!(settings.checked_crypto_receive(), before);
    }
    settings.set_crypto_receive(required).unwrap();
    assert_eq!(settings.crypto_receive(), Some(required));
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
        let required = server.connection.handshake().crypto_requirements();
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
            let shared = share(outgoing.start().unwrap(), client_tls!(settings), |driver| {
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
                HandshakeWindow::check(windows.capacity(Handshake).unwrap(), required.handshake)
                    .unwrap(),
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
