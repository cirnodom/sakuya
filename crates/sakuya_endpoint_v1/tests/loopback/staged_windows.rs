//! Start both real UDP connections with only the Initial window. The
//! external readers grant the later levels when installing their keys.

use kasen_handshake::engine::CryptoLevel::{Handshake, OneRtt};
use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{
        crypto::{
            CryptoCapacityError,
            CryptoWindowState::{Pending, Refused},
            HandshakeWindow, OneRttWindow,
        },
        handshake::transport::ServerEarlyLayer,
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
        let started = outgoing.start().unwrap();
        let client_flow = quic::ClientHandshake::with_windows(
            started.handshake,
            client_windows.initial_window(),
            HandshakeWindow::check(client_need.handshake, client_need.handshake).unwrap(),
            OneRttWindow::check(client_need.one_rtt, client_need.one_rtt).unwrap(),
        );
        let (client_conn, client_task) = run_with_windows!(started.driver, client_flow);

        let incoming = configured(&mut server.attempts, &server.connection).await;
        let started = incoming.start().unwrap();
        // This server requests no client certificate. The QUIC minimum
        // already covers the client's Finished.
        let server_flow = quic::ServerHandshake::with_windows(
            started.handshake,
            server_windows.initial_window(),
            HandshakeWindow::check(4096, server_need.handshake).unwrap(),
            ServerEarlyLayer::Enable,
        );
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
