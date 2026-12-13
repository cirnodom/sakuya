//! A real endpoint supplies an independent receiver and registration
//! target for every prepared logical path.
use super::*;
use core::num::NonZeroU64;
use sakuya_connection::{
    composition::__private::nitori_driver::driver::ViewField,
    kind::{Connection, LogicalPath},
    v1::{
        confirmation::HandshakeConfirmation, connection_ids::PathLocalIdsOf,
        driver_declarations::KeyAddress,
    },
};
use sakuya_connection_multipath::{
    self as mp, MultipathChoices, MultipathConnectionArgs,
    paths::{
        State,
        budget::{OnePathAtATime, PathBudget},
    },
    preparation::{PathTable, PathTableOf},
};
use sakuya_endpoint_v1::part::PassThroughPart;
use sakuya_wire_multipath::path_id::PathId;

#[path = "multipath/probe.rs"]
mod probe;

struct Host;

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Host {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Host {}
impl MultipathChoices for Host {}

type ServerChoices =
    ServerConnectionChoices<Udp, Host, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices =
    ClientConnectionChoices<Udp, Host, ClientStarts, ClientTokens, ContinueOnRetry>;
type Parts = List![v1::Part, mp::Part];
type EndpointParts = List![v1::Part, PassThroughPart<mp::Part>];
type Server = AcceptingServer<
    Host,
    EndpointParts,
    ServerStarts,
    AeadAddressTokens<AwsLcBackend>,
    LoadStatelessRetryPolicy,
>;
type Client = ConnectingClient<Host, EndpointParts, ClientStarts, ClientTokens, ContinueOnRetry>;

sakuya_connection::composition!(impl Send for Host: server ServerChoices, [v1::Part, mp::Part]);
sakuya_connection::composition!(impl Send for Host: client ClientChoices, [v1::Part, mp::Part]);

fn paths() -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: Some(PathBudget::new(NonZeroU64::new(3).unwrap(), None).unwrap()),
        policy: OnePathAtATime,
    }
}

macro_rules! assert_registered {
    ($driver:ident, $choices:ty) => {{
        type Root = Connection<$choices, Parts>;
        type Path = LogicalPath<$choices, Parts>;
        let mut driver = $driver.borrow_mut();
        let extra = PathId::new(1);
        driver
            .operate(&KeyAddress::<Root, _>::here(), |view| {
                assert_eq!(
                    *ViewField::<HandshakeConfirmation>::field(&view),
                    HandshakeConfirmation::Confirmed
                );
                let PathTable::Negotiated { paths, .. } =
                    ViewField::<PathTableOf<$choices>>::field(&view)
                else {
                    panic!("both endpoints offered multipath");
                };
                assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
                assert_eq!(paths.state(extra), Some(State::Prepared));
                assert_eq!(paths.state(probe::CARRIER), Some(State::Prepared));
            })
            .unwrap()
            .unwrap();

        let mut issued = Vec::new();
        for path in [PathId::ZERO, extra, probe::CARRIER] {
            driver
                .operate(&Path::at(path), |view| {
                    let local =
                        ViewField::<PathLocalIdsOf<$choices>>::field(&view).local_strategy();
                    assert_eq!(local.issuance_error(), None);
                    assert_eq!(local.next_sequence_number(), Some(VarInt::from_u32(2)));
                    for (sequence, id) in local.active() {
                        assert!(local.is_registered(sequence));
                        assert!(
                            !issued.contains(&id),
                            "the connection reused an ID on path {path}"
                        );
                        issued.push(id);
                    }
                    assert!(local.is_registered(0) && local.is_registered(1));
                })
                .unwrap()
                .expect("each advertised path has its own node");
        }
        assert_eq!(issued.len(), 6);
        assert!(
            driver
                .operate(&Path::at(PathId::new(3)), |_| ())
                .unwrap()
                .is_none()
        );
    }};
}

#[test]
fn endpoints_register_distinct_ids_on_both_paths_and_exchange_a_stream() {
    run(async {
        let server_config = ServerConfig::new(
            ServerStarts::new(false),
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![v1_config_flowing!(ServerChoices, 16 << 20), paths()],
            aead_tokens(),
            LoadStatelessRetryPolicy::new(
                CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
            ),
        )
        .unwrap();
        let (server, server_reflow) =
            Endpoint::<Udp, Server, NoClient>::new(endpoint_config(server_config, ())).unwrap();
        let server_reflow = tokio::task::spawn_local(server_reflow);
        let socket = bind();
        let address = socket.local_address();
        let (_binding, server_driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(server_driver);
        let mut incoming = server.incoming();

        let labels = Arc::new(RecordedLabels::default());
        let client_config = ClientConfig::new(
            ClientStarts::new(&labels),
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![v1_config_flowing!(ClientChoices, 16 << 20), paths()],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config)).unwrap();
        let client_reflow = tokio::task::spawn_local(client_reflow);
        let (handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let outgoing = within(
            "client takes a link",
            handle.connect(
                address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let client_state = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_state.clone());
        let client_task =
            tokio::task::spawn_local(SharedConnectionDriver::new(client_state.clone()));

        let Some(Incoming::Terminable(half)) = within("incoming connection", incoming.next()).await
        else {
            panic!("server stopped accepting");
        };
        let server_state = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_conn = ConnectionHandle::new(server_state.clone());
        let server_task =
            tokio::task::spawn_local(SharedConnectionDriver::new(server_state.clone()));

        let exchange = async || {
            let layer = within("client established", client_conn.established())
                .await
                .unwrap();
            let request_task =
                tokio::task::spawn_local(async move { request_and_read_answer!(layer) });
            let layer = within("server established", server_conn.established())
                .await
                .unwrap();
            assert_eq!(read_request_and_answer!(layer), EARLY_REQUEST);
            assert_eq!(
                within("client receives response", request_task)
                    .await
                    .unwrap(),
                EARLY_ANSWER
            );
        };
        exchange().await;
        assert_registered!(client_state, ClientChoices);
        assert_registered!(server_state, ServerChoices);

        let probe = probe::arrive(&client_state, &server_state, address).await;
        exchange().await;
        let challenged = probe.finish_validation(&client_state, &server_state).await;

        let layer = within("server established", server_conn.established())
            .await
            .unwrap();
        let read_stream = async |data: &[u8]| {
            let received = within("a unidirectional stream on path one reaches FIN", async {
                let mut reader = layer.accept_uni().await.unwrap();
                let mut body = Vec::new();
                while let Some(nitori_io::ChunkSegment {
                    chunk,
                    metadata: (),
                }) = reader
                    .read_chunk_unpin(NonZeroUsize::new(8).unwrap())
                    .await
                    .unwrap()
                {
                    body.extend_from_slice(&chunk);
                    assert!(body.len() <= data.len());
                }
                body
            })
            .await;
            assert_eq!(received, data);
        };
        let first = b"stream data on path one";
        probe.send_stream(&client_state, 4, 0, first).await;
        read_stream(first).await;
        let spare = probe
            .acknowledge_on_another_path(&client_state, &server_state, challenged)
            .await;
        let migrated = probe
            .migrate(&client_state, &server_state, address, spare, challenged)
            .await;
        let second = b"path one after the port change";
        migrated.send_stream(&client_state, 7, 1, second).await;
        read_stream(second).await;
        probe
            .retire_old_id(&client_state, &server_state, &migrated)
            .await;
        // The server stops sending on path one when the client abandons it,
        // while path zero keeps carrying the connection. The abandonment
        // ends a candidate and lets the active link path settle.
        let candidate = migrated
            .start_candidate(&client_state, &server_state, address, 8)
            .await;
        let third = b"after the client abandons path one";
        let challenge = migrated.abandon(&client_state, 9, 2, third).await;
        migrated.check_settling(&server_state, &candidate).await;
        read_stream(third).await;
        // A later packet from a new port, within the retention interval, is
        // processed without a link path.
        let fourth = b"path one from a new port after abandonment";
        let late = migrated
            .arrive_after_abandon(&client_state, address, 10, 3, fourth)
            .await;
        read_stream(fourth).await;
        late.check_no_link_path(&server_state).await;
        migrated
            .check_silent(&client_state, &server_state, spare, challenge)
            .await;
        // The retention and the settling link path end the path and its entry.
        migrated.check_path_ended(&server_state).await;
        exchange().await;

        client_conn.close(AppClose(7));
        let client_reason = within("client closed", client_conn.closed()).await;
        assert!(
            matches!(&client_reason, CloseReason::Local(cause)
                if matches!(**cause, LocalCloseCause::Application(AppClose(7)))),
            "{client_reason:?}"
        );
        let server_reason = within("server closed", server_conn.closed()).await;
        assert!(
            matches!(&server_reason, CloseReason::Peer(ImmediateClose::Application(close))
                if close.code.get() == VarInt::from_u32(7)),
            "{server_reason:?}"
        );
        within("client connection ended", client_task)
            .await
            .unwrap();
        within("server connection ended", server_task)
            .await
            .unwrap();
        drop(incoming);
        server.close();
        client.close();
        within("server binding ended", server_driver).await.unwrap();
        within("client binding ended", client_driver).await.unwrap();
        within("server reflow ended", server_reflow).await.unwrap();
        within("client reflow ended", client_reflow).await.unwrap();
    });
}
