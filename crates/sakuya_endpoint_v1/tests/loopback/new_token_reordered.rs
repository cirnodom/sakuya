//! A real NEW_TOKEN and a ticket, then early data before the next Initial.
use super::*;

use sakuya_connection::{
    clock::LinkIdOf,
    composition::__private::nitori_driver::driver::ViewField,
    kind::{Connection, LinkEntry, SendSide},
    role::ActiveLinkPath,
    share::SoleLogicalPath,
    v1::{amplification::AddressValidation, driver_declarations::KeyAddress, link::LinkFacts},
};
use sakuya_endpoint_v1::{
    address_token::{ExactTokenAddressPolicy, NewTokenAddress, TokenAddressPolicy, TokenKind},
    client_token::AddressTokenStore,
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::VERSION;
use tokio::sync::watch;

/// Observe normal insertion without consuming a token to check readiness.
#[derive(Clone)]
struct WatchedStore {
    tokens: ClientTokens,
    inserted: watch::Sender<Option<Bytes>>,
}

impl AddressTokenStore<ServerTarget> for WatchedStore {
    fn insert(&self, target: ServerTarget, version: Version, token: Bytes) {
        self.tokens.insert(target, version, token.clone());
        if version == VERSION {
            let _ = self.inserted.send_replace(Some(token));
        }
    }

    fn take(&self, target: &ServerTarget, version: Version) -> Option<Bytes> {
        self.tokens.take(target, version)
    }
}

type ObservedChoices =
    ClientConnectionChoices<Udp, Mine, ClientStarts, WatchedStore, ContinueOnRetry>;
struct ObservedComposition;
sakuya_connection::composition!(impl Send for ObservedComposition: ObservedChoices => sakuya_v1_test_client);
type ObservedClient =
    ConnectingClient<ObservedComposition, Parts, ClientStarts, WatchedStore, ContinueOnRetry>;

/// Keep the standard address policy. Count comparisons separately from
/// the endpoint's decision to admit a previously unused token.
#[derive(Clone, Default)]
struct AddressChecks(Arc<Mutex<Vec<TokenKind>>>);

impl TokenAddressPolicy<PeerOf<Udp>> for AddressChecks {
    fn matches(&self, kind: TokenKind, issued: &PeerOf<Udp>, current: &PeerOf<Udp>) -> bool {
        self.0.lock().unwrap().push(kind);
        ExactTokenAddressPolicy.matches(kind, issued, current)
    }
}

type ObservedServer = ServerWithTokens<AeadAddressTokens<AwsLcBackend, AddressChecks>>;

#[test]
fn waiting_for_the_initial_validates_the_address_with_a_new_token_before_handshake() {
    run(async {
        let checks = AddressChecks::default();
        let tokens = AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::generate(&AwsLcBackend).unwrap(),
            AddressTokenLifetimes::default(),
            checks.clone(),
        )
        .unwrap();
        let config = resuming_server_config(ServerStarts::new(true), tokens, 16 << 20);
        let (server, reflow) =
            Endpoint::<Udp, ObservedServer, NoClient>::new(endpoint_config(config, ())).unwrap();
        let server_reflow = tokio::task::spawn_local(reflow);
        let socket = bind();
        let server_addr = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);
        let mut incoming = server.incoming();

        let starts = ClientStarts::new(&Arc::new(RecordedLabels::default()));
        let mut tickets = starts.tickets.stored.subscribe();
        let (inserted, mut issued) = watch::channel(None);
        let config = ClientConfig::new(
            starts,
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![v1_config_flowing!(ObservedChoices, 16 << 20)],
            WatchedStore {
                tokens: ClientTokens::new(),
                inserted,
            },
            ContinueOnRetry,
        )
        .unwrap();
        let (client, reflow) =
            Endpoint::<Udp, NoServer, ObservedClient>::new(endpoint_config((), config)).unwrap();
        let client_reflow = tokio::task::spawn_local(reflow);
        let socket = bind();
        let client_addr = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);

        // Keep the first connection open until both stores have been updated.
        let (first_client, client_task) = connect!(handle, server_addr);
        let half = next_incoming!(incoming);
        assert_eq!(half.facts().token, ReturnedToken::Absent);
        let (first_server, server_task) = accept!(half);
        within("first handshake, ticket and NEW_TOKEN", async {
            first_client.handshake_completed().await.unwrap();
            first_server.handshake_completed().await.unwrap();
            tickets.wait_for(|count| *count > 0).await.unwrap();
            issued.wait_for(Option::is_some).await.unwrap();
        })
        .await;
        let token = issued.borrow().clone().unwrap();
        assert!(!token.is_empty());
        first_client.close(AppClose(1));
        within("first connection closes", async {
            first_client.closed().await;
            first_server.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;

        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let front = UdpSocket::bind(local).await.unwrap();
        let back = UdpSocket::bind(local).await.unwrap();
        front.connect(client_addr).await.unwrap();
        back.connect(server_addr).await.unwrap();
        let (client_conn, client_task) = connect!(handle, front.local_addr().unwrap());
        let early = within("client offers early data", client_conn.early())
            .await
            .unwrap()
            .unwrap();
        let held = within("resuming Initial", receive(&front)).await;
        let initial = first_packet(&held);
        let TypeFields::Initial {
            token: returned, ..
        } = initial.fields()
        else {
            panic!("expected the client's Initial");
        };
        assert!(*returned == token.as_ref(), "expected the stored NEW_TOKEN");

        // Start writing after the Initial has left the client. Forward
        // only the separate 0-RTT datagram of this same attempt first.
        let (mut writer, _reader) = within("open early stream", early.open_bi()).await.unwrap();
        within(
            "write early request",
            writer.write_all_unpin(Bytes::from_static(EARLY_REQUEST), ()),
        )
        .await
        .unwrap();
        writer.close().unwrap();
        let data = within("client 0-RTT", receive(&front)).await;
        let packet = first_packet(&data);
        assert_eq!(packet.packet_type(), LongPacketType::ZeroRtt);
        assert_eq!(packet.dcid(), initial.dcid());
        assert_eq!(packet.scid(), initial.scid());
        assert_eq!(back.send(&data).await.unwrap(), data.len());
        let half = next_incoming!(incoming);
        assert!(half.facts().born_from_zero_rtt);
        assert_eq!(half.facts().token, ReturnedToken::Absent);
        let mut waiting = pin!(half.initial_arrived());
        let first_poll =
            core::future::poll_fn(|cx| core::task::Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(first_poll.is_pending());
        assert!(checks.0.lock().unwrap().is_empty());

        assert_eq!(back.send(&held).await.unwrap(), held.len());
        let checked = within("check the late Initial", waiting).await.unwrap();
        assert!(checked.facts().born_from_zero_rtt);
        assert_eq!(checked.facts().version, VERSION);
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        assert_eq!(
            checked.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let shared = Rc::new(RefCell::new(checked.accept().unwrap()));
        let server_conn = ConnectionHandle::new(shared.clone());
        let server_task = tokio::task::spawn_local(SharedConnectionDriver::new(shared.clone()));
        let layer = within("server early layer", server_conn.early())
            .await
            .unwrap()
            .unwrap();

        // No server datagram of this attempt has reached the client. A Handshake packet
        // from the client cannot yet have validated the first link.
        {
            type Root = Connection<ServerChoices, Parts>;
            let mut driver = shared.borrow_mut();
            let link = driver
                .operate(
                    &SendSide::<ServerChoices, Parts>::at(SoleLogicalPath),
                    |view| {
                        ViewField::<ActiveLinkPath<LinkIdOf<ServerChoices>>>::field(&view)
                            .link()
                            .cloned()
                    },
                )
                .unwrap()
                .flatten()
                .expect("the first link is active");
            let entry = KeyAddress::<Root, _>::child::<LinkEntry<ServerChoices, Parts>, _>(link);
            let validation = driver
                .operate(&entry, |view| {
                    ViewField::<LinkFacts>::field(&view).validation
                })
                .unwrap()
                .unwrap();
            assert_eq!(validation, AddressValidation::Validated);
        }
        let to_server = pin!(forward(&front, &back));
        let to_client = pin!(forward(&back, &front));
        let exchange = async {
            let (_answer, mut request) = layer.accept_bi().await.unwrap();
            let mut bytes = Vec::new();
            while let Some(segment) = request
                .read_chunk_unpin(NonZeroUsize::new(1024).unwrap())
                .await
                .unwrap()
            {
                bytes.extend_from_slice(&segment.chunk);
            }
            assert_eq!(bytes, EARLY_REQUEST);
            let facts = client_conn.handshake_completed().await.unwrap();
            assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
            assert!(server_conn.handshake_completed().await.unwrap().resumed);
            client_conn.close(AppClose(7));
            client_conn.closed().await;
            server_conn.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        };
        let relay = select(to_server, to_client);
        assert!(matches!(
            within("exchange and shutdown", select(pin!(exchange), relay)).await,
            Either::Left(((), _))
        ));
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        {
            let mut next = pin!(incoming.next());
            let extra =
                core::future::poll_fn(|cx| core::task::Poll::Ready(next.as_mut().poll(cx))).await;
            assert!(
                extra.is_pending(),
                "the attempt produced another connection"
            );
        }
        drop(incoming);
        client.close();
        server.close();
        within("endpoint drivers stop", async {
            server_reflow.await.unwrap();
            let _ = server_driver.await.unwrap();
            client_driver.await.unwrap();
            client_reflow.await.unwrap();
        })
        .await;
    });
}
