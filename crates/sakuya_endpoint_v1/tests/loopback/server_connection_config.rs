//! Per-connection server settings chosen by the host.

use std::sync::atomic::AtomicUsize;

use nitori_hetero::list::Lookup;
use sakuya_endpoint_v1::config::{
    EndpointRole, InvalidEndpointConfigError, ServerConnectionConfig,
};
use sakuya_endpoint_v1::incoming::{PassthroughHandoffError, StartIncomingError};
use sakuya_endpoint_v1::retry::{
    StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy,
};

use super::*;

#[derive(Clone)]
struct ClientCertServerStarts(ServerStarts);

impl ServerHandshakeConfig for ClientCertServerStarts {
    type Start = ServerEngine;

    fn start(&self) -> ServerEngine {
        self.0.start()
    }

    fn limits(&self) -> MessageLimits {
        self.0.limits()
    }

    fn requests_client_certificate(&self) -> bool {
        true
    }
}

/// Wrapper with an explicit `Clone` counter to prove `IncomingStart`
/// does not clone endpoint-level `RetryPolicy` per incoming connection.
struct TrackedRetryPolicy {
    inner: LoadStatelessRetryPolicy,
    clones: Arc<AtomicUsize>,
}

impl Clone for TrackedRetryPolicy {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner,
            clones: Arc::clone(&self.clones),
        }
    }
}

impl StatelessRetryPolicy<PeerOf<Udp>> for TrackedRetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, PeerOf<Udp>>) -> StatelessRetryDecision {
        self.inner.decide(input)
    }
}

/// Count validation calls on the original token component itself. A
/// clone still validates real tokens but has its own call counter.
struct TrackedTokens {
    inner: AeadAddressTokens<AwsLcBackend>,
    clones: Arc<AtomicUsize>,
    validations: Arc<AtomicUsize>,
}

impl Clone for TrackedTokens {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner.clone(),
            clones: Arc::clone(&self.clones),
            validations: Arc::default(),
        }
    }
}

impl AddressTokens<PeerOf<Udp>> for TrackedTokens {
    type NewTokenIssuer = AeadNewTokenIssuer<AwsLcBackend>;

    fn new_token_issuer(&self) -> Self::NewTokenIssuer {
        AddressTokens::<PeerOf<Udp>>::new_token_issuer(&self.inner)
    }

    fn binds(&self, peer: &PeerOf<Udp>) -> bool {
        self.inner.binds(peer)
    }

    fn issue_retry(
        &self,
        peer: &PeerOf<Udp>,
        original_dcid: &ConnectionId,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> Result<Bytes, nitori_crypto::RandomError> {
        self.inner.issue_retry(peer, original_dcid, version, now)
    }

    fn validate(
        &self,
        token: &[u8],
        peer: &PeerOf<Udp>,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> TokenOutcome {
        self.validations.fetch_add(1, Ordering::Relaxed);
        self.inner.validate(token, peer, version, now)
    }
}

type TrackedServer = AcceptingServer<ServerComposition, Parts, ServerStarts, TrackedTokens>;

#[test]
fn server_connection_config_constructs_validates_and_updates_fields() {
    let small_capacities = ServerCryptoReceiveCapacities {
        initial: 0,
        handshake: 4096,
    };
    let valid_capacities = ServerCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 4096,
    };
    let larger_capacities = ServerCryptoReceiveCapacities {
        initial: 32 * 1024,
        handshake: 128 * 1024,
    };

    assert!(matches!(
        ServerConnectionConfig::<ServerChoices, Parts, ServerStarts>::new(
            ServerStarts::new(false),
            small_capacities,
            thresholds(),
            list![v1_config!(ServerChoices)],
        ),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));

    let mut connection =
        ServerConnectionConfig::<ServerChoices, Parts, ClientCertServerStarts>::new(
            ClientCertServerStarts(ServerStarts::new(false)),
            larger_capacities,
            thresholds(),
            list![v1_config!(ServerChoices)],
        )
        .unwrap();
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));
    assert!(!connection.keep_first_flight_layout);

    assert!(matches!(
        connection.set_crypto_receive(small_capacities),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));

    // ClientCertServerStarts requires >= 65540 bytes at Handshake level, so
    // lowering to handshake: 4096 fails and leaves capacities unchanged.
    assert!(matches!(
        connection.set_crypto_receive(valid_capacities),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), Some(larger_capacities));

    let custom_capacities = ServerCryptoReceiveCapacities {
        initial: 24 * 1024,
        handshake: 96 * 1024,
    };
    connection.set_crypto_receive(custom_capacities).unwrap();
    assert_eq!(connection.crypto_receive(), Some(custom_capacities));

    // Changing handshake to require larger CRYPTO receive limits fails and
    // leaves the handshake configuration unchanged.
    #[derive(Clone)]
    struct ConfigurableHandshake {
        starts: ServerStarts,
        client_hello_limit: u32,
    }
    impl ServerHandshakeConfig for ConfigurableHandshake {
        type Start = ServerEngine;
        fn start(&self) -> ServerEngine {
            self.starts.start()
        }
        fn limits(&self) -> MessageLimits {
            let mut limits = self.starts.limits();
            limits.client_hello =
                kasen_handshake::message::MessageLimit::new(self.client_hello_limit).unwrap();
            limits
        }
        fn requests_client_certificate(&self) -> bool {
            false
        }
    }

    let mut checked_handshake_conn =
        ServerConnectionConfig::<ServerChoices, Parts, ConfigurableHandshake>::new(
            ConfigurableHandshake {
                starts: ServerStarts::new(false),
                client_hello_limit: 8 * 1024,
            },
            valid_capacities,
            thresholds(),
            list![v1_config!(ServerChoices)],
        )
        .unwrap();
    assert_eq!(
        checked_handshake_conn.handshake().client_hello_limit,
        8 * 1024
    );
    assert!(matches!(
        checked_handshake_conn.set_handshake(ConfigurableHandshake {
            starts: ServerStarts::new(false),
            client_hello_limit: 64 * 1024,
        }),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(
        checked_handshake_conn.handshake().client_hello_limit,
        8 * 1024
    );
    checked_handshake_conn
        .set_handshake(ConfigurableHandshake {
            starts: ServerStarts::new(false),
            client_hello_limit: 12 * 1024,
        })
        .unwrap();
    assert_eq!(
        checked_handshake_conn.handshake().client_hello_limit,
        12 * 1024
    );

    let fine = LossThresholds::new(
        PacketThreshold::RECOMMENDED,
        RECOMMENDED_TIME_THRESHOLD,
        Duration::from_micros(100),
        Duration::from_micros(100),
    )
    .unwrap();
    connection.set_loss_thresholds(fine);
    assert_eq!(connection.loss_thresholds(), &fine);

    *Lookup::<Option<InitialMaxStreamsBidi>, _>::get_mut(
        &mut connection.part_mut::<v1::Part, _>().transport_parameters,
    ) = Some(InitialMaxStreamsBidi::new(StreamCount::new(4).unwrap()));
    assert_eq!(
        Lookup::<Option<InitialMaxStreamsBidi>, _>::get(
            &connection.part::<v1::Part, _>().transport_parameters,
        )
        .map(|value| value.get().get()),
        Some(4)
    );
    connection.keep_first_flight_layout = true;

    let server_config = HostPlan::new(
        connection,
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    );
    assert!(server_config.connection.keep_first_flight_layout);
    assert_eq!(
        server_config.routing.offered_versions,
        vec![sakuya_wire_v1::header::VERSION]
    );
    assert_eq!(
        server_config.routing.receive_queue_byte_capacity,
        256 * 1024
    );
}

#[test]
fn replacing_the_config_after_preread_can_raise_the_initial_budget() {
    #[derive(Clone)]
    struct CountedHandshake {
        starts: ServerStarts,
        limits: MessageLimits,
        calls: Arc<AtomicUsize>,
    }

    impl ServerHandshakeConfig for CountedHandshake {
        type Start = ServerEngine;

        fn start(&self) -> ServerEngine {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut targets = SniTargets::new();
            targets.insert("example.com", "web", vec![h3()]);
            ServerHandshake::new(
                AwsLcBackend,
                PreferenceTable::new(
                    vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                    vec![NamedGroup::X25519],
                    GroupPreference::KeyShareFirst,
                ),
                self.starts.tickets.clone(),
                PassThroughLayers,
                targets,
                CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
                NoCertificateRequest,
                SystemClock,
                (),
                ServerHandshakeSettings {
                    limits: self.limits,
                    ..Default::default()
                },
            )
        }

        fn limits(&self) -> MessageLimits {
            self.limits
        }

        fn requests_client_certificate(&self) -> bool {
            false
        }
    }

    type CountedServer = AcceptingServer<
        ServerComposition,
        Parts,
        CountedHandshake,
        AeadAddressTokens<AwsLcBackend>,
    >;

    run(async {
        let starts = ServerStarts::new(false);
        let config_for = |body_limit: u32, initial| {
            let mut limits = starts.limits();
            limits.client_hello = kasen_handshake::message::MessageLimit::new(body_limit).unwrap();
            ServerConnectionConfig::<ServerChoices, Parts, CountedHandshake>::new(
                CountedHandshake {
                    starts: starts.clone(),
                    limits,
                    calls: Arc::default(),
                },
                ServerCryptoReceiveCapacities {
                    initial,
                    handshake: 4096,
                },
                thresholds(),
                list![v1_config!(ServerChoices)],
            )
            .unwrap()
        };
        let config = HostPlan::new(
            config_for(16 * 1024, 16 * 1024 + 4),
            aead_tokens(),
            LoadStatelessRetryPolicy::default(),
        );
        let Listening {
            endpoint: server,
            connection: initial_config,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), config);
        let server_service = tokio::task::spawn_local(service);
        let socket = bind();
        let address = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(Client, settings, handle, address);
        let input = registered(&mut incoming).await;
        let input = within("the Initial arrives", input.initial_arrived())
            .await
            .unwrap()
            .configure::<CountedServer>(initial_config);
        let (hello, mut input) = within("read the complete ClientHello", input.read_client_hello())
            .await
            .unwrap();
        assert!(!hello.encoded().encoded().is_empty());
        let original = input.config().crypto_receive().unwrap();
        let original_limit = input.config().handshake().limits().client_hello;
        let original_calls = Arc::clone(&input.config().handshake().calls);
        assert_eq!(original.initial, 16 * 1024 + 4);
        assert_eq!(original_calls.load(Ordering::Relaxed), 0);

        // Raising only the handshake requirement is still invalid.
        let replacement = config_for(32 * 1024, 32 * 1024 + 4);
        let replacement_calls = Arc::clone(&replacement.handshake().calls);
        assert!(matches!(
            input
                .config_mut()
                .set_handshake(replacement.handshake().clone()),
            Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
                role: EndpointRole::Server,
                ..
            })
        ));
        assert_eq!(input.config().crypto_receive(), Some(original));
        assert_eq!(
            input.config().handshake().limits().client_hello,
            original_limit
        );
        assert!(Arc::ptr_eq(
            &input.config().handshake().calls,
            &original_calls
        ));

        // The complete replacement explicitly budgets the larger Initial
        // window and starts only its own engine, with the preread ClientHello.
        *input.config_mut() = replacement;
        assert_eq!(replacement_calls.load(Ordering::Relaxed), 0);
        let (server_conn, server_task) = start_server!(input);
        assert_eq!(replacement_calls.load(Ordering::Relaxed), 1);
        within("both handshakes complete", async {
            connection.handshake_completed().await.unwrap();
            server_conn.handshake_completed().await.unwrap();
        })
        .await;
        connection.close(AppClose(0));
        within("both connections end", async {
            connection.closed().await;
            server_conn.closed().await;
            task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        drop(incoming);
        server.close();
        client.close();
        within("both endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
        assert_eq!(original_calls.load(Ordering::Relaxed), 0);
        assert_eq!(replacement_calls.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn incoming_config_mut_updates_loss_thresholds_and_rejects_too_fine_granularity() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let mut input = configured(&mut incoming, &server.connection).await;

        let fine = Duration::from_micros(100);
        let fine = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            fine,
            fine,
        )
        .unwrap();
        input.config_mut().set_loss_thresholds(fine);
        let Err(StartIncomingError::TimerGranularity { mut input, source }) = input.start() else {
            panic!("the server started with thresholds finer than its clock");
        };
        assert_eq!(source.clock_granularity(), Duration::from_millis(1));

        input.config_mut().set_loss_thresholds(thresholds());
        let (server_conn, server_task) = start_server!(input);

        within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_config_mut_updates_keep_first_flight_layout() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client1_conn, client1_task) =
            connect!(Client, settings, client_handle, server.address);

        let mut input = configured(&mut incoming, &server.connection).await;
        assert!(!input.config().keep_first_flight_layout);
        input.config_mut().keep_first_flight_layout = true;
        let (_hello, input) = within("the ClientHello is read", input.read_client_hello())
            .await
            .unwrap();
        let handoff = input
            .into_passthrough_handoff()
            .expect("enabling keep_first_flight_layout on IncomingStart produces a layout");
        drop(handoff);
        // Contrast: without enabling it, PassthroughHandoffError::NoLayout is produced.
        let (client2_conn, client2_task) =
            connect!(Client, settings, client_handle, server.address);
        let input2 = configured(&mut incoming, &server.connection).await;
        assert!(!input2.config().keep_first_flight_layout);
        let (_hello2, input2) =
            within("the second ClientHello is read", input2.read_client_hello())
                .await
                .unwrap();
        assert!(matches!(
            input2.into_passthrough_handoff(),
            Err(PassthroughHandoffError::NoLayout(_))
        ));

        client1_conn.close(AppClose(0));
        client2_conn.close(AppClose(0));
        within("first client connection ends", client1_task)
            .await
            .unwrap();
        within("second client connection ends", client2_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_config_mut_updates_parts() {
    run(async {
        // Default server_config uses v1_config! with 0 bidi streams allowed.
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(ClientStarts::new(&labels));
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let mut input = configured(&mut incoming, &server.connection).await;

        let v1 = input.config_mut().part_mut::<v1::Part, _>();
        *Lookup::<Option<InitialMaxData>, _>::get_mut(&mut v1.transport_parameters) =
            Some(InitialMaxData::new(VarInt::from_u32(1 << 20)));
        *Lookup::<Option<InitialMaxStreamDataBidiRemote>, _>::get_mut(
            &mut v1.transport_parameters,
        ) = Some(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            1 << 20,
        )));
        *Lookup::<Option<InitialMaxStreamDataBidiLocal>, _>::get_mut(
            &mut v1.transport_parameters,
        ) = Some(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            1 << 20,
        )));
        *Lookup::<Option<InitialMaxStreamsBidi>, _>::get_mut(&mut v1.transport_parameters) =
            Some(InitialMaxStreamsBidi::new(StreamCount::new(1).unwrap()));

        let (server_conn, server_task) = start_server!(input);
        let client_layer = within("the client's layer", client_conn.established())
            .await
            .expect("the client's handshake completed");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(client_layer) });
        let server_layer = within("the server's layer", server_conn.established())
            .await
            .expect("the server's handshake completed");
        let request = read_request_and_answer!(server_layer);
        assert_eq!(request, EARLY_REQUEST);
        let answer = within("the client's exchange", client_exchange)
            .await
            .unwrap();
        assert_eq!(answer, EARLY_ANSWER);

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_connection_does_not_clone_endpoint_retry_policy() {
    use nitori_hetero::sum::inject;
    use sakuya_endpoint_v1::address_token::{NewTokenAddress, NewTokenIssuer as _};

    run(async {
        let clones = Arc::new(AtomicUsize::new(0));
        let token_clones = Arc::new(AtomicUsize::new(0));
        let validations = Arc::new(AtomicUsize::new(0));
        let tokens = TrackedTokens {
            inner: aead_tokens(),
            clones: Arc::clone(&token_clones),
            validations: Arc::clone(&validations),
        };
        let issuer = tokens.new_token_issuer();
        let config = HostPlan::new(
            server_config().connection,
            tokens,
            TrackedRetryPolicy {
                inner: LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
                ),
                clones: Arc::clone(&clones),
            },
        );

        let Listening {
            endpoint,
            connection,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), config);
        let service = tokio::task::spawn_local(service);
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);

        // Setup transfers the policy and tokens without cloning either.
        assert_eq!(clones.load(Ordering::Relaxed), 0);
        assert_eq!(token_clones.load(Ordering::Relaxed), 0);

        let peer = bind();
        let address_to_validate: PeerOf<Udp> = inject(peer.local_address());
        let token = issuer
            .issue(
                &address_to_validate,
                sakuya_wire_v1::header::VERSION,
                UtcDateTime::now(),
            )
            .unwrap();
        let link = within("a link to the server", peer.connect(address))
            .await
            .unwrap();
        send_on(
            &link,
            initial_with_token(&[0x0a; 8], &[0x5c; 4], &token, 1200),
        )
        .await;
        let input1 = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap()
            .configure::<TrackedServer>(connection.clone());
        assert_eq!(
            input1.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert_eq!(validations.load(Ordering::Relaxed), 1);

        send_on(&link, long_packet(true, &[0x0b; 8], &[0x5d; 4], 1200)).await;
        let input2 = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap()
            .configure::<TrackedServer>(connection);

        // The same token arrives late on a different attempt. The same
        // component checks it and the earlier acceptance still counts.
        let dcid = [0x0c; 8];
        let scid = [0x5e; 4];
        send_on(&link, long_packet(false, &dcid, &scid, 120)).await;
        let early = registered(&mut incoming).await;
        assert!(early.facts().born_from_zero_rtt);
        assert_eq!(validations.load(Ordering::Relaxed), 1);
        send_on(&link, initial_with_token(&dcid, &scid, &token, 1200)).await;
        let late = within("the Initial after 0-RTT", early.initial_arrived())
            .await
            .unwrap();
        assert_eq!(late.facts().token, ReturnedToken::InvalidNewToken);
        assert_eq!(validations.load(Ordering::Relaxed), 2);
        assert_eq!(token_clones.load(Ordering::Relaxed), 0);
        assert_eq!(
            clones.load(Ordering::Relaxed),
            0,
            "IncomingStart must not clone endpoint-level RetryPolicy"
        );
        // Compile-time contract: IncomingStart::config returns &ServerConnectionConfig.
        let _: &ServerConnectionConfig<ServerChoices, Parts, ServerStarts> = input1.config();
        drop((input1, input2, late, incoming));

        endpoint.close();
        within("the server's admission task ends", service)
            .await
            .unwrap();
        within("the server's binding driver ends", driver)
            .await
            .unwrap();
    });
}

#[test]
fn custom_readers_can_defer_windows_without_engine_steps() {
    use kasen_handshake::engine::CryptoLevel::{Handshake, OneRtt};
    use sakuya_connection::v1::{
        common_choices::{ClientHandshakeTypes, ServerHandshakeTypes},
        crypto::CryptoWindowState::{Pending, Refused},
    };

    #[derive(Clone)]
    struct Reader(usize);
    struct Start;

    impl ServerHandshakeTypes for Start {
        type Crypto = AwsLcBackend;
        type AlertError = !;
        type Target = ();
    }
    impl ClientHandshakeTypes for Start {
        type Crypto = AwsLcBackend;
        type AlertError = !;
    }
    impl ServerHandshakeConfig for Reader {
        type Start = Start;
        fn start(&self) -> Start {
            Start
        }
        fn crypto_requirements(&self) -> ServerCryptoReceiveCapacities {
            ServerCryptoReceiveCapacities {
                initial: self.0,
                handshake: 5000,
            }
        }
    }
    impl ClientHandshakeConfig for Reader {
        type Start = Start;
        type ServerName = ServerTarget;
        fn start(&self, _: &ServerTarget) -> Start {
            Start
        }
        fn crypto_requirements(&self) -> ClientCryptoReceiveCapacities {
            ClientCryptoReceiveCapacities {
                initial: self.0,
                handshake: 6000,
                one_rtt: 7000,
            }
        }
    }

    let mut server = ServerConnectionConfig::<ServerChoices, Parts, _>::new_initial(
        Reader(5000),
        5000,
        thresholds(),
        list![v1_config!(ServerChoices)],
    )
    .unwrap();
    let before = server.checked_crypto_receive();
    assert_eq!(server.initial_capacity(), 5000);
    assert_eq!(server.crypto_receive(), None);
    assert_eq!(before.window_state(Handshake), Pending);
    assert_eq!(before.window_state(OneRtt), Refused);
    assert!(server.set_handshake(Reader(5001)).is_err());
    assert_eq!(server.handshake().0, 5000);
    assert_eq!(server.checked_crypto_receive(), before);
    let mut client = ClientConfig::<ClientChoices, Parts, _, _, _>::new_initial(
        Reader(4096),
        4096,
        thresholds(),
        list![v1_config!(ClientChoices)],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap();
    assert_eq!(
        client.checked_crypto_receive().window_state(OneRtt),
        Pending
    );
    let mut grant = ClientHandshakeConfig::crypto_requirements(client.handshake());
    grant.one_rtt -= 1;
    assert!(client.set_crypto_receive(grant).is_err());
    assert_eq!(client.crypto_receive(), None);
    grant.one_rtt += 1;
    client.set_crypto_receive(grant).unwrap();
    assert_eq!(client.crypto_receive(), Some(grant));
}
