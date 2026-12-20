//! Splitting `ServerConnectionConfig` out of `ServerConfig` and modifying it
//! per incoming connection.

use std::sync::atomic::AtomicUsize;

use nitori_hetero::list::Lookup;
use sakuya_endpoint_v1::config::{
    EndpointRole, InvalidEndpointConfigError, ServerConnectionConfig,
};
use sakuya_endpoint_v1::incoming::{AcceptIncomingError, PassthroughHandoffError};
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

/// Wrapper with an explicit `Clone` counter to prove `TerminableIncoming`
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

type TrackedServer =
    AcceptingServer<ServerComposition, Parts, ServerStarts, TrackedTokens, TrackedRetryPolicy>;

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
    assert_eq!(connection.crypto_receive(), larger_capacities);
    assert!(!connection.keep_first_flight_layout);

    assert!(matches!(
        connection.set_crypto_receive(small_capacities),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), larger_capacities);

    // ClientCertServerStarts requires >= 65540 bytes at Handshake level, so
    // lowering to handshake: 4096 fails and leaves capacities unchanged.
    assert!(matches!(
        connection.set_crypto_receive(valid_capacities),
        Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
            role: EndpointRole::Server,
            ..
        })
    ));
    assert_eq!(connection.crypto_receive(), larger_capacities);

    let custom_capacities = ServerCryptoReceiveCapacities {
        initial: 24 * 1024,
        handshake: 96 * 1024,
    };
    connection.set_crypto_receive(custom_capacities).unwrap();
    assert_eq!(connection.crypto_receive(), custom_capacities);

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

    let server_config = ServerConfig::from_parts(
        connection,
        aead_tokens(),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
    );
    assert!(server_config.connection.keep_first_flight_layout);
    assert_eq!(
        server_config.offered_versions,
        vec![sakuya_wire_v1::header::VERSION]
    );
    assert_eq!(server_config.receive_queue_byte_capacity, 256 * 1024);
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
        LoadStatelessRetryPolicy,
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
        let config = ServerConfig::from_parts(
            config_for(16 * 1024, 16 * 1024 + 4),
            aead_tokens(),
            LoadStatelessRetryPolicy::default(),
        );
        let (server, reflow) =
            Endpoint::<Udp, CountedServer, NoClient>::new(endpoint_config(config, ())).unwrap();
        let server_reflow = tokio::task::spawn_local(reflow);
        let socket = bind();
        let address = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);
        let mut incoming = server.incoming();

        let labels = Arc::new(RecordedLabels::default());
        let (client, reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
                .unwrap();
        let client_reflow = tokio::task::spawn_local(reflow);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(handle, address);
        let half = next_incoming!(incoming);
        let (hello, mut half) = within("read the complete ClientHello", half.read_client_hello())
            .await
            .unwrap();
        assert!(!hello.encoded().encoded().is_empty());
        let original = half.config().crypto_receive();
        let original_limit = half.config().handshake().limits().client_hello;
        let original_calls = Arc::clone(&half.config().handshake().calls);
        assert_eq!(original.initial, 16 * 1024 + 4);
        assert_eq!(original_calls.load(Ordering::Relaxed), 0);

        // Raising only the handshake requirement is still invalid.
        let replacement = config_for(32 * 1024, 32 * 1024 + 4);
        let replacement_calls = Arc::clone(&replacement.handshake().calls);
        assert!(matches!(
            half.config_mut()
                .set_handshake(replacement.handshake().clone()),
            Err(InvalidEndpointConfigError::CryptoReceiveCapacity {
                role: EndpointRole::Server,
                ..
            })
        ));
        assert_eq!(half.config().crypto_receive(), original);
        assert_eq!(
            half.config().handshake().limits().client_hello,
            original_limit
        );
        assert!(Arc::ptr_eq(
            &half.config().handshake().calls,
            &original_calls
        ));

        // The complete replacement explicitly budgets the larger Initial
        // window and starts only its own engine, with the preread ClientHello.
        *half.config_mut() = replacement;
        assert_eq!(replacement_calls.load(Ordering::Relaxed), 0);
        let (accepted, server_task) = accept!(half);
        assert_eq!(replacement_calls.load(Ordering::Relaxed), 1);
        within("both handshakes complete", async {
            connection.handshake_completed().await.unwrap();
            accepted.handshake_completed().await.unwrap();
        })
        .await;
        connection.close(AppClose(0));
        within("both connections end", async {
            connection.closed().await;
            accepted.closed().await;
            task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        drop(incoming);
        server.close();
        client.close();
        within("both endpoints stop", async {
            server_reflow.await.unwrap();
            server_driver.await.unwrap();
            client_reflow.await.unwrap();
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
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, client_reflow) = Endpoint::<Udp, NoServer, Client>::new(endpoint_config(
            (),
            resuming_client_config(ClientStarts::new(&labels)),
        ))
        .unwrap();
        let client_reflow = tokio::task::spawn_local(client_reflow);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(client_handle, server.address);
        let Some(Incoming::Terminable(mut half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };

        let fine = Duration::from_micros(100);
        let fine = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            fine,
            fine,
        )
        .unwrap();
        half.config_mut().set_loss_thresholds(fine);
        let Err(AcceptIncomingError::TimerGranularity { mut half, source }) = half.accept() else {
            panic!("thresholds finer than the clock accept no connection");
        };
        assert_eq!(source.clock_granularity(), Duration::from_millis(1));

        half.config_mut().set_loss_thresholds(thresholds());
        let (server_conn, server_task) = accept!(half);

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
        let (reflow, driver) = server.drivers;
        within("the server's drivers end", async {
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
        within("the client's reflow driver ends", client_reflow)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_config_mut_updates_keep_first_flight_layout() {
    run(async {
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, client_reflow) = Endpoint::<Udp, NoServer, Client>::new(endpoint_config(
            (),
            resuming_client_config(ClientStarts::new(&labels)),
        ))
        .unwrap();
        let client_reflow = tokio::task::spawn_local(client_reflow);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client1_conn, client1_task) = connect!(client_handle, server.address);

        let Some(Incoming::Terminable(mut half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };
        assert!(!half.config().keep_first_flight_layout);
        half.config_mut().keep_first_flight_layout = true;
        let (_hello, half) = within("the ClientHello is read", half.read_client_hello())
            .await
            .unwrap();
        let handoff = half
            .into_passthrough_handoff()
            .expect("enabling keep_first_flight_layout on TerminableIncoming produces a layout");
        drop(handoff);
        // Contrast: without enabling it, PassthroughHandoffError::NoLayout is produced.
        let (client2_conn, client2_task) = connect!(client_handle, server.address);
        let Some(Incoming::Terminable(half2)) =
            within("the second incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before the second connection comes");
        };
        assert!(!half2.config().keep_first_flight_layout);
        let (_hello2, half2) = within("the second ClientHello is read", half2.read_client_hello())
            .await
            .unwrap();
        assert!(matches!(
            half2.into_passthrough_handoff(),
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
        let (reflow, driver) = server.drivers;
        within("the server's drivers end", async {
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
        within("the client's reflow driver ends", client_reflow)
            .await
            .unwrap();
    });
}

#[test]
fn incoming_config_mut_updates_parts() {
    run(async {
        // Default server_config uses v1_config! with 0 bidi streams allowed.
        let server = server();
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, client_reflow) = Endpoint::<Udp, NoServer, Client>::new(endpoint_config(
            (),
            resuming_client_config(ClientStarts::new(&labels)),
        ))
        .unwrap();
        let client_reflow = tokio::task::spawn_local(client_reflow);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(client_handle, server.address);
        let Some(Incoming::Terminable(mut half)) =
            within("an incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before a connection comes");
        };

        let v1 = half.config_mut().part_mut::<v1::Part, _>();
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

        let (server_conn, server_task) = accept!(half);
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
        let (reflow, driver) = server.drivers;
        within("the server's drivers end", async {
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
        within("the client's reflow driver ends", client_reflow)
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
        let config = ServerConfig::new(
            ServerStarts::new(false),
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![v1_config!(ServerChoices)],
            tokens,
            TrackedRetryPolicy {
                inner: LoadStatelessRetryPolicy::new(
                    CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
                ),
                clones: Arc::clone(&clones),
            },
        )
        .unwrap();

        let (endpoint, reflow) =
            Endpoint::<Udp, TrackedServer, NoClient>::new(endpoint_config(config, ())).unwrap();
        let reflow = tokio::task::spawn_local(reflow);
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let mut incoming = endpoint.incoming();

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
        let Some(Incoming::Terminable(half1)) =
            within("first incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before first connection comes");
        };
        assert_eq!(
            half1.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        assert_eq!(validations.load(Ordering::Relaxed), 1);

        send_on(&link, long_packet(true, &[0x0b; 8], &[0x5d; 4], 1200)).await;
        let Some(Incoming::Terminable(half2)) =
            within("second incoming connection", incoming.next()).await
        else {
            panic!("the server endpoint ends before second connection comes");
        };

        // The same token arrives late on a different attempt. The same
        // component checks it and the earlier acceptance still counts.
        let dcid = [0x0c; 8];
        let scid = [0x5e; 4];
        send_on(&link, long_packet(false, &dcid, &scid, 120)).await;
        let early = next_incoming!(incoming);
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
            "TerminableIncoming must not clone endpoint-level RetryPolicy"
        );
        // Compile-time contract: TerminableIncoming::config returns &ServerConnectionConfig.
        let _: &ServerConnectionConfig<ServerChoices, Parts, ServerStarts> = half1.config();
        drop((half1, half2, late, incoming));

        endpoint.close();
        within("the server's reflow driver ends", reflow)
            .await
            .unwrap();
        within("the server's binding driver ends", driver)
            .await
            .unwrap();
    });
}
