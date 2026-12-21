//! Scenarios 1 & 2:
//! - Pure v2 (`OnlyV2`) and `OnlyV1` <-> `v1::Part` UDP loopback handshakes + streams.
//! - Zero-RTT compatible `v1 -> v2` and `v2 -> v1` negotiation over UDP loopback,
//!   including distinct `offered_versions`, `ServerConfig::fully_deployed_versions`,
//!   `BindingDeclarations::fully_deployed_versions`, and `with_apply_fully_deployed`.

use super::*;

fn apply_deployed(args: &mut CompatibleV1V2ServerArgs, deployed: &[Version]) {
    *args = CompatibleV1V2ServerArgs::with_fully_deployed(
        args.acceptable().to_vec(),
        deployed.to_vec(),
    )
    .expect("deployed versions are valid");
}

#[test]
fn only_v2_server_and_client_handshake_and_exchange_streams_over_udp() {
    run(async {
        let s_log = ObservedEventsLog::new_handle();
        let c_log = ObservedEventsLog::new_handle();

        let mut s_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(Some(Arc::clone(&s_log))),
                    OnlyV2ServerArgs,
                )
                .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_cfg.offered_versions = vec![V2_VERSION];
        assert_eq!(s_cfg.offered_versions, vec![V2_VERSION]);

        let server = spawn_server::<UdpV2, ServerOnlyV2>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.endpoint.incoming();

        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(Some(Arc::clone(&c_log))),
                OnlyV2ClientArgs::new(),
            )],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV2, ClientOnlyV2>(c_cfg);

        let outgoing = within(
            "client takes link",
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let client_drv = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let client_conn = ConnectionHandle::new(client_drv.clone());
        let client_task = tokio::task::spawn_local(SharedConnectionDriver::new(client_drv));

        let Some(Incoming::Terminable(half)) = within("incoming", incoming.next()).await else {
            panic!("server ended before incoming arrived");
        };
        assert_eq!(half.facts().version, V2_VERSION);

        let server_drv = Rc::new(RefCell::new(half.accept().unwrap()));
        let server_conn = ConnectionHandle::new(server_drv.clone());
        let server_task = tokio::task::spawn_local(SharedConnectionDriver::new(server_drv));

        within("client handshake", client_conn.handshake_completed())
            .await
            .expect("client handshake");
        within("server handshake", server_conn.handshake_completed())
            .await
            .expect("server handshake");

        exchange_bidi_streams!(&client_conn, &server_conn);

        {
            let c = c_log.lock().unwrap();
            let s = s_log.lock().unwrap();
            assert!(
                c.sent_long_packets
                    .iter()
                    .all(|(_, ver)| *ver == V2_VERSION),
                "client sent non-v2 long packet: {:?}",
                c.sent_long_packets
            );
            assert!(
                s.sent_long_packets
                    .iter()
                    .all(|(_, ver)| *ver == V2_VERSION),
                "server sent non-v2 long packet: {:?}",
                s.sent_long_packets
            );
            let client_remote_vi = c.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(client_remote_vi.chosen_version(), V2_VERSION);
        }

        client_conn.close(AppClose(1));
        within("client closed", client_conn.closed()).await;
        within("server closed", server_conn.closed()).await;
        within("client task", client_task).await.unwrap();
        within("server task", server_task).await.unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server reflow", server.reflow).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client reflow", client_reflow).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}

#[test]
fn only_v1_interoperates_with_pure_v1_part_over_udp_both_directions() {
    run(async {
        // Direction A: Pure v1::Part client -> OnlyV1 server.
        let s_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![VersionNegotiationServerConfig::new(
                base_v1_config!(None),
                OnlyV1ServerArgs,
            )],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        let server = spawn_server::<UdpV1, ServerOnlyV1>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.endpoint.incoming();

        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![base_v1_config!(None)],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1, ClientPureV1>(c_cfg);

        let outgoing = within(
            "connect pure v1 -> OnlyV1",
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let c_drv = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let c_conn = ConnectionHandle::new(c_drv.clone());
        let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

        let Some(Incoming::Terminable(half)) = within("incoming", incoming.next()).await else {
            panic!("server ended");
        };
        assert_eq!(half.facts().version, V1_VERSION);
        let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
        let s_conn = ConnectionHandle::new(s_drv.clone());
        let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

        exchange_bidi_streams!(&c_conn, &s_conn);

        c_conn.close(AppClose(2));
        within("c closed", c_conn.closed()).await;
        within("s closed", s_conn.closed()).await;
        within("c task", c_task).await.unwrap();
        within("s task", s_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("s reflow", server.reflow).await.unwrap();
        within("s driver", server.driver).await.unwrap();
        within("c reflow", client_reflow).await.unwrap();
        within("c driver", client_driver).await.unwrap();

        // Direction B: OnlyV1 client -> Pure v1::Part server.
        let s2_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![base_v1_config!(None)],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        let server2 = spawn_server::<UdpV1, ServerPureV1>(s2_cfg, BindingDeclarations::default());
        let mut incoming2 = server2.endpoint.incoming();

        let c2_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(None),
                OnlyV1ClientArgs::new(),
            )],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client2, client2_handle, client2_reflow, client2_driver) =
            spawn_client::<UdpV1, ClientOnlyV1>(c2_cfg);

        let outgoing2 = within(
            "connect OnlyV1 -> pure v1",
            client2_handle.connect(
                server2.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let c2_drv = Rc::new(RefCell::new(outgoing2.start().unwrap()));
        let c2_conn = ConnectionHandle::new(c2_drv.clone());
        let c2_task = tokio::task::spawn_local(SharedConnectionDriver::new(c2_drv));

        let Some(Incoming::Terminable(half2)) = within("incoming2", incoming2.next()).await else {
            panic!("server2 ended");
        };
        assert_eq!(half2.facts().version, V1_VERSION);
        let s2_drv = Rc::new(RefCell::new(half2.accept().unwrap()));
        let s2_conn = ConnectionHandle::new(s2_drv.clone());
        let s2_task = tokio::task::spawn_local(SharedConnectionDriver::new(s2_drv));

        exchange_bidi_streams!(&c2_conn, &s2_conn);

        c2_conn.close(AppClose(3));
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();
        drop(incoming2);
        server2.endpoint.close();
        client2.close();
        within("s2 reflow", server2.reflow).await.unwrap();
        within("s2 driver", server2.driver).await.unwrap();
        within("c2 reflow", client2_reflow).await.unwrap();
        within("c2 driver", client2_driver).await.unwrap();
    });
}

#[test]
fn compatible_v1_to_v2_upgrades_zero_rtt_and_reflects_binding_fully_deployed_versions() {
    run(async {
        let extra_deployed = Version::new(0x0000_0002);
        let server_deployed = vec![V1_VERSION];
        let binding_override_deployed = vec![V2_VERSION, V1_VERSION, extra_deployed];

        let mut s_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
                .with_apply_fully_deployed(apply_deployed)
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];
        s_cfg.fully_deployed_versions = Some(server_deployed.clone());

        let (server, server_reflow) =
            Endpoint::<UdpV1V2, ServerCompat, NoClient>::new(endpoint_config::<
                UdpV1V2,
                ServerCompat,
                NoClient,
            >(s_cfg, ()))
            .unwrap();
        let server_reflow = tokio::task::spawn_local(server_reflow);

        // Binding 1: declares custom `fully_deployed_versions`.
        let sock1 = bind();
        let addr1 = sock1.local_address();
        let (_h1, drv1) = server
            .add_accepting_binding(
                sock1,
                BindingDeclarations {
                    transport_validated: false,
                    offered_versions: None,
                    fully_deployed_versions: Some(binding_override_deployed.clone()),
                },
            )
            .unwrap();
        let drv1 = tokio::task::spawn_local(drv1);

        // Binding 2: no override -> inherits ServerConfig::fully_deployed_versions.
        let sock2 = bind();
        let addr2 = sock2.local_address();
        let (_h2, drv2) = server
            .add_accepting_binding(sock2, BindingDeclarations::default())
            .unwrap();
        let drv2 = tokio::task::spawn_local(drv2);

        let mut incoming = server.incoming();

        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap(),
            )],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);

        // Connection 1 -> Binding 1 (override).
        let c1_log = ObservedEventsLog::new_handle();
        let mut out1 = within(
            "connect to binding 1",
            client_handle.connect(addr1, ServerTarget::from_host_name("example.com").unwrap()),
        )
        .await
        .unwrap();
        out1.config_mut()
            .part_mut::<VersionNegotiationPart<CompatibleV1V2>, _>()
            .connection
            .events = ObservedEventsConfig(Some(Arc::clone(&c1_log)));
        let c1_drv = Rc::new(RefCell::new(out1.start().unwrap()));
        let c1_conn = ConnectionHandle::new(c1_drv.clone());
        let c1_task = tokio::task::spawn_local(SharedConnectionDriver::new(c1_drv));

        let Some(Incoming::Terminable(half1)) = within("incoming1", incoming.next()).await else {
            panic!("server ended");
        };
        assert_eq!(half1.facts().version, V1_VERSION);
        assert_eq!(
            half1.fully_deployed_versions(),
            binding_override_deployed.as_slice()
        );

        let s1_drv = Rc::new(RefCell::new(half1.accept().unwrap()));
        let s1_conn = ConnectionHandle::new(s1_drv.clone());
        let s1_task = tokio::task::spawn_local(SharedConnectionDriver::new(s1_drv));

        exchange_bidi_streams!(&c1_conn, &s1_conn);

        {
            let log = c1_log.lock().unwrap();
            assert_eq!(
                log.sent_long_packets
                    .iter()
                    .find(|(lvl, _)| *lvl == EncryptionLevel::Initial)
                    .map(|(_, v)| *v),
                Some(V1_VERSION),
                "first Initial must be V1"
            );
            assert!(
                log.received_long_packets
                    .iter()
                    .all(|(_, v)| *v == V2_VERSION),
                "server must immediately reply in V2 without extra RTT: {:?}",
                log.received_long_packets
            );
            assert!(
                log.sent_long_packets
                    .iter()
                    .any(|(lvl, v)| *lvl == EncryptionLevel::Handshake && *v == V2_VERSION),
                "client must send Handshake in V2: {:?}",
                log.sent_long_packets
            );
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V2_VERSION);
            assert_eq!(
                server_vi.available_versions(),
                binding_override_deployed.as_slice()
            );
        }

        // Connection 2 -> Binding 2 (inherits ServerConfig::fully_deployed_versions).
        let c2_log = ObservedEventsLog::new_handle();
        let mut out2 = within(
            "connect to binding 2",
            client_handle.connect(addr2, ServerTarget::from_host_name("example.com").unwrap()),
        )
        .await
        .unwrap();
        out2.config_mut()
            .part_mut::<VersionNegotiationPart<CompatibleV1V2>, _>()
            .connection
            .events = ObservedEventsConfig(Some(Arc::clone(&c2_log)));
        let c2_drv = Rc::new(RefCell::new(out2.start().unwrap()));
        let c2_conn = ConnectionHandle::new(c2_drv.clone());
        let c2_task = tokio::task::spawn_local(SharedConnectionDriver::new(c2_drv));

        let Some(Incoming::Terminable(half2)) = within("incoming2", incoming.next()).await else {
            panic!("server ended");
        };
        assert_eq!(half2.fully_deployed_versions(), server_deployed.as_slice());
        let s2_drv = Rc::new(RefCell::new(half2.accept().unwrap()));
        let s2_conn = ConnectionHandle::new(s2_drv.clone());
        let s2_task = tokio::task::spawn_local(SharedConnectionDriver::new(s2_drv));

        within("c2 handshake", c2_conn.handshake_completed())
            .await
            .unwrap();
        within("s2 handshake", s2_conn.handshake_completed())
            .await
            .unwrap();
        {
            let log = c2_log.lock().unwrap();
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V2_VERSION);
            assert_eq!(server_vi.available_versions(), server_deployed.as_slice());
        }

        c1_conn.close(AppClose(10));
        c2_conn.close(AppClose(11));
        within("c1 closed", c1_conn.closed()).await;
        within("s1 closed", s1_conn.closed()).await;
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c1 task", c1_task).await.unwrap();
        within("s1 task", s1_task).await.unwrap();
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();

        drop(incoming);
        server.close();
        client.close();
        within("server reflow", server_reflow).await.unwrap();
        within("drv1", drv1).await.unwrap();
        within("drv2", drv2).await.unwrap();
        within("client reflow", client_reflow).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}

#[test]
fn compatible_v2_to_v1_downgrades_zero_rtt_and_exchanges_streams() {
    use sakuya_endpoint_v1::part::{
        ConnectionFacts, EndpointBasePart, EndpointMarker, EndpointPart, PartConnectionArgsOf,
    };
    use sakuya_recovery_v1::receive_journals::MaxAckRanges;
    use smallvec::SmallVec;

    // The real version-negotiating root consumes its start values first.
    // Keep the original connection composition and inspect what remains.
    type Root = VersionNegotiationPart<CompatibleV1V2>;
    type Protocol = List![CompatibleV1V2Part];
    struct CheckStart;

    impl EndpointMarker for CheckStart {
        type Connection = CompatibleV1V2Part;
    }

    impl EndpointPart<ClientChoicesCompat, Protocol> for CheckStart {
        type Config = <Root as EndpointPart<ClientChoicesCompat, Protocol>>::Config;

        fn connection_args(
            config: Self::Config,
            facts: &mut ConnectionFacts<ClientChoicesCompat, V1OrV2>,
        ) -> PartConnectionArgsOf<Self, ClientChoicesCompat, Protocol> {
            let args = <Root as EndpointPart<ClientChoicesCompat, Protocol>>::connection_args(
                config, facts,
            );
            assert_eq!(facts.client_initial_version(), V2_VERSION);
            assert_eq!(facts.original_version(), None);
            assert_eq!(facts.fully_deployed_versions(), None);
            args
        }
    }

    impl EndpointBasePart<ClientChoicesCompat, Protocol> for CheckStart {
        fn original_version(config: &Self::Config) -> Version {
            <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::original_version(config)
        }

        fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]> {
            <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::route_versions(config)
        }

        fn first_flight_limits(config: &Self::Config) -> (MaxAckRanges, usize, usize) {
            <Root as EndpointBasePart<ClientChoicesCompat, Protocol>>::first_flight_limits(config)
        }
    }

    type CheckedClient = ConnectingClient<
        ClientCompatComp,
        List![CheckStart],
        ClientStarts,
        WatchedAddressTokens,
        ContinueOnRetry,
    >;

    run(async {
        let c_log = ObservedEventsLog::new_handle();

        let mut s_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];

        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.endpoint.incoming();

        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(Some(Arc::clone(&c_log))),
                CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
            )],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1V2, CheckedClient>(c_cfg);

        let outgoing = within(
            "connect v2 -> v1",
            client_handle.connect(
                server.address,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let c_drv = Rc::new(RefCell::new(outgoing.start().unwrap()));
        let c_conn = ConnectionHandle::new(c_drv.clone());
        let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

        let Some(Incoming::Terminable(half)) = within("incoming", incoming.next()).await else {
            panic!("server ended");
        };
        assert_eq!(half.facts().version, V2_VERSION);
        let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
        let s_conn = ConnectionHandle::new(s_drv.clone());
        let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

        exchange_bidi_streams!(&c_conn, &s_conn);

        {
            let log = c_log.lock().unwrap();
            assert_eq!(
                log.sent_long_packets
                    .iter()
                    .find(|(lvl, _)| *lvl == EncryptionLevel::Initial)
                    .map(|(_, v)| *v),
                Some(V2_VERSION),
                "client first Initial must be V2"
            );
            assert!(
                log.received_long_packets
                    .iter()
                    .all(|(_, v)| *v == V1_VERSION),
                "server must immediately reply in V1: {:?}",
                log.received_long_packets
            );
            assert!(
                log.sent_long_packets
                    .iter()
                    .any(|(lvl, v)| *lvl == EncryptionLevel::Handshake && *v == V1_VERSION),
                "client must downgrade to V1 for Handshake: {:?}",
                log.sent_long_packets
            );
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V1_VERSION);
        }

        c_conn.close(AppClose(4));
        within("c closed", c_conn.closed()).await;
        within("s closed", s_conn.closed()).await;
        within("c task", c_task).await.unwrap();
        within("s task", s_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("s reflow", server.reflow).await.unwrap();
        within("s driver", server.driver).await.unwrap();
        within("c reflow", client_reflow).await.unwrap();
        within("c driver", client_driver).await.unwrap();
    });
}

#[test]
fn a_queued_version_reply_keeps_the_offer_after_the_binding_driver_stops() {
    use core::{
        future::poll_fn,
        pin::Pin,
        sync::atomic::AtomicBool,
        task::{Context, Poll, Waker},
    };
    use sakuya_wire::header::codec::{read_long_header, read_version_negotiation};
    use sakuya_wire_v1::{connection_id::ConnectionId, header::is_reserved_version};
    use std::task::Wake;
    use tokio::net::UdpSocket;

    struct Posted(AtomicBool);

    impl Wake for Posted {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    run(async {
        let mut config = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        config.offered_versions = vec![V1_VERSION];
        let (endpoint, mut reflow) =
            Endpoint::<UdpV1V2, ServerCompat, NoClient>::new(endpoint_config::<
                UdpV1V2,
                ServerCompat,
                NoClient,
            >(config, ()))
            .unwrap();
        let binding = bind();
        let address = binding.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(
                binding,
                BindingDeclarations {
                    offered_versions: Some(vec![V2_VERSION, V1_VERSION]),
                    ..Default::default()
                },
            )
            .unwrap();

        // Arm the response queue. The only input is a datagram of an
        // unsupported version. Keep reflow suspended until the driver drops.
        let posted = Arc::new(Posted(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&posted));
        assert!(
            Pin::new(&mut reflow)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!posted.0.load(Ordering::Acquire));
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mut packet = super::security_regressions::build_unencrypted_long_packet(
            V1,
            true,
            ConnectionId::new(&[0x71; 8]).unwrap(),
            ConnectionId::new(&[0x72; 8]).unwrap(),
            1200,
        );
        packet[1..5].copy_from_slice(&Version::new(0x1a2a_3a4a).to_be_bytes());
        assert_eq!(peer.send_to(&packet, address).await.unwrap(), packet.len());
        let mut driver = Box::pin(driver);
        within(
            "the binding posts the response",
            poll_fn(|cx| {
                assert!(driver.as_mut().poll(cx).is_pending());
                if posted.0.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await;
        drop(driver);

        let reflow = tokio::task::spawn_local(reflow);
        let mut bytes = [0; 1500];
        let (len, source) = within("the queued reply", peer.recv_from(&mut bytes))
            .await
            .unwrap();
        assert_eq!(source, address);
        let mut input = &bytes[..len];
        let header = read_long_header(&mut input).unwrap();
        let reply = read_version_negotiation(&mut input, header).unwrap();
        let mut versions = reply.supported_versions();
        assert_eq!(versions.next(), Some(V2_VERSION));
        assert_eq!(versions.next(), Some(V1_VERSION));
        assert!(is_reserved_version(versions.next().unwrap()));
        assert_eq!(versions.next(), None);
        endpoint.close();
        within("reflow stops", reflow).await.unwrap();
    });
}
