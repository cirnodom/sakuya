//! Scenario 5: Incompatible Version Negotiation reconnect & RFC 9368 §4 / §8
//! downgrade checks:
//! - Client sending V1 Initial to an `OnlyV2` server (`VersionRecognizer = V2`)
//!   receives Version Negotiation listing `[V2, reserved]` and closes with
//!   `CloseReason::VersionNegotiation { versions }`.
//! - Reconnect using `Outgoing::with_version_negotiation_args` (`reacted_to_vn = true`,
//!   `previous_vn_versions`):
//!   - (a) succeeds to the `OnlyV2` server;
//!   - (b) fails with `VERSION_NEGOTIATION_ERROR` (`0x11`) when a server advertises
//!     `fully_deployed = [V2, V1]` in `version_information` yet negotiates `V1`;
//!   - (c) succeeds against a pure RFC 9000 `v1::Part` server (RFC 9368 §8 exemption).

use super::*;

#[test]
fn incompatible_vn_reconnect_succeeds_detects_downgrade_and_allows_rfc9368_section8() {
    run(async {
        // Setup Server A: OnlyV2 (VersionRecognizer = V2).
        let mut s_v2_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(base_v1_config!(None), OnlyV2ServerArgs,)
                    .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_v2_cfg.offered_versions = vec![V2_VERSION];
        let server_v2 =
            spawn_server::<UdpV2, ServerOnlyV2>(s_v2_cfg, BindingDeclarations::default());
        let mut incoming_v2 = server_v2.endpoint.incoming();

        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
            )],
            WatchedAddressTokens::new(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let target = ServerTarget::from_host_name("example.com").unwrap();

        // 1) Client sends V1 Initial to OnlyV2 server -> VN response -> CloseReason::VersionNegotiation.
        let out1 = within(
            "connect 1",
            client_handle.connect(server_v2.address, target.clone()),
        )
        .await
        .unwrap();
        let c1_drv = Rc::new(RefCell::new(out1.start().unwrap()));
        let c1_conn = ConnectionHandle::new(c1_drv.clone());
        let c1_task = tokio::task::spawn_local(SharedConnectionDriver::new(c1_drv));

        let CloseReason::VersionNegotiation { versions } =
            within("client closes on VN", c1_conn.closed()).await
        else {
            panic!("expected CloseReason::VersionNegotiation");
        };
        assert!(
            versions.contains(&V2_VERSION),
            "VN must offer V2: {versions:?}"
        );
        within("c1 task", c1_task).await.unwrap();

        let selected = select_vn_version(&[V1OrV2::V2, V1OrV2::V1], &versions)
            .expect("client selects V2 from VN versions");
        assert_eq!(selected, V1OrV2::V2);

        // 2a) Second `connect` via `Outgoing::with_version_negotiation_args` -> succeeds to OnlyV2.
        let vn_vec = versions.to_vec();
        let out2 = within(
            "connect 2a",
            client_handle.connect(server_v2.address, target.clone()),
        )
        .await
        .unwrap()
        .with_version_negotiation_args(
            CompatibleV1V2ClientArgs::new(selected, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .with_reacted_to_vn(true)
                .with_previous_vn_versions(vn_vec.clone()),
        );
        assert!(out2.version_negotiation_args().reacted_to_vn());
        assert_eq!(
            out2.version_negotiation_args().previous_vn_versions(),
            Some(vn_vec.as_slice())
        );

        let c2_drv = Rc::new(RefCell::new(out2.start().unwrap()));
        let c2_conn = ConnectionHandle::new(c2_drv.clone());
        let c2_task = tokio::task::spawn_local(SharedConnectionDriver::new(c2_drv));

        let Some(Incoming::Terminable(half_v2)) = within("incoming v2", incoming_v2.next()).await
        else {
            panic!("server_v2 ended");
        };
        assert_eq!(half_v2.facts().version, V2_VERSION);
        let s2_drv = Rc::new(RefCell::new(half_v2.accept().unwrap()));
        let s2_conn = ConnectionHandle::new(s2_drv.clone());
        let s2_task = tokio::task::spawn_local(SharedConnectionDriver::new(s2_drv));

        exchange_bidi_streams!(&c2_conn, &s2_conn);

        c2_conn.close(AppClose(50));
        within("c2 closed", c2_conn.closed()).await;
        within("s2 closed", s2_conn.closed()).await;
        within("c2 task", c2_task).await.unwrap();
        within("s2 task", s2_task).await.unwrap();
        drop(incoming_v2);
        server_v2.endpoint.close();
        within("s_v2 reflow", server_v2.reflow).await.unwrap();
        within("s_v2 driver", server_v2.driver).await.unwrap();

        // 2b) Downgrade detection (RFC 9368 §4):
        //     Client with `reacted_to_vn = true, original = V1, acceptable = [V2, V1]`
        //     connects to a server that advertises `fully_deployed = [V2, V1]` in
        //     `version_information`, but selects/negotiates only `V1`!
        let mut s_dg_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::with_fully_deployed(
                        vec![V1OrV2::V1],
                        vec![V2_VERSION, V1_VERSION],
                    )
                    .unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_dg_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];
        s_dg_cfg.fully_deployed_versions = Some(vec![V2_VERSION, V1_VERSION]);
        let server_dg =
            spawn_server::<UdpV1V2, ServerCompat>(s_dg_cfg, BindingDeclarations::default());
        let mut incoming_dg = server_dg.endpoint.incoming();

        let out_dg = within(
            "connect 2b downgrade",
            client_handle.connect(server_dg.address, target.clone()),
        )
        .await
        .unwrap()
        .with_version_negotiation_args(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .with_reacted_to_vn(true)
                .with_previous_vn_versions(vec![V1_VERSION]),
        );
        let c_dg_drv = Rc::new(RefCell::new(out_dg.start().unwrap()));
        let c_dg_conn = ConnectionHandle::new(c_dg_drv.clone());
        let c_dg_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_dg_drv));

        let Some(Incoming::Terminable(half_dg)) = within("incoming dg", incoming_dg.next()).await
        else {
            panic!("server_dg ended");
        };
        let s_dg_drv = Rc::new(RefCell::new(half_dg.accept().unwrap()));
        let s_dg_conn = ConnectionHandle::new(s_dg_drv.clone());
        let s_dg_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_dg_drv));

        let dg_reason = within("client closes on downgrade", c_dg_conn.closed()).await;
        match dg_reason {
            CloseReason::Local(cause) => {
                let imm = cause.immediate_close().expect("transport immediate close");
                let ImmediateClose::Transport(t) = imm else {
                    panic!("expected transport close, got {imm:?}");
                };
                assert_eq!(t.code, VERSION_NEGOTIATION_ERROR);
            }
            other => panic!("expected Local close with VERSION_NEGOTIATION_ERROR, got {other:?}"),
        }
        within("server_dg sees close", s_dg_conn.closed()).await;
        within("c_dg task", c_dg_task).await.unwrap();
        within("s_dg task", s_dg_task).await.unwrap();
        drop(incoming_dg);
        server_dg.endpoint.close();
        within("s_dg reflow", server_dg.reflow).await.unwrap();
        within("s_dg driver", server_dg.driver).await.unwrap();

        // 2c) RFC 9368 §8 exemption:
        //     Client with `reacted_to_vn = true, original = V1, acceptable = [V2, V1]`
        //     connects to a pure RFC 9000 `v1::Part` server (which omits `version_information`)
        //     -> handshake and stream exchange succeed!
        let s_v1_cfg = ServerConfig::new(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![base_v1_config!(None)],
            aead_tokens(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        let server_v1 =
            spawn_server::<UdpV1, ServerPureV1>(s_v1_cfg, BindingDeclarations::default());
        let mut incoming_v1 = server_v1.endpoint.incoming();

        let out_v1 = within(
            "connect 2c pure v1",
            client_handle.connect(server_v1.address, target),
        )
        .await
        .unwrap()
        .with_version_negotiation_args(
            CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                .unwrap()
                .with_reacted_to_vn(true)
                .with_previous_vn_versions(vec![V1_VERSION]),
        );
        let c_v1_drv = Rc::new(RefCell::new(out_v1.start().unwrap()));
        let c_v1_conn = ConnectionHandle::new(c_v1_drv.clone());
        let c_v1_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_v1_drv));

        let Some(Incoming::Terminable(half_v1)) = within("incoming v1", incoming_v1.next()).await
        else {
            panic!("server_v1 ended");
        };
        let s_v1_drv = Rc::new(RefCell::new(half_v1.accept().unwrap()));
        let s_v1_conn = ConnectionHandle::new(s_v1_drv.clone());
        let s_v1_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_v1_drv));

        exchange_bidi_streams!(&c_v1_conn, &s_v1_conn);

        c_v1_conn.close(AppClose(51));
        within("c_v1 closed", c_v1_conn.closed()).await;
        within("s_v1 closed", s_v1_conn.closed()).await;
        within("c_v1 task", c_v1_task).await.unwrap();
        within("s_v1 task", s_v1_task).await.unwrap();
        drop(incoming_v1);
        server_v1.endpoint.close();
        client.close();
        within("s_v1 reflow", server_v1.reflow).await.unwrap();
        within("s_v1 driver", server_v1.driver).await.unwrap();
        within("c reflow", client_reflow).await.unwrap();
        within("c driver", client_driver).await.unwrap();
    });
}
