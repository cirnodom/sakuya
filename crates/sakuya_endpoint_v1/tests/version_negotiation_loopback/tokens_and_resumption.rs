//! Scenario 4: Cross-version `NEW_TOKEN` and TLS session ticket isolation:
//! - V1 handshake yields V1 `NEW_TOKEN` and V1 TLS ticket.
//! - A subsequent V2 connection from the same client does NOT take V1's `NEW_TOKEN`
//!   or TLS ticket.
//! - A `v1 -> v2` compatible upgrade yields both `NEW_TOKEN` and TLS ticket under `V2`
//!   scope; a subsequent `original = V2` reconnect takes that `NEW_TOKEN` (validating
//!   address directly, bypassing `ForceUnlessValidated` Retry) AND hits the V2 TLS
//!   ticket for 0-RTT data exchange.
//! - Injecting a V1-issued `NEW_TOKEN` into a V2 Initial yields `InvalidNewToken`
//!   (treated as absent: unvalidated / triggers Retry).

use super::*;
use sakuya_connection::v1::application_handles::{
    established_layer::{AcceptStreams as _, OpenStreams as _},
    stream::StreamWrite as _,
};
use sakuya_endpoint_v1::address_token::NewTokenIssuer as _;
use time::UtcDateTime;

const ZERO_RTT_REQ: &[u8] = b"v2-0rtt-early-req";
const ZERO_RTT_RSP: &[u8] = b"v2-0rtt-early-rsp";

#[test]
fn new_token_and_tls_ticket_are_isolated_across_v1_and_v2_and_rekeyed_on_v1_to_v2_upgrade() {
    run(async {
        let server_tokens = aead_tokens();
        let mut s_cfg = ServerConfig::new(
            ServerStarts::new(true),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            server_tokens.clone(),
            TestRetryPolicy::ForceUnlessValidated,
        )
        .unwrap();
        s_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.endpoint.incoming();

        let shared_client_starts = ClientStarts::new();
        let shared_client_tokens = WatchedAddressTokens::new();
        let mut ticket_rx = shared_client_starts.tickets.stored.subscribe();
        let mut token_rx = shared_client_tokens.inserted.subscribe();

        let c_cfg = ClientConfig::new(
            shared_client_starts.clone(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1]).unwrap(),
            )],
            shared_client_tokens.clone(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let target = ServerTarget::from_host_name("example.com").unwrap();

        // 1) Pure V1 connection -> stores V1 NEW_TOKEN + V1 TLS ticket.
        {
            let out = within(
                "v1 connect",
                client_handle.connect(server.address, target.clone()),
            )
            .await
            .unwrap();
            let c_drv = Rc::new(RefCell::new(out.start().unwrap()));
            let c_conn = ConnectionHandle::new(c_drv.clone());
            let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

            let Some(Incoming::Terminable(half)) = within("v1 incoming", incoming.next()).await
            else {
                panic!("server ended");
            };
            assert_eq!(half.facts().version, V1_VERSION);
            assert!(matches!(half.facts().token, ReturnedToken::Retry { .. }));
            let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
            let s_conn = ConnectionHandle::new(s_drv.clone());
            let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

            within("v1 c handshake", c_conn.handshake_completed())
                .await
                .unwrap();
            within("v1 s handshake", s_conn.handshake_completed())
                .await
                .unwrap();
            within("v1 ticket stored", ticket_rx.wait_for(|&n| n >= 1))
                .await
                .unwrap();
            within("v1 NEW_TOKEN stored", token_rx.wait_for(|&n| n >= 1))
                .await
                .unwrap();

            c_conn.close(AppClose(30));
            within("v1 c closed", c_conn.closed()).await;
            within("v1 s closed", s_conn.closed()).await;
            within("v1 c task", c_task).await.unwrap();
            within("v1 s task", s_task).await.unwrap();
        }

        let token_ops = shared_client_tokens.take_ops();
        assert!(
            token_ops
                .iter()
                .any(|op| { op.op == TokenOpKind::Insert && op.version == V1_VERSION && op.hit })
        );
        let ticket_ops = shared_client_starts.tickets.take_ops();
        assert!(ticket_ops.iter().any(|op| {
            op.op == TicketOpKind::Store && op.scope == version_resumption_scope(V1_VERSION)
        }));

        // 2) Same client connects with original = V2 -> must NOT take V1 NEW_TOKEN or V1 TLS ticket.
        {
            let mut out = within(
                "v2 connect",
                client_handle.connect(server.address, target.clone()),
            )
            .await
            .unwrap();
            out.set_client_version_args(
                CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2]).unwrap(),
            );
            let c_drv = Rc::new(RefCell::new(out.start().unwrap()));
            let c_conn = ConnectionHandle::new(c_drv.clone());
            let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

            assert!(
                within("v2 early", c_conn.early()).await.unwrap().is_none(),
                "V2 connection must not offer 0-RTT from V1 ticket"
            );

            // Since V1 NEW_TOKEN was NOT taken for V2, ForceUnlessValidated sends a Retry.
            let Some(Incoming::Terminable(half)) = within("v2 incoming", incoming.next()).await
            else {
                panic!("server ended");
            };
            assert_eq!(half.facts().version, V2_VERSION);
            assert!(
                matches!(half.facts().token, ReturnedToken::Retry { .. }),
                "expected Retry when no V2 NEW_TOKEN exists, got {:?}",
                half.facts().token
            );

            let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
            let s_conn = ConnectionHandle::new(s_drv.clone());
            let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

            let facts = within("v2 c handshake", c_conn.handshake_completed())
                .await
                .unwrap();
            assert_eq!(facts.early_data, EarlyDataOutcome::NotOffered);
            let s_facts = within("v2 s handshake", s_conn.handshake_completed())
                .await
                .unwrap();
            assert!(!s_facts.resumed);

            // Wait for V2 ticket & NEW_TOKEN, then drain them so step 3 starts clean from v1->v2.
            let cur_tickets = *ticket_rx.borrow();
            let cur_tokens = *token_rx.borrow();
            within("v2 ticket stored", ticket_rx.wait_for(|&n| n > cur_tickets))
                .await
                .unwrap();
            within("v2 token stored", token_rx.wait_for(|&n| n > cur_tokens))
                .await
                .unwrap();

            c_conn.close(AppClose(31));
            within("v2 c closed", c_conn.closed()).await;
            within("v2 s closed", s_conn.closed()).await;
            within("v2 c task", c_task).await.unwrap();
            within("v2 s task", s_task).await.unwrap();
        }

        let token_ops = shared_client_tokens.take_ops();
        assert!(
            token_ops
                .iter()
                .any(|op| { op.op == TokenOpKind::Take && op.version == V2_VERSION && !op.hit })
        );
        let ticket_ops = shared_client_starts.tickets.take_ops();
        assert!(ticket_ops.iter().any(|op| {
            op.op == TicketOpKind::Take
                && op.scope == version_resumption_scope(V2_VERSION)
                && !op.hit
        }));

        // Drain all existing V1 and V2 tokens/tickets before testing v1 -> v2 upgrade issuance.
        while shared_client_tokens
            .inner
            .take(&target, V1_VERSION)
            .is_some()
        {}
        while shared_client_tokens
            .inner
            .take(&target, V2_VERSION)
            .is_some()
        {}
        let _ = shared_client_starts
            .tickets
            .tickets
            .take(&target, &version_resumption_scope(V1_VERSION));
        let _ = shared_client_starts
            .tickets
            .tickets
            .take(&target, &version_resumption_scope(V2_VERSION));
        shared_client_tokens.take_ops();
        shared_client_starts.tickets.take_ops();

        // 3) Connect with v1 -> v2 upgrade: server issues NEW_TOKEN and TLS ticket under V2 scope.
        {
            let mut out = within(
                "v1->v2 connect",
                client_handle.connect(server.address, target.clone()),
            )
            .await
            .unwrap();
            out.set_client_version_args(
                CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap(),
            );
            let c_drv = Rc::new(RefCell::new(out.start().unwrap()));
            let c_conn = ConnectionHandle::new(c_drv.clone());
            let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

            let Some(Incoming::Terminable(half)) = within("v1->v2 incoming", incoming.next()).await
            else {
                panic!("server ended");
            };
            let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
            let s_conn = ConnectionHandle::new(s_drv.clone());
            let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

            within("v1->v2 c handshake", c_conn.handshake_completed())
                .await
                .unwrap();
            within("v1->v2 s handshake", s_conn.handshake_completed())
                .await
                .unwrap();
            let cur_tickets = *ticket_rx.borrow();
            let cur_tokens = *token_rx.borrow();
            within(
                "v1->v2 ticket stored",
                ticket_rx.wait_for(|&n| n > cur_tickets),
            )
            .await
            .unwrap();
            within(
                "v1->v2 token stored",
                token_rx.wait_for(|&n| n > cur_tokens),
            )
            .await
            .unwrap();

            c_conn.close(AppClose(32));
            within("v1->v2 c closed", c_conn.closed()).await;
            within("v1->v2 s closed", s_conn.closed()).await;
            within("v1->v2 c task", c_task).await.unwrap();
            within("v1->v2 s task", s_task).await.unwrap();
        }

        let upgrade_tokens = shared_client_tokens.take_ops();
        assert!(
            upgrade_tokens
                .iter()
                .any(|op| { op.op == TokenOpKind::Insert && op.version == V2_VERSION && op.hit })
        );
        let upgrade_tickets = shared_client_starts.tickets.take_ops();
        assert!(upgrade_tickets.iter().any(|op| {
            op.op == TicketOpKind::Store && op.scope == version_resumption_scope(V2_VERSION)
        }));

        // 4) Reconnect with original = V2 -> uses V2 NEW_TOKEN (no Retry!) AND V2 ticket (0-RTT!).
        {
            let mut out = within(
                "v2 0-RTT reconnect",
                client_handle.connect(server.address, target.clone()),
            )
            .await
            .unwrap();
            out.set_client_version_args(
                CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2]).unwrap(),
            );
            let c_drv = Rc::new(RefCell::new(out.start().unwrap()));
            let c_conn = ConnectionHandle::new(c_drv.clone());
            let c_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_drv));

            let early = within("v2 client early", c_conn.early())
                .await
                .unwrap()
                .expect("V2 connection offers 0-RTT using V2 ticket");
            let early_exchange = tokio::task::spawn_local(async move {
                let (mut ew, mut er) = within("open 0rtt bi", early.open_bi()).await.unwrap();
                within(
                    "write 0rtt",
                    ew.write_all_unpin(Bytes::from_static(ZERO_RTT_REQ), ()),
                )
                .await
                .unwrap();
                ew.close().unwrap();
                let mut rsp = Vec::new();
                while let Some(chunk) = within(
                    "read 0rtt rsp",
                    er.read_chunk_unpin(NonZeroUsize::new(64).unwrap()),
                )
                .await
                .unwrap()
                {
                    rsp.extend_from_slice(chunk.chunk.as_ref());
                }
                rsp
            });

            let Some(Incoming::Terminable(half)) =
                within("v2 0-RTT incoming", incoming.next()).await
            else {
                panic!("server ended");
            };
            let half = within("late initial if 0rtt first", half.initial_arrived())
                .await
                .unwrap();
            assert_eq!(half.facts().version, V2_VERSION);
            assert_eq!(
                half.facts().token,
                ReturnedToken::NewToken(NewTokenAddress::Validated),
                "V2 NEW_TOKEN must validate address directly and bypass Retry"
            );

            let s_drv = Rc::new(RefCell::new(half.accept().unwrap()));
            let s_conn = ConnectionHandle::new(s_drv.clone());
            let s_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_drv));

            let s_early = within("server early", s_conn.early())
                .await
                .unwrap()
                .expect("server accepts V2 0-RTT");
            let (mut sw, mut sr) = within("server accept 0rtt bi", s_early.accept_bi())
                .await
                .unwrap();
            let mut req = Vec::new();
            while let Some(chunk) = within(
                "server read 0rtt",
                sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap()),
            )
            .await
            .unwrap()
            {
                req.extend_from_slice(chunk.chunk.as_ref());
            }
            assert_eq!(req, ZERO_RTT_REQ);
            within(
                "server write 0rtt rsp",
                sw.write_all_unpin(Bytes::from_static(ZERO_RTT_RSP), ()),
            )
            .await
            .unwrap();
            sw.close().unwrap();

            assert_eq!(
                within("early exchange", early_exchange).await.unwrap(),
                ZERO_RTT_RSP
            );
            let c_facts = within("0rtt c handshake", c_conn.handshake_completed())
                .await
                .unwrap();
            assert_eq!(c_facts.early_data, EarlyDataOutcome::Accepted);
            let s_facts = within("0rtt s handshake", s_conn.handshake_completed())
                .await
                .unwrap();
            assert!(s_facts.resumed);

            c_conn.close(AppClose(33));
            within("0rtt c closed", c_conn.closed()).await;
            within("0rtt s closed", s_conn.closed()).await;
            within("0rtt c task", c_task).await.unwrap();
            within("0rtt s task", s_task).await.unwrap();
        }

        drop(incoming);
        server.endpoint.close();
        client.close();
        within("s reflow", server.reflow).await.unwrap();
        within("s drv", server.driver).await.unwrap();
        within("c reflow", client_reflow).await.unwrap();
        within("c drv", client_driver).await.unwrap();
    });
}

#[test]
fn cross_version_injected_v1_new_token_is_rejected_as_invalid_new_token() {
    run(async {
        let server_tokens = aead_tokens();

        // Server 1 (NoRetry): observes `ReturnedToken::InvalidNewToken` directly.
        let mut s_noretry_cfg = ServerConfig::new(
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
            server_tokens.clone(),
            TestRetryPolicy::Never,
        )
        .unwrap();
        s_noretry_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server_noretry =
            spawn_server::<UdpV1V2, ServerCompat>(s_noretry_cfg, BindingDeclarations::default());
        let mut incoming_noretry = server_noretry.endpoint.incoming();

        // Server 2 (ForceUnlessValidated): triggers Retry when V1 token is injected into V2.
        let mut s_retry_cfg = ServerConfig::new(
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
            server_tokens.clone(),
            TestRetryPolicy::ForceUnlessValidated,
        )
        .unwrap();
        s_retry_cfg.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server_retry =
            spawn_server::<UdpV1V2, ServerCompat>(s_retry_cfg, BindingDeclarations::default());
        let mut incoming_retry = server_retry.endpoint.incoming();

        let client_tokens = WatchedAddressTokens::new();
        let c_cfg = ClientConfig::new(
            ClientStarts::new(),
            client_conn_capacities(),
            thresholds(),
            list![VersionNegotiationClientConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2]).unwrap(),
            )],
            client_tokens.clone(),
            ContinueOnRetry,
        )
        .unwrap();
        let (client, client_handle, client_reflow, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let target = ServerTarget::from_host_name("example.com").unwrap();

        let peer: PeerOf<UdpV1V2> =
            nitori_hetero::sum::inject(SocketAddr::from(([127, 0, 0, 1], 40000)));
        let v1_token = AddressTokens::<PeerOf<UdpV1V2>>::new_token_issuer(&server_tokens)
            .issue(&peer, V1_VERSION, UtcDateTime::now())
            .unwrap();

        // (a) Force-inject V1 token under V2_VERSION -> NoRetry server reports InvalidNewToken.
        client_tokens.insert(target.clone(), V2_VERSION, v1_token.clone());
        let out_a = within(
            "connect a with injected v1 token",
            client_handle.connect(server_noretry.address, target.clone()),
        )
        .await
        .unwrap();
        let c_a_drv = Rc::new(RefCell::new(out_a.start().unwrap()));
        let c_a_conn = ConnectionHandle::new(c_a_drv.clone());
        let c_a_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_a_drv));

        let Some(Incoming::Terminable(half_a)) =
            within("incoming a", incoming_noretry.next()).await
        else {
            panic!("server_noretry ended");
        };
        assert_eq!(half_a.facts().version, V2_VERSION);
        assert_eq!(
            half_a.facts().token,
            ReturnedToken::InvalidNewToken,
            "V1 NEW_TOKEN must be rejected as InvalidNewToken on V2 Initial"
        );
        let s_a_drv = Rc::new(RefCell::new(half_a.accept().unwrap()));
        let s_a_conn = ConnectionHandle::new(s_a_drv.clone());
        let s_a_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_a_drv));
        within("a c handshake", c_a_conn.handshake_completed())
            .await
            .unwrap();
        within("a s handshake", s_a_conn.handshake_completed())
            .await
            .unwrap();
        c_a_conn.close(AppClose(40));
        within("a c closed", c_a_conn.closed()).await;
        within("a s closed", s_a_conn.closed()).await;
        within("a c task", c_a_task).await.unwrap();
        within("a s task", s_a_task).await.unwrap();

        // Drain any newly issued V2 token before test (b).
        while client_tokens.inner.take(&target, V2_VERSION).is_some() {}

        // (b) Force-inject V1 token under V2_VERSION -> ForceUnlessValidated server triggers Retry.
        client_tokens.insert(target.clone(), V2_VERSION, v1_token);
        let out_b = within(
            "connect b with injected v1 token",
            client_handle.connect(server_retry.address, target),
        )
        .await
        .unwrap();
        let c_b_drv = Rc::new(RefCell::new(out_b.start().unwrap()));
        let c_b_conn = ConnectionHandle::new(c_b_drv.clone());
        let c_b_task = tokio::task::spawn_local(SharedConnectionDriver::new(c_b_drv));

        let Some(Incoming::Terminable(half_b)) = within("incoming b", incoming_retry.next()).await
        else {
            panic!("server_retry ended");
        };
        assert_eq!(half_b.facts().version, V2_VERSION);
        assert!(
            matches!(half_b.facts().token, ReturnedToken::Retry { .. }),
            "InvalidNewToken must fall back to Retry, got {:?}",
            half_b.facts().token
        );
        let s_b_drv = Rc::new(RefCell::new(half_b.accept().unwrap()));
        let s_b_conn = ConnectionHandle::new(s_b_drv.clone());
        let s_b_task = tokio::task::spawn_local(SharedConnectionDriver::new(s_b_drv));
        within("b c handshake", c_b_conn.handshake_completed())
            .await
            .unwrap();
        within("b s handshake", s_b_conn.handshake_completed())
            .await
            .unwrap();
        c_b_conn.close(AppClose(41));
        within("b c closed", c_b_conn.closed()).await;
        within("b s closed", s_b_conn.closed()).await;
        within("b c task", c_b_task).await.unwrap();
        within("b s task", s_b_task).await.unwrap();

        drop(incoming_noretry);
        drop(incoming_retry);
        server_noretry.endpoint.close();
        server_retry.endpoint.close();
        client.close();
        within("noretry reflow", server_noretry.reflow)
            .await
            .unwrap();
        within("noretry drv", server_noretry.driver).await.unwrap();
        within("retry reflow", server_retry.reflow).await.unwrap();
        within("retry drv", server_retry.driver).await.unwrap();
        within("c reflow", client_reflow).await.unwrap();
        within("c drv", client_driver).await.unwrap();
    });
}
