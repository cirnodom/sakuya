//! The library services use the same queues as a host-written receiver.

use super::*;
use core::task::Context;
use sakuya_endpoint_v1::unmatched::serving::{
    InitialService, SendReport, VersionService, initial_server, serve_versions,
};
use std::task::{Wake, Waker};

struct Task;
impl Wake for Task {
    fn wake(self: Arc<Self>) {
        panic!("no input was supplied before cancellation");
    }
}

#[test]
fn retry_and_version_replies_progress_without_another_registration_request() {
    run(async {
        let host_queue::Fixture {
            receiver,
            inputs,
            mut observed,
        } = host_queue::fixture(Kind::Library);
        let Inputs::Library {
            initials,
            versions,
            control,
        } = inputs
        else {
            panic!("the fixture requested the library queues");
        };
        let endpoint = Endpoint::<Udp>::new(
            endpoint_config(),
            sakuya_endpoint_v1::unmatched::RoutingConfig::default(),
            receiver,
        )
        .unwrap();
        let socket = bind();
        let address = socket.local_address();
        let (_handle, binding) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let binding = tokio::task::spawn_local(binding);
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        peer.connect(address).await.unwrap();
        let InitialService {
            mut server,
            replies,
        } = initial_server(
            initials,
            Admission::new(aead_tokens(), NonZeroUsize::MIN),
            LoadStatelessRetryPolicy::default(),
            NonZeroUsize::MIN,
        );

        // No input is waiting. Switching tasks and cancelling the same
        // request must release both wakers while the service remains live.
        let mut waiting = Box::pin(server.next(|| panic!("load requested without input")));
        let old = Arc::new(Task);
        let previous = Arc::downgrade(&old);
        let task = Waker::from(old);
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );
        drop(task);
        assert!(previous.upgrade().is_some());
        let new = Arc::new(Task);
        let current = Arc::downgrade(&new);
        let task = Waker::from(new);
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );
        assert!(previous.upgrade().is_none());
        drop(task);
        drop(waiting);
        assert!(current.upgrade().is_none());

        // Do not start the reply driver yet. The first two decisions
        // request Retry and must share the single available slot.
        for id in [0x41, 0x42, 0x43] {
            let bytes = long_packet(true, &[id; 8], &[0x5c; 4], 1200);
            assert_eq!(peer.send(&bytes).await.unwrap(), bytes.len());
            let seen = within("one input queued", observed.recv()).await.unwrap();
            assert_eq!(seen.as_bytes(), &[id; 8]);
        }
        let mut calls = 0;
        let registered = within(
            "third input registers",
            server.next(|| {
                calls += 1;
                ServerLoad {
                    waiting: usize::from(calls < 3),
                    capacity: NonZeroUsize::MIN,
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(registered.facts().token, ReturnedToken::Absent);
        assert_eq!(
            server.send_report(),
            SendReport {
                full: 1,
                ..SendReport::default()
            }
        );
        assert_eq!(endpoint.registration_count(), 1);
        assert_eq!(endpoint.quota_used_bytes().unclaimed, 0);
        let initial_task = tokio::task::spawn_local(replies.run());
        let packet = within("Retry after next returned", receive(&peer)).await;
        let original = ConnectionId::new(&[0x41; 8]).unwrap();
        let (client, _, token) = read_retry(&packet, &original);
        assert_eq!(client.as_bytes(), &[0x5c; 4]);
        assert!(!token.is_empty());
        drop(registered);
        assert_eq!(endpoint.registration_count(), 0);

        let VersionService { replies, monitor } =
            serve_versions(versions, AwsLcBackend, NonZeroUsize::MIN);
        // Both requests reach the capacity-one version queue while its
        // worker is parked. Observe the queue independently of that worker.
        let mut unsupported = long_packet(true, &[0xd1; 8], &[0x5c; 4], 1200).to_vec();
        unsupported[1..5].copy_from_slice(&0x1a2a3a4au32.to_be_bytes());
        for _ in 0..2 {
            assert_eq!(peer.send(&unsupported).await.unwrap(), unsupported.len());
        }
        within("both version callbacks have run", async {
            while control.dropped_versions() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(monitor.report().queue_full, 1);
        assert_eq!(monitor.report().sends, SendReport::default());
        let version_task = tokio::task::spawn_local(replies.run());
        let version = within(
            "Version Negotiation independent of admission",
            receive(&peer),
        )
        .await;
        assert_eq!(&version[1..5], &[0; 4]);
        assert_eq!(&version[6..10], &[0x5c; 4]);
        assert_eq!(&version[11..19], &[0xd1; 8]);

        endpoint.close();
        assert!(
            within(
                "end of admission",
                server.next(|| panic!("no further input"))
            )
            .await
            .is_none()
        );
        within("all service tasks finish", async {
            let sent = initial_task.await.unwrap();
            assert_eq!(
                sent,
                SendReport {
                    full: 1,
                    sent: 1,
                    ..SendReport::default()
                }
            );
            assert_eq!(server.send_report(), sent);
            let versions = version_task.await.unwrap();
            assert_eq!(monitor.report(), versions);
            assert_eq!(versions.queue_full, 1);
            assert_eq!(versions.encoding_failed, 0);
            assert_eq!(
                versions.sends,
                SendReport {
                    sent: 1,
                    ..SendReport::default()
                }
            );
            let _ = binding.await.unwrap();
        })
        .await;
    });
}
