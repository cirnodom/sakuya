//! Keep the UDP binding alive, but drop its receive driver.

use super::super::incoming_attempts::close_and_check_waker_release;
use super::*;
use futures_util::FutureExt as _;
use sakuya_endpoint_v1::{
    binding::Accepting,
    endpoint::{BindingHandle, BindingStoppedError, EndpointBindingDriver},
    incoming::{AcceptIncomingError, IncomingStream, InitialInputError, ReadClientHelloError},
    reflow::ReflowDriver,
};
use sakuya_wire_v1::header::VERSION;
use sakuya_wire_v2::VERSION as V2;

type Driver = EndpointBindingDriver<Udp, UdpBinding<TokioClock>, Accepting>;

struct Receiving {
    endpoint: Endpoint<Udp, Server, NoClient>,
    generated: Arc<AtomicU64>,
    _handle: BindingHandle<UdpBinding<TokioClock>, Udp, NoClient>,
    driver: Option<Pin<Box<Driver>>>,
    reflow: ReflowDriver<Udp, Server>,
    incoming: IncomingStream<Udp, Server>,
    _peer: UdpBinding<TokioClock>,
    link: UdpLink<TokioClock>,
}

impl Receiving {
    async fn new() -> Self {
        let generated = Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000));
        let mut config = endpoint_config::<Server, NoClient>(server_config(), ());
        config.connection_ids = counted_ids(Arc::clone(&generated));
        let (endpoint, reflow) = Endpoint::<Udp, Server, NoClient>::new(config).unwrap();
        let incoming = endpoint.incoming();
        let socket = bind();
        let address = socket.local_address();
        let declarations = BindingDeclarations {
            fully_deployed_versions: Some(vec![V2, VERSION]),
            ..Default::default()
        };
        let (handle, driver) = endpoint
            .add_accepting_binding(socket, declarations)
            .unwrap();
        let peer = bind();
        let link = within("the peer takes a link", peer.connect(address))
            .await
            .unwrap();
        Self {
            endpoint,
            generated,
            _handle: handle,
            driver: Some(Box::pin(driver)),
            reflow,
            incoming,
            _peer: peer,
            link,
        }
    }

    // Only the binding driver runs. The ticket exists as long as reflow
    // or the already registered receiver has yet to consume this datagram.
    async fn deliver(&mut self, packet: Bytes) {
        let expected = self.endpoint.quota_used_bytes().unclaimed + packet.len();
        send_on(&self.link, packet).await;
        let driver = self.driver.as_mut().unwrap();
        within(
            "the datagram reaches routing",
            poll_fn(|cx| {
                assert!(driver.as_mut().poll(cx).is_pending());
                let used = self.endpoint.quota_used_bytes().unclaimed;
                if used < expected {
                    return Poll::Pending;
                }
                assert_eq!(used, expected);
                Poll::Ready(())
            }),
        )
        .await;
    }

    async fn publish(&mut self, packet: Bytes) -> TerminableIncoming<Udp, Server> {
        self.deliver(packet).await;
        assert!((&mut self.reflow).now_or_never().is_none());
        let Some(Some(Incoming::Terminable(half))) = self.incoming.next().now_or_never() else {
            panic!("the first datagram should have made an incoming connection");
        };
        assert_eq!(half.fully_deployed_versions(), &[V2, VERSION]);
        half
    }

    fn stop(&mut self) {
        drop(self.driver.take().unwrap());
    }

    async fn finish(self) {
        assert!(self.driver.is_none());
        assert_eq!(self.endpoint.quota_used_bytes().incoming, 0);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(self.endpoint.registration_count(), 0);
        drop(self.incoming);
        self.endpoint.close();
        within(
            "reflow finishes after the registrations are released",
            self.reflow,
        )
        .await;
        assert_eq!(self.endpoint.quota_used_bytes().unclaimed, 0);
    }
}

#[test]
fn stopped_driver_wakes_the_initial_wait_but_leaves_queued_initials_usable() {
    run(async {
        let mut server = Receiving::new().await;
        let scid = [0x42; 4];
        let early = |id| long_packet(false, &[id; 8], &scid, 120);
        let waiting = server.publish(early(1)).await;
        let facts = waiting.facts().clone();
        let queued = server.publish(early(2)).await;
        let closing = server.publish(early(3)).await;
        let hello = minimal_client_hello();
        for id in [2, 3] {
            server
                .deliver(sealed_initial_datagram(&[id; 8], &scid, 0, 0, &hello))
                .await;
        }

        let error =
            close_and_check_waker_release(waiting.initial_arrived(), || server.stop()).unwrap_err();
        assert!(matches!(
            error.source,
            InitialInputError::BindingStopped {
                source: BindingStoppedError
            }
        ));
        assert_eq!(error.half.facts(), &facts);
        assert_eq!(error.half.fully_deployed_versions(), &[V2, VERSION]);
        let ready = queued.initial_arrived().now_or_never().unwrap().unwrap();
        assert_eq!(ready.fully_deployed_versions(), &[V2, VERSION]);
        assert_eq!(
            server.endpoint.quota_used_bytes().unclaimed,
            MIN_DATAGRAM_SIZE
        );

        server.endpoint.close();
        let before = server.endpoint.quota_used_bytes();
        let closed = closing
            .initial_arrived()
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            closed.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        drop((error, ready, closed));
        server.finish().await;
    });
}

#[test]
fn stopped_driver_returns_partial_reads_and_allows_a_queued_client_hello_to_finish() {
    run(async {
        let mut server = Receiving::new().await;
        let hello = minimal_client_hello();
        let scid = [0x42; 4];
        let split = 20;
        let first = |id| sealed_initial_datagram(&[id; 8], &scid, 0, 0, &hello[..split]);
        let reading = server.publish(first(1)).await;
        let facts = reading.facts().clone();
        let incomplete = server.publish(first(2)).await;
        let complete = server.publish(first(3)).await;
        let closing = server
            .publish(sealed_initial_datagram(&[4; 8], &scid, 0, 0, &hello))
            .await;
        server
            .deliver(sealed_initial_datagram(
                &[3; 8],
                &scid,
                1,
                split as u64,
                &hello[split..],
            ))
            .await;

        let Err(ReadClientHelloError::InitialInput {
            half: interrupted,
            source:
                InitialInputError::BindingStopped {
                    source: BindingStoppedError,
                },
        }) = close_and_check_waker_release(reading.read_client_hello(), || server.stop())
        else {
            panic!("the reader should recover its partial flight");
        };
        assert_eq!(interrupted.facts(), &facts);
        assert_eq!(interrupted.fully_deployed_versions(), &[V2, VERSION]);
        let Some(Err(ReadClientHelloError::InitialInput {
            half: short,
            source:
                InitialInputError::BindingStopped {
                    source: BindingStoppedError,
                },
        })) = incomplete.read_client_hello().now_or_never()
        else {
            panic!("a new read cannot wait for more input after the driver stops");
        };
        assert_eq!(short.fully_deployed_versions(), &[V2, VERSION]);
        let (parsed, complete) = complete
            .read_client_hello()
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        assert_eq!(complete.fully_deployed_versions(), &[V2, VERSION]);
        server.endpoint.close();
        let before = server.endpoint.quota_used_bytes();
        let Some(Err(ReadClientHelloError::InitialInput {
            half: closed,
            source: InitialInputError::EndpointClosed { .. },
        })) = closing.read_client_hello().now_or_never()
        else {
            panic!("endpoint closure takes priority even with the entire ClientHello ready");
        };
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        drop((interrupted, short, complete, closed));
        server.finish().await;
    });
}

#[test]
fn stopped_driver_refuses_first_local_ids_before_and_after_preread() {
    use sakuya_endpoint_v1::zero_length::ZeroLengthLocalCidInUseError;

    run(async {
        let mut server = Receiving::new().await;
        let hello = minimal_client_hello();
        let first = |id| sealed_initial_datagram(&[id; 8], &[0x42; 4], 0, 0, &hello);
        let direct = server.publish(first(1)).await;
        let facts = direct.facts().clone();
        let read = server.publish(first(2)).await;
        let (parsed, read) = within("read the whole ClientHello", read.read_client_hello())
            .await
            .unwrap();
        assert_eq!(parsed.encoded().encoded(), hello.as_slice());
        let mut zero = server.publish(first(3)).await;
        zero.use_zero_length_local_cid().unwrap();
        let before = server.endpoint.quota_used_bytes();
        let generated = server.generated.load(Ordering::Relaxed);
        server.stop();

        let Err(AcceptIncomingError::BindingStopped {
            half: mut direct,
            source: BindingStoppedError,
        }) = direct.accept()
        else {
            panic!("a direct start still needs the original binding");
        };
        assert_eq!(direct.facts(), &facts);
        let Err(AcceptIncomingError::BindingStopped { half: read, .. }) = read.accept() else {
            panic!("prereading the ClientHello does not replace the driver");
        };
        let (again, read) = read.read_client_hello().now_or_never().unwrap().unwrap();
        assert_eq!(again.encoded().encoded(), hello.as_slice());
        assert_eq!(read.fully_deployed_versions(), &[V2, VERSION]);
        let Err(AcceptIncomingError::BindingStopped { half: zero, .. }) = zero.accept() else {
            panic!("a zero-length ID still needs the original binding");
        };
        assert_eq!(server.generated.load(Ordering::Relaxed), generated);
        assert_eq!(server.endpoint.quota_used_bytes(), before);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 3);
        assert!(matches!(
            direct.use_zero_length_local_cid(),
            Err(ZeroLengthLocalCidInUseError)
        ));
        drop(zero);
        direct.use_zero_length_local_cid().unwrap();

        server.endpoint.close();
        let Err(AcceptIncomingError::EndpointClosed { half, .. }) = read.accept() else {
            panic!("endpoint closure takes precedence");
        };
        assert_eq!(half.fully_deployed_versions(), &[V2, VERSION]);
        drop((direct, half));
        server.finish().await;
    });
}
