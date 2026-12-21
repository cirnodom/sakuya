//! Closing an endpoint and stopping one binding driver while a handle connects.

#[path = "binding_connect/outgoing_link.rs"]
mod outgoing_link;

use super::{
    Arc, BindingDeclarations, BindingHandleConnectError, Client, Endpoint, Future, NoServer,
    Ordering, RecordedLabels, ServerTarget, SocketAddr, StartOutgoingError, TokioClock, Udp,
    UdpBinding, UdpLink, bind, client_config, endpoint_config, pin, run,
};
use core::{
    pin::Pin,
    sync::atomic::AtomicUsize,
    task::{Context, Poll, ready},
};
use futures_util::FutureExt as _;
use sakuya_endpoint_v1::{
    binding::ConnectOnly,
    endpoint::{BindingHandle, EndpointBindingDriver},
};
use sakuya_link::{BindingId, ConnectingLinkBinding, Link as _, LinkBinding};
use sakuya_udp_tokio::ConnectError;
use tokio::sync::oneshot;

/// Take the real UDP link immediately, but let the test decide when the
/// binding returns that link (or the UDP error) to the endpoint.
#[derive(Clone)]
struct GatedBinding {
    udp: Arc<UdpBinding<TokioClock>>,
    calls: Arc<AtomicUsize>,
}

impl LinkBinding for GatedBinding {
    type Link = UdpLink<TokioClock>;
    type EndReason = <UdpBinding<TokioClock> as LinkBinding>::EndReason;
    type Ended = <UdpBinding<TokioClock> as LinkBinding>::Ended;

    fn id(&self) -> &BindingId {
        self.udp.id()
    }

    fn ended(&self) -> Self::Ended {
        self.udp.ended()
    }

    fn end(&self) {
        self.udp.end();
    }
}

struct GatedConnect {
    resume: oneshot::Receiver<()>,
    result: core::future::Ready<Result<UdpLink<TokioClock>, ConnectError>>,
}

impl Future for GatedConnect {
    type Output = Result<UdpLink<TokioClock>, ConnectError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        ready!(Pin::new(&mut self.resume).poll(cx)).expect("the test releases the connect");
        Pin::new(&mut self.result).poll(cx)
    }
}

impl ConnectingLinkBinding for GatedBinding {
    type Remote = (SocketAddr, oneshot::Receiver<()>);
    type ConnectError = ConnectError;
    type Connect<'a> = GatedConnect;

    fn connect(&self, (peer, resume): Self::Remote) -> Self::Connect<'_> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        GatedConnect {
            resume,
            result: self.udp.connect(peer),
        }
    }
}

struct Rig {
    client: Endpoint<Udp, NoServer, Client>,
    binding: GatedBinding,
    handle: BindingHandle<GatedBinding, Udp, Client>,
    driver: EndpointBindingDriver<Udp, GatedBinding, ConnectOnly>,
}

fn setup() -> Rig {
    let labels = Arc::new(RecordedLabels::default());
    let (client, _reflow) =
        Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
            .unwrap();
    let binding = GatedBinding {
        udp: Arc::new(bind()),
        calls: Arc::default(),
    };
    let (handle, driver) = client
        .add_connect_only_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    Rig {
        client,
        binding,
        handle,
        driver,
    }
}

fn target() -> ServerTarget {
    ServerTarget::from_host_name("example.com").unwrap()
}

#[test]
fn the_first_poll_checks_the_endpoint_then_the_driver_before_taking_a_link() {
    run(async {
        let rig = setup();
        let peer = SocketAddr::from(([127, 0, 0, 1], 443));
        let (_resume, wait) = oneshot::channel();
        let connect = rig.handle.connect((peer, wait), target());
        drop(rig.driver);
        assert!(matches!(
            connect.now_or_never(),
            Some(Err(BindingHandleConnectError::BindingStopped))
        ));
        let (_resume, wait) = oneshot::channel();
        let connect = rig.handle.connect((peer, wait), target());
        rig.client.close();
        assert!(matches!(
            connect.now_or_never(),
            Some(Err(BindingHandleConnectError::EndpointClosed(_)))
        ));
        assert_eq!(rig.binding.calls.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn a_link_returned_after_the_driver_stops_is_released() {
    run(async {
        for close_endpoint in [false, true] {
            let rig = setup();
            let peer = SocketAddr::from(([127, 0, 0, 1], 443));
            let (resume, wait) = oneshot::channel();
            let mut connect = pin!(rig.handle.connect((peer, wait), target()));
            assert!(connect.as_mut().now_or_never().is_none());
            assert_eq!(rig.binding.calls.load(Ordering::Relaxed), 1);
            // UDP hands out the same link while any clone is live.
            let id = rig.binding.udp.connect(peer).await.unwrap().id().clone();
            assert_eq!(rig.binding.udp.connect(peer).await.unwrap().id(), &id);
            drop(rig.driver);
            if close_endpoint {
                rig.client.close();
            }
            assert!(connect.as_mut().now_or_never().is_none());
            resume.send(()).unwrap();
            let result = connect
                .now_or_never()
                .expect("the binding returned the link");
            if close_endpoint {
                assert!(matches!(
                    result,
                    Err(BindingHandleConnectError::EndpointClosed(_))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(BindingHandleConnectError::BindingStopped)
                ));
            }
            let replacement = rig.binding.udp.connect(peer).await.unwrap();
            assert_ne!(replacement.id(), &id, "the rejected link was retained");
        }
    });
}

#[test]
fn a_live_driver_can_admit_the_link_after_close_but_start_refuses_it() {
    run(async {
        let rig = setup();
        let peer = SocketAddr::from(([127, 0, 0, 1], 443));
        let (resume, wait) = oneshot::channel();
        let mut connect = pin!(rig.handle.connect((peer, wait), target()));
        assert!(connect.as_mut().now_or_never().is_none());
        rig.client.close();
        resume.send(()).unwrap();
        let outgoing = connect.now_or_never().unwrap().unwrap();
        assert!(matches!(
            outgoing.start(),
            Err(StartOutgoingError::EndpointClosed { .. })
        ));
    });
}

#[test]
fn a_binding_error_during_connect_survives_the_driver_stopping() {
    run(async {
        let rig = setup();
        // The binding is IPv4-only.
        let unreachable = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let (resume, wait) = oneshot::channel();
        let mut connect = pin!(rig.handle.connect((unreachable, wait), target()));
        assert!(connect.as_mut().now_or_never().is_none());
        drop(rig.driver);
        rig.client.close();
        resume.send(()).unwrap();
        assert!(matches!(
            connect.now_or_never(),
            Some(Err(BindingHandleConnectError::Binding(
                ConnectError::Unreachable { peer }
            )))
                if peer == unreachable
        ));
    });
}
