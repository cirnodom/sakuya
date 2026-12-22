//! Test host for the UDP loopback cases. Only the application task
//! selects a connection composition. The admission task keeps offering
//! queued input while the application waits on a registered receiver.

use super::*;
use sakuya_endpoint_v1::{
    incoming::registered::RegisteredInput,
    quota::ServerQuotas,
    retry::StatelessRetryPolicy,
    unmatched::{
        RoutingConfig,
        admission::{Admission, AdmissionError, ServerLoad},
        queue::{QueuedReceiver, queued},
        serving::{InitialService, initial_server, serve_versions},
    },
};
use tokio::{sync::mpsc, task::JoinHandle};

type Tokens = AeadAddressTokens<AwsLcBackend>;
type Settings = Configured<ServerConnectionConfig<ServerChoices, Parts>, ServerStarts>;

pub(super) struct HostPlan<C = Settings, Tk = Tokens, P = LoadStatelessRetryPolicy> {
    pub connection: C,
    pub tokens: Tk,
    pub policy: P,
    pub limits: ServerQuotas,
    pub routing: RoutingConfig,
}

impl<C, Tk, P> HostPlan<C, Tk, P> {
    pub(super) fn new(connection: C, tokens: Tk, policy: P) -> Self {
        Self {
            connection,
            tokens,
            policy,
            limits: ServerQuotas::default(),
            routing: RoutingConfig::default(),
        }
    }
}

pub(super) type Attempts<Tk = Tokens> = mpsc::Receiver<RegisteredInput<Udp, Tk>>;

pub(super) struct Listening<C, Tk: AddressTokens<PeerOf<Udp>>, F> {
    pub endpoint: Endpoint<Udp>,
    pub connection: C,
    pub attempts: Attempts<Tk>,
    pub service: F,
}

fn receiver(queued: QueuedReceiver<Udp>) -> <Udp as EndpointChoices>::Unmatched {
    #[cfg(all(feature = "test-util", feature = "passthrough_experiment"))]
    {
        host_queue::unobserved(queued)
    }
    #[cfg(not(all(feature = "test-util", feature = "passthrough_experiment")))]
    {
        queued
    }
}

// Neither consumer is kept on a client-only domain.
pub(super) fn client_endpoint(config: EndpointConfig<Udp>) -> Endpoint<Udp> {
    let queues = queued::<Udp>(NonZeroUsize::MIN);
    Endpoint::new(config, RoutingConfig::default(), receiver(queues.receiver)).unwrap()
}

pub(super) fn listen<C, Tk, P>(
    config: EndpointConfig<Udp>,
    plan: HostPlan<C, Tk, P>,
) -> Listening<C, Tk, impl Future<Output = ()> + 'static>
where
    Tk: AddressTokens<PeerOf<Udp>> + 'static,
    P: StatelessRetryPolicy<PeerOf<Udp>> + 'static,
{
    let HostPlan {
        connection,
        tokens,
        policy,
        limits,
        routing,
    } = plan;
    let queues = queued::<Udp>(limits.version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(config, routing, receiver(queues.receiver)).unwrap();
    let InitialService {
        mut server,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, limits.used_new_tokens_capacity),
        policy,
        limits.retry_send_set_capacity,
    );
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        limits.version_negotiation_send_set_capacity,
    );
    let capacity = limits.incoming_queue_capacity;
    let (send, attempts) = mpsc::channel(capacity.get());
    let admit = async move {
        while let Some(result) = server
            .next(|| ServerLoad {
                waiting: capacity.get() - send.capacity(),
                capacity,
            })
            .await
        {
            match result {
                Ok(input) => {
                    // A slow consumer must not block redelivery to existing
                    // registrations. Release new attempts beyond the bound.
                    if let Err(error) = send.try_send(input) {
                        drop(error.into_inner());
                    }
                }
                Err(AdmissionError::Preparation { .. }) => panic!("receiver creation failed"),
                Err(
                    AdmissionError::EndpointGone { .. }
                    | AdmissionError::EndpointClosed { .. }
                    | AdmissionError::ClosedAfterPublication { .. }
                    | AdmissionError::BindingStopped { .. }
                    | AdmissionError::NewTokenChanged { .. }
                    | AdmissionError::ReceiveBudget { .. },
                ) => {}
            }
        }
    };
    let service = async move {
        futures_util::future::join3(admit, replies.run(), versions.replies.run()).await;
    };
    Listening {
        endpoint,
        connection,
        attempts,
        service,
    }
}

pub(super) struct Running {
    pub endpoint: Endpoint<Udp>,
    pub address: SocketAddr,
    pub connection: Settings,
    pub attempts: Attempts,
    pub drivers: (JoinHandle<()>, JoinHandle<()>),
}

pub(super) fn server() -> Running {
    server_on(server_config())
}

pub(super) fn server_on(plan: HostPlan) -> Running {
    server_with_endpoint_config(endpoint_config(), plan)
}

pub(super) fn server_with_endpoint_config(config: EndpointConfig<Udp>, plan: HostPlan) -> Running {
    let Listening {
        endpoint,
        connection,
        attempts,
        service,
    } = listen(config, plan);
    let service = tokio::task::spawn_local(service);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, BindingDeclarations::default())
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    Running {
        endpoint,
        address,
        connection,
        attempts,
        drivers: (service, driver),
    }
}
