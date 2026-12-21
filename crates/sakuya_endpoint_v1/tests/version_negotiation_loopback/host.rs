//! UDP test hosts keep accepting registrations while earlier attempts wait
//! for Initial or ClientHello. Version replies use their own queue and task.

use std::{future::Future, num::NonZeroUsize};

use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_endpoint_v1::{
    address_token::{AddressTokens, AeadAddressTokens},
    choices::{EndpointChoices, PeerOf},
    config::EndpointConfig,
    endpoint::Endpoint,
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
use tokio::sync::mpsc;

pub(super) type Tokens = AeadAddressTokens<AwsLcBackend>;
pub(super) type Attempts<E> = mpsc::Receiver<RegisteredInput<E, Tokens>>;

pub(super) struct Listening<E: EndpointChoices, D>
where
    Tokens: AddressTokens<PeerOf<E>>,
{
    pub endpoint: Endpoint<E>,
    pub attempts: Attempts<E>,
    pub service: D,
}

pub(super) fn listen<E, P>(
    config: EndpointConfig<E>,
    routing: RoutingConfig,
    tokens: Tokens,
    policy: P,
) -> Listening<E, impl Future<Output = ()> + 'static>
where
    E: EndpointChoices<Unmatched = QueuedReceiver<E>>,
    Tokens: AddressTokens<PeerOf<E>>,
    P: StatelessRetryPolicy<PeerOf<E>> + 'static,
{
    let limits = ServerQuotas::default();
    let queues = queued::<E>(limits.version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(config, routing, queues.receiver).unwrap();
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
                    // A full host queue must not stall redelivery to a live receiver.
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
        attempts,
        service,
    }
}

pub(super) fn client<E: EndpointChoices<Unmatched = QueuedReceiver<E>>>(
    config: EndpointConfig<E>,
) -> Endpoint<E> {
    // Connect-only bindings never advertise a server version. In particular
    // a pure v2 client cannot advertise RoutingConfig's default v1.
    let routing = RoutingConfig {
        offered_versions: Vec::new(),
        ..Default::default()
    };
    let receiver = queued::<E>(NonZeroUsize::MIN).receiver;
    Endpoint::new(config, routing, receiver).unwrap()
}
