//! The local host owns the queue of published receivers. It keeps serving
//! new input while the application waits for an earlier attempt's Initial.

use std::{cell::Cell, future::Future, num::NonZeroU32, rc::Rc};

use futures_util::future::join3;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_endpoint_v1::{
    address_token::{AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens},
    config::EndpointConfig,
    endpoint::Endpoint,
    incoming::registered::RegisteredInput,
    quota::ServerQuotas,
    retry::{CapacityFraction, LoadStatelessRetryPolicy},
    unmatched::{
        RoutingConfig,
        admission::{Admission, AdmissionError, ServerLoad},
        queue::queued,
        serving::{InitialService, initial_server, serve_versions},
    },
};
use tokio::sync::mpsc;

use super::TestEndpoint;

pub(super) type Attempt = RegisteredInput<TestEndpoint, AeadAddressTokens<AwsLcBackend>>;

pub(super) struct Incoming {
    registrations: mpsc::Receiver<Attempt>,
    early: Rc<Cell<usize>>,
}

impl Incoming {
    pub(super) async fn next(&mut self) -> Option<Attempt> {
        let input = self.registrations.recv().await?;
        if input.facts().born_from_zero_rtt {
            self.early.set(self.early.get() - 1);
        }
        Some(input)
    }
}

pub(super) struct Listening<D> {
    pub(super) endpoint: Endpoint<TestEndpoint>,
    pub(super) incoming: Incoming,
    pub(super) driver: D,
}

pub(super) fn listen(config: EndpointConfig<TestEndpoint>) -> Listening<impl Future<Output = ()>> {
    let quotas = ServerQuotas::default();
    let queues = queued::<TestEndpoint>(quotas.version_negotiation_queue_capacity);
    let endpoint = Endpoint::new(config, RoutingConfig::default(), queues.receiver).unwrap();
    let tokens = AeadAddressTokens::<AwsLcBackend>::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap();
    let InitialService {
        mut server,
        replies,
    } = initial_server(
        queues.initials,
        Admission::new(tokens, quotas.used_new_tokens_capacity),
        LoadStatelessRetryPolicy::new(
            CapacityFraction::new(1, NonZeroU32::new(2).unwrap()).unwrap(),
        ),
        quotas.retry_send_set_capacity,
    );
    let versions = serve_versions(
        queues.versions,
        AwsLcBackend,
        quotas.version_negotiation_send_set_capacity,
    );
    let capacity = quotas.incoming_queue_capacity;
    let (send, registrations) = mpsc::channel::<Attempt>(capacity.get());
    let early = Rc::new(Cell::new(0));
    let incoming = Incoming {
        registrations,
        early: Rc::clone(&early),
    };
    let receive = async move {
        let load = || ServerLoad {
            waiting: capacity.get() - send.capacity(),
            capacity,
        };
        while let Some(result) = server.next(load).await {
            let input = match result {
                Ok(input) => input,
                Err(
                    AdmissionError::EndpointGone { .. }
                    | AdmissionError::EndpointClosed { .. }
                    | AdmissionError::ClosedAfterPublication { .. },
                ) => break,
                Err(
                    AdmissionError::BindingStopped { .. }
                    | AdmissionError::NewTokenChanged { .. }
                    | AdmissionError::ReceiveBudget { .. },
                ) => continue,
                Err(error) => panic!("could not register a test connection: {error}"),
            };
            let is_early = input.facts().born_from_zero_rtt;
            if is_early && early.get() >= quotas.zero_rtt_incoming_limit {
                continue;
            }
            match send.try_send(input) {
                Ok(()) if is_early => early.set(early.get() + 1),
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
    };
    let driver = async move {
        let _ = join3(receive, replies.run(), versions.replies.run()).await;
    };
    Listening {
        endpoint,
        incoming,
        driver,
    }
}
