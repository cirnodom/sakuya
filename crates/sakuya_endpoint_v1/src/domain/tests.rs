//! Tests of the endpoint domain: its router, bindings and shared state.

use core::{future::Pending, time::Duration};

use kasen_handshake::clock::SystemClock;
use nitori_clock::MonotonicClock;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::{List, Sum, sum::Sum1};
use sakuya_connection::connection_id::local::ConnectionIdIssuer;
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_link::{ArrivalFacts, LinkBinding};
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    header::VERSION,
};

use crate::{
    choices::EndpointChoices,
    config::{BindingDeclarations, EndpointConfig},
    endpoint::Endpoint,
    link::LinkCore,
    memory_link::{MemoryBinding, MemoryLink},
    role::{NoClient, NoServer},
    synchronization::RefCellEndpointSynchronization,
};

use super::*;

#[derive(Clone)]
struct ZeroClock;

impl MonotonicClock for ZeroClock {
    type Instant = Duration;
    type Sleep = Pending<()>;

    fn now(&self) -> Duration {
        Duration::ZERO
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, _: Duration) -> Self::Sleep {
        core::future::pending()
    }

    fn timer_granularity(&self) -> Duration {
        Duration::ZERO
    }
}

#[derive(Clone, Default)]
struct CountingGenerator(u8);

impl ConnectionIdGenerator for CountingGenerator {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        self.0 += 1;
        (
            NonEmptyCid::try_from(&[self.0; 8][..]).unwrap(),
            StatelessResetToken::new([self.0; 16]),
        )
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

use crate::issuer::generator::{
    ConnectionIdSequence, DeduplicatingConnectionIdGenerator, GeneratedConnectionId,
    IntoConnectionIdSequence,
};
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;

struct TestChoices<G = DeduplicatingConnectionIdGenerator<CountingGenerator>>(
    core::marker::PhantomData<G>,
);

impl<G: IntoConnectionIdSequence<Sequence: 'static> + 'static> EndpointChoices for TestChoices<G> {
    type Links = Sum![MemoryLink];
    type Bindings = List![MemoryBinding];
    type Clock = ZeroClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = G;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;
}

#[test]
fn releasing_bindings_removes_declarations_and_shrinks_capacity() {
    let (endpoint, _reflow) = Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
        server: (),
        client: (),
        clock: ZeroClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
            CountingGenerator::default(),
            crate::issuer::generator::ConnectionIdLimits {
                total: core::num::NonZeroUsize::new(128).unwrap(),
                attempts: core::num::NonZeroUsize::new(1).unwrap(),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
    })
    .unwrap();

    let mut peak_capacity = 0;
    for _round in 0..3 {
        let mut active = Vec::new();
        for _ in 0..200 {
            let binding = MemoryBinding::new();
            let decl = BindingDeclarations {
                transport_validated: true,
                ..Default::default()
            };
            active.push(endpoint.add_accepting_binding(binding, decl).unwrap());
        }
        let (len, capacity) = endpoint.domain().declarations_len_and_capacity();
        assert_eq!(len, 200);
        peak_capacity = peak_capacity.max(capacity);
        assert!(peak_capacity >= 200);

        drop(active);

        let (len_after, capacity_after) = endpoint.domain().declarations_len_and_capacity();
        assert_eq!(len_after, 0);
        assert!(
            capacity_after < 64,
            "declarations capacity remained at {capacity_after} after releasing all bindings (peak {peak_capacity})"
        );
    }
}

#[test]
fn an_old_link_cannot_take_the_replacement_binding_or_unregister_it() {
    let (endpoint, _reflow) = Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
        server: (),
        client: (),
        clock: ZeroClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
            CountingGenerator::default(),
            crate::issuer::generator::ConnectionIdLimits {
                total: core::num::NonZeroUsize::new(128).unwrap(),
                attempts: core::num::NonZeroUsize::new(1).unwrap(),
            },
        ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
    })
    .unwrap();

    let binding = MemoryBinding::new();
    let id = binding.id().clone();
    let (_first, first_driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let original = endpoint
        .domain()
        .shared
        .with(|state| state.declarations.values().next().unwrap().binding.clone());
    let shared = match original.as_ref() {
        Sum1::V0(shared) => shared,
        Sum1::Next(never) => match *never {},
    };
    let (member, _peer) = MemoryLink::new(1, ([127, 0, 0, 1], 443).into(), &id);
    let link = shared.admit_connected(member).unwrap();
    assert!(Arc::ptr_eq(
        &endpoint.domain().binding_for(&link.registration()).unwrap(),
        &original
    ));

    let (_second, second_driver) = endpoint
        .add_accepting_binding(
            binding,
            BindingDeclarations {
                transport_validated: true,
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 2);
    assert!(Arc::ptr_eq(
        &endpoint.domain().binding_for(&link.registration()).unwrap(),
        &original
    ));
    assert!(!endpoint.domain().transport_validated(&link.registration()));

    drop(first_driver);
    assert!(
        endpoint
            .domain()
            .binding_for(&link.registration())
            .is_none()
    );
    assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 1);
    drop(second_driver);
    assert_eq!(endpoint.domain().declarations_len_and_capacity().0, 0);
}

// No candidates were allocated for this connection. The routing generator
// still has its ordinary stateless behavior.
struct EmptySequence;
impl IntoConnectionIdSequence for CountingGenerator {
    type Sequence = EmptySequence;

    fn into_sequence(self) -> EmptySequence {
        EmptySequence
    }
}
impl ConnectionIdSequence for EmptySequence {
    fn generate_unique(&mut self) -> Result<GeneratedConnectionId, ConnectionIdGenerationError> {
        Err(ConnectionIdGenerationError::Exhausted)
    }
}

#[test]
fn first_generation_failure_never_registers_a_route() {
    type Empty = TestChoices<CountingGenerator>;
    let (endpoint, _reflow) = Endpoint::<Empty, NoServer, NoClient>::new(EndpointConfig {
        server: (),
        client: (),
        clock: ZeroClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: CountingGenerator::default(),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
    })
    .unwrap();
    let mut receiver = ConnectionDatagramReceiver::<Empty>::new(64 * 1024).unwrap();
    let binding = BindingId::new();
    let (member, _peer) = MemoryLink::<()>::new(4433, ([192, 0, 2, 7], 50000).into(), &binding);
    let link = LinkCore::from_member(Sum1::V0(member)).endpoint_link();
    let domain = endpoint.domain();
    let result = crate::connection::register_first_local(
        domain,
        &mut receiver,
        &link,
        &mut None,
        None,
        smallvec::smallvec![VERSION],
    );
    assert!(matches!(
        result,
        Err(crate::connection::RegisterFirstLocalError::Generation {
            source: ConnectionIdGenerationError::Exhausted,
        })
    ));
    assert_eq!(domain.router.index().registration_count(), 0);
}

#[test]
fn connection_ids_share_a_generator_and_route_to_the_selected_receivers() {
    use crate::issuer::PosterPathDelivery;
    use sakuya_connection::v1::connection_ids::delivery::PathDelivery as _;

    let generator = crate::issuer::generator::DeduplicatingConnectionIdGenerator::new(
        CountingGenerator::default(),
        crate::issuer::generator::ConnectionIdLimits {
            total: core::num::NonZeroUsize::new(4).unwrap(),
            attempts: core::num::NonZeroUsize::new(1).unwrap(),
        },
    );
    let (endpoint, _reflow) = Endpoint::<TestChoices, NoServer, NoClient>::new(EndpointConfig {
        server: (),
        client: (),
        clock: ZeroClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids: generator,
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::try_from(8).unwrap()]),
    })
    .unwrap();
    let domain = endpoint.domain();
    const CAPACITY: usize = 16 * 1024;
    let mut initial = ConnectionDatagramReceiver::<TestChoices>::new(CAPACITY).unwrap();
    let binding = BindingId::new();
    let (member, _peer) = MemoryLink::<()>::new(4433, ([192, 0, 2, 7], 50000).into(), &binding);
    let link = LinkCore::from_member(Sum1::V0(member)).endpoint_link();
    let mut registered = crate::connection::register_first_local(
        domain,
        &mut initial,
        &link,
        &mut None,
        None,
        smallvec::smallvec![VERSION],
    )
    .unwrap();
    let first = NonEmptyCid::try_from(registered.id.id()).unwrap();
    let issuer = registered.issuer.issuer_mut();
    let route = |cid: NonEmptyCid| {
        let mut packet = [0x5b; CAPACITY];
        packet[0] = 0x40;
        packet[1..1 + cid.as_bytes().len()].copy_from_slice(cid.as_bytes());
        domain.route(ReceivedDatagram::new(
            &packet[..],
            ArrivalFacts::new(link.clone(), Duration::ZERO, None),
        ));
        packet
    };
    let assert_delivery = |receiver: &mut ConnectionDatagramReceiver<TestChoices>,
                           packet: [u8; CAPACITY]| {
        let delivered = receiver.lock().box_front().unwrap();
        assert_eq!(delivered.bytes(), &packet);
        assert!(receiver.lock().is_empty());
    };

    assert_eq!(first.as_bytes(), &[1; 8]);
    let first_packet = route(first);
    route(first);
    assert_eq!(initial.lock().held_bytes(), CAPACITY);
    assert_eq!(initial.lock().dropped(), 1);

    // Create a second receive area while the initial one is full.
    let mut additional = PosterPathDelivery::<TestChoices>::new_receiver(issuer).unwrap();
    let delivery = PosterPathDelivery::<TestChoices>::for_receiver(&additional);
    assert_eq!(additional.lock().held_bytes(), 0);
    assert_eq!(domain.router.index().registration_count(), 1);
    let extra = delivery.issue(issuer).unwrap();
    assert_eq!(extra.id.as_bytes(), &[2; 8]);
    let extra_packet = route(extra.id);
    assert_eq!(additional.lock().held_bytes(), CAPACITY);
    assert_eq!(additional.lock().dropped(), 0);
    route(extra.id);
    assert_eq!(additional.lock().dropped(), 1);
    assert_eq!(initial.lock().dropped(), 1);
    assert_delivery(&mut additional, extra_packet);
    assert_delivery(&mut initial, first_packet);

    let third = issuer.issue().unwrap();
    assert_eq!(third.id.as_bytes(), &[3; 8]);
    assert_delivery(&mut initial, route(third.id));
    assert!(additional.lock().is_empty());

    assert_eq!(domain.router.index().registration_count(), 3);
    drop(extra.registration);
    let replacement = delivery.issue(issuer).unwrap();
    assert_eq!(replacement.id.as_bytes(), &[4; 8]);
    assert_delivery(&mut additional, route(replacement.id));
    assert!(initial.lock().is_empty());
    drop(replacement.registration);
    assert_eq!(
        issuer.for_receiver(&additional).issue().unwrap_err(),
        sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
    );
    assert_eq!(
        issuer.issue().unwrap_err(),
        sakuya_connection::connection_id::local::ConnectionIdGenerationError::Exhausted
    );
    assert_eq!(domain.router.index().registration_count(), 2);
    route(extra.id);
    assert!(initial.lock().is_empty());
    assert!(additional.lock().is_empty());
    assert_delivery(&mut initial, route(first));
    assert_delivery(&mut initial, route(third.id));
    assert!(additional.lock().is_empty());
}
