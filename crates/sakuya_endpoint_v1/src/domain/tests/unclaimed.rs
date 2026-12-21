//! An unclaimed datagram stays with the consumer until it decides its fate.

mod stopped;

use super::*;
use crate::{
    issuer::generator::ConnectionIdLimits,
    reflow::{UnclaimedDatagram, UnclaimedWorkQueue},
    zero_length::ZeroLengthLocals as _,
};
use bytes::Bytes;
use core::num::NonZeroUsize;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::PacketNumberLength,
};

type Queue = UnclaimedWorkQueue<TestChoices>;

struct Routing {
    domain: Arc<Domain<TestChoices>>,
    link: LinkOf<TestChoices>,
}

impl Routing {
    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the domain and poster share the test's single-threaded routing state"
    )]
    fn new() -> (Self, Queue) {
        let births = Arc::new(Births::<TestChoices>::new(
            64 << 10,
            64 << 10,
            64 << 10,
            vec![VERSION],
            None,
        ));
        births.set_offering(true);
        let queue = Queue::new(Arc::clone(births.accounts().unclaimed()));
        let zero_length = ZeroLengthLocalsOf::<TestChoices>::new();
        let reset_tokens = ResetTokensOf::<TestChoices>::new();
        let (versions, _) = NegotiatingVersionService::new(NonZeroUsize::MIN);
        let router = DatagramRouter::new(
            RouteIndexOf::<TestChoices>::new(),
            ZeroLengthLocalRecognizer::new(
                ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
                zero_length.clone(),
            ),
        )
        .with_stateless_reset(PeerGroupedResetDetector::<TestChoices>::new(
            reset_tokens.clone(),
        ))
        .with_version_service(BindingVersionService {
            births: Arc::clone(&births),
            versions,
        })
        .with_initial_acceptance(InitialAcceptance::new(
            BirthFactory::new(Arc::clone(&births)),
            Arc::new(queue.poster()),
        ));
        let domain = Domain::new(
            router,
            births,
            DomainParts {
                reset_tokens,
                zero_length,
                connection_ids: DeduplicatingConnectionIdGenerator::new(
                    CountingGenerator::default(),
                    ConnectionIdLimits {
                        total: NonZeroUsize::new(128).unwrap(),
                        attempts: NonZeroUsize::MIN,
                    },
                ),
                crypto: AwsLcBackend,
                random: AwsLcBackend,
                clock: ZeroClock,
                wall_clock: SystemClock,
            },
        );
        let (member, _) =
            MemoryLink::<()>::new(4433, ([192, 0, 2, 7], 50000).into(), &BindingId::new());
        let link = LinkCore::from_member(Sum1::V0(member)).endpoint_link();
        (
            Self {
                domain: Arc::new(domain),
                link,
            },
            queue,
        )
    }

    fn route(&self, bytes: &[u8]) {
        self.domain.router.route(ReceivedDatagram::new(
            bytes,
            ArrivalFacts::new(self.link.clone(), Duration::ZERO, None),
        ));
    }

    fn used(&self) -> usize {
        self.domain.births.accounts().unclaimed().used()
    }

    fn current<'a>(&self, queue: &'a mut Queue) -> UnclaimedDatagram<'a, TestChoices> {
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Some(current)) = queue.poll_current(&self.domain, &mut cx) else {
            panic!("expected a datagram for the consumer");
        };
        current
    }
}

/// The same attempt with different packet lengths. Routing only reads
/// the header, so the protected bytes need no packet protection here.
fn initial(length: u16) -> Vec<u8> {
    initial_for(0x83, length)
}

fn initial_for(destination: u8, length: u16) -> Vec<u8> {
    let header = LongPacketHeader::initial(
        ConnectionId::new(&[destination; 8]).unwrap(),
        ConnectionId::new(&[0xc1; 8]).unwrap(),
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        VarIntField::shortest(VarInt::from(length)),
    )
    .unwrap();
    let mut bytes = Vec::new();
    write_long_packet_header(&mut bytes, header);
    bytes.resize(bytes.len() + usize::from(length), 0);
    bytes
}

#[test]
fn ending_a_loan_keeps_the_datagram_and_its_charge_until_discard() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
        assert_eq!(routing.used(), first.len());
        // Holding the loan does not hold the poster's lock.
        routing.route(&second);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
    }
    for _ in 0..2 {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
        assert_eq!(routing.used(), first.len() + second.len());
    }
    routing.current(&mut queue).discard();
    assert_eq!(routing.used(), second.len());
    let current = routing.current(&mut queue);
    assert_eq!(current.datagram().payload().as_ref(), second.as_slice());
    current.discard();
    assert_eq!(routing.used(), 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(queue.poll_current(&routing.domain, &mut cx).is_pending());
}

#[test]
fn dropping_the_queue_releases_both_current_and_queued_datagrams() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), first.as_slice());
    }
    assert_eq!(routing.used(), first.len() + second.len());
    drop(queue);
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.link.uses(), 1);
    routing.route(&first);
    assert_eq!(routing.used(), 0);
}

#[test]
fn cancelling_an_unpolled_response_does_not_return_the_original_datagram() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    let response = routing
        .current(&mut queue)
        .respond(Bytes::from_static(b"reply"));
    assert_eq!(routing.used(), second.len());
    {
        let current = routing.current(&mut queue);
        assert_eq!(current.datagram().payload().as_ref(), second.as_slice());
    }
    // Only the test and the detached response still hold the link once
    // the second datagram has been discarded.
    routing.current(&mut queue).discard();
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.link.uses(), 2);
    drop(response);
    assert_eq!(routing.link.uses(), 1);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(queue.poll_current(&routing.domain, &mut cx).is_pending());
}

#[test]
fn the_second_datagram_goes_to_the_registration_created_for_the_first() {
    let (routing, mut queue) = Routing::new();
    let first = initial(1200);
    let second = initial(1300);
    routing.route(&first);
    routing.route(&second);
    let work = routing.current(&mut queue).take();
    assert_eq!(routing.used(), first.len() + second.len());
    let mut born = routing.domain.router.resume(work).expect("first receiver");
    assert_eq!(born.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(routing.used(), second.len());

    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        queue.poll_current(&routing.domain, &mut cx),
        Poll::Ready(None)
    ));
    let mut delivered = born.receiver.lock().box_front().expect("second datagram");
    assert_eq!(delivered.delivery().claim(), second.as_slice());
    assert!(born.receiver.lock().is_empty());
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.domain.router.index().registration_count(), 1);
    assert!(queue.poll_current(&routing.domain, &mut cx).is_pending());
}

#[test]
fn interleaved_attempts_keep_their_own_registration_and_first_datagram() {
    let (routing, mut queue) = Routing::new();
    let router = &routing.domain.router;
    let first = initial_for(0x83, 1200);
    let other = initial_for(0x84, 1250);
    let later = initial_for(0x83, 1300);
    for bytes in [&first, &other, &later] {
        routing.route(bytes);
    }

    // Take all the work before either registration exists. Leave the
    // first answer untouched while the other rounds run.
    let a = routing.current(&mut queue).take();
    let b = routing.current(&mut queue).take();
    let follow = routing.current(&mut queue).take();
    let mut original = router.resume(a).expect("first publication");
    let mut separate = router.resume(b).expect("independent publication");
    assert!(router.resume(follow).is_none());
    assert_eq!(router.index().registration_count(), 2);
    assert_eq!(separate.datagram.payload().as_ref(), other.as_slice());
    assert_eq!(separate.initial.dcid().as_bytes(), &[0x84; 8]);
    assert!(separate.receiver.lock().is_empty());
    assert_eq!(original.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(original.initial.dcid().as_bytes(), &[0x83; 8]);
    assert_eq!(routing.used(), later.len());
    {
        let mut delivered = original.receiver.lock().box_front().unwrap();
        assert_eq!(delivered.delivery().claim(), later.as_slice());
    }
    assert_eq!(routing.used(), 0);

    drop(original);
    assert_eq!(router.index().registration_count(), 1);
    routing.route(&other);
    routing.route(&first);
    {
        let mut delivered = separate.receiver.lock().box_front().unwrap();
        assert_eq!(delivered.delivery().claim(), other.as_slice());
    }
    let again = routing.current(&mut queue).take();
    let replacement = router
        .resume(again)
        .expect("the released key can publish again");
    assert_eq!(replacement.datagram.payload().as_ref(), first.as_slice());
    assert_eq!(router.index().registration_count(), 2);
    drop(separate);
    assert_eq!(router.index().registration_count(), 1);
    drop(replacement);
    assert_eq!(router.index().registration_count(), 0);
    assert_eq!(routing.used(), 0);
    assert_eq!(routing.domain.births.accounts().incoming().used(), 0);
}

#[test]
#[allow(
    clippy::arc_with_non_send_sync,
    reason = "the test driver shares the single-threaded routing domain"
)]
fn a_birth_keeps_its_declaration_and_a_late_decline_still_rechecks_existing_entries() {
    use crate::{
        binding::{Accepting, BindingDriver, shared::BindingShared},
        endpoint::EndpointBindingDriver,
    };

    let (mut routing, mut queue) = Routing::new();
    let domain = &routing.domain;
    let binding = MemoryBinding::new();
    let registration = domain.next_registration(binding.id().clone());
    let (member, _far) = MemoryLink::new(4433, ([192, 0, 2, 7], 50000).into(), binding.id());
    let shared = Arc::new(BindingShared::registered(
        binding,
        registration.clone(),
        domain.closed_flag(),
    ));
    routing.link = shared.admit_connected(member).unwrap();
    let driver: EndpointBindingDriver<TestChoices, MemoryBinding, Accepting> =
        BindingDriver::new(shared, Arc::clone(domain), Arc::clone(domain))
            .registered(|domain, registration| domain.release_binding(registration));
    let original = BindingDeclarations {
        transport_validated: true,
        offered_versions: Some(vec![VERSION]),
        fully_deployed_versions: Some(vec![sakuya_wire_v2::VERSION, VERSION]),
    };
    domain.declare(registration.clone(), original.clone());
    let saved = Arc::downgrade(&domain.births.declarations(&registration).unwrap());

    routing.route(&initial(1200));
    let first = routing.current(&mut queue).take();
    let mut born = domain.router.resume(first).expect("registered receiver");
    let follow = initial(1300);
    routing.route(&follow);
    let declined = born.receiver.lock().box_front().expect("first offer");
    drop(driver);
    assert!(domain.births.declarations(&registration).is_none());
    assert_eq!(born.declarations.as_deref(), Some(&original));
    assert_eq!(
        domain
            .births
            .fully_deployed_versions(born.declarations.as_deref()),
        &[sakuya_wire_v2::VERSION, VERSION]
    );

    // This entry was not in the frozen round. The last candidate gives
    // up after its originating binding has already been removed.
    let mut later = ConnectionDatagramReceiver::<TestChoices>::new(64 << 10).unwrap();
    let _entry = domain.register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &later,
        [VERSION],
    );
    drop(declined);
    assert_eq!(routing.used(), follow.len());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        queue.poll_current(domain, &mut cx),
        Poll::Ready(None)
    ));
    let mut delivered = later.lock().box_front().expect("new candidate");
    assert_eq!(delivered.delivery().claim(), follow.as_slice());
    assert!(born.receiver.lock().is_empty());
    assert_eq!(routing.used(), 0);
    drop(born);
    assert!(
        saved.upgrade().is_none(),
        "the link retained the declaration"
    );
    assert!(routing.link.binding_stopped());
}
