//! An unclaimed datagram stays with the consumer until it decides its fate.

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
    domain: Domain<TestChoices>,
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
        .with_version_service(versions)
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
        (Self { domain, link }, queue)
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
    let header = LongPacketHeader::initial(
        ConnectionId::new(&[0x83; 8]).unwrap(),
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
    routing.domain.router.resume(work);
    let mut born = routing.domain.births.take_born().expect("first receiver");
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
    assert!(routing.domain.births.take_born().is_none());
    assert!(queue.poll_current(&routing.domain, &mut cx).is_pending());
}
