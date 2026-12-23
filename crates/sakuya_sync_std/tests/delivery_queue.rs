//! Multi-thread stress tests for `MutexDatagramDeliveryQueue` and
//! `ByteQuota`, and what the queue does with a datagram it does not take.

mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::time::Duration;

use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::claim::finish::{ReleaseUnclaimed, UnclaimedHandoff};
use sakuya_datagram_routing_v1::claim::queue::{
    DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError,
};
use sakuya_datagram_routing_v1::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, ReflowProvider, UnclaimedWork,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::RouteIndex;
use sakuya_datagram_routing_v1::route::interpretation::RecognizedInitial;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::byte_quota::ByteQuota;
use sakuya_link::{MIN_DATAGRAM_SIZE, ReceivedDatagram};
use sakuya_sync_std::queue::{MutexDatagramDeliveryPoster, MutexDatagramDeliveryQueue};
use sakuya_sync_std::route::DashMapRouteIndex;
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

use support::{Datagram, Local, TestLink, datagram, link, zero_rtt};

const BLOCK: usize = 16 * 1024;
/// Room for one block and the fixed memory of a few of its records.
const AREA: usize = BLOCK + 1024;
type Queue = MutexDatagramDeliveryQueue<Datagram, TestLink, ReleaseUnclaimed>;
type Poster = MutexDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>;
type Target = dyn SendDatagramDeliverer<Datagram, TestLink, ReleaseUnclaimed>;
type Router =
    DatagramRouter<Vec<u8>, TestLink, DashMapRouteIndex<Target, Local>, ConnectionIdLengths, ()>;
type Registration = sakuya_sync_std::route::DashMapRouteEntryRegistration<Target, Local>;

struct QueueDeliverer<H: UnclaimedHandoff<Datagram> = ReleaseUnclaimed> {
    poster: MutexDatagramDeliveryPoster<Datagram, TestLink, H>,
    quota_refused: Arc<AtomicUsize>,
}

impl<H: UnclaimedHandoff<Datagram>> DatagramDeliverer<Datagram, TestLink> for QueueDeliverer<H> {
    type Handoff = H;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, Local, H>,
    ) {
        if let Err(PostRefusedError::QuotaFull) = self.poster.post(datagram, candidate) {
            self.quota_refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn router_for(
    dcid: [u8; 8],
    poster: Poster,
    quota_refused: Arc<AtomicUsize>,
) -> (Router, Registration) {
    let index = DashMapRouteIndex::<Target, Local>::new();
    let key = NonEmptyCid::try_from(&dcid[..]).unwrap();
    let registration = index.register(
        RouteMatcher::new(MatchAssociation::LocalCid(key), PacketForms::ALL, VERSION),
        Arc::new(QueueDeliverer {
            poster,
            quota_refused,
        }) as Arc<Target>,
    );
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    );
    (router, registration)
}

#[test]
fn full_receive_area_never_steals_shared_quota_from_another_queue_across_threads() {
    let quota = ByteQuota::new(2 * AREA);
    let mut full_queue = Queue::new(AREA).unwrap();
    full_queue.lock().charge_to(Arc::clone(&quota)).unwrap();
    let mut healthy_queue = Queue::new(AREA).unwrap();
    healthy_queue.lock().charge_to(Arc::clone(&quota)).unwrap();

    let full_refused = Arc::new(AtomicUsize::new(0));
    let healthy_refused = Arc::new(AtomicUsize::new(0));
    let (full_router, _full_reg) =
        router_for([0x11; 8], full_queue.poster(), Arc::clone(&full_refused));
    let (healthy_router, _healthy_reg) = router_for(
        [0x22; 8],
        healthy_queue.poster(),
        Arc::clone(&healthy_refused),
    );

    let full_fill = zero_rtt([0x11; 8], [0x01; 8], 20);
    let healthy_packet = zero_rtt([0x22; 8], [0x02; 8], 20);
    let arrival = link(1);

    // Fill `full_queue` so every subsequent packet fails `AreaFull`: it has
    // no room for a second 16 KiB block, nor for the fixed memory of
    // another record.
    for _ in 0..400 {
        full_router.route(datagram(&full_fill, &arrival));
    }
    let held = full_queue.lock().held_bytes();
    assert!((BLOCK..=AREA).contains(&held), "{held}");
    assert!(full_queue.lock().dropped() > 0);
    assert_eq!(quota.used(), held);
    assert_eq!(quota.refused(), 0);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_spammer = Arc::clone(&stop);
    let spam_arrival = arrival.clone();
    let spammer = std::thread::spawn(move || {
        while !stop_spammer.load(Ordering::Relaxed) {
            full_router.route(datagram(&full_fill, &spam_arrival));
        }
    });

    for _ in 0..2_000 {
        healthy_router.route(datagram(&healthy_packet, &arrival));
        let mut taken = healthy_queue.lock().take_all();
        assert_eq!(taken.len(), 1);
        drop(taken.discard_front());
        drop(taken);
    }

    stop.store(true, Ordering::Relaxed);
    spammer.join().unwrap();

    assert_eq!(full_refused.load(Ordering::Relaxed), 0);
    assert_eq!(healthy_refused.load(Ordering::Relaxed), 0);
    assert_eq!(quota.refused(), 0);

    // Drain both queues and confirm everything returns cleanly to zero.
    {
        let mut area = full_queue.lock();
        while area.front().is_some() {
            drop(area.discard_front());
        }
        assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
    }
    {
        let area = healthy_queue.lock();
        assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
    }
    assert_eq!(quota.used(), 0);
}

#[test]
fn concurrent_post_take_put_back_stop_charging_and_drop_conserve_quota() {
    for round in 0..8 {
        let quota = ByteQuota::new(4 * BLOCK);
        let mut queue = Queue::new(8 * BLOCK).unwrap();
        queue.lock().charge_to(Arc::clone(&quota)).unwrap();

        let refused = Arc::new(AtomicUsize::new(0));
        let (router, _reg) = router_for([0x33; 8], queue.poster(), Arc::clone(&refused));
        let router = Arc::new(router);
        let packet = zero_rtt([0x33; 8], [0x03; 8], 40);
        let stop = Arc::new(AtomicBool::new(false));

        let posters: Vec<_> = (0..4)
            .map(|thread| {
                let router = Arc::clone(&router);
                let packet = packet.clone();
                let stop = Arc::clone(&stop);
                let arrival = link(thread);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        router.route(datagram(&packet, &arrival));
                    }
                })
            })
            .collect();

        for step in 0..400 {
            let mut taken = queue.lock().take_all();
            if step % 5 == 0 {
                let _ = taken.box_front();
            } else {
                drop(taken.discard_front());
            }
            if step % 3 == 0 && !taken.is_empty() {
                queue.lock().put_back(taken);
            } else {
                drop(taken);
            }
            if round % 2 == 1 && step == 200 {
                queue.lock().stop_charging();
                assert_eq!(quota.used(), 0);
            }
            std::thread::yield_now();
        }

        if round % 2 == 0 {
            // Leave some records taken out across the final queue drop on half
            // of the rounds, and stop charging after draining on the others.
            let taken = queue.lock().take_all();
            stop.store(true, Ordering::Relaxed);
            for handle in posters {
                handle.join().unwrap();
            }
            drop(queue);
            drop(taken);
        } else {
            stop.store(true, Ordering::Relaxed);
            for handle in posters {
                handle.join().unwrap();
            }
            {
                let mut area = queue.lock();
                while area.front().is_some() {
                    drop(area.discard_front());
                }
                assert_eq!((area.held_bytes(), area.taken_bytes()), (0, 0));
            }
            drop(queue);
        }

        assert_eq!(quota.used(), 0);
    }
}

/// Counts the Initials handed to it.
#[derive(Default)]
struct CountHandOffs(AtomicUsize);

impl ReflowProvider<Vec<u8>, TestLink> for CountHandOffs {
    type Ticket = ();

    fn admit_copy(&self, _len: usize) -> Option<()> {
        Some(())
    }

    fn hand_off(&self, _work: UnclaimedWork<Vec<u8>, TestLink>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

type CountedHandoff = ReflowHandoff<CountHandOffs, Local>;
type CountedTarget = dyn SendDatagramDeliverer<Datagram, TestLink, CountedHandoff>;
type CountedIndex = DashMapRouteIndex<CountedTarget, Local>;

/// Lets every Initial be handed off, and makes no receiver.
struct NoReceivers;

impl InitialReceiverFactory<Vec<u8>, TestLink, CountedIndex> for NoReceivers {
    type Receiver = !;

    fn admits(
        &self,
        _initial: &RecognizedInitial<Local>,
        _datagram: &ReceivedDatagram<&[u8], TestLink>,
    ) -> bool {
        true
    }

    fn prepare(
        &self,
        _initial: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<CountedTarget, !>> {
        None
    }
}

impl InitialDatagramReceiver<Vec<u8>, TestLink, CountedIndex> for ! {
    type Output = !;

    fn receive_first(
        self,
        _registration: <CountedIndex as RouteIndex<Local>>::Registration,
        _datagram: Datagram,
        _initial: RecognizedInitial<Local>,
    ) -> ! {
        self
    }
}

/// A version 1 Initial of the size a server requires.
fn initial(dcid: [u8; 8]) -> Vec<u8> {
    // long header, fixed bit, Initial, a two-byte packet number
    let mut packet = vec![0x80 | 0x40 | 0x01];
    packet.extend(VERSION.to_be_bytes());
    packet.push(8);
    packet.extend(dcid);
    packet.push(0);
    // no token
    packet.push(0);
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - 2).unwrap();
    // a two-byte variable-length integer
    packet.extend((0x4000 | length).to_be_bytes());
    packet.resize(MIN_DATAGRAM_SIZE, 0xa5);
    packet
}

#[test]
fn a_datagram_without_room_is_lost_and_one_after_the_receiver_closed_is_handed_off() {
    let mut queue =
        MutexDatagramDeliveryQueue::<Datagram, TestLink, CountedHandoff>::new(AREA).unwrap();
    let quota_refused = Arc::new(AtomicUsize::new(0));
    let dcid = [0x44; 8];
    let index = CountedIndex::new();
    let _registration = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(NonEmptyCid::try_from(&dcid[..]).unwrap()),
            PacketForms::ALL,
            VERSION,
        ),
        Arc::new(QueueDeliverer {
            poster: queue.poster(),
            quota_refused: Arc::clone(&quota_refused),
        }) as Arc<CountedTarget>,
    );
    let handed_off = Arc::new(CountHandOffs::default());
    let router = DatagramRouter::new(
        index,
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    )
    .with_initial_acceptance(InitialAcceptance::new(NoReceivers, Arc::clone(&handed_off)));
    let handed_off = || handed_off.0.load(Ordering::Relaxed);
    let packet = initial(dcid);
    let arrival = link(1);
    let route = || {
        router.route(datagram(&packet, &arrival));
    };

    // No room in the receive area.
    for _ in 0..=AREA / MIN_DATAGRAM_SIZE {
        route();
    }
    {
        let mut area = queue.lock();
        assert!(!area.is_empty());
        assert!(area.dropped() > 0);
        while let Some(delivery) = area.front() {
            delivery.claim();
            drop(area.discard_front());
        }
    }
    assert_eq!(handed_off(), 0);

    // No room in the quota.
    queue.lock().charge_to(ByteQuota::new(1)).unwrap();
    route();
    assert_eq!(quota_refused.load(Ordering::Relaxed), 1);
    assert_eq!(handed_off(), 0);

    // The receiver closed, and then is gone.
    let closed = queue.lock().close();
    drop(closed);
    route();
    assert_eq!(handed_off(), 1);
    drop(queue);
    route();
    assert_eq!(handed_off(), 2);
}

/// Knows every datagram for its receiver's: takes the decision, and claims
/// unless the queue turns out to be closed.
struct DecidingDeliverer {
    poster: MutexDatagramDeliveryPoster<Datagram, TestLink, CountedHandoff>,
    closed: AtomicBool,
}

impl DatagramDeliverer<Datagram, TestLink> for DecidingDeliverer {
    type Handoff = CountedHandoff;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
        mut candidate: DatagramClaimCandidate<Datagram, Local, CountedHandoff>,
    ) {
        let decision = candidate.take_decision();
        if self.poster.post(datagram, candidate) == Err(PostRefusedError::Closed) {
            self.closed.store(true, Ordering::Relaxed);
            drop(decision);
        } else {
            decision.claim();
        }
    }
}

/// Gives its candidate to another thread to decide.
struct SendingDeliverer(mpsc::Sender<DatagramClaimCandidate<Datagram, Local, CountedHandoff>>);

impl DatagramDeliverer<Datagram, TestLink> for SendingDeliverer {
    type Handoff = CountedHandoff;

    fn deliver(
        &self,
        _datagram: &ReceivedDatagram<&[u8], TestLink>,
        candidate: DatagramClaimCandidate<Datagram, Local, CountedHandoff>,
    ) {
        self.0.send(candidate).unwrap();
    }
}

// The queue closes and another receiver of the same datagram decides, both
// while the first one posts: the datagram is handed off exactly when the
// queue was closed and the other did not want it.
#[test]
fn a_datagram_posted_as_the_queue_closes_is_queued_claimed_or_handed_off() {
    let dcid = [0x55; 8];
    let packet = initial(dcid);
    let arrival = link(1);
    for round in 0..400 {
        let other_claims = round % 2 == 0;
        let queue =
            MutexDatagramDeliveryQueue::<Datagram, TestLink, CountedHandoff>::new(AREA).unwrap();
        let deciding = Arc::new(DecidingDeliverer {
            poster: queue.poster(),
            closed: AtomicBool::new(false),
        });
        let (sender, receiver) = mpsc::channel();
        let index = CountedIndex::new();
        let matcher = || {
            RouteMatcher::new(
                MatchAssociation::InitialDcid(NonEmptyCid::try_from(&dcid[..]).unwrap()),
                PacketForms::ALL,
                VERSION,
            )
        };
        let _registrations = [
            index.register(
                matcher(),
                Arc::new(SendingDeliverer(sender)) as Arc<CountedTarget>,
            ),
            index.register(matcher(), Arc::clone(&deciding) as Arc<CountedTarget>),
        ];
        let handed_off = Arc::new(CountHandOffs::default());
        let router = DatagramRouter::new(
            index,
            ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
        )
        .with_initial_acceptance(InitialAcceptance::new(NoReceivers, Arc::clone(&handed_off)));
        let start = &Barrier::new(3);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                router.route(datagram(&packet, &arrival));
            });
            scope.spawn(|| {
                start.wait();
                drop(queue);
            });
            scope.spawn(move || {
                start.wait();
                let candidate = receiver
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the datagram is routed to both");
                if other_claims {
                    candidate.claim();
                } else {
                    drop(candidate);
                }
            });
        });
        let unwanted = deciding.closed.load(Ordering::Relaxed) && !other_claims;
        assert_eq!(
            handed_off.0.load(Ordering::Relaxed),
            usize::from(unwanted),
            "round {round}"
        );
    }
}
