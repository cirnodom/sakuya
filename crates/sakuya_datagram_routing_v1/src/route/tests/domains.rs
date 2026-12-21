//! A routing domain used on one thread
//!
//! A domain shared between threads is the one of `sakuya_sync_std`, whose
//! tests check that it is `Send`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::support::{Local, TestLink, TestLinkId, arrival};
use sakuya_link::{
    ReceivedDatagram,
    byte_quota::{ByteCharge, ByteQuota},
};
use sakuya_wire_v1::header::VERSION;

use super::support::{cid, initial, lengths, link, local_end, nonempty};
use crate::claim::candidate::DatagramClaimCandidate;
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::route::acceptance::{
    BorrowedInitial, InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory,
    PreparedReceiver, ReflowHandoff, ReflowProvider, ResumeOutcome, UnclaimedWork,
};
use crate::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use crate::route::index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex};
use crate::route::interpretation::RecognizedInitial;
use crate::route::router::DatagramRouter;

type LocalPayload = Rc<[u8]>;
type LocalLink = TestLink<Rc<TestLinkId>>;
type LocalDatagram = ReceivedDatagram<LocalPayload, LocalLink>;
type LocalWork = UnclaimedWork<LocalPayload, LocalLink, ByteCharge>;
type LocalHandoff = ReflowHandoff<LocalReflow, Local, ByteCharge>;
type LocalTarget = dyn ErasedDatagramDeliverer<LocalDatagram, LocalLink, LocalHandoff>;
type LocalIndex = HashMapRouteIndex<LocalTarget, Local, std::hash::RandomState>;

/// A reflow provider that keeps the work in a queue shared through `Rc`, and
/// counts the copies it admits in a byte quota.
struct LocalReflow {
    observations: Rc<Observations>,
    queue: Rc<RefCell<Vec<LocalWork>>>,
    quota: Arc<ByteQuota>,
    /// How often it was told that a datagram whose copy it declined was
    /// not claimed.
    refused: Rc<Cell<usize>>,
}

#[derive(Default)]
struct Observations {
    borrowed: Cell<usize>,
    requested: Cell<usize>,
    filter: Cell<bool>,
}

impl LocalReflow {
    /// A provider that admits any copy.
    fn unlimited(queue: &Rc<RefCell<Vec<LocalWork>>>) -> Self {
        Self::limited(queue, ByteQuota::new(usize::MAX))
    }

    fn limited(queue: &Rc<RefCell<Vec<LocalWork>>>, quota: Arc<ByteQuota>) -> Self {
        Self {
            observations: Rc::default(),
            queue: Rc::clone(queue),
            quota,
            refused: Rc::default(),
        }
    }
}

impl ReflowProvider<LocalPayload, LocalLink> for LocalReflow {
    type Ticket = ByteCharge;

    fn admit_copy(&self, len: usize) -> Option<ByteCharge> {
        let count = &self.observations.requested;
        count.set(count.get() + 1);
        self.quota.charge(len)
    }

    fn borrow_initial(&self, input: BorrowedInitial<'_, LocalPayload, LocalLink, Self>) {
        let observed = &self.observations;
        observed.borrowed.set(observed.borrowed.get() + 1);
        assert_eq!(input.initial().dcid().as_bytes(), cid(21));
        assert_eq!(input.initial().scid().as_bytes(), cid(9));
        assert_eq!(
            *input.datagram().payload(),
            initial(&cid(21), &cid(9)).as_slice()
        );
        if !observed.filter.get()
            && let Ok(work) = input.try_keep()
        {
            self.hand_off(work);
        }
    }

    fn hand_off(&self, work: LocalWork) {
        self.queue.borrow_mut().push(work);
    }

    fn copy_refused(&self) {
        self.refused.set(self.refused.get() + 1);
    }
}

/// One delivery as a local receiver keeps it: its own copy of the datagram
/// and the candidate.
type LocalDelivery = (
    LocalDatagram,
    DatagramClaimCandidate<LocalDatagram, Local, LocalHandoff>,
);

/// A deliverer whose deliveries stay on this thread.
struct LocalDeliverer {
    deliveries: RefCell<Vec<LocalDelivery>>,
}

impl LocalDeliverer {
    #[expect(
        clippy::arc_with_non_send_sync,
        reason = "a routing domain used on one thread is the point"
    )]
    fn new() -> Arc<Self> {
        Arc::new(Self {
            deliveries: RefCell::default(),
        })
    }
}

impl DatagramDeliverer<LocalDatagram, LocalLink> for LocalDeliverer {
    type Handoff = LocalHandoff;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], LocalLink>,
        candidate: DatagramClaimCandidate<LocalDatagram, Local, LocalHandoff>,
    ) {
        let copy = ReceivedDatagram::new(
            LocalPayload::from(*datagram.payload()),
            datagram.arrival().clone(),
        );
        self.deliveries.borrow_mut().push((copy, candidate));
    }
}

/// What a local receiver received for a newly published Initial entry.
struct LocalAccepted {
    registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
    datagram: LocalDatagram,
    deliverer: Arc<LocalDeliverer>,
}

struct LocalReceiver {
    deliverer: Arc<LocalDeliverer>,
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

impl InitialDatagramReceiver<LocalPayload, LocalLink, LocalIndex> for LocalReceiver {
    type Output = ();
    fn receive_first(
        self,
        registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
        datagram: LocalDatagram,
        _initial: RecognizedInitial<Local>,
    ) {
        self.accepted.borrow_mut().push(LocalAccepted {
            registration,
            datagram,
            deliverer: self.deliverer,
        });
    }
}

struct LocalFactory {
    publication_stops: Vec<Arc<AtomicBool>>,
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

impl InitialReceiverFactory<LocalPayload, LocalLink, LocalIndex> for LocalFactory {
    type Receiver = LocalReceiver;

    fn admits(&self, _: &RecognizedInitial<Local>, _: &ReceivedDatagram<&[u8], LocalLink>) -> bool {
        true
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<LocalTarget, LocalReceiver>> {
        let deliverer = LocalDeliverer::new();
        let receiver = LocalReceiver {
            deliverer: Arc::clone(&deliverer),
            accepted: Rc::clone(&self.accepted),
        };
        let mut prepared = PreparedReceiver::new(deliverer as Arc<LocalTarget>, receiver);
        for stop in &self.publication_stops {
            prepared = prepared.with_publication_stop(Arc::clone(stop));
        }
        Some(prepared)
    }
}

#[test]
#[expect(
    clippy::arc_with_non_send_sync,
    reason = "a routing domain used on one thread is the point"
)]
fn local_routing_domain_accepts_new_initials_without_send() {
    let queue = Rc::new(RefCell::new(Vec::new()));
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let index = LocalIndex::new();
    let router = DatagramRouter::new(index.clone(), lengths(&[8])).with_initial_acceptance(
        InitialAcceptance::new(
            LocalFactory {
                publication_stops: Vec::new(),
                accepted: Rc::clone(&accepted),
            },
            Arc::new(LocalReflow::unlimited(&queue)),
        ),
    );
    let existing = LocalDeliverer::new();
    let _existing = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&existing) as Arc<LocalTarget>,
    );
    let link = link(&local_end()).into_rc();
    let route = |bytes: Vec<u8>| {
        router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    };

    // The existing entry judges and exits; its last exit hands the work off.
    route(initial(&cid(20), &cid(9)));
    let Some((copy, candidate)) = existing.deliveries.borrow_mut().pop() else {
        panic!("the Initial is delivered to the existing entry");
    };
    assert!(candidate.undecided(), "the group waits for the entry");
    // The judgment keeps its own local state.
    let judged = Rc::new(Cell::new(0));
    judged.set(judged.get() + 1);
    assert_eq!(&copy.payload()[..], &initial(&cid(20), &cid(9))[..]);
    assert_eq!(judged.get(), 1);
    assert!(queue.borrow().is_empty());
    drop(candidate);
    assert_eq!(queue.borrow().len(), 1);

    // Resuming outside the exit publishes a local receiver.
    let work = queue.borrow_mut().pop().unwrap();
    let _ = router.resume(work);
    let [first] = <[_; 1]>::try_from(accepted.take()).ok().unwrap();
    assert_eq!(
        first.registration.entry().matcher().association(),
        &MatchAssociation::InitialDcid(nonempty(&cid(20)))
    );
    assert_eq!(
        &first.datagram.payload()[..],
        &initial(&cid(20), &cid(9))[..]
    );

    // The next Initial reaches both entries in one round.
    route(initial(&cid(20), &cid(10)));
    assert_eq!(existing.deliveries.borrow().len(), 1);
    assert_eq!(first.deliverer.deliveries.borrow().len(), 1);
}

/// A local routing domain whose provider admits copies up to a quota, with
/// one existing entry under the Initial DCID `cid(20)`.
struct QuotaDomain {
    observations: Rc<Observations>,
    router: DatagramRouter<
        LocalPayload,
        LocalLink,
        LocalIndex,
        crate::route::recognizer::ConnectionIdLengths,
        (),
        (),
        InitialAcceptance<LocalFactory, LocalReflow>,
        (),
    >,
    /// The work the provider took over.
    queue: Rc<RefCell<Vec<LocalWork>>>,
    /// How often the provider was told a declined datagram was not claimed.
    refused: Rc<Cell<usize>>,
    existing: Arc<LocalDeliverer>,
    /// Keeps the existing entry registered.
    _registration: HashMapRouteEntryRegistration<LocalTarget, Local, std::hash::RandomState>,
    /// What the receivers of published entries received.
    accepted: Rc<RefCell<Vec<LocalAccepted>>>,
}

fn quota_domain(quota: &Arc<ByteQuota>) -> QuotaDomain {
    quota_domain_with_stops(quota, Vec::new())
}

#[expect(
    clippy::arc_with_non_send_sync,
    reason = "a routing domain used on one thread is the point"
)]
fn quota_domain_with_stops(
    quota: &Arc<ByteQuota>,
    publication_stops: Vec<Arc<AtomicBool>>,
) -> QuotaDomain {
    let queue = Rc::new(RefCell::new(Vec::new()));
    let accepted = Rc::new(RefCell::new(Vec::new()));
    let index = LocalIndex::new();
    let provider = LocalReflow::limited(&queue, Arc::clone(quota));
    let observations = Rc::clone(&provider.observations);
    let refused = Rc::clone(&provider.refused);
    let router = DatagramRouter::new(index.clone(), lengths(&[8])).with_initial_acceptance(
        InitialAcceptance::new(
            LocalFactory {
                publication_stops,
                accepted: Rc::clone(&accepted),
            },
            Arc::new(provider),
        ),
    );
    let existing = LocalDeliverer::new();
    let registration = index.register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&existing) as Arc<LocalTarget>,
    );
    QuotaDomain {
        observations,
        router,
        queue,
        refused,
        existing,
        _registration: registration,
        accepted,
    }
}

#[test]
fn the_copy_counts_in_the_providers_quota_until_the_work_is_resumed() {
    let bytes = initial(&cid(20), &cid(9));
    // exactly the datagram's length
    let quota = ByteQuota::new(bytes.len());
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    assert_eq!(quota.used(), bytes.len());
    let (_, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    // the candidate holds the copy
    assert_eq!(quota.used(), bytes.len());
    drop(candidate);
    assert_eq!(domain.observations.borrowed.get(), 0);
    // handed off with its ticket
    let work = queue.borrow_mut().pop().unwrap();
    assert_eq!(quota.used(), bytes.len());
    let _ = router.resume(work);
    // published: the receiver has the datagram, and the ticket is gone
    assert_eq!(accepted.borrow().len(), 1);
    assert_eq!(quota.used(), 0);
    assert_eq!(refused.get(), 0);
}

#[test]
fn a_declined_copy_makes_no_work_and_is_told_when_unclaimed() {
    let bytes = initial(&cid(20), &cid(9));
    // one byte short
    let quota = ByteQuota::new(bytes.len() - 1);
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    // the entry still has its candidate, and no copy is held
    let (copy, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    assert_eq!(&copy.payload()[..], &bytes[..]);
    assert_eq!(quota.used(), 0);
    assert_eq!(refused.get(), 0);
    drop(candidate);
    assert_eq!(refused.get(), 1);
    assert!(queue.borrow().is_empty());
    assert!(accepted.borrow().is_empty());
    assert_eq!(quota.used(), 0);

    // a claim is not a loss
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let (_, candidate) = existing.deliveries.borrow_mut().pop().unwrap();
    candidate.claim();
    assert_eq!(refused.get(), 1);
}

#[test]
fn another_round_keeps_the_ticket_of_the_copy_it_replaces() {
    let bytes = initial(&cid(20), &cid(9));
    // exactly full: a round that asked for a second ticket would be refused
    let quota = ByteQuota::new(bytes.len());
    let domain = quota_domain(&quota);
    let QuotaDomain {
        router,
        queue,
        refused,
        existing,
        accepted,
        ..
    } = &domain;
    let link = link(&local_end()).into_rc();
    router.route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    drop(existing.deliveries.borrow_mut().pop());
    let work = queue.borrow_mut().pop().unwrap();

    // An entry published after the work was handed off is offered the
    // datagram first, in a round of its own.
    let late = LocalDeliverer::new();
    let _late = router.index().register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(20))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&late) as Arc<LocalTarget>,
    );
    let rest = router.offer_to_existing_entries(work);
    assert!(
        rest.is_none(),
        "the late entry applies, so the work is offered to it"
    );
    // its candidate holds the new copy, which has the old one's ticket
    assert_eq!(quota.used(), bytes.len());
    let (_, candidate) = late.deliveries.borrow_mut().pop().unwrap();
    drop(candidate);
    assert_eq!(refused.get(), 0);
    let work = queue.borrow_mut().pop().expect("handed off again");
    assert_eq!(quota.used(), bytes.len());
    drop(work);
    assert_eq!(quota.used(), 0);
    assert!(accepted.borrow().is_empty());
}

#[test]
fn empty_quota_allows_inspection_and_only_declines_a_requested_copy() {
    let quota = ByteQuota::new(0);
    let domain = quota_domain(&quota);
    let link = link(&local_end()).into_rc();
    let bytes = initial(&cid(21), &cid(9));
    let observed = &domain.observations;
    observed.filter.set(true);
    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    assert_eq!(observed.borrowed.get(), 1);
    assert_eq!(observed.requested.get(), 0);
    assert_eq!(domain.refused.get(), 0);
    observed.filter.set(false);
    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    assert_eq!(observed.borrowed.get(), 2);
    assert_eq!(observed.requested.get(), 1);
    assert_eq!(domain.refused.get(), 1);
    assert!(domain.queue.borrow().is_empty());
    assert_eq!(quota.used(), 0);
}

#[test]
fn keeping_the_loan_reserves_once_and_rechecks_later_registrations() {
    let bytes = initial(&cid(21), &cid(9));
    let quota = ByteQuota::new(bytes.len());
    let domain = quota_domain(&quota);
    let link = link(&local_end()).into_rc();
    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let work = domain.queue.borrow_mut().pop().unwrap();
    assert_eq!(work.offered_len(), 0);
    assert_eq!(&work.datagram().payload()[..], &bytes[..]);
    assert_eq!(quota.used(), bytes.len());
    drop(work);
    assert_eq!(quota.used(), 0);

    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let work = domain.queue.borrow_mut().pop().unwrap();
    let late = LocalDeliverer::new();
    let _registration = domain.router.index().register(
        RouteMatcher::new(
            MatchAssociation::InitialDcid(nonempty(&cid(21))),
            PacketForms::INITIAL,
            VERSION,
        ),
        Arc::clone(&late) as Arc<LocalTarget>,
    );
    assert!(domain.router.resume(work).is_none());
    assert!(domain.accepted.borrow().is_empty());
    let (_, candidate) = late.deliveries.borrow_mut().pop().unwrap();
    assert_eq!(quota.used(), bytes.len());
    drop(candidate);
    let again = domain.queue.borrow_mut().pop().unwrap();
    assert_eq!(again.offered_len(), 1);
    assert_eq!(domain.observations.borrowed.get(), 2);
    assert_eq!(domain.observations.requested.get(), 2);
    assert_eq!(domain.refused.get(), 0);
    assert_eq!(domain.router.resume(again), Some(()));
    assert_eq!(domain.accepted.borrow().len(), 1);
    assert_eq!(quota.used(), 0);
}

#[test]
fn either_stop_preserves_the_original_copy_history_and_ticket_for_a_later_offer() {
    for stopped in 0..2 {
        let bytes = initial(&cid(20), &cid(9));
        let quota = ByteQuota::new(bytes.len());
        let stops = [
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        ];
        let domain = quota_domain_with_stops(&quota, stops.to_vec());
        let link = link(&local_end()).into_rc();
        domain
            .router
            .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
        drop(domain.existing.deliveries.borrow_mut().pop().unwrap());
        let work = domain.queue.borrow_mut().pop().unwrap();
        let payload = Rc::clone(work.datagram().payload());
        stops[stopped].store(true, Ordering::SeqCst);
        let ResumeOutcome::Unpublished(work) = domain.router.try_resume(work) else {
            panic!("a stopped receiver must not be published");
        };
        assert!(Rc::ptr_eq(work.datagram().payload(), &payload));
        assert_eq!(work.offered_len(), 1);
        assert_eq!(quota.used(), bytes.len());
        assert!(domain.queue.borrow().is_empty());
        assert!(domain.accepted.borrow().is_empty());

        let late = LocalDeliverer::new();
        let _registration = domain.router.index().register(
            RouteMatcher::new(
                MatchAssociation::InitialDcid(nonempty(&cid(20))),
                PacketForms::INITIAL,
                VERSION,
            ),
            Arc::clone(&late) as Arc<LocalTarget>,
        );
        assert!(matches!(
            domain.router.try_resume(work),
            ResumeOutcome::Offered
        ));
        assert!(domain.existing.deliveries.borrow().is_empty());
        drop(late.deliveries.borrow_mut().pop().unwrap());
        let again = domain.queue.borrow_mut().pop().unwrap();
        assert_eq!(again.offered_len(), 2);
        assert_eq!(domain.observations.requested.get(), 1);
        assert_eq!(domain.refused.get(), 0);
        assert_eq!(quota.used(), bytes.len());
        assert!(domain.router.resume(again).is_none());
        assert_eq!(quota.used(), 0);
        assert!(domain.accepted.borrow().is_empty());
        assert!(domain.queue.borrow().is_empty());
    }
}

#[test]
fn clear_stops_allow_publication_and_stopping_later_does_not_revoke_it() {
    let bytes = initial(&cid(21), &cid(9));
    let quota = ByteQuota::new(bytes.len());
    let stop = Arc::new(AtomicBool::new(false));
    let domain = quota_domain_with_stops(
        &quota,
        vec![Arc::clone(&stop), Arc::new(AtomicBool::new(false))],
    );
    let link = link(&local_end()).into_rc();
    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let work = domain.queue.borrow_mut().pop().unwrap();
    assert!(matches!(
        domain.router.try_resume(work),
        ResumeOutcome::Published(())
    ));
    assert_eq!(quota.used(), 0);
    stop.store(true, Ordering::SeqCst);
    domain
        .router
        .route(ReceivedDatagram::new(&bytes[..], arrival(&link)));
    let accepted = domain.accepted.borrow();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].deliverer.deliveries.borrow().len(), 1);
    assert_eq!(domain.observations.borrowed.get(), 1);
}
