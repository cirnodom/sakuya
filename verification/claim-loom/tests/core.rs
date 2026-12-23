//! Two threads decide candidates produced by the real datagram router.
//! Each thread gets its own copy and candidate. The model uses the routing
//! index and delivery recorders only on the first thread, during setup.

use std::future::{Pending, pending};
use std::hash::RandomState;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;
use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, ReflowProvider, UnclaimedWork,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::{HashMapRouteIndex, RouteIndex};
use sakuya_datagram_routing_v1::route::interpretation::RecognizedInitial;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;

type Local = u32;
type Peer = u32;
type Datagram = ReceivedDatagram<Vec<u8>, TestLink>;
type Work = UnclaimedWork<Vec<u8>, TestLink>;
type Handoff = ReflowHandoff<Collect, Local>;
type Target = dyn SendDatagramDeliverer<Datagram, TestLink, Handoff>;
type Candidate = DatagramClaimCandidate<Datagram, Local, Handoff>;
type Index = HashMapRouteIndex<Target, Local, RandomState>;
type Router = DatagramRouter<
    Vec<u8>,
    TestLink,
    Index,
    ConnectionIdLengths,
    (),
    (),
    InitialAcceptance<NoFactory, Collect>,
>;

/// Only the link's identity takes part in routing.
#[derive(Clone, Debug)]
struct TestLink(LinkId<Local, Peer>);

impl Link for TestLink {
    type Local = Local;
    type Peer = Peer;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type RecvError = !;
    type Recv<'a> = Pending<Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, !>>;
    type Ended = Pending<!>;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<Local, Peer> {
        &self.0
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
        Ok(MIN_DATAGRAM_SIZE)
    }

    fn recv(&self) -> Self::Recv<'_> {
        pending()
    }

    fn ended(&self) -> Self::Ended {
        pending()
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        pending()
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        pending()
    }
}

struct Collect {
    accept_copy: bool,
    requested: AtomicUsize,
    handed_off: AtomicUsize,
    refused: AtomicUsize,
}

impl Collect {
    fn new(accept_copy: bool) -> Self {
        Self {
            accept_copy,
            requested: AtomicUsize::new(0),
            handed_off: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
        }
    }

    fn assert_callbacks(&self, handed_off: usize, refused: usize) {
        assert_eq!(self.handed_off.load(Ordering::SeqCst), handed_off);
        assert_eq!(self.refused.load(Ordering::SeqCst), refused);
    }
}

impl ReflowProvider<Vec<u8>, TestLink> for Collect {
    type Ticket = ();

    fn admit_copy(&self, len: usize) -> Option<Self::Ticket> {
        assert_eq!(len, initial_packet().len());
        self.requested.fetch_add(1, Ordering::SeqCst);
        self.accept_copy.then_some(())
    }

    fn hand_off(&self, work: Work) {
        assert_eq!(work.datagram().payload(), &initial_packet());
        self.handed_off.fetch_add(1, Ordering::SeqCst);
    }

    fn copy_refused(&self) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

enum NoReceiver {}

impl InitialDatagramReceiver<Vec<u8>, TestLink, Index> for NoReceiver {
    type Output = !;

    fn receive_first(
        self,
        _: <Index as RouteIndex<Local>>::Registration,
        _: Datagram,
        _: RecognizedInitial<Local>,
    ) -> Self::Output {
        match self {}
    }
}

struct NoFactory {
    admits: bool,
}

impl InitialReceiverFactory<Vec<u8>, TestLink, Index> for NoFactory {
    type Receiver = NoReceiver;

    fn admits(&self, _: &RecognizedInitial<Local>, _: &ReceivedDatagram<&[u8], TestLink>) -> bool {
        self.admits
    }

    fn prepare(
        &self,
        _: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<Target, NoReceiver>> {
        None
    }
}

struct Delivery {
    bytes: Vec<u8>,
    candidate: Candidate,
}

impl Delivery {
    fn process(self, marker: u8) -> Vec<u8> {
        let Self {
            mut bytes,
            candidate,
        } = self;
        candidate.claim();
        assert_eq!(bytes, initial_packet());
        bytes[0] = marker;
        bytes
    }
}

#[derive(Default)]
struct Keeper {
    kept: Mutex<Vec<Delivery>>,
}

impl DatagramDeliverer<Datagram, TestLink> for Keeper {
    type Handoff = Handoff;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        self.kept.lock().unwrap().push(Delivery {
            bytes: datagram.payload().to_vec(),
            candidate,
        });
    }
}

/// A version 1 Initial with an eight-byte Destination Connection ID of
/// ones, no Source Connection ID and no token.
fn initial_packet() -> Vec<u8> {
    let mut packet = vec![0xc1];
    packet.extend(VERSION.to_be_bytes());
    packet.push(8);
    packet.extend([1; 8]);
    packet.push(0);
    packet.push(0);
    packet.push(12);
    packet.extend([0xa5; 12]);
    packet
}

fn two_candidates(admits: bool, provider: &Arc<Collect>) -> [Delivery; 2] {
    let router: Router = DatagramRouter::new(
        Index::new(),
        ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    )
    .with_initial_acceptance(InitialAcceptance::new(
        NoFactory { admits },
        Arc::clone(provider),
    ));
    let cid: NonEmptyCid = [1u8; 8].as_slice().try_into().unwrap();
    let keepers = [Arc::new(Keeper::default()), Arc::new(Keeper::default())];
    let registrations = keepers.each_ref().map(|keeper| {
        router.index().register(
            RouteMatcher::new(
                MatchAssociation::InitialDcid(cid),
                PacketForms::ALL,
                VERSION,
            ),
            Arc::clone(keeper) as Arc<Target>,
        )
    });
    let link = TestLink(LinkId::new::<TestLink>(1, 2, &BindingId::new()));
    let packet = initial_packet();
    router.route(ReceivedDatagram::new(
        packet.as_slice(),
        ArrivalFacts::new(link, Duration::ZERO, None),
    ));
    drop(registrations);
    assert_eq!(
        provider.requested.load(Ordering::SeqCst),
        usize::from(admits)
    );
    provider.assert_callbacks(0, 0);
    keepers.map(|keeper| {
        let mut kept = keeper.kept.lock().unwrap();
        assert_eq!(kept.len(), 1);
        let delivery = kept.pop().unwrap();
        assert_eq!(delivery.bytes, packet);
        delivery
    })
}

#[test]
fn concurrent_exits_hand_off_once() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(true));
        let [one, two] = two_candidates(true, &provider);
        let exit = thread::spawn(move || drop(one));
        drop(two);
        exit.join().unwrap();
        provider.assert_callbacks(1, 0);
    });
}

#[test]
fn reflow_waits_for_the_last_candidate() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(true));
        let [one, two] = two_candidates(true, &provider);
        thread::spawn(move || drop(one)).join().unwrap();
        provider.assert_callbacks(0, 0);
        drop(two);
        provider.assert_callbacks(1, 0);
    });
}

#[test]
fn a_claim_racing_an_exit_suppresses_reflow() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(true));
        let [one, two] = two_candidates(true, &provider);
        let claim = thread::spawn(move || one.process(1));
        drop(two);
        assert_eq!(claim.join().unwrap()[0], 1);
        provider.assert_callbacks(0, 0);
    });
}

#[test]
fn a_decision_taken_out_decides_against_a_racing_exit() {
    for wanted in [false, true] {
        loom::model(move || {
            let provider = Arc::new(Collect::new(true));
            let [mut one, two] = two_candidates(true, &provider);
            let decision = one.candidate.take_decision();
            // the queued record goes with the decided candidate
            let read = thread::spawn(move || drop(one));
            let exit = thread::spawn(move || drop(two));
            if wanted {
                decision.claim();
            } else {
                drop(decision);
            }
            read.join().unwrap();
            exit.join().unwrap();
            provider.assert_callbacks(usize::from(!wanted), 0);
        });
    }
}

#[test]
fn both_claims_process_independent_copies() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(true));
        let [one, two] = two_candidates(true, &provider);
        let claim = thread::spawn(move || one.process(1));
        let second = two.process(2);
        let first = claim.join().unwrap();
        assert_eq!(first[0], 1);
        assert_eq!(second[0], 2);
        assert_eq!(first[1..], second[1..]);
        provider.assert_callbacks(0, 0);
    });
}

#[test]
fn last_takes_never_requests_a_reflow_copy() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(true));
        let [one, two] = two_candidates(false, &provider);
        let exit = thread::spawn(move || drop(one));
        drop(two);
        exit.join().unwrap();
        assert_eq!(provider.requested.load(Ordering::SeqCst), 0);
        provider.assert_callbacks(0, 0);
    });
}

#[test]
fn concurrent_exits_report_refused_copy_once() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(false));
        let [one, two] = two_candidates(true, &provider);
        let exit = thread::spawn(move || drop(one));
        drop(two);
        exit.join().unwrap();
        provider.assert_callbacks(0, 1);
    });
}

#[test]
fn refused_copy_is_reported_only_after_the_last_exit() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(false));
        let [one, two] = two_candidates(true, &provider);
        thread::spawn(move || drop(one)).join().unwrap();
        provider.assert_callbacks(0, 0);
        drop(two);
        provider.assert_callbacks(0, 1);
    });
}

#[test]
fn a_claim_racing_an_exit_suppresses_refused_copy_report() {
    loom::model(|| {
        let provider = Arc::new(Collect::new(false));
        let [one, two] = two_candidates(true, &provider);
        let claim = thread::spawn(move || one.process(1));
        drop(two);
        assert_eq!(claim.join().unwrap()[0], 1);
        provider.assert_callbacks(0, 0);
    });
}
