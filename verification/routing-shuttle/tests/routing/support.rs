//! Fixtures for the Shuttle models. The route index is the production
//! `DashMapRouteIndex`. A recorder owns each receiver's copies, and a separate
//! provider owns the unclaimed work that the outer layer resumes.

use std::future::{Pending, pending};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
use sakuya_datagram_routing_v1::claim::erased::SendDatagramDeliverer;
use sakuya_datagram_routing_v1::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, ReflowProvider, UnclaimedWork,
};
use sakuya_datagram_routing_v1::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use sakuya_datagram_routing_v1::route::index::RouteIndex;
use sakuya_datagram_routing_v1::route::interpretation::RecognizedInitial;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdLengths;
use sakuya_datagram_routing_v1::route::router::DatagramRouter;
use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_sync_std::route::{DashMapRouteEntryRegistration, DashMapRouteIndex};
use sakuya_wire_v1::connection_id::{ConnectionIdLength, NonEmptyCid};
use sakuya_wire_v1::header::VERSION;
use shuttle::sync::Mutex;

type Local = u32;
type Peer = u32;
type Datagram = ReceivedDatagram<Vec<u8>, TestLink>;
pub(super) type Work = UnclaimedWork<Vec<u8>, TestLink, Ticket>;
type Handoff = ReflowHandoff<Reflow, Local, Ticket>;
type Candidate = DatagramClaimCandidate<Datagram, Local, Handoff>;
type Target = dyn SendDatagramDeliverer<Datagram, TestLink, Handoff>;
type Index = DashMapRouteIndex<Target, Local>;
type Registration = DashMapRouteEntryRegistration<Target, Local>;
type Router = DatagramRouter<
    Vec<u8>,
    TestLink,
    Index,
    ConnectionIdLengths,
    (),
    (),
    InitialAcceptance<Factory, Reflow>,
>;

/// A link of the tests: only its identity takes part in routing. It never
/// receives, and its sends never complete.
#[derive(Clone, Debug)]
pub(super) struct TestLink(LinkId<Local, Peer>);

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

static NEXT_END: AtomicU32 = AtomicU32::new(1);

/// A new link with local and peer ends no other link of this function has.
fn link() -> TestLink {
    let local = NEXT_END.fetch_add(1, Ordering::Relaxed);
    let peer = NEXT_END.fetch_add(1, Ordering::Relaxed);
    TestLink(LinkId::new::<TestLink>(local, peer, &BindingId::new()))
}

/// The eight-byte connection ID made of `label`.
pub(super) fn key(label: u8) -> NonEmptyCid {
    NonEmptyCid::try_from(&[label; 8][..]).unwrap()
}

/// The source connection ID of every packet of the tests.
const SCID: [u8; 8] = [0x5c; 8];

/// A version 1 long header packet of the type `type_bits`, with the
/// connection IDs `dcid` and `scid`, a two-byte packet number and `payload`
/// protected bytes after it.
fn long(type_bits: u8, dcid: &[u8], scid: &[u8], payload: u16) -> Vec<u8> {
    let mut packet = vec![0x80 | 0x40 | (type_bits << 4) | 0x01];
    packet.extend(VERSION.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend(dcid);
    packet.push(u8::try_from(scid.len()).unwrap());
    packet.extend(scid);
    if type_bits == 0b00 {
        // an empty token
        packet.push(0);
    }
    let length = 2 + payload;
    assert!(length < 1 << 14, "the length fits two bytes");
    // a two-byte variable-length integer
    packet.extend((0x4000 | length).to_be_bytes());
    packet.extend(std::iter::repeat_n(0xa5, usize::from(length)));
    packet
}

/// A version 1 Initial to the connection ID made of `label`, padded to the
/// 1200 bytes a server requires.
pub(super) fn initial(label: u8) -> Vec<u8> {
    let header = 1 + 4 + 1 + 8 + 1 + SCID.len() + 1 + 2;
    let payload = u16::try_from(MIN_DATAGRAM_SIZE - header - 2).unwrap();
    let packet = long(0b00, &[label; 8], &SCID, payload);
    debug_assert_eq!(packet.len(), MIN_DATAGRAM_SIZE);
    packet
}

/// A version 1 0-RTT packet to the connection ID made of `label`, shorter
/// than an Initial a server accepts.
pub(super) fn zero_rtt(label: u8) -> Vec<u8> {
    long(0b01, &[label; 8], &SCID, 20)
}

/// Whether a recorder claims a candidate or leaves it unclaimed.
#[derive(Clone, Copy)]
pub(super) enum Decision {
    Claim,
    Exit,
}

pub(super) struct Delivery {
    bytes: Vec<u8>,
    candidate: Candidate,
}

impl Delivery {
    /// Returns the receiver's copy when it takes responsibility for it.
    pub(super) fn settle(self, decision: Decision) -> Option<Vec<u8>> {
        let Self { bytes, candidate } = self;
        shuttle::thread::yield_now();
        match decision {
            Decision::Claim => {
                candidate.claim();
                Some(bytes)
            }
            Decision::Exit => {
                drop(candidate);
                None
            }
        }
    }
}

/// A receiver that retains its deliveries for the test to settle.
pub(super) struct Recorder {
    decision: Decision,
    deliveries: Mutex<Vec<Delivery>>,
    delivered: AtomicUsize,
}

impl Recorder {
    pub(super) fn new(decision: Decision) -> Arc<Self> {
        Arc::new(Self {
            decision,
            deliveries: Mutex::new(Vec::new()),
            delivered: AtomicUsize::new(0),
        })
    }

    pub(super) fn delivered(&self) -> usize {
        self.delivered.load(Ordering::SeqCst)
    }

    pub(super) fn take(&self) -> Vec<Delivery> {
        std::mem::take(&mut self.deliveries.lock().unwrap())
    }

    pub(super) fn settle_all(&self) -> Vec<Vec<u8>> {
        self.take()
            .into_iter()
            .filter_map(|delivery| delivery.settle(self.decision))
            .collect()
    }
}

impl DatagramDeliverer<Datagram, TestLink> for Recorder {
    type Handoff = Handoff;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        self.delivered.fetch_add(1, Ordering::SeqCst);
        self.deliveries.lock().unwrap().push(Delivery {
            bytes: datagram.payload().to_vec(),
            candidate,
        });
    }
}

#[derive(Default)]
struct Accounting {
    requested: AtomicUsize,
    returned: AtomicUsize,
    held_bytes: AtomicUsize,
}

pub(super) struct Ticket {
    accounting: Arc<Accounting>,
    bytes: usize,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.accounting
            .held_bytes
            .fetch_sub(self.bytes, Ordering::SeqCst);
        self.accounting.returned.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
pub(super) struct Reflow {
    account: Arc<Accounting>,
    work: Mutex<Vec<Work>>,
}

impl ReflowProvider<Vec<u8>, TestLink> for Reflow {
    type Ticket = Ticket;

    fn admit_copy(&self, bytes: usize) -> Option<Self::Ticket> {
        assert_eq!(bytes, MIN_DATAGRAM_SIZE);
        self.account.requested.fetch_add(1, Ordering::SeqCst);
        self.account.held_bytes.fetch_add(bytes, Ordering::SeqCst);
        Some(Ticket {
            accounting: Arc::clone(&self.account),
            bytes,
        })
    }

    fn hand_off(&self, work: Work) {
        self.work.lock().unwrap().push(work);
    }
}

/// Registers `recorder` under `association` for every form of version 1.
pub(super) fn register(
    index: &Index,
    association: MatchAssociation<Local>,
    recorder: &Arc<Recorder>,
) -> Registration {
    index.register(
        RouteMatcher::new(association, PacketForms::ALL, VERSION),
        Arc::clone(recorder) as Arc<Target>,
    )
}

/// What a newly published receiver received.
pub(super) struct Published {
    _registration: Registration,
    pub(super) datagram: Datagram,
    pub(super) deliverer: Arc<Recorder>,
}

/// The receiver of a newly published Initial entry: it records what it
/// received.
pub(super) struct Receiver {
    deliverer: Arc<Recorder>,
    published: Arc<Mutex<Vec<Published>>>,
}

impl InitialDatagramReceiver<Vec<u8>, TestLink, Index> for Receiver {
    fn receive_first(
        self,
        registration: Registration,
        datagram: Datagram,
        _initial: RecognizedInitial<Local>,
    ) {
        self.published.lock().unwrap().push(Published {
            _registration: registration,
            datagram,
            deliverer: self.deliverer,
        });
    }
}

/// Prepares a [`Recorder`] per resumed Initial; it admits the Initials of
/// the 1200 bytes a server requires.
pub(super) struct Factory {
    decision: Decision,
    published: Arc<Mutex<Vec<Published>>>,
}

impl InitialReceiverFactory<Vec<u8>, TestLink, Index> for Factory {
    type Receiver = Receiver;

    fn admits(
        &self,
        _initial: &RecognizedInitial<Local>,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
    ) -> bool {
        datagram.payload().len() >= MIN_DATAGRAM_SIZE
    }

    fn prepare(
        &self,
        _initial: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<Target, Receiver>> {
        let deliverer = Recorder::new(self.decision);
        let receiver = Receiver {
            deliverer: Arc::clone(&deliverer),
            published: Arc::clone(&self.published),
        };
        Some(PreparedReceiver::new(deliverer as Arc<Target>, receiver))
    }
}

/// A shared routing domain that accepts Initials and hands unclaimed work
/// to its provider for the test to resume.
pub(super) struct Domain {
    pub(super) router: Arc<Router>,
    reflow: Arc<Reflow>,
    published: Arc<Mutex<Vec<Published>>>,
    link: TestLink,
}

impl Domain {
    pub(super) fn new(decision: Decision) -> Self {
        let reflow = Arc::new(Reflow::default());
        let published = Arc::new(Mutex::new(Vec::new()));
        let factory = Factory {
            decision,
            published: Arc::clone(&published),
        };
        let lengths = ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]);
        let router = DatagramRouter::new(Index::new(), lengths)
            .with_initial_acceptance(InitialAcceptance::new(factory, Arc::clone(&reflow)));
        Self {
            router: Arc::new(router),
            reflow,
            published,
            link: link(),
        }
    }

    pub(super) fn index(&self) -> &Index {
        self.router.index()
    }

    pub(super) fn route(&self, bytes: &[u8]) {
        self.router.route(ReceivedDatagram::new(
            bytes,
            ArrivalFacts::new(self.link.clone(), Duration::ZERO, None),
        ));
    }

    pub(super) fn reflow(&self) -> Vec<Work> {
        std::mem::take(&mut self.reflow.work.lock().unwrap())
    }

    pub(super) fn published(&self) -> Vec<Published> {
        std::mem::take(&mut self.published.lock().unwrap())
    }

    /// All reflow fixtures have the minimum Initial datagram size.
    pub(super) fn assert_tickets(&self, requested: usize, returned: usize) {
        let account = &self.reflow.account;
        assert_eq!(account.requested.load(Ordering::SeqCst), requested);
        assert_eq!(account.returned.load(Ordering::SeqCst), returned);
        assert_eq!(
            account.held_bytes.load(Ordering::SeqCst),
            (requested - returned) * MIN_DATAGRAM_SIZE,
        );
    }
}
