//! Exercise the additional receiver. The client disclosed its IDs for
//! path one on path zero, so the server answers on path one at once.

use super::*;
use nitori_hetero::list_pat;
use sakuya_connection::{
    clock::InstantOf,
    composition::__private::nitori_driver::need::{Ref, Under},
    connection_driver::ConnectionDriver,
    kind::{LinkEntry, PathEntry, SendSide},
    protocol::{OneRttKeyOf, VersionOf},
    role::driver::LinkPathExpiry,
    send_strategy::LinkPathRoleKind,
    v1::{
        amplification::AddressValidation,
        keys::{OneRttKeys, OneRttProtection},
        link::LinkFacts,
        path_response::PendingPathResponse,
        spaces::PacketNumbers,
    },
};
use sakuya_wire_v1::{
    frame::path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    frame::path_response::{PathResponseFrame, codec::write_path_response_frame},
    frame::ping::{PingFrame, codec::write_ping_frame},
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

#[path = "probe/abandonment.rs"]
mod abandonment;
#[path = "probe/migration.rs"]
mod migration;
#[path = "two_ends.rs"]
mod two_ends;

type ServerDriver = ConnectionDriver<ServerComposition>;
type ClientDriver = ConnectionDriver<ClientComposition>;
type ServerPath = LogicalPath<ServerChoices, Parts>;
type Role = LinkPathRoleKind;
type Keys = OneRttKeys<
    AwsLcBackend,
    InstantOf<ClientChoices>,
    VersionOf<Parts>,
    OneRttKeyOf<AwsLcBackend, Parts>,
>;

const EXTRA: PathId = PathId::new(1);
pub(super) const CARRIER: PathId = PathId::new(2);

#[derive(Clone, Copy)]
enum Arrival {
    Probe,
    WithPing,
}

impl Arrival {
    fn number(self) -> u8 {
        match self {
            Self::Probe => 0,
            Self::WithPing => 1,
        }
    }

    fn challenge(self) -> [u8; 8] {
        match self {
            Self::Probe => *b"on-path1",
            Self::WithPing => *b"and-ping",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SeenLink {
    peer: SocketAddr,
    role: Role,
    responses: Vec<[u8; 8]>,
    validation: AddressValidation,
}

fn links(server: &RefCell<ServerDriver>, path: PathId) -> Vec<SeenLink> {
    links_if_any(server, path).expect("the logical path is prepared")
}

// The link paths of the logical path, if it has not ended.
fn links_if_any(server: &RefCell<ServerDriver>, path: PathId) -> Option<Vec<SeenLink>> {
    type ReadLinks = Under<
        PacketNumbers,
        List![
            Ref<LinkPathExpiry<InstantOf<ServerChoices>>>,
            Ref<PendingPathResponse>,
        ],
    >;
    type Root = Connection<ServerChoices, Parts>;
    let mut driver = server.borrow_mut();
    let members = driver
        .lend::<ServerPath, ReadLinks, _>(&ServerPath::at(path), |links| {
            links
                .iter()
                .map(|(link, list_pat![expiry, response])| {
                    let responses = response.data().collect();
                    (link.clone(), expiry.is_settling(), responses)
                })
                .collect::<Vec<_>>()
        })
        .unwrap()?;
    let seen = members
        .into_iter()
        .map(|(link, is_settling, responses)| {
            let role = derive_path_link_role!(driver, ServerChoices, path, &link, is_settling);
            let peer = link.peer.extract();
            let entry = KeyAddress::<Root, _>::child::<LinkEntry<ServerChoices, Parts>, _>(link);
            let validation = driver
                .operate(&entry, |view| {
                    ViewField::<LinkFacts>::field(&view).validation
                })
                .unwrap()
                .unwrap();
            SeenLink {
                peer,
                role,
                responses,
                validation,
            }
        })
        .collect();
    Some(seen)
}

fn check_table(server: &RefCell<ServerDriver>, extra: State) {
    server
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| {
                let paths = ViewField::<PathTableOf<ServerChoices>>::field(&view)
                    .paths()
                    .expect("the connection negotiated multipath");
                assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
                assert_eq!(paths.state(EXTRA), Some(extra));
            },
        )
        .unwrap()
        .unwrap();
}

#[derive(Clone, Copy)]
struct Destination {
    path: PathId,
    id: NonEmptyCid,
}

fn destination(server: &RefCell<ServerDriver>, path: PathId, seq: u64) -> Destination {
    let id = server
        .borrow_mut()
        .operate(&ServerPath::at(path), |view| {
            let local =
                ViewField::<PathLocalConnectionIdsOf<ServerChoices>>::field(&view).local_strategy();
            assert!(local.is_registered(seq));
            local
                .active()
                .find(|(sequence, _)| *sequence == seq)
                .unwrap()
                .1
        })
        .unwrap()
        .unwrap();
    Destination { path, id }
}

// The fixture controls the client's frame order independently of its
// send planner. The server receives and answers using its normal driver.
fn packet(
    client: &RefCell<ClientDriver>,
    destination: Destination,
    number: u8,
    write: impl FnOnce(&mut Vec<u8>),
) -> Bytes {
    type Root = Connection<ClientChoices, Parts>;
    occupy_number(client, destination.path, number);
    client
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let keys = ViewField::<Keys>::field(&view).send().unwrap();
            let header = ShortPacketHeader::new(
                false,
                keys.key_phase(),
                PacketNumberLength::One,
                destination.id.get(),
            );
            let mut packet = Vec::with_capacity(1200);
            write_short_packet_header(&mut packet, header);
            packet.push(number);
            let header_len = packet.len();
            write(&mut packet);
            // PADDING and space for the AEAD tag.
            packet.resize(1200, 0);
            keys.packet()
                .seal(
                    &destination.path,
                    PacketNumber::new(u64::from(number)).unwrap(),
                    &mut packet,
                    header_len,
                )
                .unwrap();
            keys.header()
                .apply(&mut packet, header.packet_number_offset())
                .unwrap();
            Bytes::from(packet)
        })
        .unwrap()
        .unwrap()
}

// The client sends nothing on paths one and two itself. A packet the
// fixture writes there takes its number from the client's packet number
// space of the path, as if the client had sent it: the server may
// acknowledge it in a PATH_ACK on path zero (RFC 10069 §4.1), and the
// client must find the number sent. No record stays, so the acknowledgment
// settles nothing. A skipped number is used up as well.
fn occupy_number(client: &RefCell<ClientDriver>, path: PathId, number: u8) {
    use sakuya_connection::{
        feedback::FeedbackSummaryOf, share::LogicalPathKeys,
        v1::driver_declarations::PathSendJournalsOf, write::PaddingSummary,
    };
    use sakuya_recovery_v1::send_journals::{PacketSendAttempt as _, SendJournals as _};
    type ClientPath = LogicalPath<ClientChoices, Parts>;
    type ReadLinks = Under<PacketNumbers, List![Ref<LinkPathExpiry<InstantOf<ClientChoices>>>]>;
    let number = PacketNumber::new(u64::from(number)).unwrap();
    let mut driver = client.borrow_mut();
    let link = driver
        .lend::<ClientPath, ReadLinks, _>(&ClientPath::at(PathId::ZERO), |links| {
            links.iter().map(|(link, _)| link.clone()).next()
        })
        .unwrap()
        .flatten()
        .expect("the client has its link path on path zero");
    let link_path = <Parts as LogicalPathKeys>::link_path_identifier(&path, &link);
    driver
        .operate(&ClientPath::at(path), |view| {
            // Once the client has dropped the space, nothing checks its
            // numbers.
            let Some(journals) =
                ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                    .journals_mut()
                    .get_mut(PacketNumberSpaceKind::ApplicationData)
            else {
                return;
            };
            assert!(
                journals.next_packet_number() <= number,
                "the client already used {number:?} on path {path}"
            );
            while journals.next_packet_number() <= number {
                let mut attempt = journals.start_attempt(link_path.clone());
                attempt.record_frame(
                    FeedbackSummaryOf::<ClientChoices, Parts>::inject_summary(PaddingSummary),
                    false,
                    false,
                );
                attempt
                    .seal(1200, false, EcnMarking::NotEct)
                    .expect("the attempt has a frame");
            }
            journals.take_link_path(&link_path).for_each(drop);
        })
        .unwrap();
}

// The ID the client issued for `path` with this sequence number. The
// client disclosed it on path zero; the test does not write it.
fn client_id(client: &RefCell<ClientDriver>, path: PathId, sequence: u64) -> NonEmptyCid {
    type ClientPath = LogicalPath<ClientChoices, Parts>;
    client
        .borrow_mut()
        .operate(&ClientPath::at(path), |view| {
            let local =
                ViewField::<PathLocalConnectionIdsOf<ClientChoices>>::field(&view).local_strategy();
            assert!(local.is_registered(sequence));
            assert!(
                local.peek_pending(sequence).is_none(),
                "the client disclosed ID {sequence} of path {path}"
            );
            local
                .active()
                .find(|(issued, _)| *issued == sequence)
                .unwrap()
                .1
        })
        .unwrap()
        .unwrap()
}

async fn receive_probe(
    link: &UdpLink<TokioClock>,
    client: &RefCell<ClientDriver>,
    id: NonEmptyCid,
    expected: [u8; 8],
    largest: Option<PacketNumber>,
) -> (PacketNumber, [u8; 8]) {
    within("server echoes the probe and challenges the client", async {
        let mut replies = Replies {
            largest,
            ..Replies::default()
        };
        loop {
            let datagram = link.recv().await.unwrap();
            replies.observe(client, EXTRA, id, datagram.payload());
            if let (Some(echo), Some(challenge)) = (replies.echoed, replies.challenge) {
                assert_eq!(echo, expected);
                break challenge;
            }
        }
    })
    .await
}

pub(super) struct Probe {
    initial: Vec<SeenLink>,
    binding: UdpBinding<TokioClock>,
    link: UdpLink<TokioClock>,
    target: Destination,
}

impl Probe {
    // The server answered every probe it received.
    fn expected(&self) -> SeenLink {
        SeenLink {
            peer: self.binding.local_address(),
            role: LinkPathRoleKind::Candidate,
            responses: Vec::new(),
            validation: AddressValidation::NotValidated,
        }
    }

    fn check_isolation(&self, server: &RefCell<ServerDriver>) {
        // The first probe took the ID, but the address is still a candidate.
        check_table(server, State::Claimed);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        assert_eq!(links(server, EXTRA), [self.expected()]);
    }
}

// Returns the server's challenge of the new address and the number of the
// packet that carried it.
pub(super) async fn arrive(
    client: &RefCell<ClientDriver>,
    server: &RefCell<ServerDriver>,
    address: SocketAddr,
) -> (Probe, (PacketNumber, [u8; 8])) {
    let binding = bind();
    let link = within("a new link to the server", binding.connect(address))
        .await
        .unwrap();
    let probe = Probe {
        initial: links(server, PathId::ZERO),
        binding,
        link,
        target: destination(server, EXTRA, 0),
    };
    let [original] = probe.initial.as_slice() else {
        panic!("{:?}", probe.initial)
    };
    assert_eq!(original.role, LinkPathRoleKind::Active);
    assert_eq!(original.validation, AddressValidation::Validated);
    assert!(original.responses.is_empty());
    assert_ne!(original.peer, probe.binding.local_address());
    check_table(server, State::Prepared);
    assert!(links(server, EXTRA).is_empty());
    // The server has the client's return ID for path one, so it answers
    // each probe on the new link path. A newer non-probing packet can
    // signal migration, but cannot validate the peer address of a newly
    // initiated path (RFC 10069 §3.1).
    let return_id = client_id(client, EXTRA, 0);
    let mut replies = Replies::default();
    for arrival in [Arrival::Probe, Arrival::WithPing] {
        let packet = packet(client, probe.target, arrival.number(), |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(arrival.challenge()));
            if matches!(arrival, Arrival::WithPing) {
                write_ping_frame(payload, PingFrame);
            }
        });
        send_on(&probe.link, packet).await;
        within("the server echoes the probe on path one", async {
            while replies.echoed != Some(arrival.challenge()) {
                let datagram = probe.link.recv().await.unwrap();
                replies.observe(client, EXTRA, return_id, datagram.payload());
            }
        })
        .await;
        assert_eq!(links(server, EXTRA), [probe.expected()]);
        assert_eq!(links(server, PathId::ZERO), probe.initial);
    }
    let challenge = within("the server challenges the client on path one", async {
        loop {
            if let Some(challenge) = replies.challenge {
                break challenge;
            }
            let datagram = probe.link.recv().await.unwrap();
            replies.observe(client, EXTRA, return_id, datagram.payload());
        }
    })
    .await;
    probe.check_isolation(server);
    (probe, challenge)
}

// Whether a server packet on the extra path carries this PATH_RESPONSE.
fn echoes(
    client: &RefCell<ClientDriver>,
    id: NonEmptyCid,
    datagram: &[u8],
    largest: &mut Option<PacketNumber>,
    challenge: [u8; 8],
) -> bool {
    use core::marker::PhantomData;
    use nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    type Root = Connection<ClientChoices, Parts>;
    // The client issues IDs of a single length.
    let offset = 1 + id.as_bytes().len();
    client
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let keys = ViewField::<Keys>::field(&view).receive().unwrap();
            let mut wire = datagram.to_vec();
            let truncated = keys.header().remove(&mut wire, offset).unwrap();
            let number = truncated.decode(*largest);
            *largest = Some(largest.map_or(number, |last| last.max(number)));
            let payload = keys
                .current()
                .packet()
                .open(
                    &EXTRA,
                    number,
                    &mut wire,
                    offset + truncated.encoded_len().get(),
                )
                .unwrap();
            Frames::new(&*payload, PhantomData::<Parts>).any(|frame| {
                matches!(frame.unwrap(), Sum2::V0(FrameRun::PathResponse(response))
                    if response.data() == challenge)
            })
        })
        .unwrap()
        .unwrap()
}

#[derive(Default)]
struct Replies {
    largest: Option<PacketNumber>,
    echoed: Option<[u8; 8]>,
    challenge: Option<(PacketNumber, [u8; 8])>,
}

impl Replies {
    // `datagram` is a server packet on `path` to the client's `id`.
    fn observe(
        &mut self,
        client: &RefCell<ClientDriver>,
        path: PathId,
        id: NonEmptyCid,
        datagram: &[u8],
    ) {
        use core::marker::PhantomData;
        use nitori_hetero::sum::Sum2;
        use sakuya_wire_v1::frame::{FrameRun, set::Frames};

        type Root = Connection<ClientChoices, Parts>;
        let offset = 1 + id.as_bytes().len();
        assert_eq!(&datagram[1..offset], id.as_bytes());
        client
            .borrow_mut()
            .operate(&KeyAddress::<Root, _>::here(), |view| {
                let keys = ViewField::<Keys>::field(&view).receive().unwrap();
                let mut wire = datagram.to_vec();
                let truncated = keys.header().remove(&mut wire, offset).unwrap();
                let number = truncated.decode(self.largest);
                self.largest = Some(self.largest.map_or(number, |last| last.max(number)));
                let payload = keys
                    .current()
                    .packet()
                    .open(
                        &path,
                        number,
                        &mut wire,
                        offset + truncated.encoded_len().get(),
                    )
                    .unwrap();
                for frame in Frames::new(&*payload, PhantomData::<Parts>) {
                    match frame.unwrap() {
                        Sum2::V0(FrameRun::PathResponse(response)) => {
                            self.echoed = Some(response.data());
                        }
                        Sum2::V0(FrameRun::PathChallenge(challenge)) => {
                            self.challenge = Some((number, challenge.data()));
                        }
                        Sum2::V0(FrameRun::Padding(_)) => {}
                        // The path's own packets may acknowledge its
                        // packets with either frame.
                        Sum2::V0(FrameRun::Ack(_))
                        | Sum2::V1(sakuya_wire_multipath::frame::Frame::PathAck(_)) => {}
                        other => panic!("unexpected frame before address validation: {other:?}"),
                    }
                }
            })
            .unwrap()
            .unwrap();
    }
}
