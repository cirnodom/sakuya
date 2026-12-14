//! Exercise the additional receiver. The client disclosed its IDs for
//! path one on path zero, so the server answers on path one at once.

use super::*;
use nitori_hetero::list_pat;
use sakuya_connection::{
    clock::InstantOf,
    composition::__private::nitori_driver::need::{Ref, Under},
    connection_driver::{ConnectionDriver, NativeComposition},
    kind::{LinkEntry, PathEntry, SendSide},
    protocol::{OneRttKeyOf, VersionOf},
    role::LinkPathRole,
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

type ServerDriver =
    ConnectionDriver<<Host as NativeComposition<ServerChoices, Parts>>::Composition>;
type ClientDriver =
    ConnectionDriver<<Host as NativeComposition<ClientChoices, Parts>>::Composition>;
type ServerPath = LogicalPath<ServerChoices, Parts>;
type Role = LinkPathRole<InstantOf<ServerChoices>>;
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
    response: Option<[u8; 8]>,
    validation: AddressValidation,
}

fn links(server: &RefCell<ServerDriver>, path: PathId) -> Vec<SeenLink> {
    links_if_any(server, path).expect("the logical path is prepared")
}

// The link paths of the logical path, if it has not ended.
fn links_if_any(server: &RefCell<ServerDriver>, path: PathId) -> Option<Vec<SeenLink>> {
    type ReadLinks = Under<PacketNumbers, List![Ref<Role>, Ref<PendingPathResponse>]>;
    type Root = Connection<ServerChoices, Parts>;
    let mut driver = server.borrow_mut();
    let members = driver
        .lend::<ServerPath, ReadLinks, _>(&ServerPath::at(path), |links| {
            links
                .iter()
                .map(|(link, list_pat![role, response])| (link.clone(), **role, response.data()))
                .collect::<Vec<_>>()
        })
        .unwrap()?;
    let seen = members
        .into_iter()
        .map(|(link, role, response)| {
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
                response,
                validation,
            }
        })
        .collect();
    Some(seen)
}

fn check_table(server: &RefCell<ServerDriver>, extra: State) {
    type Root = Connection<ServerChoices, Parts>;
    server
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            let PathTable::Negotiated { paths, .. } =
                ViewField::<PathTableOf<ServerChoices>>::field(&view)
            else {
                panic!("the connection negotiated multipath")
            };
            assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
            assert_eq!(paths.state(EXTRA), Some(extra));
        })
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
            let local = ViewField::<PathLocalIdsOf<ServerChoices>>::field(&view).local_strategy();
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
    type ClientRole = LinkPathRole<InstantOf<ClientChoices>>;
    type ReadLinks = Under<PacketNumbers, List![Ref<ClientRole>]>;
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
            let local = ViewField::<PathLocalIdsOf<ClientChoices>>::field(&view).local_strategy();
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
            role: LinkPathRole::Candidate,
            response: None,
            validation: AddressValidation::NotValidated,
        }
    }

    fn check_isolation(&self, server: &RefCell<ServerDriver>) {
        check_table(server, State::Prepared);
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
    assert_eq!(original.role, LinkPathRole::Active);
    assert_eq!(original.validation, AddressValidation::Validated);
    assert_eq!(original.response, None);
    assert_ne!(original.peer, probe.binding.local_address());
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

impl Probe {
    // `challenge` is what `arrive` returned.
    pub(super) async fn finish_validation(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        (number, remote_challenge): (PacketNumber, [u8; 8]),
    ) -> PacketNumber {
        self.check_isolation(server);
        // Packet numbers need not be contiguous: this one skips 2.
        let response = packet(client, self.target, 3, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(remote_challenge));
        });
        let start = std::time::Instant::now();
        send_on(&self.link, response).await;
        loop {
            let seen = links(server, EXTRA);
            if let [link] = seen.as_slice()
                && link.role == LinkPathRole::Active
            {
                assert_eq!(link.peer, self.binding.local_address());
                assert_eq!(link.validation, AddressValidation::Validated);
                assert_eq!(link.response, None);
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no switch after validation: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        number
    }

    // The client fixture uses separate unidirectional streams on the
    // original and migrated links of this same logical path.
    pub(super) async fn send_stream(
        &self,
        client: &RefCell<ClientDriver>,
        number: u8,
        index: u64,
        data: &[u8],
    ) {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let id = StreamId::new(Initiator::Client, Directionality::Unidirectional, index).unwrap();
        let stream = StreamFrame::with_length(
            VarIntField::shortest(id),
            None,
            VarIntWidth::One,
            data,
            true,
        )
        .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&self.link, datagram).await;
    }

    pub(super) async fn acknowledge_on_another_path(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        number: PacketNumber,
    ) -> NonEmptyCid {
        use sakuya_var_int::VarIntField;
        use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};
        use sakuya_wire_v1::frame::ack::{AckFrame, codec::write_ack_frame};

        assert!(links(server, CARRIER).is_empty());
        let original_target = links(server, EXTRA);
        let carrier = destination(server, CARRIER, 0);
        assert_ne!(self.target.id, carrier.id);
        let before = acknowledgments(server, CARRIER);
        assert_eq!(before, (None, None));
        assert_eq!(acknowledgments(server, EXTRA), (None, None));
        let ack = PathAckFrame::from_packet_ranges(
            VarIntField::shortest(EXTRA),
            [number..=number],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        // Reuse the validated four-tuple, with a different destination
        // ID and packet number space. This is the carrier's first packet.
        // The client disclosed this spare ID on path zero.
        let spare = client_id(client, EXTRA, 1);
        // An ACK frame names path zero whichever path carries it (RFC 10069
        // §2.3): here it acknowledges path zero's packets acknowledged so
        // far again, and none of the carrier's, which has sent nothing.
        let (_, path_zero) = acknowledgments(server, PathId::ZERO);
        let path_zero = path_zero.expect("the client acknowledged path zero");
        let plain = AckFrame::from_packet_ranges(
            [PacketNumber::ZERO..=path_zero],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap();
        let datagram = packet(client, carrier, 0, |payload| {
            write_ping_frame(payload, PingFrame);
            write_path_ack_frame(payload, ack);
            write_ack_frame(payload, plain);
        });
        let start = std::time::Instant::now();
        send_on(&self.link, datagram).await;
        loop {
            let range = acknowledgments(server, EXTRA);
            if range != (None, None) {
                assert_eq!(range, (Some(number), Some(number)));
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no acknowledgment for {number}: {range:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(acknowledgments(server, CARRIER), before);
        assert!(acknowledgments(server, PathId::ZERO).1 >= Some(path_zero));
        // The client disclosed its IDs for the carrier path as well, so
        // the server validates the carrier's link path. The client answers.
        let carrier_return_id = client_id(client, CARRIER, 0);
        let (_, carrier_challenge) =
            within("the server challenges the client on path two", async {
                let mut replies = Replies::default();
                loop {
                    let datagram = self.link.recv().await.unwrap();
                    let wire = datagram.payload();
                    // Packets of path one also come to this port.
                    if wire[1..].starts_with(carrier_return_id.as_bytes()) {
                        replies.observe(client, CARRIER, carrier_return_id, wire);
                    }
                    if let Some(challenge) = replies.challenge {
                        break challenge;
                    }
                }
            })
            .await;
        let response = packet(client, carrier, 1, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(carrier_challenge));
        });
        send_on(&self.link, response).await;
        let carrying = links(server, CARRIER);
        let [link] = carrying.as_slice() else {
            panic!("{carrying:?}")
        };
        assert_eq!(link.peer, self.binding.local_address());
        assert_eq!(link.validation, AddressValidation::Validated);
        assert_eq!(links(server, EXTRA), original_target);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        spare
    }

    pub(super) async fn migrate(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        address: SocketAddr,
        return_id: NonEmptyCid,
        acknowledged: PacketNumber,
    ) -> Probe {
        let carrier = links(server, CARRIER);
        let target = destination(server, EXTRA, 1);
        assert_eq!(self.target.path, target.path);
        assert_ne!(self.target.id, target.id);
        let binding = bind();
        let new_peer = binding.local_address();
        assert_ne!(new_peer, self.binding.local_address());
        let link = within("a new port on the existing path", binding.connect(address))
            .await
            .unwrap();
        let data = *b"migrate!";
        let probe = packet(client, target, 5, |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(data));
        });
        send_on(&link, probe).await;
        let (number, challenge) =
            receive_probe(&link, client, return_id, data, Some(acknowledged)).await;
        assert!(
            number > acknowledged,
            "the server kept the path's packet number space"
        );
        let probing = links(server, EXTRA);
        assert!(
            probing
                .iter()
                .any(|entry| entry.role == LinkPathRole::Active
                    && entry.peer == self.binding.local_address())
        );
        assert!(
            probing
                .iter()
                .any(|entry| entry.role == LinkPathRole::Candidate
                    && entry.peer == new_peer
                    && entry.validation == AddressValidation::NotValidated)
        );

        // The response verifies the new address. PING makes this packet
        // non-probing, so the server may switch the same path to it.
        let response = packet(client, target, 6, |payload| {
            write_path_response_frame(payload, PathResponseFrame::new(challenge));
            write_ping_frame(payload, PingFrame);
        });
        let start = std::time::Instant::now();
        send_on(&link, response).await;
        loop {
            let seen = links(server, EXTRA);
            let mut active = seen
                .iter()
                .filter(|entry| entry.role == LinkPathRole::Active);
            if let Some(entry) = active.next()
                && entry.peer == new_peer
            {
                assert_eq!(entry.validation, AddressValidation::Validated);
                assert!(active.next().is_none());
                break;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "migration did not switch: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            acknowledgments(server, EXTRA),
            (Some(acknowledged), Some(acknowledged))
        );
        assert_eq!(links(server, CARRIER), carrier);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
        Probe {
            initial: links(server, PathId::ZERO),
            binding,
            link,
            target,
        }
    }

    pub(super) async fn retire_old_id(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        migrated: &Probe,
    ) {
        use sakuya_var_int::VarIntField;
        use sakuya_wire_multipath::frame::path_connection_id::{
            PathRetireConnectionIdFrame, codec::write_path_retire_connection_id_frame,
        };

        let initial = registered(server, PathId::ZERO);
        let carrying = registered(server, CARRIER);
        let before = registered(server, EXTRA);
        assert_eq!(before, [(0, self.target.id), (1, migrated.target.id)]);
        assert_eq!(old_registration(server), (true, None));
        let frame = PathRetireConnectionIdFrame::new(
            VarIntField::shortest(EXTRA),
            VarIntField::shortest(VarInt::ZERO),
        );
        // The packet uses sequence zero on a different path. Only the
        // target's sequence zero retires, however often it is reported.
        let datagram = packet(client, destination(server, CARRIER, 0), 2, |payload| {
            write_path_retire_connection_id_frame(payload, frame);
            write_path_retire_connection_id_frame(payload, frame);
        });
        let start = std::time::Instant::now();
        send_on(&self.link, datagram).await;
        let after = loop {
            let current = registered(server, EXTRA);
            if current != before {
                let [(1, kept), (2, replacement)] = current.as_slice() else {
                    panic!("expected one replacement: {current:?}")
                };
                assert_eq!(*kept, migrated.target.id);
                assert!(
                    !initial
                        .iter()
                        .chain(&before)
                        .chain(&carrying)
                        .any(|(_, old)| old == replacement)
                );
                break current;
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no retirement on path one: {current:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        // This is the only retirement on the path. The controlled-clock
        // handshake test checks the exact boundary and repeated frames.
        let (retained, deadline) = old_registration(server);
        assert_eq!(retained, deadline.is_some());
        within("the old destination ID registration expires", async {
            while old_registration(server).0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(deadline.is_none_or(|at| std::time::Instant::now() >= at));
        assert_eq!(old_registration(server), (false, None));
        assert_eq!(registered(server, EXTRA), after);
        assert_eq!(registered(server, PathId::ZERO), initial);
        assert_eq!(registered(server, CARRIER), carrying);
        assert_eq!(links(server, PathId::ZERO), self.initial);
        check_table(server, State::Open);
    }
}

impl Probe {
    // The peer's PATH_ABANDON ends this path's sending (RFC 10069 §3.4).
    // The same packet carries a challenge that an open path would answer
    // on this link, and stream data that shows the server processed it.
    pub(super) async fn abandon(
        &self,
        client: &RefCell<ClientDriver>,
        number: u8,
        index: u64,
        data: &[u8],
    ) -> [u8; 8] {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_multipath::frame::path_abandon::{
            PathAbandonFrame, codec::write_path_abandon_frame,
        };
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let challenge = *b"abandons";
        let id = StreamId::new(Initiator::Client, Directionality::Unidirectional, index).unwrap();
        let stream = StreamFrame::with_length(
            VarIntField::shortest(id),
            None,
            VarIntWidth::One,
            data,
            true,
        )
        .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_path_abandon_frame(
                payload,
                PathAbandonFrame::new(
                    VarIntField::shortest(EXTRA),
                    VarIntField::shortest(TransportErrorCode::NO_ERROR),
                ),
            );
            write_path_challenge_frame(payload, PathChallengeFrame::new(challenge));
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&self.link, datagram).await;
        challenge
    }

    // Call after the server has read the stream from `abandon`. Packets
    // sent before the abandonment may still arrive, but none may answer
    // the challenge that came with it.
    pub(super) async fn check_silent(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        return_id: NonEmptyCid,
        challenge: [u8; 8],
    ) {
        type Side = SendSide<ServerChoices, Parts>;
        assert!(
            server
                .borrow_mut()
                .operate(&Side::at(EXTRA), |_| ())
                .unwrap()
                .is_none(),
            "the abandoned path keeps its send side"
        );
        let mut largest = None;
        let until = tokio::time::Instant::now() + Duration::from_millis(200);
        while let Ok(datagram) = tokio::time::timeout_at(until, self.link.recv()).await {
            let datagram = datagram.unwrap();
            assert!(
                !echoes(
                    client,
                    return_id,
                    datagram.payload(),
                    &mut largest,
                    challenge
                ),
                "the abandoned path answered a challenge"
            );
        }
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }

    // Before the abandonment, a probe from another port on this path makes
    // the server build a candidate there.
    pub(super) async fn start_candidate(
        &self,
        client: &RefCell<ClientDriver>,
        server: &RefCell<ServerDriver>,
        address: SocketAddr,
        number: u8,
    ) -> Probe {
        let binding = bind();
        let peer = binding.local_address();
        let link = within("a candidate port on path one", binding.connect(address))
            .await
            .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(*b"candidat"));
        });
        send_on(&link, datagram).await;
        within("the server builds the candidate", async {
            while !links(server, EXTRA)
                .iter()
                .any(|seen| seen.peer == peer && seen.role == LinkPathRole::Candidate)
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        Probe {
            initial: links(server, PathId::ZERO),
            binding,
            link,
            target: self.target,
        }
    }

    // Call right after `abandon` is sent. The abandonment ends the
    // candidate at once and moves the active link path to `Settling`, which
    // lasts three probe timeouts, far longer than this polls.
    pub(super) async fn check_settling(&self, server: &RefCell<ServerDriver>, candidate: &Probe) {
        let active = self.binding.local_address();
        let candidate = candidate.binding.local_address();
        let start = std::time::Instant::now();
        let seen = loop {
            let seen = links(server, EXTRA);
            if seen
                .iter()
                .all(|link| link.role != LinkPathRole::Active && link.peer != candidate)
            {
                break seen;
            }
            assert!(start.elapsed() < DEADLINE, "the abandonment left {seen:?}");
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        assert!(
            seen.iter()
                .any(|link| link.peer == active && matches!(link.role, LinkPathRole::Settling(_))),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .all(|link| matches!(link.role, LinkPathRole::Settling(_))),
            "{seen:?}"
        );
    }

    // After the abandonment, a packet on this path from a new port goes to
    // the receiver without a link path for the port. It carries a
    // challenge and stream data that shows the server processed it.
    pub(super) async fn arrive_after_abandon(
        &self,
        client: &RefCell<ClientDriver>,
        address: SocketAddr,
        number: u8,
        index: u64,
        data: &[u8],
    ) -> Probe {
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_v1::{
            frame::stream::{StreamFrame, codec::write_stream_frame_with_length},
            stream_id::{Directionality, Initiator, StreamId},
        };

        let binding = bind();
        let link = within("a new port after the abandonment", binding.connect(address))
            .await
            .unwrap();
        let id = StreamId::new(Initiator::Client, Directionality::Unidirectional, index).unwrap();
        let stream = StreamFrame::with_length(
            VarIntField::shortest(id),
            None,
            VarIntWidth::One,
            data,
            true,
        )
        .unwrap();
        let datagram = packet(client, self.target, number, |payload| {
            write_path_challenge_frame(payload, PathChallengeFrame::new(*b"too late"));
            write_stream_frame_with_length(payload, stream);
        });
        send_on(&link, datagram).await;
        Probe {
            initial: self.initial.clone(),
            binding,
            link,
            target: self.target,
        }
    }

    // Call after the server has read the stream from `arrive_after_abandon`:
    // the port has no link path, and the server sends nothing to it, not
    // even an answer to the challenge. The logical path can end meanwhile.
    pub(super) async fn check_no_link_path(&self, server: &RefCell<ServerDriver>) {
        let peer = self.binding.local_address();
        assert!(links(server, EXTRA).iter().all(|link| link.peer != peer));
        let sent = tokio::time::timeout(Duration::from_millis(200), self.link.recv()).await;
        assert!(
            sent.is_err(),
            "the server sent to a port without a link path"
        );
        assert!(
            links_if_any(server, EXTRA)
                .unwrap_or_default()
                .iter()
                .all(|link| link.peer != peer)
        );
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }

    // Once the retention interval has passed and the settling link path
    // has ended, whichever comes last, the server ends the logical path
    // and, its send side already gone, the path entry.
    pub(super) async fn check_path_ended(&self, server: &RefCell<ServerDriver>) {
        type Root = Connection<ServerChoices, Parts>;
        type Entry = PathEntry<ServerChoices, Parts>;
        let entry = KeyAddress::<Root, _>::child::<Entry, _>(EXTRA);
        within("the abandoned path ends", async {
            while server
                .borrow_mut()
                .operate(&entry, |_| ())
                .unwrap()
                .is_some()
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(links_if_any(server, EXTRA).is_none());
        assert_eq!(links(server, PathId::ZERO), self.initial);
    }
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

fn old_registration(server: &RefCell<ServerDriver>) -> (bool, Option<InstantOf<ServerChoices>>) {
    use sakuya_connection::{clock::LinkIdOf, v1::connection_ids::LocalConnectionIdRegistrationOf};
    server
        .borrow_mut()
        .operate(&ServerPath::at(EXTRA), |view| {
            let local = ViewField::<PathLocalIdsOf<ServerChoices>>::field(&view).local_strategy();
            let deadline = LocalConnectionIdStrategy::<
                LinkIdOf<ServerChoices>,
                InstantOf<ServerChoices>,
                LocalConnectionIdRegistrationOf<ServerChoices>,
            >::next_deadline(local);
            (local.is_registered(0), deadline)
        })
        .unwrap()
        .unwrap()
}

fn registered(server: &RefCell<ServerDriver>, path: PathId) -> Vec<(u64, NonEmptyCid)> {
    server
        .borrow_mut()
        .operate(&ServerPath::at(path), |view| {
            let local = ViewField::<PathLocalIdsOf<ServerChoices>>::field(&view).local_strategy();
            assert_eq!(local.issuance_error(), None);
            let active: Vec<_> = local.active().collect();
            for &(sequence, _) in &active {
                assert!(local.is_registered(sequence));
            }
            let last = active.last().expect("the path keeps active IDs").0;
            assert_eq!(
                local.next_sequence_number(),
                Some(VarInt::new(last + 1).unwrap())
            );
            active
        })
        .unwrap()
        .unwrap()
}

fn acknowledgments(
    server: &RefCell<ServerDriver>,
    path: PathId,
) -> (Option<PacketNumber>, Option<PacketNumber>) {
    server
        .borrow_mut()
        .operate(&ServerPath::at(path), |view| {
            let spaces = ViewField::<PacketNumbers>::field(&view);
            let state = spaces
                .0
                .get(PacketNumberSpaceKind::ApplicationData)
                .unwrap();
            (state.smallest_acked(), state.largest_acked())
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
