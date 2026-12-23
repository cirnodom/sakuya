use super::*;
use bytes::BytesMut;
use sakuya_connection::{
    connection_id::{
        DestinationConnectionIdStrategy, Rfc9000ConnectionIdFrames,
        local::{
            ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
            LocalConnectionIdStrategy, SequenceMapLocalConnectionIdStrategy,
        },
        reset_token::ResetTokenRegistrar,
        sequence_map::SequenceMapDestinationConnectionIdStrategy,
    },
    v1::send::Rfc9000ApplicationAck,
    write::NotLast,
};
use sakuya_recovery_v1::{
    ack_obligation::AckDue, packet_number_space::PacketNumberSpaceKind,
    receive_journals::ReceiveJournals, send_journals::DequeSendAttempt,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, Sum};
use sakuya_wire_multipath::frame::Frame;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::{set::Frames, write::FlightClass},
    packet_number::PacketNumber,
};

type Ack = MultipathApplicationAck<Rfc9000ApplicationAck>;
type Cids = MultipathConnectionIdFrames<Rfc9000ConnectionIdFrames>;
type Summaries<S> = Sum![Sum![S]];

struct Packet<S> {
    limit: usize,
    /// The bytes of frames below which the packet gets PADDING.
    unpadded: usize,
    bytes: BytesMut,
    summaries: Vec<S>,
}

impl<S: 'static> Packet<S> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            unpadded: 0,
            bytes: BytesMut::new(),
            summaries: Vec::new(),
        }
    }

    fn open<C>(&mut self) -> OpenPacket<&mut Self, C, NotLast> {
        OpenPacket::new(self, &())
    }

    fn frame(&self) -> Frame {
        let mut frames = Frames::new(&self.bytes[..], PhantomData::<List![crate::Part]>);
        let frame = frames.next().unwrap().unwrap().extract();
        assert!(frames.next().is_none());
        frame
    }
}

impl<S: 'static> PacketWriting for &mut Packet<S> {
    type Attempt = DequeSendAttempt<'static, Duration, Summaries<S>, PathId>;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        self.limit - self.bytes.len()
    }
    fn padding_shortfall(&self) -> usize {
        self.unpadded.saturating_sub(self.bytes.len())
    }
    fn buffer(&mut self) -> &mut BytesMut {
        &mut self.bytes
    }
    fn buffer_len(&self) -> usize {
        self.bytes.len()
    }
    fn frame_written(&mut self, summary: Summaries<S>, _: bool, _: bool, _: bool) {
        self.summaries.push(summary.extract().extract());
    }
    fn close(&mut self) {
        unreachable!()
    }
    fn conclude(&mut self, _: bool) {}
}

struct Received {
    journals: ReceiveJournals<Duration>,
    due: AckDue<Duration>,
}

impl AckFrameState<Duration> for Received {
    fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<Duration>> {
        assert_eq!(space, ApplicationData);
        Some(&self.journals)
    }

    fn ack_written(
        &mut self,
        space: PacketNumberSpaceKind,
        largest: PacketNumber,
        ranges: usize,
    ) -> AckDue<Duration> {
        assert_eq!(space, ApplicationData);
        assert_eq!(largest, self.journals.largest().unwrap().0);
        self.journals.on_ack_written(ranges);
        core::mem::replace(&mut self.due, AckDue::NotDue)
    }

    fn ack_delivered(&mut self, _: PacketNumberSpaceKind, largest: PacketNumber) {
        self.journals.acknowledged_up_to(largest);
    }

    fn ack_lost(&mut self, _: PacketNumberSpaceKind, before: AckDue<Duration>) {
        self.due = before;
    }
}

#[test]
fn path_ack_charges_the_path_id_before_clearing_the_obligation() {
    let mut state = Received {
        journals: ReceiveJournals::new(),
        due: AckDue::Now,
    };
    let number = PacketNumber::new(7).unwrap();
    state
        .journals
        .record(state.journals.admit(number).unwrap(), Duration::ZERO, None);
    let target = PathId::MAX;
    let mut packet = Packet::new(5);
    let _ = Ack::supply(target, &mut state, Duration::ZERO, packet.open());
    assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
    assert_eq!(state.due, AckDue::Now);
    packet.limit = 13;
    let _ = Ack::supply(target, &mut state, Duration::ZERO, packet.open());
    let Frame::PathAck(frame) = packet.frame() else {
        panic!()
    };
    assert_eq!(frame.path_id().get(), target);
    assert_eq!(frame.ack().packet_ranges().next(), Some(number..=number));
    assert_eq!(state.due, AckDue::NotDue);
    assert_eq!(
        packet.summaries,
        [PathSummary {
            path: target,
            summary: AckSummary {
                largest: number,
                before: AckDue::Now
            },
        }]
    );
}

struct Issuer(u8);

impl ConnectionIdIssuer for Issuer {
    type Registration = u8;
    fn issue(&mut self) -> Result<IssuedConnectionId<u8>, ConnectionIdGenerationError> {
        self.0 += 1;
        Ok(IssuedConnectionId {
            id: NonEmptyCid::new(ConnectionId::new(&[self.0; 8]).unwrap()).unwrap(),
            token: StatelessResetToken::new([self.0; 16]),
            registration: self.0,
        })
    }
}

struct Registrar;
impl ResetTokenRegistrar for Registrar {
    type Registration = ();
    fn register(&mut self, _: StatelessResetToken) {}
}

#[test]
fn disclosure_and_retirement_use_the_target_sequence_and_feedback() {
    type Local = SequenceMapLocalConnectionIdStrategy<u8, Duration>;
    type Peer = SequenceMapDestinationConnectionIdStrategy<(), Registrar>;
    let mut issuer = Issuer(0);
    let mut local = Local::new(
        sakuya_connection::connection_id::factory::LocalConnectionIdStart::Initial {
            first: issuer.issue().unwrap(),
            preferred: None,
        },
    );
    LocalConnectionIdStrategy::<(), Duration, u8>::on_handshake_confirmed(&mut local, &mut issuer);
    let intent = NewConnectionIdIntent::new(1);
    let mut packet = Packet::new(1);
    let _ = Cids::supply_new(PathId::ZERO, &mut local, intent, packet.open());
    assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
    assert!(local.peek_pending(1).is_some());
    packet.limit = 128;
    let _ = Cids::supply_new(PathId::ZERO, &mut local, intent, packet.open());
    assert!(local.peek_pending(1).is_none());
    let Frame::PathNewConnectionId(frame) = packet.frame() else {
        panic!()
    };
    assert_eq!(frame.path_id().get(), PathId::ZERO);
    let received = super::received_id(&frame);
    assert_eq!(received.sequence(), 1);
    assert_eq!(received.id().as_bytes(), &[2; 8]);
    assert_eq!(received.reset_token(), StatelessResetToken::new([2; 16]));
    let [written] = packet.summaries.as_slice() else {
        panic!()
    };
    assert_eq!(written.path, PathId::ZERO);
    local.on_lost(written.summary.sequence);
    assert!(local.peek_pending(1).is_some());
    local.on_delivered(written.summary.sequence);
    assert!(local.peek_pending(1).is_none());

    let mut peer = Peer::new(&Default::default(), Default::default());
    let target = PathId::new(12);
    for seq in [0_u8, 1] {
        let issued = issuer.issue().unwrap();
        let field = VarIntField::shortest(VarInt::from(seq));
        let frame = PathNewConnectionIdFrame::new(
            VarIntField::shortest(target),
            field,
            field,
            issued.id,
            issued.token,
        )
        .unwrap();
        assert!(
            DestinationConnectionIdStrategy::<(), Duration, Registrar>::on_new_connection_id(
                &mut peer,
                super::received_id(&frame),
            )
            .unwrap()
        );
    }
    let mut packet = Packet::new(32);
    let _ = Cids::supply_retire(
        target,
        &mut peer,
        RetireConnectionIdIntent::new(0),
        packet.open(),
    );
    let Frame::PathRetireConnectionId(frame) = packet.frame() else {
        panic!()
    };
    assert_eq!(frame.path_id().get(), target);
    assert_eq!(frame.sequence_number().get(), VarInt::ZERO);
    assert_eq!(
        packet.summaries,
        [PathSummary {
            path: target,
            summary: RetireConnectionIdSummary { sequence: 0 }
        }]
    );
    assert!(peer.peek_pending(0).is_none());
    peer.on_lost(0);
    assert!(peer.peek_pending(0).is_some());
}

fn negotiated() -> Paths {
    let limit = Some(InitialMaxPathId::new(PathId::new(2)));
    let cid = ConnectionId::new(b"handshake").unwrap();
    let budget =
        crate::paths::budget::PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), limit)
            .unwrap();
    let mut paths = Paths::negotiate(
        Some(budget),
        crate::paths::budget::OnePathAtATime,
        limit,
        cid,
        cid,
        12,
    )
    .unwrap()
    .unwrap();
    let path = paths
        .prepare_next(
            sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed,
            PathId::MAX,
            &mut crate::paths::PathAdmissions::default(),
            |_| Ok::<_, !>(()),
        )
        .unwrap()
        .unwrap();
    assert!(paths.validated(path));
    paths
}

#[test]
fn receiving_ack_preserves_the_target_error_and_ecn_frame_type() {
    use sakuya_connection::v1::close::TransportClose;
    use sakuya_wire_v1::{frame::ack::EcnCounts, transport_error::TransportErrorCode};
    let paths = negotiated();
    let target = PathId::new(1);
    let largest = PacketNumber::new(17).unwrap();
    let zero = VarIntField::shortest(VarInt::ZERO);
    let frame = PathAckFrame::from_packet_ranges(
        VarIntField::shortest(target),
        [largest..=largest],
        zero,
        Some(EcnCounts {
            ect0: zero,
            ect1: zero,
            ce: zero,
        }),
    )
    .unwrap();
    let error = Ack::receive(&paths, &frame, |path, ack| {
        assert_eq!(path, target);
        assert_eq!(ack.largest_acknowledged().get(), largest);
        Err(AckError::UnsentPacketAcknowledged {
            space: ApplicationData,
            largest,
            next: PacketNumber::new(5).unwrap(),
            ecn_counts: true,
        })
    })
    .unwrap_err();
    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    assert_eq!(error.frame_type(), Some(frame.type_value()));
    assert!(
        matches!(error, ConnectionError::PathAck { path, source: AckError::UnsentPacketAcknowledged { .. }, .. } if path == target)
    );
}

#[test]
fn retirement_checks_the_target_before_borrowing_the_issuer() {
    use sakuya_connection::v1::close::TransportClose;
    let mut paths = negotiated();
    let target = PathId::new(1);
    let retire = |id| {
        PathRetireConnectionIdFrame::new(
            VarIntField::shortest(id),
            VarIntField::shortest(VarInt::ZERO),
        )
    };
    assert!(
        Cids::receive_retire(&paths, &retire(target), |path, seq| {
            assert_eq!(path, target);
            assert_eq!(seq, VarInt::ZERO);
            Ok(true)
        })
        .unwrap()
    );
    let unissued = retire(PathId::new(2));
    let error = Cids::receive_retire(&paths, &unissued, |_, _| unreachable!()).unwrap_err();
    assert_eq!(error.frame_type(), Some(unissued.type_value()));
    assert!(matches!(
        error,
        ConnectionError::PathRetireConnectionId {
            source: RetiredByPeerViolationError::NotIssued { .. },
            ..
        }
    ));
    assert!(matches!(
        Cids::receive_retire(&paths, &retire(PathId::MAX), |_, _| unreachable!()),
        Err(ConnectionError::PathLimitExceeded { .. })
    ));

    let issued = Issuer(0).issue().unwrap();
    let zero = VarIntField::shortest(VarInt::ZERO);
    let new = PathNewConnectionIdFrame::new(
        VarIntField::shortest(target),
        zero,
        zero,
        issued.id,
        issued.token,
    )
    .unwrap();
    assert!(
        Cids::receive_new(&paths, &new, |path, cid| {
            assert_eq!(path, target);
            assert_eq!(cid.id(), issued.id);
            Ok(true)
        })
        .unwrap()
    );
    assert!(paths.sent_abandon(&mut crate::paths::PathAdmissions::default(), target));
    // The entry, without its send side, ignores the frames until it ends.
    assert!(!paths.retired(target));
    assert!(paths.release_slot(target));
    assert!(!Cids::receive_retire(&paths, &retire(target), |_, _| unreachable!()).unwrap());
    assert!(!Cids::receive_new(&paths, &new, |_, _| unreachable!()).unwrap());
}

#[test]
fn an_ack_for_an_unused_id_cannot_acknowledge_even_packet_zero() {
    let paths = negotiated();
    let target = PathId::new(2);
    let frame = PathAckFrame::from_packet_ranges(
        VarIntField::shortest(target),
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    assert!(matches!(
        Ack::receive(&paths, &frame, |_, _| unreachable!()),
        Err(ConnectionError::PathAck {
            path,
            source: AckError::UnsentPacketAcknowledged { next: PacketNumber::ZERO, .. },
            ..
        }) if path == target
    ));
    assert_eq!(paths.state(target), None);
}

fn early_id(target: PathId, sequence: u8, before: u8, byte: u8) -> PathNewConnectionIdFrame {
    PathNewConnectionIdFrame::new(
        VarIntField::shortest(target),
        VarIntField::shortest(VarInt::from(sequence)),
        VarIntField::shortest(VarInt::from(before)),
        NonEmptyCid::new(ConnectionId::new(&[byte; 8]).unwrap()).unwrap(),
        StatelessResetToken::new([byte; 16]),
    )
    .unwrap()
}

#[test]
fn an_early_disclosure_uses_only_the_local_limit_and_keeps_the_strategy_until_install() {
    use sakuya_connection::connection_id::factory::{
        ConnectionIdFactory, PendingDestinationStrategies, SequenceMapConnectionIdFactory,
    };
    let local = crate::paths::budget::PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), None)
        .unwrap();
    let cid = ConnectionId::new(b"handshake").unwrap();
    let paths = Paths::<_>::negotiate(
        Some(local),
        crate::paths::budget::OnePathAtATime,
        Some(InitialMaxPathId::new(PathId::ZERO)),
        cid,
        cid,
        12,
    )
    .unwrap()
    .unwrap();
    let target = PathId::new(2);
    let mut pending = PendingDestinationStrategies::default();
    let mut factory = SequenceMapConnectionIdFactory::new(&Default::default());
    let mut installs = Vec::new();
    for (frame, changed) in [
        (early_id(target, 0, 0, 4), true),
        (early_id(target, 0, 0, 4), false),
        (early_id(target, 1, 1, 5), true),
    ] {
        let result = Cids::receive_new(&paths, &frame, |path, issued| {
            pending.receive::<(), Duration, Registrar>(
                path,
                issued,
                &mut factory,
                Default::default(),
                |key| installs.push(key),
            )
        });
        assert_eq!(result.unwrap(), changed);
    }
    assert_eq!(installs, [target]);
    assert_eq!(paths.state(PathId::new(1)), None);
    assert_eq!(paths.state(target), None);
    assert!(!pending.contains(&PathId::new(1)));
    let mut installed = pending.take(&target).unwrap();
    assert!(pending.take(&target).is_none());
    assert!(installed.mark_written(0));
    installed.on_lost(0);
    assert!(installed.peek_pending(0).is_some());
}

#[test]
fn an_over_limit_disclosure_never_constructs_a_destination() {
    let paths = negotiated();
    let frame = early_id(PathId::new(3), 0, 0, 1);
    assert!(matches!(
        Cids::receive_new(&paths, &frame, |_, _| unreachable!()),
        Err(ConnectionError::PathLimitExceeded { .. })
    ));
}

#[test]
fn an_early_id_limit_violation_returns_on_that_frame_and_discards_the_pending_entry() {
    use sakuya_connection::connection_id::factory::{
        ConnectionIdFactory, PendingDestinationStrategies, SequenceMapConnectionIdFactory,
    };
    use sakuya_connection::v1::close::TransportClose;
    let paths = negotiated();
    let target = PathId::new(2);
    let mut pending = PendingDestinationStrategies::default();
    let mut factory = SequenceMapConnectionIdFactory::new(&Default::default());
    let mut installs = Vec::new();
    let mut applied = 0;
    let error = (0..4)
        .try_for_each(|sequence| {
            let frame = early_id(target, sequence, 0, sequence + 1);
            Cids::receive_new(&paths, &frame, |path, issued| {
                pending.receive::<(), Duration, Registrar>(
                    path,
                    issued,
                    &mut factory,
                    Default::default(),
                    |key| installs.push(key),
                )
            })?;
            applied += 1;
            Ok::<_, ConnectionError>(())
        })
        .unwrap_err();
    assert_eq!(applied, 2);
    assert_eq!(installs, [target]);
    assert!(!pending.contains(&target));
    assert_eq!(
        error.frame_type(),
        Some(early_id(target, 2, 0, 3).type_value())
    );
    assert!(matches!(
        error,
        ConnectionError::PathNewConnectionId {
            path,
            source: NewConnectionIdViolationError::ActiveLimitExceeded { .. }
        } if path == target
    ));
}

#[test]
fn a_current_blocked_hint_can_issue_on_demand_and_an_old_one_cannot() {
    use crate::blocked::{MultipathLocalConnectionIdStrategy, notify};
    use sakuya_wire_multipath::frame::path_limits::PathCidsBlockedFrame;
    struct IssueWhenBlocked {
        next: Option<VarInt>,
        issued: Vec<IssuedConnectionId<u8>>,
    }
    impl MultipathLocalConnectionIdStrategy<u8> for IssueWhenBlocked {
        fn next_sequence_number(&self) -> Option<VarInt> {
            self.next
        }
        fn on_path_cids_blocked<C: ConnectionIdIssuer<Registration = u8>>(
            &mut self,
            issuer: &mut C,
            expected: VarInt,
        ) -> bool {
            assert_eq!(self.next, Some(expected));
            self.issued.push(issuer.issue().unwrap());
            self.next = VarInt::try_from(expected.get() + 1).ok();
            true
        }
    }
    let blocked = |seq: u32| {
        PathCidsBlockedFrame::new(
            VarIntField::shortest(PathId::new(2)),
            VarIntField::shortest(VarInt::from_u32(seq)),
        )
    };
    let mut issuer = Issuer(0);
    let mut strategy = IssueWhenBlocked {
        next: Some(VarInt::ZERO),
        issued: Vec::new(),
    };
    assert!(matches!(
        notify(&blocked(1), &mut strategy, &mut issuer),
        Err(ConnectionError::BlockedSequenceExceeded { .. })
    ));
    assert_eq!(issuer.0, 0);
    assert!(notify(&blocked(0), &mut strategy, &mut issuer).unwrap());
    assert!(!notify(&blocked(0), &mut strategy, &mut issuer).unwrap());
    assert_eq!(strategy.issued.len(), 1);
    assert_eq!(strategy.issued[0].registration, 1);
    strategy.next = None;
    assert!(!notify(&blocked(1), &mut strategy, &mut issuer).unwrap());

    let mut builtin = SequenceMapLocalConnectionIdStrategy::<u8, Duration>::new(
        sakuya_connection::connection_id::factory::LocalConnectionIdStart::Additional,
    );
    assert!(!notify(&blocked(0), &mut builtin, &mut issuer).unwrap());
    assert_eq!(issuer.0, 1);
}

#[test]
fn every_write_of_an_abandonment_stops_its_path_and_only_a_loss_repeats_it() {
    use super::control::{PathControlIntent, PathControlSource, PathControlSummary};
    use crate::{abandonment::LocalAbandonRecord, paths::PathAdmissions};
    use sakuya_connection::{frame_source::FrameSource, send_strategy::SendIntent};
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let mut paths = negotiated();
    let target = PathId::new(1);
    let mut abandons = [LocalAbandonRecord::new(target, APPLICATION_ABANDON_PATH)];
    let frame = abandons[0].pending().unwrap();
    let intent = PathControlIntent::PathAbandon(frame);
    let size = intent.min_lengths().as_last;
    let mut stopped = Vec::new();
    let mut source = PathControlSource {
        paths: &mut paths,
        admissions: &mut PathAdmissions::default(),
        abandons: &mut abandons[..],
        stop: |id| stopped.push(id),
    };
    let mut short = Packet::new(size - 1);
    let _ = source.supply(&intent, short.open());
    assert!(short.bytes.is_empty() && short.summaries.is_empty());
    let mut first = Packet::new(size);
    let _ = source.supply(&intent, first.open());
    assert_eq!(first.frame(), Frame::PathAbandon(frame));
    assert_eq!(first.summaries, [PathControlSummary::PathAbandon(target)]);
    // In flight, a stale plan writes nothing.
    let mut repeat = Packet::new(size);
    let _ = source.supply(&intent, repeat.open());
    assert!(repeat.bytes.is_empty());
    source.lost(ApplicationData, &first.summaries[0]);
    let _ = source.supply(&intent, repeat.open());
    assert_eq!(first.bytes, repeat.bytes);
    source.delivered(ApplicationData, first.summaries[0]);
    source.lost(ApplicationData, &repeat.summaries[0]);
    assert!(abandons[0].pending().is_none());
    assert_eq!(stopped, [target, target]);
}

#[test]
fn abandonment_feedback_still_settles_the_record_after_the_open_node_ends() {
    use super::control::PathControlSummary;
    use crate::{
        abandonment::{LocalAbandonRecord, LocalAbandonRecords},
        paths::budget::OnePathAtATime,
    };
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let target = PathId::new(1);
    let mut records = [LocalAbandonRecord::new(target, APPLICATION_ABANDON_PATH)];
    let frame = records[0].pending().unwrap();
    let mut abandons = &mut records[..];
    abandons.wrote(&frame);
    let summary = PathControlSummary::PathAbandon(target);
    assert!(summary.lost::<OnePathAtATime>(None, &mut abandons));
    assert!(abandons.due(&frame));
    assert!(summary.delivered::<OnePathAtATime>(None, &mut abandons));
    assert!(!abandons.due(&frame));
    assert!(!summary.lost::<OnePathAtATime>(None, &mut abandons));
}

#[test]
fn path_limit_feedback_cannot_revive_an_obsolete_plan() {
    use super::control::{PathControlIntent, PathControlSource, PathControlSummary};
    use crate::paths::{
        PathAdmissions,
        budget::{OnePathAtATime, PathBudget},
    };
    use sakuya_connection::{frame_source::FrameSource, send_strategy::SendIntent};

    let zero = Some(InitialMaxPathId::new(PathId::ZERO));
    let budget = PathBudget::new(core::num::NonZeroU64::new(3).unwrap(), zero).unwrap();
    let cid = ConnectionId::new(b"handshake").unwrap();
    let mut paths = Paths::<_>::negotiate(Some(budget), OnePathAtATime, zero, cid, cid, 12)
        .unwrap()
        .unwrap();
    let mut source = PathControlSource {
        paths: &mut paths,
        admissions: &mut PathAdmissions::default(),
        abandons: &mut [][..],
        stop: |_| unreachable!(),
    };
    assert!(source.paths.local_open_blocked());
    let frame = source.paths.pending_max_path_id().unwrap();
    let intent = PathControlIntent::MaxPathId(frame);
    let size = intent.min_lengths().with_length;
    let mut packet = Packet::new(size - 1);
    let _ = source.supply(&intent, packet.open());
    assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
    assert_eq!(source.paths.pending_max_path_id(), Some(frame));
    assert!(
        source
            .paths
            .check_limit(PathId::new(1), frame.type_value())
            .is_err()
    );
    packet.limit = size;
    let _ = source.supply(&intent, packet.open());
    assert_eq!(packet.frame(), Frame::MaxPathId(frame));
    assert_eq!(
        packet.summaries,
        [PathControlSummary::MaxPathId(PathId::new(1))]
    );
    source
        .paths
        .check_limit(PathId::new(1), frame.type_value())
        .unwrap();
    source.lost(ApplicationData, &packet.summaries[0]);
    assert_eq!(source.paths.pending_max_path_id(), Some(frame));
    assert!(source.paths.local_open_blocked());
    let newer = source.paths.pending_max_path_id().unwrap();
    let mut other = Packet::new(newer.encoded_len());
    let _ = source.supply(&intent, other.open());
    assert!(other.bytes.is_empty() && other.summaries.is_empty());
    source.delivered(ApplicationData, packet.summaries[0]);
    let _ = source.supply(&PathControlIntent::MaxPathId(newer), other.open());
    assert_eq!(other.frame(), Frame::MaxPathId(newer));
    source.lost(ApplicationData, &other.summaries[0]);
    source.delivered(ApplicationData, other.summaries[0]);
    assert!(source.paths.pending_max_path_id().is_none());
}

#[test]
fn a_first_id_hint_uses_the_named_path_and_rechecks_need_before_writing() {
    use super::control::{PathControlIntent, PathControlSource, PathControlSummary};
    use crate::paths::PathAdmissions;
    use sakuya_connection::{frame_source::FrameSource, send_strategy::SendIntent};

    let mut paths = negotiated();
    let mut admissions = PathAdmissions::default();
    let path = paths
        .prepare_next(
            sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed,
            PathId::MAX,
            &mut admissions,
            |_| Ok::<_, !>(()),
        )
        .unwrap()
        .unwrap();
    assert!(paths.need_first_peer_id(path));
    let frame = paths.pending_first_ids().next().unwrap();
    let intent = PathControlIntent::PathCidsBlocked(frame);
    let mut source = PathControlSource {
        paths: &mut paths,
        admissions: &mut admissions,
        abandons: &mut [][..],
        stop: |_| unreachable!(),
    };
    let mut packet = Packet::new(intent.min_lengths().as_last);
    let _ = source.supply(&intent, packet.open());
    assert_eq!(packet.frame(), Frame::PathCidsBlocked(frame));
    assert_eq!(
        packet.summaries,
        [PathControlSummary::PathCidsBlocked(path)]
    );
    source.lost(ApplicationData, &packet.summaries[0]);
    assert!(source.paths.need_first_peer_id(path));
    source.paths.received_peer_id(path);
    let mut stale = Packet::new(intent.min_lengths().as_last);
    let _ = source.supply(&intent, stale.open());
    assert!(stale.bytes.is_empty() && stale.summaries.is_empty());
}

#[test]
fn a_path_status_plan_names_its_own_sequence_and_a_superseded_one_is_not_written() {
    use super::control::{PathControlIntent, PathControlSource, PathControlSummary};
    use crate::paths::{PathAdmissions, PathStatus};
    use sakuya_connection::{frame_source::FrameSource, send_strategy::SendIntent};

    let mut paths = negotiated();
    let mut admissions = PathAdmissions::default();
    let path = PathId::new(1);
    paths.set_local_status(path, PathStatus::Backup);
    let old = paths.pending_path_statuses().next().unwrap().intent();
    let PathControlIntent::PathStatusBackup(old_frame) = old else {
        panic!()
    };
    assert_eq!(
        old.source_key(),
        PathControlSummary::PathStatus {
            path,
            sequence: VarInt::ZERO
        }
    );
    paths.set_local_status(path, PathStatus::Available);
    let new = paths.pending_path_statuses().next().unwrap().intent();
    let PathControlIntent::PathStatusAvailable(new_frame) = new else {
        panic!()
    };
    let mut source = PathControlSource {
        paths: &mut paths,
        admissions: &mut admissions,
        abandons: &mut [][..],
        stop: |_| unreachable!(),
    };
    // The stale plan writes nothing.
    let mut stale = Packet::new(old.min_lengths().as_last);
    let _ = source.supply(&old, stale.open());
    assert!(stale.bytes.is_empty() && stale.summaries.is_empty());
    // A full packet writes nothing and leaves the status pending.
    let mut full = Packet::new(new.min_lengths().as_last - 1);
    let _ = source.supply(&new, full.open());
    assert!(full.bytes.is_empty() && source.paths.pending_path_statuses().count() == 1);
    let mut packet = Packet::new(new.min_lengths().as_last);
    let _ = source.supply(&new, packet.open());
    assert_eq!(packet.frame(), Frame::PathStatusAvailable(new_frame));
    let summary = PathControlSummary::PathStatus {
        path,
        sequence: VarInt::from_u32(1),
    };
    assert_eq!(packet.summaries, [summary]);
    assert_eq!(source.paths.pending_path_statuses().count(), 0);
    // Writing the same plan again changes nothing.
    let mut again = Packet::new(new.min_lengths().as_last);
    let _ = source.supply(&new, again.open());
    assert!(again.bytes.is_empty() && again.summaries.is_empty());
    // The loss of the latest status repeats it, and its acknowledgment
    // cancels the repeat. The old plan's frame had another sequence number.
    assert_ne!(
        old_frame.path_status_sequence_number(),
        new_frame.path_status_sequence_number()
    );
    source.lost(ApplicationData, &summary);
    assert_eq!(source.paths.pending_path_statuses().count(), 1);
    source.delivered(ApplicationData, summary);
    assert_eq!(source.paths.pending_path_statuses().count(), 0);
}

mod lengths;
