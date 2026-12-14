//! Frames of another path that the filled path's datagram carries.
//!
//! A path writes its own ACK and connection ID frames while it has an
//! active link path and a send side. Otherwise another path carries them
//! (RFC 10069 §§4.1, 4.4–4.5): the ACK frames of a path without either,
//! such as an abandoned path that still receives late packets
//! (§3.4.3), and the connection ID frames of a path with a send side but
//! no active link path, such as a prepared path that the peer cannot use
//! before it learns its IDs. Each frame is planned from, written into and
//! settled at the state of the path it names, never the carrier's.

use core::{marker::PhantomData, ops::Sub, time::Duration};
use nitori_driver::{
    need::{At, Defer, Members, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactionPoint},
};
use sakuya_connection::{
    clock::InstantOf,
    connection_id::{
        Rfc9000ConnectionIdFrames,
        local::{NewConnectionIdIntent, NewConnectionIdSummary, PendingNewConnectionIds},
        sequence_map::PendingRetireConnectionIds,
    },
    feedback::InjectSummary,
    frame_source::FrameSource,
    kind::PathEntryKey,
    role::LinkPathRole,
    send_strategy::DriverContent,
    share::LogicalPathKeys,
    v1::{
        Choices, DestinationConnectionIdsOf, LocalConnectionIdsOf,
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        feedback::AckSummary,
        send::{
            OtherPaths, PathAckState, RetireConnectionIdIntent, RetireConnectionIdSummary,
            Rfc9000ApplicationAck, SendPaths,
        },
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_var_int::VarIntField;
use sakuya_wire::parts::{Alternative, Sum3};
use sakuya_wire_multipath::{frame::path_ack::PathAckFrame, path_id::PathId};
use sakuya_wire_v1::frame::write::{AckOnlyClass, InFlightClass};

use super::{Intents, PathControlPending};
use crate::frames::{
    MultipathAck, MultipathCidFrames, PathSummary,
    control::{PathAckIntent, PathIdFrameKind, PathIdIntent, PathIdTarget},
    new_id_frame, retire_id_frame,
};

/// Gather the frames the other paths cannot carry themselves.
pub(super) fn gather_targets<T, P, J, Idx>(paths: &OtherPaths<'_, T, P>, out: &mut DriverContent<J>)
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    J: Alternative<Intents, Idx>,
    LocalConnectionIdsOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdsOf<T>: PendingRetireConnectionIds,
{
    let mut push = |intent: Intents| out.intents.push(J::inject(intent));
    paths.each_other(|&path, other| {
        let active = other.has_active_link_path();
        if (other.ids.is_none() || !active)
            && let Some(ack) = other.wanted_ack()
        {
            push(Sum3::V1(PathAckIntent {
                path,
                len: PathAckFrame::new(VarIntField::shortest(path), ack.shortest).encoded_len(),
                piggyback: ack.piggyback,
            }));
        }
        // An abandoned path writes no more connection ID frames: its local
        // strategy stops issuing, and its destination strategy is gone.
        if other.ids.is_none() || active {
            return;
        }
        if let Some(local) = other.local_strategy() {
            for disclosure in other.waiting_disclosures() {
                if let Some(pending) = local.peek_pending(disclosure.sequence()) {
                    push(Sum3::V2(PathIdIntent {
                        kind: PathIdFrameKind::New,
                        target: PathIdTarget {
                            path,
                            sequence: disclosure.sequence(),
                        },
                        len: new_id_frame(path, &pending).encoded_len(),
                    }));
                }
            }
        }
        if let Some(destination) = other.destination() {
            for retirement in other.waiting_retirements() {
                if let Some(pending) = destination.peek_pending(retirement.sequence()) {
                    push(Sum3::V2(PathIdIntent {
                        kind: PathIdFrameKind::Retire,
                        target: PathIdTarget {
                            path,
                            sequence: retirement.sequence(),
                        },
                        len: retire_id_frame(path, &pending).encoded_len(),
                    }));
                }
            }
        }
    });
}

/// The item of a planned intent of the multipath part.
pub(super) fn intent_item(intent: &Intents) -> super::Items<'_> {
    match intent {
        Sum3::V0(control) => sakuya_wire::parts::Sum4::V0(control),
        Sum3::V1(ack) => sakuya_wire::parts::Sum4::V1(*ack),
        Sum3::V2(PathIdIntent {
            kind: PathIdFrameKind::New,
            target,
            ..
        }) => sakuya_wire::parts::Sum4::V2(*target),
        Sum3::V2(PathIdIntent {
            kind: PathIdFrameKind::Retire,
            target,
            ..
        }) => sakuya_wire::parts::Sum4::V3(*target),
        Sum3::Next(never) => match *never {},
    }
}

/// Write the PATH_ACK of `intent`'s path, while the path still wants one.
pub(super) fn write_ack<T, P, W, Position, Idx>(
    paths: &mut SendPaths<'_, T, P>,
    intent: PathAckIntent,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys<Key = PathId>,
    InstantOf<T>: Copy + Ord + Sub<Output = Duration>,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<AckSummary<InstantOf<T>>>, Idx>,
{
    let SendPaths {
        others,
        timers,
        now,
        ..
    } = paths;
    let Some(mut columns) = others.path_mut(&intent.path) else {
        return packet.unchanged();
    };
    if !columns.wants_application_ack() {
        return packet.unchanged();
    }
    let now = *now;
    columns.write_ack(timers, |state| {
        packet.supply::<_, Idx>(
            &mut WriteAck {
                path: intent.path,
                state,
                now,
            },
            (),
        )
    })
}

/// Write the PATH_NEW_CONNECTION_ID of `target`, while its path has a send side.
pub(super) fn write_new_id<T, P, W, Position, Idx>(
    paths: &mut SendPaths<'_, T, P>,
    target: PathIdTarget,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    LocalConnectionIdsOf<T>: PendingNewConnectionIds,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<NewConnectionIdSummary>, Idx>,
{
    let Some(columns) = paths.others.path_mut(&target.path) else {
        return packet.unchanged();
    };
    if columns.ids.is_none() {
        return packet.unchanged();
    }
    packet.supply::<_, Idx>(
        &mut WriteNewId {
            path: target.path,
            local: columns.local_ids.local_strategy_mut(),
        },
        target.sequence,
    )
}

/// Write the PATH_RETIRE_CONNECTION_ID of `target`, while its path has a send side.
pub(super) fn write_retire_id<T, P, W, Position, Idx>(
    paths: &mut SendPaths<'_, T, P>,
    target: PathIdTarget,
    packet: sakuya_connection::frame_source::driver::PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, sakuya_connection::write::ClassOfSource, Position>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId>,
    DestinationConnectionIdsOf<T>: PendingRetireConnectionIds,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<PathSummary<RetireConnectionIdSummary>, Idx>,
{
    let Some(ids) = paths.others.send_side_mut(&target.path) else {
        return packet.unchanged();
    };
    packet.supply::<_, Idx>(
        &mut WriteRetireId {
            path: target.path,
            destination: ids.destination_mut(),
        },
        target.sequence,
    )
}

// The writers below only write: the part's feedback settles the summaries
// at the paths they name (crate::feedback), and the intents are gathered
// from those paths' state again for every datagram.

struct WriteAck<'w, 's, T: Choices> {
    path: PathId,
    state: &'w mut PathAckState<'s, T>,
    now: InstantOf<T>,
}

impl<T: Choices> FrameSource for WriteAck<'_, '_, T>
where
    InstantOf<T>: Copy + Ord + Sub<Output = Duration>,
{
    type Summary = PathSummary<AckSummary<InstantOf<T>>>;
    type Class = AckOnlyClass;
    type Item<'a> = ();

    fn supply<W, P, Idx>(
        &mut self,
        (): (),
        packet: OpenPacket<W, AckOnlyClass, P>,
    ) -> Supplied<W, AckOnlyClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathAck::<Rfc9000ApplicationAck>::supply(self.path, self.state, self.now, packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}

    fn unfulfilled(&mut self, (): (), _: Unfulfilled) {}
}

struct WriteNewId<'w, D> {
    path: PathId,
    local: &'w mut D,
}

impl<D: PendingNewConnectionIds> FrameSource for WriteNewId<'_, D> {
    type Summary = PathSummary<NewConnectionIdSummary>;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathCidFrames::<Rfc9000ConnectionIdFrames>::supply_new(
            self.path,
            self.local,
            NewConnectionIdIntent::new(sequence),
            packet,
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}

    fn unfulfilled(&mut self, _: u64, _: Unfulfilled) {}
}

struct WriteRetireId<'w, D> {
    path: PathId,
    destination: &'w mut D,
}

impl<D: PendingRetireConnectionIds> FrameSource for WriteRetireId<'_, D> {
    type Summary = PathSummary<RetireConnectionIdSummary>;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        sequence: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Idx>,
        P: PacketPosition,
    {
        MultipathCidFrames::<Rfc9000ConnectionIdFrames>::supply_retire(
            self.path,
            self.destination,
            RetireConnectionIdIntent::new(sequence),
            packet,
        )
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}

    fn unfulfilled(&mut self, _: u64, _: Unfulfilled) {}
}

/// Wake the senders when a path whose own packets cannot carry its ACK or
/// connection ID frames has one to send: another path's sender carries it.
/// A path with an active link path and a send side wakes its own senders.
#[doc(hidden)]
pub struct WakeCarriers<T, P, A>(PhantomData<CarrierWakeTypes<T, P, A>>);

type CarrierWakeTypes<T, P, A> = fn() -> (T, P, A);

#[nitori_driver::export_needs(export)]
impl<T, P, A, E> Reaction<E> for WakeCarriers<T, P, A>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    A: 'static,
    E: for<'a> ReactionPoint<Payload<'a> = ()>,
{
    type Needs = List![
        Under<A, Ref<LinkPathRole<InstantOf<T>>>>,
        Under<PathEntryKey<P>, Ref<ConnectionIdsOf<T>>>,
        At<HandshakeConfirmation, Defer<PathControlPending>>,
    ];

    fn run<I: Pos>(list_pat![roles, sides, pending]: View<'_, Self::Needs, I>, (): ()) {
        let active = roles.iter().any(|(_, role)| **role == LinkPathRole::Active);
        if !active || sides.iter().next().is_none() {
            pending.defer();
        }
    }
}
