//! Read the current path table while planning and again when filling a packet.

use crate::{
    MultipathChoices, Part,
    abandonment::{LocalAbandonFrame, PathAbandonWritten},
    frames::control::{
        PathControlFrames, PathControlIntent, PathControlSource, PathControlSummary,
    },
    paths::{PathAdmissions, budget::PathLimitPolicy},
    preparation::{PathTable, PathTableOf},
};
use core::marker::PhantomData;
use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch, EachRun},
    need::{At, Defer, Deferring, Members, Mut, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Deferred, ReactionPoint},
};
use sakuya_connection::{
    feedback::InjectSummary,
    frame_source::{
        FrameSourceItemsOf, FrameSourcePart, PacketKind,
        driver::{FrameWriters, PacketForFrameSource},
    },
    kind::LogicalPathAdmissions,
    part::PartPosition,
    send_strategy::{DriverContent, PlannedPacketKind, SendIntentPart, SendIntentsOf},
    share::LogicalPathKeys,
    v1::{
        Choices,
        confirmation::HandshakeConfirmation,
        send::{
            ExtensionWriterLoan,
            pending_driver::{DriverContents, GatherWriterContent},
        },
        sending::send_path::ExtraMembers,
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_wire::parts::{Alternative, In, Sum1};
use sakuya_wire_multipath::path_id::PathId;

/// Wake waiting senders when a control frame becomes pending.
#[derive(nitori_driver::id::Numbered)]
pub struct PathControlPending;

impl ReactionPoint for PathControlPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// A newly advertised limit may allow another preparation after this loan.
#[derive(nitori_driver::id::Numbered)]
pub struct PathLimitSent;

impl ReactionPoint for PathLimitSent {
    type Payload<'a> = ();
    type Timing = Deferred;
}

type Intents = Sum1<PathControlIntent>;

impl SendIntentPart for Part {
    type SendIntents = Intents;
    type FrameSources = List![PathControlFrames];

    fn intent_item(intent: &Intents) -> FrameSourceItemsOf<'_, Self> {
        match intent {
            Sum1::V0(intent) => Sum1::V0(intent),
            Sum1::Next(never) => match *never {},
        }
    }
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Intents) -> Option<FrameSourceItemsOf<'_, Self>> {
        (K::KIND == PlannedPacketKind::OneRtt).then(|| Self::intent_item(intent))
    }
}

type Slot<'a, T, P> = List![
    List![
        &'a mut PathTableOf<T>,
        &'a mut LogicalPathAdmissions<P>,
        Deferring<'a, PathLimitSent>,
        Deferring<'a, PathAbandonWritten>,
    ],
    ExtraMembers<'a, LocalAbandonFrame>,
];

/// Read the pending controls for the planner, including while the writer is borrowed.
pub struct GatherPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<DriverContents> for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
{
    type Needs = List![
        Ref<PathTableOf<T>>,
        Under<HandshakeConfirmation, Ref<LocalAbandonFrame>>,
    ];
}

impl<T, P, J> EachRun<DriverContents, DriverContent<J>> for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Intents, <P as PartPosition<Part>>::Index>,
{
    fn each_run<I: Pos>(
        list_pat![table, abandons]: View<'_, Self::Needs, I>,
        out: &mut DriverContent<J>,
    ) {
        gather::<_, _, <P as PartPosition<Part>>::Index>(
            table,
            |f| {
                for (_, abandon) in abandons.iter() {
                    f(abandon);
                }
            },
            out,
        );
    }
}

// Each path entry's local abandonment may supply a pending PATH_ABANDON,
// whichever path the datagram is for (RFC 10069 §3.4).
fn gather<F: PathLimitPolicy, J: Alternative<Intents, Idx>, Idx>(
    table: &PathTable<F>,
    abandons: impl FnOnce(&mut dyn FnMut(&LocalAbandonFrame)),
    out: &mut DriverContent<J>,
) {
    let PathTable::Negotiated { paths, .. } = table else {
        return;
    };
    abandons(&mut |abandon| {
        if let Some(frame) = abandon.pending() {
            out.intents
                .push(J::inject(Sum1::V0(PathControlIntent::Abandon(frame))));
        }
    });
    for frame in paths.pending_first_ids() {
        out.intents
            .push(J::inject(Sum1::V0(PathControlIntent::FirstIdBlocked(
                frame,
            ))));
    }
    if let Some(frame) = paths.pending_paths_blocked() {
        out.intents
            .push(J::inject(Sum1::V0(PathControlIntent::PathsBlocked(frame))));
    }
    if let Some(frame) = paths.pending_max_path_id() {
        out.intents
            .push(J::inject(Sum1::V0(PathControlIntent::MaxPathId(frame))));
    }
}

impl<T, P, J> GatherWriterContent<Slot<'_, T, P>, J> for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Intents, <P as PartPosition<Part>>::Index>,
{
    fn gather_writer_content(slot: &Slot<'_, T, P>, out: &mut DriverContent<J>) {
        let list_pat![list_pat![table, _, _, _], abandons] = slot;
        gather::<_, _, <P as PartPosition<Part>>::Index>(table, |f| abandons.for_each(f), out);
    }
}

/// Write planned controls from the current connection table.
pub struct WritePathControl<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> BranchOwner for WritePathControl<T, P> {
    type Part = Part;
}

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameWriters> for WritePathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + 'static,
{
    // An `At` holding the `Under` would not lend beside the sender's
    // exclusive borrows.
    type Needs = List![
        At<
            HandshakeConfirmation,
            List![
                Mut<PathTableOf<T>>,
                Mut<LogicalPathAdmissions<P>>,
                Defer<PathLimitSent>,
                Defer<PathAbandonWritten>,
            ],
        >,
        Under<HandshakeConfirmation, List![Mut<LocalAbandonFrame>]>,
    ];
}

impl<'slot, T, P, W, Position, Pub, Paths>
    DispatchBranch<
        ExtensionWriterLoan<'_, Pub, Slot<'slot, T, P>, Paths>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WritePathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartPosition<Part> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<PathControlSummary, (<P as PartPosition<Part>>::Index, In<0>)>,
    Position: PacketPosition,
{
    fn run(
        loan: &mut ExtensionWriterLoan<'_, Pub, Slot<'slot, T, P>, Paths>,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        let list_pat![list_pat![table, permissions, sent, written], abandons] = &mut *loan.slot;
        let PathTable::Negotiated { paths, .. } = &mut **table else {
            return packet.unchanged();
        };
        let intent = item.extract();
        let sending = loan.sending;
        let written = *written;
        let before = paths.local_limit();
        let supplied = packet.supply::<_, (<P as PartPosition<Part>>::Index, In<0>)>(
            &mut PathControlSource {
                paths,
                admissions: &mut permissions.paths,
                abandons: abandons.reborrow(),
                // The datagram carrying the frame is the abandoned path's
                // last (RFC 10069 §3.4); its send side ends after this loan.
                stop: |path: PathId| {
                    sending.end(&path);
                    written.defer();
                },
            },
            intent,
        );
        if paths.local_limit() > before {
            sent.defer();
        }
        supplied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::budget::{OnePathAtATime, PathBudget};
    use core::num::NonZeroU64;
    use sakuya_connection::frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, SettlingProbePacket,
        ZeroRttPacket,
    };
    use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;
    use sakuya_wire_v1::connection_id::ConnectionId;

    #[test]
    fn regathering_observes_the_current_limit_once_and_only_for_active_one_rtt() {
        let initial = Some(InitialMaxPathId::new(PathId::ZERO));
        let budget = PathBudget::new(NonZeroU64::new(3).unwrap(), initial).unwrap();
        let mut table = PathTable::<_>::Negotiating {
            budget: Some(budget),
            policy: OnePathAtATime,
        };
        let mut out = DriverContent::<Sum1<Intents>>::new();
        let read = |table: &PathTable<OnePathAtATime>, out: &mut DriverContent<Sum1<Intents>>| {
            out.clear();
            gather::<_, _, In<0>>(table, |_| {}, out);
        };
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let id = ConnectionId::new(b"cid").unwrap();
        table.negotiate(initial, initial, id, id).unwrap();
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let PathTable::Negotiated { paths, .. } = &mut table else {
            panic!()
        };
        assert!(paths.local_open_blocked());
        let first = paths.pending_max_path_id().unwrap();
        read(&table, &mut out);
        let [Sum1::V0(intent)] = out.intents.as_slice() else {
            panic!()
        };
        assert_eq!(*intent, Sum1::V0(PathControlIntent::MaxPathId(first)));
        assert!(<Part as FrameSourcePart<OneRttPacket>>::item(intent).is_some());
        assert!(<Part as FrameSourcePart<InitialPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<HandshakePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<ZeroRttPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<OneRttProbePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<SettlingProbePacket>>::item(intent).is_none());

        let PathTable::Negotiated { paths, .. } = &mut table else {
            panic!()
        };
        paths.sent_max_path_id(&first);
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let PathTable::Negotiated { paths, .. } = &mut table else {
            panic!()
        };
        paths.lost_max_path_id(first.maximum_path_id().get());
        assert!(paths.local_open_blocked());
        let next = paths.pending_max_path_id().unwrap();
        assert!(next.maximum_path_id().get() > first.maximum_path_id().get());
        read(&table, &mut out);
        assert_eq!(
            out.intents,
            [Sum1::V0(Sum1::V0(PathControlIntent::MaxPathId(next)))]
        );
    }
}
