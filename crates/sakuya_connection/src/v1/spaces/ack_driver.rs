//! Construct and schedule a logical path's ACK obligations.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Defer, EmptyPos, Members, Mut, Pos, Ref, Under, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    receive_journals::ReceiveJournals,
};

use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::{
    clock::{ConnectionChoices, InstantOf, MonotonicClock},
    feedback::InjectSummary,
    frame_source::driver::{FrameWriteEvent, PacketForFrameSource},
    kind::{self, ConnectionPriority, PathEntryKey},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    v1::{
        AckObligationOf, Choices, DriverConnectionArgs, Part,
        close_request::DatagramAcceptance,
        component_events::AckPendingChanged,
        feedback::AckSummary,
        key_phase::KeyPhaseNumbers,
        keys::{HandshakeKeys, InitialKeySlot},
        parameters::LocalTransportParameters,
        pto::driver::RecoveryThresholds,
        send::{AckFrameSource, AckFrameState},
        state_choices::StateMakerChoices,
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{
    DEFAULT_MAX_ACK_DELAY, driver::live_spaces, max_ack_delay,
    receive_journals_driver::PathReceiveJournals,
};

/// The obligations of one logical path and their earliest armed deadline.
pub struct PathAckObligations<I, A> {
    pub(in crate::v1) spaces: PacketNumberSpaces<A>,
    armed: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathAckObligations;

    #[derive(nitori_driver::id::Numbered)]
    pub struct AckPendingChanged;
}

impl<I, A> Numbered for PathAckObligations<I, A> {
    type Number = <number::PathAckObligations as Numbered>::Number;
}

impl Numbered for AckPendingChanged {
    type Number = <number::AckPendingChanged as Numbered>::Number;
}

impl ReactionPoint for AckPendingChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

/// The acknowledgement obligations held by a logical path of the choices.
#[doc(hidden)]
pub type PathAckObligationsOf<T> = PathAckObligations<InstantOf<T>, AckObligationOf<T>>;
type TimerNeeds<C, A> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<C, ConnectionPriority>>,
    WakerOf<PathAckObligations<<C as MonotonicClock>::Instant, A>>
];

pub(in crate::v1) type WriteAckNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Mut<PathAckObligationsOf<T>>,
    Mut<KeyPhaseNumbers>,
    TimerNeeds<<T as ConnectionChoices>::Clock, AckObligationOf<T>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(in crate::v1) fn supply_ack<T, W, Position, S>(
    ::nitori_driver::nitori_hetero::list_pat![journals, acks, key_phase, timer, clock]: View<
        '_,
        WriteAckNeeds<T>,
        EmptyPos,
    >,
    space: PacketNumberSpaceKind,
    packet: PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, ClassOfSource, Position>
where
    T: Choices<Clock: 'static>,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<AckSummary<InstantOf<T>>, S>,
{
    let mut written = false;
    let mut source = AckFrameSource::new(
        DriverAckFrameState {
            journals: &mut journals.0,
            obligations: &mut acks.spaces,
            key_phase,
            written: &mut written,
        },
        clock.now(),
    );
    let supplied = packet.supply_reporting::<_, S>(&mut source, space, FrameWriteEvent::Ack);
    if written {
        acks.update_timer::<T::Clock>(timer);
    }
    supplied
}

/// A logical path's ACK state while an ACK frame of it is written: what
/// writing one changes, and whether one was written.
pub(in crate::v1) struct DriverAckFrameState<'a, I, A> {
    pub(in crate::v1) journals: &'a mut PacketNumberSpaces<ReceiveJournals<I>>,
    pub(in crate::v1) obligations: &'a mut PacketNumberSpaces<A>,
    pub(in crate::v1) key_phase: &'a mut KeyPhaseNumbers,
    pub(in crate::v1) written: &'a mut bool,
}

impl<I: Copy, A: AckObligation<I>> AckFrameState<I> for DriverAckFrameState<'_, I, A> {
    fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<I>> {
        self.journals.get(space)
    }

    fn ack_written(
        &mut self,
        space: PacketNumberSpaceKind,
        largest: PacketNumber,
        ranges: usize,
    ) -> AckDue<I> {
        *self.written = true;
        if let Some(journals) = self.journals.get_mut(space) {
            journals.on_ack_written(ranges);
        }
        if space == PacketNumberSpaceKind::ApplicationData {
            self.key_phase.ack_frame_sent(largest);
        }
        self.obligations
            .get_mut(space)
            .map_or(AckDue::NotDue, |obligation| obligation.ack_written(largest))
    }

    fn ack_delivered(&mut self, space: PacketNumberSpaceKind, largest: PacketNumber) {
        if let Some(journals) = self.journals.get_mut(space) {
            journals.acknowledged_up_to(largest);
        }
    }

    fn ack_lost(&mut self, space: PacketNumberSpaceKind, before: AckDue<I>) {
        if let Some(obligation) = self.obligations.get_mut(space) {
            obligation.ack_lost(before);
        }
    }
}

impl<I, A> PathAckObligations<I, A> {
    /// The obligation of each packet number space, for a test that stands
    /// in for packet arrivals the test's links cannot carry. Only tests
    /// use it: it bypasses the obligations' invariants.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn spaces_mut(&mut self) -> &mut PacketNumberSpaces<A> {
        &mut self.spaces
    }
}

impl<I: Copy + Ord + 'static, A: AckObligation<I> + 'static> PathAckObligations<I, A> {
    pub(in crate::v1) fn update_timer<C: MonotonicClock<Instant = I> + 'static>(
        &mut self,
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<
            '_,
            TimerNeeds<C, A>,
            EmptyPos,
        >,
    ) {
        self.armed = self
            .spaces
            .iter()
            .filter_map(|(_, ack)| ack.due().deadline())
            .min();
        if let Some(at) = self.armed {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathAckObligationsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + crate::v1::BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
        Under<DatagramAcceptance, Ref<LocalTransportParameters<Part>>>,
        Ref<RecoveryThresholds>,
    ];

    fn build<I: Pos>(
        start: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, initial, handshake, local, thresholds]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        let is_initial_path = key.0 == P::initial_key();
        let mut received = start.as_mut().and_then(|first| {
            P::initial_path_start_mut(first)
                .first_flight
                .take_initial_ack_obligation()
        });
        // Path construction is admitted only while the connection is open.
        let (_, local) = local
            .iter()
            .next()
            .expect("an admitted path has local parameters");
        let delay = local
            .sent()
            .or(local.configured())
            .map_or(DEFAULT_MAX_ACK_DELAY, max_ack_delay)
            .saturating_sub(thresholds.0.clock_granularity());
        let spaces = live_spaces(
            is_initial_path,
            &initial.0,
            handshake,
            |space| match space {
                PacketNumberSpaceKind::Initial => received
                    .take()
                    .unwrap_or_else(|| AckObligationOf::<T>::new(None)),
                PacketNumberSpaceKind::Handshake => AckObligationOf::<T>::new(None),
                PacketNumberSpaceKind::ApplicationData => AckObligationOf::<T>::new(Some(delay)),
            },
        );
        Self {
            spaces,
            armed: None,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathAckObligationsOf<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<Self>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<Self>,
        Clock<<T as ConnectionChoices>::Clock>,
        Defer<AckPendingChanged>,
    ];

    fn wake<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![acks, timers, waker, clock, ack_pending]: View<
            '_,
            Self::Needs,
            I,
        >,
    ) {
        use ::nitori_driver::nitori_hetero::list;
        if timers.get(&waker).is_some() {
            return;
        }
        let Some(armed) = acks.armed else {
            return;
        };
        let now = clock.now().max(armed);
        let mut due = false;
        for (_, ack) in acks.spaces.iter_mut() {
            if ack.due().deadline().is_some_and(|at| at <= now) {
                ack.on_deadline(now);
                due = true;
            }
        }
        acks.update_timer::<T::Clock>(list![timers, waker]);
        if due {
            ack_pending.defer();
        }
    }

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![_, timers, waker, _, _]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

/// Arms the ACK deadline when a logical path starts.
pub struct StartAckTimer<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for StartAckTimer<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<PathAckObligationsOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![acks, timers, waker]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        acks.update_timer::<T::Clock>(::nitori_driver::nitori_hetero::list![timers, waker]);
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use sakuya_recovery_v1::ack_obligation::Rfc9000AckObligation;

    use super::*;

    fn pn(number: u64) -> PacketNumber {
        PacketNumber::new(number).unwrap()
    }

    /// The components an ACK frame is written from, of a logical path whose
    /// peer last updated its keys with packet 9 of the Application Data space.
    struct Components {
        journals: PacketNumberSpaces<ReceiveJournals<Duration>>,
        obligations: PacketNumberSpaces<Rfc9000AckObligation<Duration>>,
        numbers: KeyPhaseNumbers,
    }

    impl Components {
        fn new() -> Self {
            let mut numbers = KeyPhaseNumbers::new();
            numbers.promoted(1, pn(9));
            Self {
                journals: PacketNumberSpaces {
                    initial: None,
                    handshake: Some(ReceiveJournals::new()),
                    application_data: ReceiveJournals::new(),
                },
                obligations: PacketNumberSpaces {
                    initial: None,
                    handshake: Some(Rfc9000AckObligation::new(None)),
                    application_data: Rfc9000AckObligation::new(Some(Duration::from_millis(25))),
                },
                numbers,
            }
        }

        /// Write an ACK frame up to `largest` in `space`, through the state
        /// the frame source of a sending call is given.
        fn ack_written(&mut self, space: PacketNumberSpaceKind, largest: u64) {
            let mut written = false;
            let mut state = DriverAckFrameState {
                journals: &mut self.journals,
                obligations: &mut self.obligations,
                key_phase: &mut self.numbers,
                written: &mut written,
            };
            state.ack_written(space, pn(largest), 1);
        }
    }

    #[test]
    fn an_ack_frame_of_the_application_data_space_acknowledges_the_key_update() {
        let mut components = Components::new();
        components.ack_written(PacketNumberSpaceKind::ApplicationData, 8);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), false)));
        components.ack_written(PacketNumberSpaceKind::ApplicationData, 9);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), true)));
    }

    #[test]
    fn the_ranges_an_ack_frame_left_out_stay_to_report() {
        let space = PacketNumberSpaceKind::ApplicationData;
        let mut components = Components::new();
        let journals = &mut components.journals.application_data;
        for number in [1, 3] {
            let admission = journals.admit(pn(number)).unwrap();
            journals.record(admission, Duration::ZERO, None);
        }
        // the frame has [3] only
        components.ack_written(space, 3);
        let journals = &mut components.journals.application_data;
        journals.acknowledged_up_to(pn(3));
        assert_eq!(journals.ranges(), [pn(3)..=pn(3), pn(1)..=pn(1)]);
    }

    #[test]
    fn an_ack_frame_of_another_space_leaves_the_key_update_unacknowledged() {
        let mut components = Components::new();
        // the Handshake space numbers its packets on its own: its ACK frame
        // goes in a Handshake packet and says nothing of packet 9 of the
        // Application Data space
        components.ack_written(PacketNumberSpaceKind::Handshake, 12);
        assert_eq!(components.numbers.trigger(1), Some((pn(9), false)));
    }
}
