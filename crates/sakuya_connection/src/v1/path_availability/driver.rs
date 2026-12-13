//! A connection owns the policy, the reason being held and its timer.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View, WakerOf},
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeStarted, Point, Reaction},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::pmtu::PmtuPolicy as _;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, HostOf, Part,
        close::roles_driver::{CloseConnection, CloseDisposition},
        confirmation::HandshakeConfirmation,
        link::LinkClone,
        recovery::{PmtuOf, pmtu_driver::RecoveryPmtu},
        sending::conditions_driver::supports_minimum,
        state_choices::StateHostChoices,
    },
};

use super::{NoViablePathContext, NoViablePathDecision, PathAvailability};

/// The cause is saved only when the policy chooses to wait.
pub type PathAvailabilityOf<T, P> = PathAvailability<
    <HostOf<T> as StateHostChoices<T>>::NoViablePathPolicy<PathKey<P>>,
    InstantOf<T>,
    CloseCauseOf<T, P>,
>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathAvailability;
}

impl<F, I, C> Numbered for PathAvailability<F, I, C> {
    type Number = <number::PathAvailability as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PathAvailabilityOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            policy: Default::default(),
            waiting: None,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PathAvailabilityOf<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<PathAvailabilityOf<T, P>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAvailabilityOf<T, P>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Cap<CloseConnection<T, P>>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (cause, closing) = steps.next(|list_pat![state, timers, waker, clock]| {
            if timers.get(&waker).is_some() {
                return None;
            }
            let deadline = state.deadline()?;
            state.expired_cause(clock.now().max(deadline))
        });
        if let Some(cause) = cause {
            closing.next(|mut closing| {
                if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
                    closing.notify_close();
                    closing.begin_closing();
                }
            });
        }
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(|list_pat![_, timers, waker, _]| timers.clear(&waker));
    }
}

type RestoreTypes<T, P, E> = fn() -> (T, P, E);

/// An active link cancels the outstanding wait, including after migration.
pub struct RestorePathAvailability<T, P, E>(PhantomData<RestoreTypes<T, P, E>>);

trait PathEvent: for<'a> Point<Payload<'a> = ()> {}
impl PathEvent for LinkPathRoleChanged {}
impl<T: Choices, P: LogicalPathKeys + 'static> PathEvent for NodeStarted<kind::LinkPath<T, P>> {}

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RestorePathAvailability<T, P, E>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    E: PathEvent,
{
    type Needs = List![
        Ref<LinkPathRole<InstantOf<T>>>,
        OwnKey<LinkIdOf<T>>,
        Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
        Under<LinkPathRole<InstantOf<T>>, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>>,
        Mut<PathAvailabilityOf<T, P>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAvailabilityOf<T, P>>,
    ];

    fn run<I: Pos>(
        list_pat![role, over, entries, recovery, state, timers, waker]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        if state.deadline().is_some()
            && matches!(role, LinkPathRole::Active)
            && entries.iter().any(|(_, list_pat![id, link])| {
                id == &over
                    && supports_minimum::<T, _>(
                        &link.0,
                        recovery.iter().next().map(|(_, pmtu)| *pmtu),
                    )
            })
        {
            state.restored();
            timers.clear(&waker);
        }
    }
}

/// Match the remaining active paths against the current link ceilings.
/// Path and link entries live on different branches of the connection.
pub(in crate::v1) struct RemainingPaths<T: Choices> {
    active: Vec<LinkIdOf<T>>,
    pub(in crate::v1) has_candidate: bool,
}

impl<T: Choices> RemainingPaths<T> {
    pub(in crate::v1) fn new() -> Self {
        Self {
            active: Vec::new(),
            has_candidate: false,
        }
    }

    pub(in crate::v1) fn observe<P: LogicalPathKeys>(
        &mut self,
        over: LinkIdOf<T>,
        role: &LinkPathRole<InstantOf<T>>,
        pmtu: Option<&RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    ) {
        match role {
            LinkPathRole::Candidate => self.has_candidate = true,
            LinkPathRole::Active
                if pmtu.is_none_or(|pmtu| {
                    pmtu.policy.conclusion() >= sakuya_link::MIN_DATAGRAM_SIZE
                }) =>
            {
                self.active.push(over)
            }
            _ => {}
        }
    }

    pub(in crate::v1) fn usable_on<P: LogicalPathKeys>(
        &self,
        over: &LinkIdOf<T>,
        link: &T::Link,
    ) -> bool {
        self.active.contains(over) && supports_minimum::<T, PmtuOf<T, P>>(link, None)
    }
}

/// Ask before the last path is released. The caller applies the existing
/// immediate close when this returns false.
pub fn wait_for_path<T, P>(
    state: &mut PathAvailabilityOf<T, P>,
    context: NoViablePathContext<'_, PathKey<P>, LinkIdOf<T>, InstantOf<T>>,
    cause: impl FnOnce() -> CloseCauseOf<T, P>,
    arm: impl FnOnce(InstantOf<T>),
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf,
{
    match state.decide(context, cause) {
        NoViablePathDecision::Close => false,
        NoViablePathDecision::WaitUntil(deadline) => {
            arm(deadline);
            true
        }
    }
}
