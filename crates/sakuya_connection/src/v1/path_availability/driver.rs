//! A connection owns the policy, the reason being held and its timer.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    capability::Capability,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        Cap, Clock, EachChild, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
        WakerOf,
    },
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeStarted, Point, Reaction},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    pmtu::PmtuPolicy as _,
    rtt::{RttEstimate, RttEstimator as _},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, PathEntryKey},
    part::DriverPart,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, HostOf, Part,
        close::{
            CloseReasonRecord, LocalCloseCause,
            roles_driver::{CloseConnection, CloseDisposition},
        },
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        connection_ids::receive_driver::retirement_pto,
        events::EventInitiator,
        idle::IdleTimeout,
        link::LinkClone,
        pto::driver::RecoveryThresholds,
        recovery::{
            PmtuOf, RttOf, driver::RecoveryRtt, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        sending::conditions_driver::supports_minimum,
        spaces::driver::PacketNumbers,
        state_choices::StateHostChoices,
    },
};

use super::{NoViablePathContext, NoViablePathDecision, PathAvailability, PathLossReason};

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

/// Ask before the last path is released, arming the timer when the answer
/// is to wait. The caller applies [`Close`](NoViablePathDecision::Close)
/// or [`CloseSilently`](NoViablePathDecision::CloseSilently) itself.
pub fn wait_for_path<T, P>(
    state: &mut PathAvailabilityOf<T, P>,
    context: NoViablePathContext<'_, PathKey<P>, LinkIdOf<T>, InstantOf<T>>,
    cause: impl FnOnce() -> CloseCauseOf<T, P>,
    arm: impl FnOnce(InstantOf<T>),
) -> NoViablePathDecision<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf,
{
    let decision = state.decide(context, cause);
    if let NoViablePathDecision::WaitUntil(deadline) = decision {
        arm(deadline);
    }
    decision
}

/// The paths a PATH_ABANDON just removed from the usable ones, each with
/// the frame's error code. They still look active until their link paths
/// settle.
#[doc(hidden)]
pub struct AbandonedPaths<'a, K> {
    /// The abandoned paths, in the order they were abandoned.
    pub paths: &'a [(K, TransportErrorCode)],
    /// Which side sent the frames.
    pub initiator: EventInitiator,
}

/// Ask the policy when the paths just abandoned (RFC 10069 §3.4) were the
/// last usable ones, before their link paths settle. Waiting arms the
/// timer; a close records [`LocalCloseCause::LastPathAbandoned`] and
/// drains the connection, a silent close ends it at once.
#[doc(hidden)]
pub struct AskNoViablePathAfterAbandon<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for AskNoViablePathAfterAbandon<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = SequentialNeeds<
        List![
            EachChild<HandshakeConfirmation, PathEntryKey<P>, EachChild<
                PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
                    List![
                        Ref<PathEntryKey<P>>, OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>,
                        Under<LinkPathRole<InstantOf<T>>, List![
                            Ref<RecoveryRtt<RttOf<T, P>>>, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                        ]>,
                    ]
                >
            >>,
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Under<HandshakeConfirmation, List![
                    OwnKey<LinkIdOf<T>>,
                    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                ]>,
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Ref<IdleTimeout<InstantOf<T>>>,
                Mut<PathAvailabilityOf<T, P>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAvailabilityOf<T, P>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Cap<CloseConnection<T, P>>,
        ],
    >;
    type Object<'a, I: Pos> = AskNoViablePathAfterAbandonLoan<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AskNoViablePathAfterAbandonLoan { steps }
    }
}

/// The loan of [`AskNoViablePathAfterAbandon`].
#[doc(hidden)]
pub struct AskNoViablePathAfterAbandonLoan<'a, T, P, I: Pos>
where
    AskNoViablePathAfterAbandon<T, P>: Capability,
{
    steps: View<'a, <AskNoViablePathAfterAbandon<T, P> as Capability>::Needs, I>,
}

/// The abandoned path the policy is told about: the first with an active
/// link path, else the first.
struct LostPath<'a, K, Id> {
    key: &'a K,
    error_code: TransportErrorCode,
    link: Option<Id>,
    rtt: Option<RttEstimate>,
}

impl<T, P, I: Pos> AskNoViablePathAfterAbandonLoan<'_, T, P, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    /// Apply the policy's answer if no candidate, no other usable active
    /// link path and no close reason remain.
    pub fn abandoned(self, abandoned: AbandonedPaths<'_, PathKey<P>>) {
        let AbandonedPaths { paths, initiator } = abandoned;
        let Some((first, first_code)) = paths.first() else {
            return;
        };
        let mut lost: Option<LostPath<'_, PathKey<P>, LinkIdOf<T>>> = None;
        let mut remaining = RemainingPaths::<T>::new();
        let ((), next) = self.steps.next(|mut entries| {
            entries.for_each_mut(|_, mut children| {
                children.for_each_mut(|_, mut links| {
                    links.for_each_mut(|_, list_pat![entry, id, role, recovery]| {
                        let measured = recovery.iter().next().map(|(_, fields)| fields);
                        let Some((key, error_code)) = paths.iter().find(|(key, _)| *key == entry.0)
                        else {
                            remaining.observe::<P>(
                                id,
                                role,
                                measured.map(|list_pat![_, pmtu]| *pmtu),
                            );
                            return;
                        };
                        if lost.as_ref().is_none_or(|lost| lost.link.is_none())
                            && matches!(role, LinkPathRole::Active)
                        {
                            lost = Some(LostPath {
                                key,
                                error_code: *error_code,
                                link: Some(id),
                                rtt: measured.map(|list_pat![rtt, _]| rtt.0.estimate()),
                            });
                        }
                    });
                });
            });
        });
        let LostPath {
            key,
            error_code,
            link,
            rtt,
        } = lost.unwrap_or(LostPath {
            key: first,
            error_code: *first_code,
            link: None,
            rtt: None,
        });
        let cause = || LocalCloseCause::LastPathAbandoned {
            initiator,
            error_code,
        };
        let (decision, next) = next.next(
            |list_pat![
                close_reason,
                entries,
                thresholds,
                peer,
                idle,
                state,
                timers,
                waker,
                clock
            ]| {
                // A candidate still has a chance to validate.
                if remaining.has_candidate
                    || close_reason.is_written()
                    || entries.iter().any(|(_, list_pat![id, transport])| {
                        remaining.usable_on::<P>(id, &transport.0)
                    })
                {
                    return None;
                }
                let pto =
                    rtt.map(|rtt| retirement_pto(thresholds, peer, idle, core::iter::once(rtt)));
                Some(wait_for_path::<T, P>(
                    state,
                    NoViablePathContext {
                        role: <T::Side as CommonSide>::ROLE,
                        reason: match initiator {
                            EventInitiator::Local => PathLossReason::LocalAbandonment,
                            EventInitiator::Remote => PathLossReason::PeerAbandonment,
                        },
                        now: clock.now(),
                        path: key,
                        link: link.as_ref(),
                        rtt,
                        pto,
                        has_candidate: remaining.has_candidate,
                    },
                    cause,
                    |deadline| {
                        timers.set(deadline, &waker, ConnectionPriority::Timer);
                    },
                ))
            },
        );
        let close = match decision {
            None | Some(NoViablePathDecision::WaitUntil(_)) => return,
            Some(close) => close,
        };
        next.next(|mut closing| {
            if closing.write_reason(CloseReason::Local(Arc::new(cause()))) {
                closing.notify_close();
                if matches!(close, NoViablePathDecision::CloseSilently) {
                    closing.end_connection();
                } else {
                    closing.begin_draining();
                }
            }
        });
    }
}
