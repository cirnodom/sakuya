//! The open connection owns the policy, the reason being held and its timer.

use core::{marker::PhantomData, time::Duration};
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
    role::{ActiveLinkPath, ActiveLinkPathChanged, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::{OpenStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, HostOf, Part,
        advancing::cancel_driver::HandshakeCancellation,
        close::{
            CloseReasonRecord, LocalCloseCause,
            roles_driver::{CloseDisposition, CloseFromAnyNode},
        },
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        events::EventInitiator,
        link::LinkClone,
        migration::{MigrationPolicy, rules::ConnectionMigrationOf},
        path_validation::{
            PathValidation, PathValidationOf,
            driver::{ValidationRtts, challenge_timing},
        },
        pto::driver::RecoveryThresholds,
        recovery::{
            PmtuOf, RttOf, driver::RecoveryRtt, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        send::PendingProbePings,
        sending::{LinkPathSendingLimits, conditions_driver::supports_minimum},
        spaces::driver::PacketNumbers,
        state_choices::{MigrationPolicyOf, StateHostChoices},
    },
};

use super::{
    NoViablePathContext, NoViablePathDecision, PathAvailability, PathLossReason, RemainingLinkPath,
};

pub(in crate::v1) fn path_pto(
    thresholds: &RecoveryThresholds,
    peer: &RecoveryPeerLimits,
    rtt: RttEstimate,
) -> Duration {
    crate::v1::keys::timer::longest_pto(
        core::iter::once(rtt),
        thresholds.0.granularity(),
        peer.max_ack_delay,
        Duration::ZERO,
    )
}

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
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for PathAvailabilityOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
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
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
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
            Cap<CloseFromAnyNode<T, P>>,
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
impl PathEvent for ActiveLinkPathChanged {}
impl<T: Choices, P: LogicalPathKeys + 'static> PathEvent for NodeStarted<kind::LinkPath<T, P>> {}

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RestorePathAvailability<T, P, E>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    E: PathEvent,
{
    type Needs = SequentialNeeds<
        List![
            List![
                OwnKey<LinkIdOf<T>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                Under<PendingProbePings, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>>,
                Under<
                    DatagramAcceptance,
                    List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>],
                >,
            ],
            List![
                Under<
                    DatagramAcceptance,
                    List![
                        Mut<PathAvailabilityOf<T, P>>,
                        WakerOf<PathAvailabilityOf<T, P>>,
                    ],
                >,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            ],
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (restorable, next) = steps.next(|list_pat![over, sides, recovery, entries]| {
            sides
                .iter()
                .next()
                .is_some_and(|(_, active)| active.is_active(&over))
                && entries.iter().any(|(_, list_pat![id, link])| {
                    id == &over
                        && supports_minimum::<T, _>(
                            &link.0,
                            recovery.iter().next().map(|(_, pmtu)| *pmtu),
                        )
                })
        });
        if !restorable {
            return;
        }
        next.next(|list_pat![mut availability, timers]| {
            if let Some((_, list_pat![state, waker])) = availability.iter_mut().next()
                && state.deadline().is_some()
            {
                state.restored();
                timers.clear(waker);
            }
        });
    }
}

/// When the validation of a link path that remains gives up.
#[derive(Clone, Copy)]
enum GivesUp<I> {
    /// No validation is under way, or the path was abandoned before its
    /// first challenge was timed, which it now never is.
    Never,
    /// The first challenge of the validation under way is yet to be timed.
    FirstChallenge,
    /// At this instant.
    At(I),
    /// This long after the decision, were the first challenge sent then.
    After(Duration),
}

/// A link path that remains, as observed before the policy is asked.
struct Observed<T: Choices, P: LogicalPathKeys> {
    path: PathKey<P>,
    link: LinkIdOf<T>,
    role: LinkPathRoleKind,
    /// Active, and its recovery layer, if it has one, can carry the minimum
    /// datagram.
    active: bool,
    rtt: Option<RttEstimate>,
    path_abandoned: bool,
    gives_up: GivesUp<InstantOf<T>>,
}

/// The link paths that remain besides those being removed. Path and link
/// entries live on different branches of the connection: whether an
/// active one is usable is matched against the current link ceilings when
/// the link entries are lent.
pub(in crate::v1) struct RemainingPaths<T: Choices, P: LogicalPathKeys> {
    paths: Vec<Observed<T, P>>,
}

impl<T: Choices, P: LogicalPathKeys> RemainingPaths<T, P> {
    pub(in crate::v1) fn new() -> Self {
        Self { paths: Vec::new() }
    }

    /// Observe a link path of `path` that remains. `rtt` and `pmtu` are
    /// its recovery layer's, if it has one. Its logical path's send side is
    /// observed after its link paths ([`path_observed`](Self::path_observed)).
    pub(in crate::v1) fn observe(
        &mut self,
        path: &PathKey<P>,
        link: LinkIdOf<T>,
        role: LinkPathRoleKind,
        validation: Option<&PathValidationOf<T>>,
        rtt: Option<RttEstimate>,
        pmtu: Option<&RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    ) {
        let gives_up = match validation.and_then(PathValidation::abandon_at) {
            Some(at) => GivesUp::At(at),
            None if validation.is_some_and(PathValidation::is_validating) => {
                GivesUp::FirstChallenge
            }
            None => GivesUp::Never,
        };
        self.paths.push(Observed {
            path: path.clone(),
            link,
            role,
            active: role == LinkPathRoleKind::Active
                && pmtu
                    .is_none_or(|pmtu| pmtu.policy.conclusion() >= sakuya_link::MIN_DATAGRAM_SIZE),
            rtt,
            path_abandoned: false,
            gives_up,
        });
    }

    /// The link paths observed from the `from`th on are those of one
    /// logical path, whose send side keeps `migration`: none once the path
    /// was abandoned. Those whose validation has its first challenge yet to
    /// time are timed as the validation would time it were it sent now,
    /// with the peer's `max_ack_delay` and the timer `granularity`.
    pub(in crate::v1) fn path_observed(
        &mut self,
        from: usize,
        migration: Option<&ConnectionMigrationOf<T>>,
        granularity: Duration,
        max_ack_delay: Option<Duration>,
    ) where
        MigrationPolicyOf<T>: MigrationPolicy<
                <T::Link as sakuya_link::Link>::Local,
                <T::Link as sakuya_link::Link>::Peer,
                InstantOf<T>,
            >,
    {
        let observed = &mut self.paths[from..];
        let active = observed
            .iter()
            .filter(|path| path.role == LinkPathRoleKind::Active)
            .filter_map(|path| path.rtt)
            .last();
        for path in observed {
            path.path_abandoned = migration.is_none();
            if let GivesUp::FirstChallenge = path.gives_up {
                path.gives_up = migration.map_or(GivesUp::Never, |migration| {
                    let rtts = ValidationRtts {
                        own: path.rtt,
                        active,
                    };
                    let timing =
                        challenge_timing::<T>(migration, 1, rtts, granularity, max_ack_delay);
                    GivesUp::After(timing.abandon_after)
                });
            }
        }
    }

    /// How many link paths were observed.
    pub(in crate::v1) fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether an active link path that remains goes over `over`, whose
    /// link is `link`, and can carry the minimum datagram.
    pub(in crate::v1) fn usable_on(&self, over: &LinkIdOf<T>, link: &T::Link) -> bool {
        self.paths
            .iter()
            .any(|path| path.active && path.link == *over)
            && supports_minimum::<T, PmtuOf<T, P>>(link, None)
    }

    /// The link paths that remain, as the policy is told of them at `now`;
    /// `checked_add` is the connection clock's.
    pub(in crate::v1) fn link_paths<'a>(
        &'a self,
        now: InstantOf<T>,
        checked_add: impl Fn(InstantOf<T>, Duration) -> Option<InstantOf<T>> + 'a,
    ) -> impl Iterator<Item = RemainingLinkPath<'a, PathKey<P>, LinkIdOf<T>, InstantOf<T>>> + 'a
    {
        self.paths.iter().map(move |path| RemainingLinkPath {
            path: &path.path,
            link: &path.link,
            role: path.role,
            path_abandoned: path.path_abandoned,
            validation_gives_up_at: match path.gives_up {
                GivesUp::Never | GivesUp::FirstChallenge => None,
                GivesUp::At(at) => Some(at),
                GivesUp::After(after) => checked_add(now, after),
            },
        })
    }
}

/// The link paths of a connection by their path entries, each entry's
/// active-link record first, then its link paths, and then its send side.
pub(in crate::v1) type LinkPathsByEntry<T, P> = EachChild<
    DatagramAcceptance,
    PathEntryKey<P>,
    SequentialNeeds<
        List![
            Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            EachChild<
                PathEntryKey<P>,
                PacketNumbers,
                EachChild<
                    PacketNumbers,
                    PendingProbePings,
                    List![
                        Ref<PathEntryKey<P>>,
                        OwnKey<LinkIdOf<T>>,
                        Ref<LinkPathExpiry<InstantOf<T>>>,
                        Under<PendingProbePings, Ref<PathValidationOf<T>>>,
                        Under<
                            PendingProbePings,
                            List![
                                Ref<RecoveryRtt<RttOf<T, P>>>,
                                Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                            ],
                        >,
                    ],
                >,
            >,
            List![
                Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
            ],
        ],
    >,
>;

/// A link path a walk of [`LinkPathsByEntry`] comes to.
pub(in crate::v1) struct WalkedLinkPath<'a, T: Choices, P: LogicalPathKeys> {
    pub(in crate::v1) path: &'a PathKey<P>,
    pub(in crate::v1) link: &'a LinkIdOf<T>,
    pub(in crate::v1) role: LinkPathRoleKind,
    /// Its recovery layer's RTT estimate, if it has one.
    pub(in crate::v1) rtt: Option<RttEstimate>,
}

/// Walk the link paths of the connection and observe those `removed` does
/// not say are being removed.
pub(in crate::v1) fn observe_remaining<T, P, I: Pos>(
    mut entries: View<'_, LinkPathsByEntry<T, P>, I>,
    open_alive: bool,
    before_draining_alive: bool,
    remaining: &mut RemainingPaths<T, P>,
    mut removed: impl FnMut(WalkedLinkPath<'_, T, P>) -> bool,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    entries.for_each_mut(|_, steps| {
        let from = remaining.len();
        let ((has_send_side, active_link), steps) = steps.next(|sides| {
            let side = sides.iter().next();
            (
                side.is_some(),
                side.and_then(|(_, active)| active.link().cloned()),
            )
        });
        let ((), steps) = steps.next(|mut children| {
            children.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, list_pat![entry, id, expiry, validation, recovery]| {
                    let measured = recovery.iter().next().map(|(_, fields)| fields);
                    let rtt = measured.map(|list_pat![rtt, _]| rtt.0.estimate());
                    let role = derive_link_path_role(
                        &id,
                        active_link.as_ref(),
                        has_send_side,
                        measured.is_some(),
                        expiry.is_settling(),
                        open_alive,
                        before_draining_alive,
                    );
                    let walked = WalkedLinkPath {
                        path: &entry.0,
                        link: &id,
                        role,
                        rtt,
                    };
                    if removed(walked) {
                        return;
                    }
                    remaining.observe(
                        &entry.0,
                        id,
                        role,
                        validation.iter().next().map(|(_, v)| *v),
                        rtt,
                        measured.map(|list_pat![_, pmtu]| *pmtu),
                    );
                });
            });
        });
        steps.next(|list_pat![sides, thresholds, peer]| {
            remaining.path_observed(
                from,
                sides.iter().next().map(|(_, migration)| &**migration),
                thresholds.0.granularity(),
                peer.max_ack_delay,
            );
        });
    });
}

/// Ask before the last path is released, arming the timer when the answer
/// is to wait. The caller applies [`Close`](NoViablePathDecision::Close)
/// or [`CloseSilently`](NoViablePathDecision::CloseSilently) itself.
pub fn wait_for_path<'a, T, P>(
    state: &mut PathAvailabilityOf<T, P>,
    context: NoViablePathContext<
        'a,
        PathKey<P>,
        LinkIdOf<T>,
        InstantOf<T>,
        impl Iterator<Item = RemainingLinkPath<'a, PathKey<P>, LinkIdOf<T>, InstantOf<T>>>,
    >,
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
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            ],
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                EachChild<PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, PendingProbePings,
                    List![
                        Ref<PathEntryKey<P>>, OwnKey<LinkIdOf<T>>, Ref<LinkPathExpiry<InstantOf<T>>>,
                        Under<PendingProbePings, Ref<PathValidationOf<T>>>,
                        Under<PendingProbePings, List![
                            Ref<RecoveryRtt<RttOf<T, P>>>, Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                        ]>,
                    ]
                >>,
                List![
                    Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
                    Ref<RecoveryThresholds>,
                    Ref<RecoveryPeerLimits>,
                ],
            ]>>,
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Under<DatagramAcceptance, List![
                    OwnKey<LinkIdOf<T>>,
                    Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                ]>,
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, List![
                    Mut<PathAvailabilityOf<T, P>>, WakerOf<PathAvailabilityOf<T, P>>,
                ]>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Cap<CloseFromAnyNode<T, P>>,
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
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    /// Apply the policy's answer if no other usable active link path and
    /// no close reason remain. The link paths of other paths that remain,
    /// candidates among them, are the policy's to weigh.
    pub fn abandoned(self, abandoned: AbandonedPaths<'_, PathKey<P>>) {
        let AbandonedPaths { paths, initiator } = abandoned;
        let Some((first, first_code)) = paths.first() else {
            return;
        };
        let mut lost: Option<LostPath<'_, PathKey<P>, LinkIdOf<T>>> = None;
        let mut remaining = RemainingPaths::<T, P>::new();
        let ((open_alive, before_draining_alive), next) = self
            .steps
            .next(|list_pat![open, sending]| (!open.is_empty(), !sending.is_empty()));
        let ((), next) = next.next(|entries| {
            observe_remaining::<T, P, _>(
                entries,
                open_alive,
                before_draining_alive,
                &mut remaining,
                |walked| {
                    let Some((key, error_code)) = paths.iter().find(|(key, _)| key == walked.path)
                    else {
                        return false;
                    };
                    if lost.as_ref().is_none_or(|lost| lost.link.is_none())
                        && walked.role == LinkPathRoleKind::Active
                    {
                        lost = Some(LostPath {
                            key,
                            error_code: *error_code,
                            link: Some(walked.link.clone()),
                            rtt: walked.rtt,
                        });
                    }
                    true
                },
            );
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
                mut availability,
                timers,
                clock
            ]| {
                if close_reason.is_written()
                    || entries
                        .iter()
                        .any(|(_, list_pat![id, transport])| remaining.usable_on(id, &transport.0))
                {
                    return None;
                }
                let (_, list_pat![state, waker]) = availability.iter_mut().next()?;
                let pto = rtt.map(|rtt| path_pto(thresholds, peer, rtt));
                let now = clock.now();
                let remaining_link_paths =
                    remaining.link_paths(now, |at, by| clock.checked_add(at, by));
                Some(wait_for_path::<T, P>(
                    state,
                    NoViablePathContext {
                        role: <T::Side as CommonSide>::ROLE,
                        reason: match initiator {
                            EventInitiator::Local => PathLossReason::LocalAbandonment,
                            EventInitiator::Remote => PathLossReason::PeerAbandonment,
                        },
                        now,
                        path: key,
                        link: link.as_ref(),
                        rtt,
                        pto,
                        remaining_link_paths,
                    },
                    cause,
                    |deadline| {
                        timers.set(deadline, waker, ConnectionPriority::Timer);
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
