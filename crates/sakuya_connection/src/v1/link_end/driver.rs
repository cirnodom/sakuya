//! The driver call for the end of a logical link.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds, RootOf},
    need::{
        At, Clock, EachChild, Fire, Members, Mut, OwnKey, Ref, Requests, SequentialNeeds, Under,
        WakerOf,
    },
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list_pat};
use sakuya_link::Link;
use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LogicalPathRequest, PathEntryKey},
    role::{ActiveLinkPath, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        advancing::cancel_driver::HandshakeCancellation,
        close::{CloseReasonRecord, LocalCloseCause},
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::CloseReasonWritten,
        link::LinkClone,
        migration::{MigrationPolicy, rules::ConnectionMigrationOf},
        path_availability::{
            NoViablePathContext, NoViablePathDecision, PathLossReason,
            driver::{
                PathAvailabilityOf, RemainingPaths, observe_remaining, path_pto, wait_for_path,
            },
        },
        path_validation::PathValidationOf,
        preferred_address::driver::MigrationObservers,
        pto::driver::RecoveryThresholds,
        recovery::{
            PmtuOf, RttOf, driver::RecoveryRtt, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        send::PendingProbePings,
        sending::LinkPathSendingLimits,
        spaces::driver::PacketNumbers,
        state_choices::MigrationPolicyOf,
    },
};

type Root<T, P> = kind::Connection<T, P>;
type Path<T, P> = kind::LogicalPath<T, P>;
type Entry<T, P> = kind::LinkEntry<T, P>;

/// The result of one round of requests for an ended link.
enum LinkEndAction {
    /// There is no path left over the link.
    Finished,
    /// A request to end one of its paths was queued.
    EndPath,
    /// The connection's first close reason was written.
    Close,
}

/// Release non-active users of a shared link first, so a decision about
/// the last active path still has that path's RTT.
struct EndTarget<K> {
    key: K,
    active: bool,
    rtt: Option<RttEstimate>,
}

/// Follow the end of a logical link through short declared borrows.
#[doc(hidden)]
pub struct WatchLinkEndWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<Q, T, P> CallKind<Q, Entry<T, P>> for WatchLinkEndWithNeeds<T, P>
where
    Q: Composition<Root = Root<T, P>, Priority = ConnectionPriority>,
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
            List![
                OwnKey<LinkIdOf<T>>,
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
                Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<MigrationObservers<T, P>>,
                Requests<NodeRequest<RootOf<Q>, kind::LogicalPath<T, P>>>,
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
            At<DatagramAcceptance, Fire<CloseReasonWritten>>,
            Requests<NodeRequest<RootOf<Q>, RootOf<Q>>>,
        ],
    >;
    type Plan = Declared<Self>;
    type Op = FollowLinkEnd<T, P>;

    fn start(_: &mut kind::LinkEntryStart<T::Link, P::InitialLinkStarts>) -> Self::Op {
        FollowLinkEnd::new()
    }
}

/// Wait for the link to end, then request the end of the paths that used it.
#[doc(hidden)]
#[call]
pub async fn follow_link_end<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices,
    P: ConnectionErrorsOf + LogicalPathKeys + PartStarts<T, P> + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<
            <T::Link as sakuya_link::Link>::Local,
            <T::Link as sakuya_link::Link>::Peer,
            InstantOf<T>,
        >,
    W: CallFamily<
            K = Entry<T, P>,
            C = WatchLinkEndWithNeeds<T, P>,
            Q: Composition<Root = Root<T, P>, Priority = ConnectionPriority>,
        >,
{
    let ended = host.with(|mut view| view.needs().reborrow().next(|link| link.0.ended()).0);
    let reason = ended.await;
    while let Some(settle) = host.with(|mut view| {
        let ((link, open_alive, before_draining_alive), next) = view
            .needs()
            .reborrow()
            .skip()
            .next(|list_pat![id, open, sending]| (id, !open.is_empty(), !sending.is_empty()));
        let mut target: Option<EndTarget<_>> = None;
        let mut shared = false;
        let mut remaining = RemainingPaths::<T, P>::new();
        let ((), next) = next.next(|paths| {
            observe_remaining::<T, P, _>(
                paths,
                open_alive,
                before_draining_alive,
                &mut remaining,
                |walked| {
                    if *walked.link != link {
                        return false;
                    }
                    let active = walked.role == LinkPathRoleKind::Active;
                    shared |= target.is_some();
                    if target
                        .as_ref()
                        .is_none_or(|previous| previous.active && !active)
                    {
                        target = Some(EndTarget {
                            key: walked.path.clone(),
                            active,
                            rtt: walked.rtt,
                        });
                    }
                    true
                },
            );
        });
        let (action, next) = next.next(
            |list_pat![
                close_reason,
                observers,
                path_requests,
                entries,
                thresholds,
                peer,
                mut availability,
                timers,
                clock
            ]| {
                let Some(EndTarget { key, rtt, .. }) = target else {
                    return LinkEndAction::Finished;
                };
                // An active link below the minimum cannot keep the
                // connection alive; candidates are the policy's to weigh.
                if !shared
                    && !close_reason.is_written()
                    && let Some((_, list_pat![state, waker])) = availability.iter_mut().next()
                    && !entries
                        .iter()
                        .any(|(_, list_pat![id, transport])| remaining.usable_on(id, &transport.0))
                {
                    let pto = rtt.map(|rtt| path_pto(thresholds, peer, rtt));
                    let cause = || LocalCloseCause::LinkEnded(reason.clone());
                    let now = clock.now();
                    let wait = wait_for_path::<T, P>(
                        state,
                        NoViablePathContext {
                            role: <T::Side as CommonSide>::ROLE,
                            reason: PathLossReason::LinkEnded,
                            now,
                            path: &key,
                            link: Some(&link),
                            rtt,
                            pto,
                            remaining_link_paths: remaining
                                .link_paths(now, |at, by| clock.checked_add(at, by)),
                        },
                        cause,
                        |deadline| {
                            timers.set(deadline, waker, ConnectionPriority::Timer);
                        },
                    );
                    // The end of a link sends nothing either way: a silent
                    // close is the same as a close.
                    if !matches!(wait, NoViablePathDecision::WaitUntil(_))
                        && close_reason
                            .record(CloseReason::Local(Arc::new(cause())))
                            .is_some()
                    {
                        return LinkEndAction::Close;
                    }
                }
                // The existing end watcher owns the reason. A shared link
                // ending affects its candidate on every path, regardless of
                // which path the driver removes first.
                if !close_reason.is_written() {
                    observers.link_ended(&link, clock.now(), &reason);
                }
                path_requests.push(NodeRequest::new(
                    Path::<T, P>::at(key),
                    LogicalPathRequest::EndLinkPath(link),
                ));
                LinkEndAction::EndPath
            },
        );
        match action {
            LinkEndAction::Finished => None,
            LinkEndAction::EndPath => {
                drop(next);
                Some(view.settle(ConnectionPriority::Normal))
            }
            LinkEndAction::Close => {
                let ((), next) = next.next(|mut firing| firing.fire(()));
                next.next(|requests| {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::EndConnection(crate::kind::CORE_REQUEST_SEAL),
                    ));
                });
                Some(view.settle(ConnectionPriority::Normal))
            }
        }
    }) {
        settle.await;
    }
    // The entry itself ends with its last link path.
    core::future::pending::<()>().await;
}
