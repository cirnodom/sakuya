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
use sakuya_recovery_v1::rtt::{RttEstimate, RttEstimator};
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LogicalPathRequest, PathEntryKey},
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::{CloseReasonRecord, LocalCloseCause},
        common_choices::CommonSide,
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        connection_ids::receive_driver::retirement_pto,
        idle::IdleTimeout,
        link::LinkClone,
        path_availability::{
            NoViablePathContext, NoViablePathDecision, PathLossReason,
            driver::{PathAvailabilityOf, RemainingPaths, wait_for_path},
        },
        pto::driver::RecoveryThresholds,
        recovery::{
            PmtuOf, RttOf, driver::RecoveryRtt, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::driver::PacketNumbers,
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
{
    type Needs = SequentialNeeds<
        List![
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
            OwnKey<LinkIdOf<T>>,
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
                Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Requests<NodeRequest<RootOf<Q>, kind::LogicalPath<T, P>>>,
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
            At<HandshakeConfirmation, Fire<CloseReasonWritten>>,
            Requests<NodeRequest<RootOf<Q>, RootOf<Q>>>,
        ],
    >;
    type Plan = Declared<Self>;
    type Op = FollowLinkEnd<T, P>;

    fn start(_: &mut Option<T::Link>) -> Self::Op {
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
    W: CallFamily<
            K = Entry<T, P>,
            C = WatchLinkEndWithNeeds<T, P>,
            Q: Composition<Root = Root<T, P>, Priority = ConnectionPriority>,
        >,
{
    let ended = host.with(|mut view| view.needs().reborrow().next(|link| link.0.ended()).0);
    let reason = ended.await;
    while let Some(settle) = host.with(|mut view| {
        let (link, next) = view.needs().reborrow().skip().next(|id| id);
        let mut target: Option<EndTarget<_>> = None;
        let mut shared = false;
        let mut remaining = RemainingPaths::<T>::new();
        let ((), next) = next.next(|mut paths| {
            paths.for_each_mut(|_, mut children| {
                children.for_each_mut(|_, mut links| {
                    links.for_each_mut(|_, list_pat![entry, id, role, recovery]| {
                        let measured = recovery.iter().next().map(|(_, fields)| fields);
                        if id != link {
                            remaining.observe::<P>(
                                id,
                                role,
                                measured.map(|list_pat![_, pmtu]| *pmtu),
                            );
                            return;
                        }
                        let active = matches!(role, LinkPathRole::Active);
                        shared |= target.is_some();
                        if target
                            .as_ref()
                            .is_none_or(|previous| previous.active && !active)
                        {
                            target = Some(EndTarget {
                                key: entry.0.clone(),
                                active,
                                rtt: measured.map(|list_pat![rtt, _]| rtt.0.estimate()),
                            });
                        }
                    });
                });
            });
        });
        let (action, next) = next.next(
            |list_pat![
                close_reason,
                path_requests,
                entries,
                thresholds,
                peer,
                idle,
                state,
                timers,
                waker,
                clock
            ]| {
                let Some(EndTarget { key, rtt, .. }) = target else {
                    return LinkEndAction::Finished;
                };
                // A candidate still has a chance to validate. An active
                // link below the minimum cannot keep the connection alive.
                if !shared
                    && !remaining.has_candidate
                    && !close_reason.is_written()
                    && !entries.iter().any(|(_, list_pat![id, transport])| {
                        remaining.usable_on::<P>(id, &transport.0)
                    })
                {
                    let pto = rtt
                        .map(|rtt| retirement_pto(thresholds, peer, idle, core::iter::once(rtt)));
                    let cause = || LocalCloseCause::LinkEnded(reason.clone());
                    let wait = wait_for_path::<T, P>(
                        state,
                        NoViablePathContext {
                            role: <T::Side as CommonSide>::ROLE,
                            reason: PathLossReason::LinkEnded,
                            now: clock.now(),
                            path: &key,
                            link: Some(&link),
                            rtt,
                            pto,
                            has_candidate: remaining.has_candidate,
                        },
                        cause,
                        |deadline| {
                            timers.set(deadline, &waker, ConnectionPriority::Timer);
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
                        ConnectionRequest::EndConnection,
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
