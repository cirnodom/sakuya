//! The close disposition borrowed one step and one link at a time.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{
        At, Clock, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds,
        Under, View, WakerOf,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_stream_v1::connection::CloseReason;

use super::{
    CloseDisposition, CloseMode, ClosingLinkAction, Disposition, apply_link_close, close_deadline,
    close_rtt_estimate, disposition,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{
        self, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest, LogicalPath,
        LogicalPathRequest,
    },
    role::{ActiveLinkPath, LinkPathExpiryChanged, driver::LinkPathExpiry},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::CloseReasonWritten,
        connection_ids::{
            PathDestinationConnectionIdsOf,
            timer::{ConnectionIdTimer, stop_local_deadline},
        },
        idle::IdleTimeout,
        pto::driver::RecoveryThresholds,
        recovery::{RttOf, driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
        send::PendingProbePings,
        spaces::driver::PacketNumbers,
    },
};

/// The fields and short loans used to close a connection from any of its nodes.
#[doc(hidden)]
pub struct CloseFromAnyNode<T, P>(PhantomData<fn() -> (T, P)>);

// Declare the effects and their branch names in the same order.
macro_rules! close_branches {
    ($($branch:ident => [$($needs:tt)+];)+) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P> Capability for CloseFromAnyNode<T, P>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
        {
            type Needs = At<DatagramAcceptance, SequentialNeeds<List![$($($needs)+),+]>>;
            type Object<'a, I: Pos> = impl CloseDisposition<T, P>;

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                CloseLoan::<T, P, I> { steps }
            }
        }

        crate::__v1_receive_branches! {
            @access [
                impl<T, P, I: Pos> CloseLoan<'_, T, P, I>
                where
                T: Choices<Clock: 'static>,
                P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
            ] [<<I as Pos>::Inner as Pos>::Inner] [];
            $($branch => [$($needs)+];)+
        }
    };
}

close_branches! {
    reason => [Mut<CloseReasonRecord<CloseCauseOf<T, P>>>];
    close_reason_written => [Fire<CloseReasonWritten>];
    close_disposition => [List![Ref<CloseReasonRecord<CloseCauseOf<T, P>>>, Ref<DatagramAcceptance>]];
    deadline => [List![
        Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
        Ref<RecoveryPeerLimits>,
        Ref<RecoveryThresholds>,
        Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ]];
    // Each entry's send side, if it still has one, then its logical path.
    paths => [EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
        List![
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            Under<PathEntryKey<P>, List![
                Ref<PathDestinationConnectionIdsOf<T>>,
                Mut<ConnectionIdTimer<InstantOf<T>>>,
                WakerOf<ConnectionIdTimer<InstantOf<T>>>,
                Ref<ActiveLinkPath<LinkIdOf<T>>>,
            ]>,
        ],
        EachChild<PathEntryKey<P>, PacketNumbers, SequentialNeeds<List![
            nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            EachChild<PacketNumbers, PendingProbePings, SequentialNeeds<List![
                List![
                    OwnKey<LinkIdOf<T>>,
                    Mut<LinkPathExpiry<InstantOf<T>>>,
                    Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                ],
                Fire<LinkPathExpiryChanged>,
                List![
                    Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
                    Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
                ],
            ]>>,
        ]>>,
    ]>>];
    root_requests => [Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>];
}

struct CloseLoan<'a, T: Choices<Clock: 'static>, P, I: Pos>
where
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    steps: View<'a, <CloseFromAnyNode<T, P> as Capability>::Needs, I>,
}

impl<T, P, I: Pos> CloseDisposition<T, P> for CloseLoan<'_, T, P, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn write_reason(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool {
        self.reason(|record| record.record(reason).is_some())
    }

    fn notify_close(&mut self) {
        self.close_reason_written(|mut firing| firing.fire(()));
    }

    fn begin_closing(&mut self) {
        let disposition = self.close_disposition(|list_pat![record, acceptance]| {
            disposition::<T, P>(record, *acceptance)
        });
        self.apply_close_period(
            disposition.expect("the connection remains live through the close batch"),
        );
    }

    fn begin_draining(&mut self) {
        self.apply_close_period(Disposition::Wait(CloseMode::Drain));
    }

    fn end_connection(&mut self) {
        self.root_requests(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndConnection(crate::kind::CORE_REQUEST_SEAL),
            ));
        });
    }
}

impl<T, P, I: Pos> CloseLoan<'_, T, P, I>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    fn apply_close_period(&mut self, disposition: Disposition) {
        let Disposition::Wait(mode) = disposition else {
            self.end_connection();
            return;
        };
        let end = self.deadline(|list_pat![idle, peer, thresholds, rtts, clock]| {
            let (_, idle) = idle.iter().next()?;
            Some(close_deadline::<T>(
                idle,
                peer,
                thresholds,
                rtts.iter().map(|(_, rtt)| close_rtt_estimate(rtt)),
                clock,
            ))
        });
        let keep = self.paths(|mut paths| {
            let mut keep = false;
            paths.for_each_mut(|_, steps| {
                // An abandoned path sends nothing more, not even a close
                // packet: its link paths drain, so that closing keeps only
                // the receive keys once the others' close packets are sealed.
                let ((sends, active_link), steps) = steps.next(|list_pat![table, mut sides]| {
                    let Some((_, list_pat![ids, timer, waker, active])) = sides.iter_mut().next()
                    else {
                        return (false, None);
                    };
                    stop_local_deadline::<T>(timer, table, *waker, ids);
                    (true, active.link().cloned())
                });
                let mode = if sends { mode } else { CloseMode::Drain };
                steps.next(|mut children| {
                    children.for_each_mut(|_, steps| {
                        let (path, steps) = steps.next(|key| key);
                        steps.next(|mut links| {
                            links.for_each_mut(|_, steps| {
                                let ((link, action), steps) =
                                    steps.next(|list_pat![link, expiry, recovery]| {
                                        let is_active = active_link.as_ref() == Some(&link);
                                        let has_recovery = !recovery.is_empty();
                                        let action = apply_link_close(
                                            expiry,
                                            is_active,
                                            has_recovery,
                                            mode,
                                            end,
                                        );
                                        (link, action)
                                    });
                                match action {
                                    ClosingLinkAction::End => {
                                        let at = LogicalPath::<T, P>::at(path.clone());
                                        steps.skip().next(|list_pat![requests, _]| {
                                            requests.push(NodeRequest::new(
                                                at,
                                                LogicalPathRequest::EndLinkPath(link),
                                            ));
                                        });
                                    }
                                    ClosingLinkAction::Keep {
                                        changed,
                                        end_recovery,
                                    } => {
                                        keep = true;
                                        let steps = if changed {
                                            steps.next(|mut firing| firing.fire(())).1
                                        } else {
                                            steps.skip()
                                        };
                                        let at = LogicalPath::<T, P>::below(
                                            path.clone(),
                                            KeyAddress::<
                                                LogicalPath<T, P>,
                                                LogicalPath<T, P>,
                                            >::child::<LinkPath<T, P>, _>(
                                                link
                                            ),
                                        );
                                        steps.next(|list_pat![_, requests]| {
                                            if end_recovery {
                                                requests.push(NodeRequest::new(
                                                    at.clone(),
                                                    LinkPathRequest::EndRecovery,
                                                ));
                                            }
                                            requests.push(NodeRequest::new(
                                                at,
                                                LinkPathRequest::EndPathValidation,
                                            ));
                                        });
                                    }
                                }
                            });
                        });
                    })
                });
            });
            keep
        });
        self.root_requests(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                match (keep, mode) {
                    (false, _) => ConnectionRequest::EndConnection(crate::kind::CORE_REQUEST_SEAL),
                    (true, CloseMode::Close) => {
                        ConnectionRequest::EndOpen(crate::kind::CORE_REQUEST_SEAL)
                    }
                    (true, CloseMode::Drain) => {
                        ConnectionRequest::EndBeforeDraining(crate::kind::CORE_REQUEST_SEAL)
                    }
                },
            ));
        });
    }
}
