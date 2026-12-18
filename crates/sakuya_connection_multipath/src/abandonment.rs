//! This endpoint's PATH_ABANDON, one per abandoned path, kept on the path
//! entry's local abandonment from the decision to abandon the path until
//! the packet carrying it is acknowledged (RFC 10069 §§3.4, 4.2).
//!
//! The frame can travel on any path that still sends. Once written, the
//! abandoned path sends nothing more: the datagram that carries the frame
//! on the path itself is the last one its sender fills, and the path's
//! send side ends after the write, its active link path settling and its
//! candidates ending.

use alloc::vec::Vec;
use core::marker::PhantomData;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{
        At, Cap, Clock, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, Requests,
        SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    react::{Deferred, NodeStarted, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest, LogicalPathAdmissions, LogicalPathRequest, PathEntryKey},
    role::{ActiveLinkPath, ActiveLinkPathChanged, LinkPathExpiryChanged},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::{CloseReasonRecord, roles_driver::close_rtt_estimate},
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
        connection_ids::{PathDestinationConnectionIdsOf, receive_driver::retirement_pto},
        driver_declarations::{
            AskNoViablePathAfterAbandon, IdleTimeout, LinkPathExpiry, PacketNumbers,
            PendingProbePings, RecoveryPeerLimits, RecoveryRtt, RecoveryThresholds, RttOf,
        },
        events::EventInitiator,
        migration::{
            MigrationPolicy,
            rules::{
                ConnectionMigrationOf,
                native::{abandoned_settling, settle_abandoned_links},
            },
        },
        path_availability::driver::AbandonedPaths,
        path_validation::{AdditionalPathValidationFailed, PathValidationOutcome},
        sending::send_path::ExtraMembers,
        state_choices::MigrationPolicyOf,
    },
};
use sakuya_var_int::VarIntField;
use sakuya_wire_multipath::{
    error::PATH_UNSTABLE_OR_POOR, frame::path_abandon::PathAbandonFrame, path_id::PathId,
};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    MultipathChoices, application::states::PathHandleStates, paths::PathAdmissions,
    preparation::PathTableOf, sending::PathControlPending,
};

pub(crate) mod unanswered;

use unanswered::PathAbandonAnswerState;

/// This side's end of the links of the choices `T`.
type LocalOf<T> = <<T as ConnectionChoices>::Link as sakuya_link::Link>::Local;
/// The peer's end of the links of the choices `T`.
type PeerOf<T> = <<T as ConnectionChoices>::Link as sakuya_link::Link>::Peer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transmission {
    /// Awaiting its first transmission, or a repeat after loss.
    Pending,
    /// Written, and in flight, but the time it was sent is not recorded
    /// yet.
    Written,
    InFlight,
    /// The local abandonment ends with the current batch.
    Acknowledged,
}

/// The PATH_ABANDON of a path entry's local abandonment, with what its
/// repetition after loss needs: the path, the error code and whether the
/// frame is pending or in flight.
#[doc(hidden)]
#[derive(Debug)]
pub struct LocalAbandonRecord {
    path: PathId,
    error: TransportErrorCode,
    transmission: Transmission,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LocalAbandonRecord;
}

impl Numbered for LocalAbandonRecord {
    type Number = <number::LocalAbandonRecord as Numbered>::Number;
}

impl LocalAbandonRecord {
    /// A frame not sent yet.
    pub fn new(path: PathId, error: TransportErrorCode) -> Self {
        Self {
            path,
            error,
            transmission: Transmission::Pending,
        }
    }

    /// The abandoned path.
    pub fn path(&self) -> PathId {
        self.path
    }

    /// The frame's error code.
    pub fn error(&self) -> TransportErrorCode {
        self.error
    }

    /// The frame, while it awaits its first transmission or a repeat
    /// after loss.
    pub fn pending(&self) -> Option<PathAbandonFrame> {
        (self.transmission == Transmission::Pending).then(|| {
            PathAbandonFrame::new(
                VarIntField::shortest(self.path),
                VarIntField::shortest(self.error),
            )
        })
    }

    /// Whether the frame has been written and is neither lost nor
    /// acknowledged since.
    pub fn in_flight(&self) -> bool {
        matches!(
            self.transmission,
            Transmission::Written | Transmission::InFlight
        )
    }

    /// Whether the packet carrying the frame was acknowledged.
    pub fn acknowledged(&self) -> bool {
        self.transmission == Transmission::Acknowledged
    }

    /// Return whether the frame was written since the last call, so that
    /// the time it was sent is now to be recorded.
    fn take_written(&mut self) -> bool {
        if self.transmission != Transmission::Written {
            return false;
        }
        self.transmission = Transmission::InFlight;
        true
    }

    // A stale plan can name a frame already written or acknowledged.
    fn due(&self, frame: &PathAbandonFrame) -> bool {
        self.transmission == Transmission::Pending
            && self.path == frame.path_id().get()
            && self.error == frame.error_code().get()
    }

    /// Repeat a lost frame with its original error code. Return whether it
    /// is pending again.
    pub fn lost(&mut self) -> bool {
        if !self.in_flight() {
            return false;
        }
        self.transmission = Transmission::Pending;
        true
    }

    /// Acknowledgment of any copy settles the frame. Return whether the
    /// local abandonment must end now.
    pub fn delivered(&mut self) -> bool {
        core::mem::replace(&mut self.transmission, Transmission::Acknowledged)
            != Transmission::Acknowledged
    }
}

/// The local abandonments a frame writer or its feedback reaches.
#[doc(hidden)]
pub trait LocalAbandonRecords {
    /// Visit each local abandonment, exclusive.
    fn each_mut(&mut self, f: &mut dyn FnMut(&mut LocalAbandonRecord));

    /// Whether the planned frame is still due for its path.
    fn due(&mut self, frame: &PathAbandonFrame) -> bool {
        let mut due = false;
        self.each_mut(&mut |record| due |= record.due(frame));
        due
    }

    /// The frame was written: it is in flight.
    fn wrote(&mut self, frame: &PathAbandonFrame) {
        self.each_mut(&mut |record| {
            if record.due(frame) {
                record.transmission = Transmission::Written;
            }
        });
    }

    /// See [`LocalAbandonRecord::delivered`].
    fn delivered(&mut self, path: PathId) -> bool {
        let mut ended = false;
        self.each_mut(&mut |record| {
            if record.path == path {
                ended |= record.delivered();
            }
        });
        ended
    }

    /// See [`LocalAbandonRecord::lost`].
    fn lost(&mut self, path: PathId) -> bool {
        let mut pending = false;
        self.each_mut(&mut |record| {
            if record.path == path {
                pending |= record.lost();
            }
        });
        pending
    }
}

impl LocalAbandonRecords for ExtraMembers<'_, LocalAbandonRecord> {
    fn each_mut(&mut self, f: &mut dyn FnMut(&mut LocalAbandonRecord)) {
        self.for_each_mut(f);
    }
}

impl LocalAbandonRecords for [LocalAbandonRecord] {
    fn each_mut(&mut self, f: &mut dyn FnMut(&mut LocalAbandonRecord)) {
        self.iter_mut().for_each(f);
    }
}

impl<A: LocalAbandonRecords + ?Sized> LocalAbandonRecords for &mut A {
    fn each_mut(&mut self, f: &mut dyn FnMut(&mut LocalAbandonRecord)) {
        (**self).each_mut(f);
    }
}

/// The local abandonments a feedback loan reaches, by path entry.
pub(crate) struct AbandonMembers<'m, M>(pub(crate) &'m mut M);

impl<'t, M: Members<&'t mut LocalAbandonRecord>> LocalAbandonRecords for AbandonMembers<'_, M> {
    fn each_mut(&mut self, f: &mut dyn FnMut(&mut LocalAbandonRecord)) {
        for (_, record) in self.0.iter_mut() {
            f(record);
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::LocalAbandon<T, P>> for LocalAbandonRecord
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type BuildNeeds = Ref<PathEntryKey<P>>;

    fn build<I: Pos>(
        error: &mut TransportErrorCode,
        _: &O::Args,
        _: &ArgsOf<L>,
        key: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(key.0, *error)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::LocalAbandon<T, P>> for LocalAbandonRecord
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
}

/// Abandon the additional path whose link path failed its validation, with
/// `PATH_UNSTABLE_OR_POOR`: the endpoint "MUST NOT use the path" and "MUST
/// explicitly close" it (RFC 10069 §3.1). RFC 10069 §4.2.1 gives no code for
/// a path that cannot be validated; this is the one nearest to a path whose
/// performance is considered poor.
///
/// If the last address failed, ask the policy before removing the
/// failed link. Failure of the minimum size already queried the policy
/// with its own cause.
#[doc(hidden)]
pub struct AbandonPathFailingValidation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<AdditionalPathValidationFailed> for AbandonPathFailingValidation<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    type Needs = SequentialNeeds<
        List![
            List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>],
            Cap<AskNoViablePathAfterAbandon<T, P>>,
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, outcome: PathValidationOutcome) {
        let (path, next) = steps.next(|list_pat![key, states]| {
            states.validation_concluded(key.0, outcome);
            key.0
        });
        let error = PATH_UNSTABLE_OR_POOR;
        let next = if outcome == PathValidationOutcome::AddressFailed {
            next.next(|loss| {
                loss.abandoned(AbandonedPaths {
                    paths: &[(path, error)],
                    initiator: EventInitiator::Local,
                })
            })
            .1
        } else {
            next.skip()
        };
        next.next(|list_pat![record, requests]| {
            if !record.is_written() {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AbandonPath { path, error },
                ));
            }
        });
    }
}

/// Wake the senders for a new local abandonment's frame.
#[doc(hidden)]
pub struct WakeAbandonWriters<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LocalAbandon<T, P>>> for WakeAbandonWriters<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = At<DatagramAcceptance, Defer<PathControlPending>>;

    fn run<I: Pos>(pending: View<'_, Self::Needs, I>, (): ()) {
        pending.defer();
    }
}

/// A PATH_ABANDON was written: the path it abandons, if it still has a
/// send side, ends it after this loan.
#[derive(nitori_driver::id::Numbered)]
pub struct PathAbandonWritten;

impl ReactionPoint for PathAbandonWritten {
    type Payload<'a> = ();
    type Timing = Deferred;
}

type SettleTypes<T, P> = fn() -> (T, P);

/// End the send side of each path whose PATH_ABANDON is in flight: its
/// active link path settles, its candidates end (RFC 10069 §3.4).
#[doc(hidden)]
pub struct SettleWrittenAbandon<T, P>(PhantomData<SettleTypes<T, P>>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PathAbandonWritten> for SettleWrittenAbandon<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    // The tree projection reads need types as spelled: no aliases.
    type Needs = SequentialNeeds<
        List![
            Clock<<T as ConnectionChoices>::Clock>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, List![
                Ref<PathEntryKey<P>>,
                Under<PathEntryKey<P>, Mut<LocalAbandonRecord>>,
                Mut<PathAbandonAnswerState<InstantOf<T>>>,
                Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
            ]>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                EachChild<
                    PathEntryKey<P>, PacketNumbers, EachChild<PacketNumbers, PendingProbePings,
                        List![
                            Ref<PathEntryKey<P>>,
                            OwnKey<LinkIdOf<T>>,
                            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                        ]
                    >
                >,
            ]>>,
            List![
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
            ],
            EachChild<DatagramAcceptance, PathEntryKey<P>, List![
                Ref<PathEntryKey<P>>,
                Mut<PathAbandonAnswerState<InstantOf<T>>>,
            ]>,
            EachChild<DatagramAcceptance, PathEntryKey<P>,
                Under<PathEntryKey<P>, Ref<ConnectionMigrationOf<T>>>,
            >,
            Cap<HandshakeConfirmation>,
            List![
                Clock<<T as ConnectionChoices>::Clock>,
                Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Mut<LogicalPathAdmissions<P>>]>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
            Cap<AskNoViablePathAfterAbandon<T, P>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, SequentialNeeds<List![
                Under<
                    PathEntryKey<P>,
                    List![Mut<ConnectionMigrationOf<T>>, Mut<ActiveLinkPath<LinkIdOf<T>>>],
                >,
                EachChild<PathEntryKey<P>, PacketNumbers, SequentialNeeds<List![
                    EachChild<PacketNumbers, PendingProbePings, SequentialNeeds<List![
                        List![
                            OwnKey<LinkIdOf<T>>,
                            Mut<LinkPathExpiry<InstantOf<T>>>,
                            Under<PendingProbePings, Ref<RecoveryRtt<RttOf<T, P>>>>,
                        ],
                        Fire<LinkPathExpiryChanged>,
                        Fire<ActiveLinkPathChanged>,
                    ]>>,
                ]>>,
            ]>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let (now, next) = steps.next(|clock| clock.now());
        let (abandoned, next) = next.next(|mut entries| {
            let mut abandoned = Vec::new();
            entries.for_each_mut(|_, list_pat![entry, mut records, answer, sides]| {
                let mut written = false;
                for (_, record) in records.iter_mut() {
                    written |= record.take_written();
                }
                if sides.is_empty() {
                    // Sent again after a loss, or in answer to the peer.
                    if written {
                        answer.sent_again(now);
                    }
                    return;
                }
                if let Some((_, record)) = records.iter().find(|(_, record)| record.in_flight()) {
                    abandoned.push((entry.0, record.error()));
                }
            });
            abandoned
        });
        let written = Vec::from_iter(abandoned.iter().map(|&(key, _)| key));
        if written.is_empty() {
            return;
        }
        // Use the active link on the path; without one, the default.
        let (estimates, next) = next.next(|mut paths| {
            let mut estimates = Vec::from_iter(written.iter().map(|&key| (key, None)));
            paths.for_each_mut(|_, steps| {
                let (active_link, next) = steps.next(|sides| {
                    sides
                        .iter()
                        .next()
                        .and_then(|(_, active)| active.link().cloned())
                });
                let Some(active_link) = active_link else {
                    return;
                };
                next.next(|mut children| {
                    children.for_each_mut(|_, mut links| {
                        links.for_each_mut(|_, list_pat![entry, link, rtts]| {
                            if link != active_link {
                                return;
                            }
                            for (key, estimate) in &mut estimates {
                                if entry.0 == *key {
                                    *estimate =
                                        rtts.iter().next().map(|(_, rtt)| close_rtt_estimate(rtt));
                                }
                            }
                        });
                    });
                });
            });
            estimates
        });
        let (ptos, next) = next.next(|list_pat![thresholds, peer, timeouts]| {
            let Some((_, idle)) = timeouts.iter().next() else {
                // A deferred write can outlive the open phase. Do not start
                // answer or settling timers then. The written paths still
                // lose their send sides and the loss policy checks closure.
                return Vec::new();
            };
            Vec::from_iter(estimates.into_iter().map(|(key, estimate)| {
                (
                    key,
                    retirement_pto(thresholds, peer, idle, estimate.into_iter()),
                )
            }))
        });
        // The peer's answer is awaited from now (RFC 10069 §3.4).
        let ((), next) = next.next(|mut entries| {
            entries.for_each_mut(|_, list_pat![entry, answer]| {
                if let Some(&(_, pto)) = ptos.iter().find(|(key, _)| *key == entry.0) {
                    answer.sent_first(now, pto);
                }
            });
        });
        let (settling, next) =
            next.next(|mut entries| {
                Vec::from_iter(ptos.into_iter().map(|(key, pto)| {
                    (key, abandoned_settling::<T, P, _>(&mut entries, &key, pto))
                }))
            });
        let (confirmation, next) = next.next(|confirmation| confirmation);
        let (until, next) = next.next(|list_pat![clock, mut tables, requests]| {
            let now = clock.now();
            for &key in &written {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::EndSendSide(key),
                ));
            }
            // The write may have revoked a queued preparation.
            if let Some((_, list_pat![table, permissions])) = tables.iter_mut().next()
                && let Some(next) = table.prepare(confirmation, &mut permissions.paths)
            {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(next),
                ));
            }
            // An end past what the instant type represents is none: the
            // link path settles until now.
            Vec::from_iter(settling.into_iter().filter_map(|(key, settling)| {
                settling.map(|by| (key, clock.checked_add(now, by).unwrap_or(now)))
            }))
        });
        // Without another usable path the policy decides before the link
        // paths settle (RFC 10069 §3.4).
        let ((), next) = next.next(|loss| {
            loss.abandoned(AbandonedPaths {
                paths: &abandoned,
                initiator: EventInitiator::Local,
            });
        });
        let (candidates, next) = next.next(|mut entries| {
            Vec::from_iter(until.into_iter().flat_map(|(key, until)| {
                settle_abandoned_links::<T, P, _>(&mut entries, &key, until)
                    .into_iter()
                    .map(move |link| (key, link))
            }))
        });
        next.next(|path_requests| {
            for (key, link) in candidates {
                path_requests.push(NodeRequest::new(
                    kind::LogicalPath::<T, P>::at(key),
                    LogicalPathRequest::EndLinkPath(link),
                ));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    #[test]
    fn a_lost_frame_repeats_its_reason_until_any_copy_is_acknowledged() {
        let path = PathId::new(1);
        let mut abandons = [LocalAbandonRecord::new(path, APPLICATION_ABANDON_PATH)];
        let frame = abandons[0].pending().unwrap();
        assert_eq!(frame.error_code().get(), APPLICATION_ABANDON_PATH);
        let abandons = &mut abandons[..];
        let other = PathAbandonFrame::new(
            VarIntField::shortest(path),
            VarIntField::shortest(TransportErrorCode::NO_ERROR),
        );
        assert!(!abandons.due(&other));
        assert!(abandons.due(&frame));
        abandons.wrote(&frame);
        assert!(abandons[0].in_flight() && abandons[0].pending().is_none());
        assert!(!abandons.due(&frame));
        assert!(!abandons.lost(PathId::ZERO));
        assert!(abandons.lost(path));
        assert!(!abandons.lost(path));
        assert_eq!(abandons[0].pending(), Some(frame));
        abandons.wrote(&frame);
        assert!(abandons.delivered(path));
        // A late loss or acknowledgment of another copy changes nothing.
        assert!(!abandons.lost(path));
        assert!(!abandons.delivered(path));
        assert!(abandons[0].pending().is_none() && !abandons[0].in_flight());
    }
}
