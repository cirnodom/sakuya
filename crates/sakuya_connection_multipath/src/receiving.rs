//! Select the packet number space and connection ID strategies by the
//! path ID in the decoded frame. The caller retains the carrying packet.

use crate::blocked::{self, MultipathLocalConnectionIdStrategy};
use core::marker::PhantomData;
use nitori_driver::{
    capability::Capability,
    need::{
        Cap, Defer, EachChild, Fire, Members, Mut, Pos, Ref, Requests, Scope, SequentialNeeds,
        Under, View,
    },
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
};
use sakuya_connection::v1::{
    LocalConnectionIdStrategyOf,
    connection_ids::{LocalConnectionIdRegistrationOf, receive_driver::update_local_at_entry},
};
use sakuya_connection::{
    clock::InstantOf,
    connection_id::local::RetiredByPeerViolationError,
    dispatch::DispatchFacts,
    kind::{self, LogicalPathAdmissions, PathEntryKey},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, Part,
        close_request::DatagramAcceptance,
        component_events::{DestinationConnectionIdsChanged, LocalConnectionIdsChanged},
        connection_ids::{
            ConnectionIdFactoryStateOf, LocalConnectionIdIssuer, PathDestinationConnectionIdsOf,
            PathLocalConnectionIdsOf,
            receive_driver::{PendingPeerIds, receive_at_entry, retire_at_entry, retirement_pto},
        },
        dispatch::frames_driver::{ReceiveAck, receive_ack_on_path},
        driver_declarations::{
            ConnectionIdDeadlinesChanged, IdleTimeout, PacketNumbers, RecoveryPeerLimits,
            RecoveryRtt, RecoveryThresholds, RttOf, StateMakerChoices,
        },
        parameters::LocalTransportParameters,
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::frame::path_limits::PathCidsBlockedFrame;
use sakuya_wire_multipath::{
    frame::path_ack::PathAckFrame,
    frame::path_connection_id::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame},
    path_id::PathId,
};
use snafu::ResultExt;

use crate::{
    MultipathChoices,
    application::states::PathHandleStates,
    error::{ConnectionError, PathAckSnafu, PathNewConnectionIdSnafu, PathRetireConnectionIdSnafu},
    frames::{checked_ack, checked_disclosure, checked_retirement, unsent_ack},
    paths::PathAdmissions,
    preparation::PathTableOf,
};

/// The packet receiver's loans for PATH_NEW_CONNECTION_ID.
pub struct ReceivePathNewConnectionId<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for ReceivePathNewConnectionId<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, List![
                Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
                Defer<ConnectionIdDeadlinesChanged>,
                Defer<DestinationConnectionIdsChanged>,
            ]>,
            List![
                Under<DatagramAcceptance, List![
                    Mut<ConnectionIdFactoryStateOf<T, P>>, Mut<LogicalPathAdmissions<P>>,
                    Ref<LocalTransportParameters<Part>>,
                ]>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
            List![Under<DatagramAcceptance, Mut<PathTableOf<T>>>, Mut<PathHandleStates>],
        ],
    >;
    type Object<'a, I: Pos> = PathNewConnectionIdLoan<'a, T, P, I>;
    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        PathNewConnectionIdLoan { steps }
    }
}

/// A short loan that processes a disclosure before dispatch continues.
pub struct PathNewConnectionIdLoan<'a, T, P, I: Pos>
where
    ReceivePathNewConnectionId<T, P>: Capability,
{
    steps: View<'a, <ReceivePathNewConnectionId<T, P> as Capability>::Needs, I>,
}

impl<T, P, I: Pos> PathNewConnectionIdLoan<'_, T, P, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartStarts<T, P> + 'static,
{
    /// Apply immediately, retaining only the strategy when installation
    /// has to wait for the current loan to end.
    pub fn receive(self, frame: &PathNewConnectionIdFrame) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        let (issued, next) = self.steps.next(|tables| {
            let (_, table) = tables
                .iter()
                .next()
                .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
            checked_disclosure(table.negotiated(frame.type_value())?, frame)
        });
        let Some(issued) = issued? else {
            return Ok(false);
        };
        let (installed, next) =
            next.next(|entries| receive_at_entry::<T, P, _>(entries, &path, issued));
        let (changed, next) = match installed.context(PathNewConnectionIdSnafu { path })? {
            Some(changed) => (changed, next.skip()),
            None => {
                let (result, next) = next.next(|list_pat![mut open, requests]| {
                    // The first branch just borrowed the open node's path table.
                    let (_, list_pat![factory, admissions, parameters]) = open
                        .iter_mut()
                        .next()
                        .expect("path disclosure on an open connection");
                    PendingPeerIds::<T, P> {
                        factory,
                        admissions,
                    }
                    .receive(path, issued, parameters, &requests)
                });
                (result.context(PathNewConnectionIdSnafu { path })?, next)
            }
        };
        next.next(|list_pat![mut tables, states]| {
            let (_, table) = tables
                .iter_mut()
                .next()
                .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
            // An open the missing ID held back can go on.
            if table
                .negotiated_mut(frame.type_value())?
                .received_peer_id(path)
            {
                states.wake_openers();
            }
            Ok(changed)
        })
        .0
    }
}

/// Receive retirements and hints for the target path’s local IDs.
pub struct ReceivePathLocalIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for ReceivePathLocalIds<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, List![
                Ref<PathEntryKey<P>>,
                Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
            ]>,
            List![
                Ref<RecoveryThresholds>,
                Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
                Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
            ],
            EachChild<DatagramAcceptance, PathEntryKey<P>, EachChild<
                PathEntryKey<P>, PathLocalConnectionIdsOf<T>, SequentialNeeds<List![
                    List![
                        Mut<PathLocalConnectionIdsOf<T>>,
                        Under<DatagramAcceptance, Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>>,
                        Defer<ConnectionIdDeadlinesChanged>,
                    ],
                    Fire<LocalConnectionIdsChanged>,
                ]>
            >>,
        ],
    >;
    type Object<'a, I: Pos> = LocalIdLoan<'a, T, P, I>;
    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        LocalIdLoan { steps }
    }
}

/// The receiver borrows the bound issuer only for a live logical path.
pub struct LocalIdLoan<'a, T, P, I: Pos>
where
    ReceivePathLocalIds<T, P>: Capability,
{
    steps: View<'a, <ReceivePathLocalIds<T, P> as Capability>::Needs, I>,
}

/// Each entry's key and send side, as the loans below spell them.
type EntrySides<T, P> = List![
    Ref<PathEntryKey<P>>,
    Under<PathEntryKey<P>, Ref<PathDestinationConnectionIdsOf<T>>>,
];

// Whether the entry of the path remains without its send side: the peer
// abandoned the path, and frames for its IDs are ignored (RFC 10069 §4).
fn send_side_ended<T, P, I>(mut entries: Scope<'_, EntrySides<T, P>, I>, path: PathId) -> bool
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
    I: Pos,
{
    let mut ended = false;
    entries.for_each_mut(|_, list_pat![entry, sides]| {
        ended |= entry.0 == path && sides.is_empty();
    });
    ended
}

impl<T, P, I: Pos> LocalIdLoan<'_, T, P, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    /// Only an installed local issuer can have disclosed this ID.
    pub fn retire(
        self,
        frame: &PathRetireConnectionIdFrame,
        packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
    ) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        let (sequence, next) = self.steps.next(|tables| {
            let (_, table) = tables
                .iter()
                .next()
                .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
            checked_retirement(table.negotiated(frame.type_value())?, frame)
        });
        let Some(sequence) = sequence? else {
            return Ok(false);
        };
        let (abandoned, next) = next.next(|entries| send_side_ended::<T, P, _>(entries, path));
        if abandoned {
            return Ok(false);
        }
        let sequence = sequence.get();
        let (pto, next) = next.next(|list_pat![thresholds, peer, timeouts, rtts]| {
            let (_, idle) = timeouts.iter().next()?;
            Some(retirement_pto(
                thresholds,
                peer,
                idle,
                rtts.iter().map(|(_, rtt)| {
                    sakuya_connection::v1::close::roles_driver::close_rtt_estimate(rtt)
                }),
            ))
        });
        let Some(pto) = pto else {
            return Ok(false);
        };
        next.next(|entries| {
            retire_at_entry::<T, P, _>(entries, &path, sequence, packet, pto)?
                .ok_or(RetiredByPeerViolationError::NotIssued { sequence })
        })
        .0
        .context(PathRetireConnectionIdSnafu { path })
    }

    /// A hint never allocates a new entry. A queued preparation that has
    /// not started yet cannot have issued sequence zero.
    pub fn blocked(self, frame: &PathCidsBlockedFrame) -> Result<bool, ConnectionError>
    where
        LocalConnectionIdStrategyOf<T>:
            MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
    {
        let (eligible, next) = self.steps.next(|tables| {
            let (_, table) = tables
                .iter()
                .next()
                .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
            table
                .negotiated(frame.type_value())?
                .check_blocked_target(frame)
        });
        if !eligible? {
            return Ok(false);
        }
        let path = frame.path_id().get();
        let (abandoned, next) = next.next(|entries| send_side_ended::<T, P, _>(entries, path));
        if abandoned {
            return Ok(false);
        }
        let unissued = || blocked::current(frame, VarInt::ZERO).map(|_| false);
        next.skip()
            .next(|entries| {
                update_local_at_entry::<T, P, _, _>(entries, &path, |fields| {
                    fields
                        .and_then(|fields| {
                            fields.with_issuer(|strategy, issuer| {
                                blocked::notify(frame, strategy, issuer)
                            })
                        })
                        .unwrap_or_else(unissued)
                })
            })
            .0?
            .map_or_else(unissued, Ok)
    }
}

type AckTypes<T, P, A> = fn() -> (T, P, A);

/// The same acknowledgment capability as the base protocol, borrowed on
/// the logical path identified by PATH_ACK.
pub struct ReceivePathAck<T, P, A>(PhantomData<AckTypes<T, P, A>>);

#[nitori_driver::export_needs(export)]
impl<T, P, A> Capability for ReceivePathAck<T, P, A>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    A: ReceiveAck<T, P>,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>,
                EachChild<PathEntryKey<P>, PacketNumbers, Cap<A>>
            >,
        ],
    >;
    type Object<'a, I: Pos> = PathAckLoan<'a, T, P, A, I>;
    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        PathAckLoan { steps }
    }
}

/// Acknowledgment processing retains the carrying packet's arrival
/// facts. The target supplies the send journal and packet number state.
pub struct PathAckLoan<'a, T, P, A, I: Pos>
where
    ReceivePathAck<T, P, A>: Capability,
{
    steps: View<'a, <ReceivePathAck<T, P, A> as Capability>::Needs, I>,
}

impl<T, P, A, I: Pos> PathAckLoan<'_, T, P, A, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    A: ReceiveAck<T, P>,
{
    /// A reserved entry has never sent a packet, even when a request to
    /// prepare its logical path is pending in this same packet.
    pub fn receive(
        self,
        frame: &PathAckFrame,
        packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
    ) -> Result<(), ConnectionError> {
        let (abandoned, next) = self.steps.next(|tables| {
            let (_, table) = tables
                .iter()
                .next()
                .ok_or_else(|| PathTableOf::<T>::not_negotiated(frame.type_value()))?;
            checked_ack(table.negotiated(frame.type_value())?, frame)
        });
        let Some(abandoned) = abandoned? else {
            return Ok(());
        };
        let path = frame.path_id().get();
        next.next(|entries| {
            // Abandonment can cancel a queued preparation before it creates
            // a packet number space. Ignore only an unavailable target
            // (RFC 10069 §4). A retained journal still checks the ACK.
            match receive_ack_on_path::<T, P, A, _>(entries, &path, frame.ack(), packet)? {
                Some(()) => Ok(()),
                None if abandoned => Ok(()),
                None => Err(unsent_ack(frame)),
            }
        })
        .0
        .context(PathAckSnafu {
            path,
            ecn_counts: frame.ack().ecn_counts().is_some(),
        })
    }
}
