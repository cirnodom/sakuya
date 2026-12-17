//! Dispatch peer connection ID changes and refresh the strategy deadlines.

use core::time::Duration;
use nitori_driver::{
    need::{Defer, EachChild, Fire, Members, Mut, Pos, RequestBox, Scope, SequentialNeeds, Under},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list_pat};

use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    kind::{Connection, ConnectionRequest, LogicalPathAdmissions, PathEntryKey, entry_key},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{DestinationConnectionIdsChanged, LocalConnectionIdsChanged},
        idle::IdleTimeout,
        keys::timer::longest_pto,
        pto::driver::RecoveryThresholds,
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIdFactoryStateOf, DestinationConnectionIdStrategy, LocalConnectionIdIssuer,
    LocalConnectionIdRegistrationOf, LocalConnectionIdStrategy, LocalTransportParameters,
    NewConnectionId, NewConnectionIdViolationError, PathDestinationConnectionIdsOf,
    PathLocalConnectionIdsOf, ResetTokenRegistrarOf, RetiredByPeerViolationError,
    timer::ConnectionIdDeadlinesChanged,
};

/// Add the peer's connection ID, returning whether the destination changed.
#[doc(hidden)]
pub fn receive_new_id<T: Choices>(
    ids: &mut PathDestinationConnectionIdsOf<T>,
    issued: NewConnectionId,
) -> Result<bool, NewConnectionIdViolationError> {
    DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_new_connection_id(
        ids.destination_mut(), issued,
    )
}

/// The destination of a disclosure is selected by the frame, even when
/// the received packet arrived on another logical path. The strategy is on
/// the entry's send side.
type DestinationUpdate<T, P> = List![
    Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
    Defer<ConnectionIdDeadlinesChanged>,
    Defer<DestinationConnectionIdsChanged>,
];

/// Apply the frame at an installed entry. An absent entry lets the
/// multipath receiver handle a first disclosure in the same loan. An
/// entry whose send side has ended belongs to an abandoned path: the frame
/// is ignored (RFC 10069 §4) and is not a change.
///
/// # Errors
///
/// Returns the target strategy's rejection of this frame.
pub fn receive_at_entry<T, P, I>(
    mut entries: Scope<'_, DestinationUpdate<T, P>, I>,
    target: &PathKey<P>,
    issued: NewConnectionId,
) -> Result<Option<bool>, NewConnectionIdViolationError>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos,
{
    entries
        .with_key(
            entry_key::<P, _>(target),
            |list_pat![mut sides, deadlines, destination]| {
                // Without a send side, or with one that ends after this
                // loan, the path's IDs are no longer taken.
                let Some((_, ids)) = sides
                    .iter_mut()
                    .next()
                    .filter(|(_, ids)| !ids.ends_after_loan())
                else {
                    return Ok(false);
                };
                let changed = receive_new_id::<T>(ids, issued)?;
                deadlines.defer();
                if changed {
                    destination.defer();
                }
                Ok(changed)
            },
        )
        .transpose()
}

type LocalUpdate<T, P> = EachChild<
    PathEntryKey<P>,
    PathLocalConnectionIdsOf<T>,
    SequentialNeeds<
        List![
            List![
                Mut<PathLocalConnectionIdsOf<T>>,
                Under<DatagramAcceptance, Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>>,
                Defer<ConnectionIdDeadlinesChanged>,
            ],
            Fire<LocalConnectionIdsChanged>,
        ],
    >,
>;

/// Retire at the target entry, including when another path carried the
/// frame. A reserved entry has not issued a local connection ID.
///
/// # Errors
///
/// A retirement names an ID not yet issued or still in use by this packet.
pub fn retire_at_entry<T, P, I>(
    entries: Scope<'_, LocalUpdate<T, P>, I>,
    target: &PathKey<P>,
    sequence: u64,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
    pto: Duration,
) -> Result<Option<bool>, RetiredByPeerViolationError>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos,
{
    update_local_at_entry::<T, P, I, _>(entries, target, |fields| {
        let fields = fields.ok_or(RetiredByPeerViolationError::NotIssued { sequence })?;
        fields.receive_retire_id::<P>(sequence, packet, pto)
    })
}

/// Deliver a local-ID event beneath the named entry. A reservation
/// without its logical path or a connection past its open phase has no
/// issuance capability. The return value
/// is absent only if the entry itself is missing.
///
/// # Errors
///
/// Returns the violation reported by the event, without notifying writers.
pub fn update_local_at_entry<T, P, I, E>(
    mut entries: Scope<'_, LocalUpdate<T, P>, I>,
    target: &PathKey<P>,
    mut apply: impl FnMut(Option<LocalIdFields<'_, T>>) -> Result<bool, E>,
) -> Result<Option<bool>, E>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos,
{
    entries
        .with_key(entry_key::<P, _>(target), |mut paths| {
            let mut result = None;
            // AtMostOne: a prepared entry lends exactly one set of fields.
            paths.for_each_mut(|_, steps| {
                let (change, notice) = steps.next(|list_pat![ids, mut issuers, deadlines]| {
                    let fields = issuers
                        .iter_mut()
                        .next()
                        .map(|(_, issuer)| LocalIdFields::<T> { ids, issuer });
                    let changed = apply(fields)?;
                    if changed {
                        deadlines.defer();
                    }
                    Ok(changed)
                });
                if matches!(change, Ok(true)) {
                    notice.next(|mut local| local.fire(()));
                }
                result = Some(change);
            });
            result.unwrap_or_else(|| apply(None))
        })
        .transpose()
}

type EntryRequests<'a, T, P> = RequestBox<'a, NodeRequest<Connection<T, P>, Connection<T, P>>>;

/// Borrow the connection's staging area only when the target entry
/// is absent. All frames in this loan share the same factory state.
pub struct PendingPeerIds<'a, T: Choices, P: LogicalPathKeys> {
    /// The connection's factory and strategies awaiting transfer.
    pub factory: &'a mut ConnectionIdFactoryStateOf<T, P>,
    /// Revocable permission to install each strategy.
    pub admissions: &'a mut LogicalPathAdmissions<P>,
}

impl<T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> PendingPeerIds<'_, T, P> {
    /// Apply an ID for a checked, uninstalled path before the next frame.
    /// The queued request carries only its key.
    ///
    /// # Errors
    ///
    /// A connection ID violation cancels every outstanding installation.
    pub fn receive(
        &mut self,
        key: PathKey<P>,
        issued: NewConnectionId,
        parameters: &LocalTransportParameters<crate::v1::Part>,
        requests: &EntryRequests<'_, T, P>,
    ) -> Result<bool, NewConnectionIdViolationError> {
        let Some(permissions) = &mut self.admissions.installations else {
            return Ok(false);
        };
        self.factory
            .pending
            .receive::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>(
                key,
                issued,
                &mut self.factory.factory,
                super::driver::active_limit(parameters),
                |key| {
                    permissions.insert(key.clone());
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::InstallPathEntry(key),
                    ));
                },
            )
            .inspect_err(|_| self.admissions.installations = None)
    }

    /// A later abandonment in the same loan overtook this peer ID.
    pub fn cancel(&mut self, key: &PathKey<P>) {
        if let Some(permissions) = &mut self.admissions.installations {
            permissions.remove(key);
        }
        self.factory.pending.cancel(key);
    }

    /// Closing the connection revokes all outstanding requests.
    pub fn cancel_all(&mut self) {
        self.admissions.installations = None;
        self.factory.pending.cancel_all();
    }
}

/// Fields borrowed together while writing the local connection ID strategy.
#[doc(hidden)]
pub struct LocalIdFields<'a, T: Choices> {
    /// Issuance on the prepared logical path.
    pub ids: &'a mut PathLocalConnectionIdsOf<T>,
    /// The connection's issuer for replacement IDs.
    pub issuer: &'a mut LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>,
}

impl<T: Choices> LocalIdFields<'_, T> {
    /// Only a prepared path can supply a bound issuer to its strategy.
    pub fn with_issuer<R>(
        self,
        apply: impl FnOnce(
            &mut super::LocalConnectionIdStrategyOf<T>,
            &mut super::delivery::BoundIssuer<'_, T>,
        ) -> R,
    ) -> Option<R> {
        let mut bound = self.ids.delivery.bind::<T>(self.issuer.issuer_mut())?;
        Some(apply(&mut self.ids.local_strategy, &mut bound))
    }

    /// Record that the peer used a local connection ID at this link.
    pub fn record_used_id(self, id: &ConnectionId, over: &LinkIdOf<T>) -> bool {
        let Some(mut bound) = self.ids.delivery.bind::<T>(self.issuer.issuer_mut()) else {
            return false;
        };
        LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::on_used_by_peer(&mut self.ids.local_strategy, &mut bound, id, over)
    }

    /// Retire a local ID sent by the peer, returning whether the strategy changed.
    pub fn receive_retire_id<P: LogicalPathKeys + 'static>(
        self,
        sequence: u64,
        packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        pto: Duration,
    ) -> Result<bool, RetiredByPeerViolationError> {
        let Some(mut bound) = self.ids.delivery.bind::<T>(self.issuer.issuer_mut()) else {
            return Err(RetiredByPeerViolationError::NotIssued { sequence });
        };
        LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::on_retired_by_peer(
            &mut self.ids.local_strategy,
            &mut bound,
            sequence,
            packet.destination(),
            packet.at(),
            pto,
        )
    }
}

/// The longest current PTO used to retire an ID.
#[doc(hidden)]
pub fn retirement_pto<I: Ord + Copy + core::ops::Add<Duration, Output = I>>(
    thresholds: &RecoveryThresholds,
    peer: &RecoveryPeerLimits,
    idle: &IdleTimeout<I>,
    rtts: impl Iterator<Item = RttEstimate>,
) -> Duration {
    longest_pto(
        rtts,
        thresholds.0.granularity(),
        peer.max_ack_delay,
        idle.probe_timeout(),
    )
}
