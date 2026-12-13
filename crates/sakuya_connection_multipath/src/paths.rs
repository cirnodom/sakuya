//! Connection-wide path ID limits and lifetimes (RFC 10069 §§2–4).
//!
//! A path ID is its logical path key. The table does not own the path's
//! connection IDs or packet number space. Those belong to the path node.

mod abandon;
pub mod budget;
mod first_id;

use alloc::collections::{BTreeMap, BTreeSet};
use budget::{Demand, OnePathAtATime, PathBudget, PathLimitPolicy};
use core::time::Duration;

use sakuya_connection::{
    connection_id::factory::{ConnectionIdFactory, SequenceMapConnectionIdFactory},
    share::PathAdmission,
    v1::confirmation::HandshakeConfirmation,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::{
    frame::{
        FrameTypeValue,
        path_abandon::PathAbandonFrame,
        path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame},
    },
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::error::ConnectionError;

/// The connection's ID factory chooses how far to prepare additional
/// paths. This capability is required only for multipath compositions.
pub trait MultipathConnectionIdsFactory: ConnectionIdFactory {
    /// The highest ID to prepare after a handshake or limit change.
    /// The connection enforces both advertised limits.
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId;
}

impl MultipathConnectionIdsFactory for SequenceMapConnectionIdFactory {
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId {
        if confirmed {
            peer_max.min(local_max)
        } else {
            PathId::ZERO
        }
    }
}

/// Outstanding permissions for the connection driver's key-only requests.
/// A permission owns no receive queue. It is consumed once, immediately
/// before construction, or revoked if abandonment overtakes the request.
#[derive(Debug, Default)]
pub struct PathAdmissions {
    initial_started: bool,
    pending: BTreeSet<PathId>,
}

impl PathAdmissions {
    pub(crate) fn preparing(&self) -> bool {
        !self.pending.is_empty()
    }
}

impl PathAdmission<PathId> for PathAdmissions {
    fn admit(&mut self, path: &PathId) -> bool {
        if *path == PathId::ZERO {
            return !core::mem::replace(&mut self.initial_started, true);
        }
        self.pending.remove(path)
    }
}

/// The lifecycle of a logical path. Closing suppresses *all* sends on its
/// links, including probes still allowed by a settling link's own role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State<I> {
    /// The node can receive traffic but has no validated link yet.
    Prepared,
    /// The path has been validated.
    Open,
    /// This endpoint sent PATH_ABANDON. Keep receiving until the peer replies.
    AwaitingPeer,
    /// The peer sent PATH_ABANDON. Keep the local IDs and packet state until
    /// both the retention interval and the link settlement windows end.
    Retaining {
        /// Fixed on the first receipt of PATH_ABANDON. No deadline if
        /// the clock cannot represent the end of the retention interval.
        until: Option<I>,
    },
}

impl<I> State<I> {
    /// Whether the path has stopped all sends and peer ID use.
    pub fn abandoned(&self) -> bool {
        matches!(self, Self::AwaitingPeer | Self::Retaining { .. })
    }
}

/// What the first PATH_ABANDON from the peer requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abandonment {
    /// Stop sending, retire peer connection IDs and send a response.
    Respond,
    /// This endpoint had already stopped and retired the peer's IDs.
    Answered,
    /// This path is already retained or gone.
    Ignore,
}

/// Feedback for the highest limit chosen so far. A new decision supersedes
/// pending or in-flight advertisements of older limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Advertisement {
    Pending,
    InFlight,
    Delivered,
}

pub(crate) fn check_peer_offer(
    peer: Option<InitialMaxPathId>,
    source: ConnectionId,
    destination: ConnectionId,
) -> Result<(), ConnectionError> {
    if peer.is_some() && (source.is_empty() || destination.is_empty()) {
        return Err(ConnectionError::ZeroLengthConnectionId);
    }
    Ok(())
}

/// The logical paths of a connection that negotiated multipath.
#[derive(Debug)]
pub struct Paths<I, P = OnePathAtATime> {
    budget: PathBudget,
    policy: P,
    abandonments: abandon::Abandonments,
    first_ids: first_id::FirstIds,
    // An increase only becomes visible to the peer once actually sent.
    proposed: PathId,
    advertisement: Advertisement,
    local: PathId,
    initial_peer: PathId,
    peer: PathId,
    // Only the current peer limit can block a new request. A higher
    // limit supersedes the entire hint, including late packet feedback.
    blocked: Option<Advertisement>,
    // Missing keys at or below this boundary have been permanently retired.
    prepared_through: PathId,
    nodes: BTreeMap<PathId, State<I>>,
    // A peer can abandon an unused ID out of order (§3.4). Keep only holes
    // ahead of prepared_through, never a tombstone per historical path.
    skipped: BTreeSet<PathId>,
}

impl<I: Copy + Ord, P: PathLimitPolicy> Paths<I, P> {
    /// Check this handshake's advertisements and seed path zero. An absent
    /// parameter on either side leaves the single-path protocol in effect.
    /// A zero *value* still negotiates the extension.
    ///
    /// # Errors
    ///
    /// A peer advertising multipath on a packet with an empty connection ID,
    /// or bilateral support with a nonce shorter than 12 bytes (§2.1).
    pub fn negotiate(
        local: Option<PathBudget>,
        policy: P,
        peer: Option<InitialMaxPathId>,
        source: ConnectionId,
        destination: ConnectionId,
        nonce_len: usize,
    ) -> Result<Option<Self>, ConnectionError> {
        check_peer_offer(peer, source, destination)?;
        let Some(peer) = peer else { return Ok(None) };
        let Some(local) = local else { return Ok(None) };
        if nonce_len < 12 {
            return Err(ConnectionError::ShortNonce);
        }
        Ok(Some(Self {
            local: local.initial().get(),
            proposed: local.initial().get(),
            advertisement: Advertisement::Delivered,
            abandonments: Default::default(),
            first_ids: Default::default(),
            budget: local,
            policy,
            initial_peer: peer.get(),
            peer: peer.get(),
            blocked: None,
            prepared_through: PathId::ZERO,
            nodes: BTreeMap::from([(PathId::ZERO, State::Open)]),
            skipped: BTreeSet::new(),
        }))
    }

    /// The state retained for a logical path, if any.
    pub fn state(&self, path: PathId) -> Option<State<I>> {
        self.nodes.get(&path).copied()
    }

    /// Preparation reserves a key before the driver builds its receiver.
    /// Read this before abandonment revokes the outstanding permission.
    pub(crate) fn has_receiver(&self, admissions: &PathAdmissions, path: PathId) -> bool {
        self.nodes.contains_key(&path) && !admissions.pending.contains(&path)
    }

    /// Whether any validated path remains open.
    pub fn has_open_path(&self) -> bool {
        self.nodes
            .values()
            .any(|state| matches!(state, State::Open))
    }

    /// Apply a MAX_PATH_ID. Older increases may arrive after newer ones.
    ///
    /// # Errors
    ///
    /// A value below the peer's initial parameter violates §4.6.
    pub fn receive_max_path_id(&mut self, frame: &MaxPathIdFrame) -> Result<bool, ConnectionError> {
        let received = frame.maximum_path_id().get();
        if received < self.initial_peer {
            return Err(ConnectionError::BelowInitialLimit {
                initial: self.initial_peer,
                received,
            });
        }
        let changed = received > self.peer;
        if changed {
            self.peer = received;
            self.blocked = None;
        }
        Ok(changed)
    }

    /// Only a shortage of path IDs merits a limit hint. A prepared path
    /// that still lacks a peer ID needs a different frame.
    pub(crate) fn request_path_id(&mut self) -> bool {
        if self.nodes.values().any(|s| *s == State::Prepared) {
            return false;
        }
        let raised = self.prepared_through == self.local && self.local_open_blocked();
        if self.prepared_through == self.peer && self.proposed > self.peer && self.blocked.is_none()
        {
            self.blocked = Some(Advertisement::Pending);
            return true;
        }
        raised
    }

    pub(crate) fn pending_paths_blocked(&self) -> Option<PathsBlockedFrame> {
        (self.blocked == Some(Advertisement::Pending))
            .then(|| PathsBlockedFrame::new(sakuya_var_int::VarIntField::shortest(self.peer)))
    }

    pub(crate) fn sent_paths_blocked(&mut self) {
        self.blocked = Some(Advertisement::InFlight);
    }

    pub(crate) fn delivered_paths_blocked(&mut self, limit: PathId) {
        if limit == self.peer {
            self.blocked = Some(Advertisement::Delivered);
        }
    }

    pub(crate) fn lost_paths_blocked(&mut self, limit: PathId) {
        // A hint carries no grant. Allow the next blocked open to report
        // it again without creating a retransmission loop after cancellation.
        if limit == self.peer && self.blocked == Some(Advertisement::InFlight) {
            self.blocked = None;
        }
    }

    fn request_increase(&mut self, demand: Demand) -> bool {
        let ceiling = self.budget.ceiling(self.prepared_through, self.nodes.len());
        if self.proposed >= ceiling || (self.proposed != self.local && demand != Demand::Reclaimed)
        {
            return false;
        }
        let current = self.proposed;
        self.proposed = self
            .policy
            .increase(demand, current, ceiling)
            .clamp(current, ceiling);
        if self.proposed == current {
            return false;
        }
        self.advertisement = Advertisement::Pending;
        true
    }

    /// Request another slot for a client open blocked by this side's limit.
    /// A missing peer connection ID alone does not call for an increase.
    pub fn local_open_blocked(&mut self) -> bool {
        self.request_increase(Demand::LocalOpen)
    }

    pub(crate) fn local_limit(&self) -> PathId {
        self.local
    }

    /// The latest limit waiting for transmission, including after loss.
    pub fn pending_max_path_id(&self) -> Option<MaxPathIdFrame> {
        (self.advertisement == Advertisement::Pending)
            .then(|| MaxPathIdFrame::new(sakuya_var_int::VarIntField::shortest(self.proposed)))
    }

    /// Record a newly advertised local limit. A retransmission of an older
    /// frame never lowers it.
    pub fn sent_max_path_id(&mut self, frame: &MaxPathIdFrame) {
        let sent = frame.maximum_path_id().get();
        if sent <= self.proposed {
            self.local = self.local.max(sent);
        }
        if sent == self.proposed && self.advertisement == Advertisement::Pending {
            self.advertisement = Advertisement::InFlight;
        }
    }

    /// Requeue only the latest outstanding advertisement (RFC 10069 §4.6).
    pub fn lost_max_path_id(&mut self, limit: PathId) {
        if limit == self.proposed && self.advertisement == Advertisement::InFlight {
            self.advertisement = Advertisement::Pending;
        }
    }

    /// A late acknowledgment also cancels a queued retransmission.
    pub fn delivered_max_path_id(&mut self, limit: PathId) {
        if limit == self.proposed && limit == self.local {
            self.advertisement = Advertisement::Delivered;
        }
    }

    /// Ask the connection's running factory once for this event. The
    /// answer limits future preparation, never revokes an existing path.
    /// A proposed but unsent increase grants no additional slots.
    pub fn preparation_limit(
        &self,
        confirmation: HandshakeConfirmation,
        factory: &mut impl MultipathConnectionIdsFactory,
    ) -> PathId {
        let confirmed = confirmation == HandshakeConfirmation::Confirmed;
        let requested = factory.prepare_up_to(self.peer, self.local, confirmed);
        if confirmed {
            self.peer.min(self.local).min(requested)
        } else {
            PathId::ZERO
        }
    }

    /// Reserve at most one budgeted path and submit its key to the driver.
    /// The receiver is created later, only if the permission is still live.
    /// No peer limit causes a range-sized allocation.
    ///
    /// # Errors
    ///
    /// A failed preparation leaves the same ID available for another attempt.
    pub fn prepare_next<E>(
        &mut self,
        confirmation: HandshakeConfirmation,
        up_to: PathId,
        admissions: &mut PathAdmissions,
        submit: impl FnOnce(PathId) -> Result<(), E>,
    ) -> Result<Option<PathId>, E> {
        if confirmation != HandshakeConfirmation::Confirmed {
            return Ok(None);
        }
        let limit = self.peer.min(self.local).min(up_to);
        while self.prepared_through < limit {
            // Strictly below a PathId, so the successor fits in u32.
            let next = PathId::new(self.prepared_through.get() + 1);
            if self.skipped.remove(&next) {
                self.prepared_through = next;
                self.request_increase(Demand::Reclaimed);
                continue;
            }
            submit(next)?;
            admissions.pending.insert(next);
            self.nodes.insert(next, State::Prepared);
            self.prepared_through = next;
            return Ok(Some(next));
        }
        Ok(None)
    }

    /// Complete validation once. A migration or late validation never opens
    /// a second packet number space or reopens an abandoned path.
    pub fn validated(&mut self, path: PathId) -> bool {
        if let Some(state @ State::Prepared) = self.nodes.get_mut(&path) {
            self.first_ids.forget(path);
            *state = State::Open;
            return true;
        }
        false
    }

    /// Check a PATHS_BLOCKED report. Only a report of the current limit
    /// describes a block that can still apply.
    ///
    /// # Errors
    ///
    /// A report above the local maximum violates §4.7.
    pub fn receive_paths_blocked(
        &mut self,
        frame: &PathsBlockedFrame,
    ) -> Result<bool, ConnectionError> {
        let received = frame.maximum_path_id().get();
        if received > self.local {
            return Err(ConnectionError::BlockedLimitExceeded {
                received,
                limit: self.local,
            });
        }
        if received != self.local {
            return Ok(false);
        }
        self.request_increase(Demand::PeerBlocked);
        Ok(true)
    }

    pub(crate) fn check_limit(
        &self,
        path: PathId,
        frame_type: VarInt,
    ) -> Result<(), ConnectionError> {
        if path > self.local {
            return Err(ConnectionError::PathLimitExceeded {
                path,
                limit: self.local,
                frame_type: FrameTypeValue::of(frame_type)
                    .expect("the frame belongs to the multipath set"),
            });
        }
        Ok(())
    }

    /// Check PATH_CIDS_BLOCKED against the named path's issuing strategy.
    /// The closure is only called for a path with live connection IDs.
    ///
    /// # Errors
    ///
    /// An excessive path ID or next sequence number violates §4.7.
    pub fn receive_path_cids_blocked(
        &self,
        frame: &PathCidsBlockedFrame,
        next_sequence: impl FnOnce(PathId) -> VarInt,
    ) -> Result<bool, ConnectionError> {
        if !self.check_blocked_target(frame)? {
            return Ok(false);
        }
        crate::blocked::current(frame, next_sequence(frame.path_id().get()))
    }

    pub(crate) fn check_blocked_target(
        &self,
        frame: &PathCidsBlockedFrame,
    ) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        self.check_limit(path, frame.type_value())?;
        if self.retired(path) {
            return Ok(false);
        }
        if self.state(path).is_none() {
            crate::blocked::current(frame, VarInt::ZERO)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Whether a path ID can no longer accept new connection IDs.
    pub(crate) fn retired(&self, path: PathId) -> bool {
        match self.state(path) {
            Some(state) => state.abandoned(),
            None => path <= self.prepared_through || self.skipped.contains(&path),
        }
    }

    /// Mark the first local abandonment. Only this transition requires
    /// stopping the links and retiring the peer's IDs.
    pub fn sent_abandon(&mut self, admissions: &mut PathAdmissions, path: PathId) -> bool {
        if let Some(state @ (State::Open | State::Prepared)) = self.nodes.get_mut(&path) {
            admissions.pending.remove(&path);
            self.first_ids.forget(path);
            *state = State::AwaitingPeer;
            return true;
        }
        false
    }

    /// Record the peer's first abandonment. Use the active link's PTO or,
    /// without an active link, the link on which the frame arrived.
    ///
    /// # Errors
    ///
    /// A path ID above the advertised local maximum violates §4.
    pub fn receive_abandon(
        &mut self,
        admissions: &mut PathAdmissions,
        frame: &PathAbandonFrame,
        now: I,
        pto: Duration,
        clock: &impl sakuya_connection::clock::MonotonicClock<Instant = I>,
    ) -> Result<Abandonment, ConnectionError> {
        self.receive_abandon_with(admissions, frame, now, pto, |at, by| {
            clock.checked_add(at, by)
        })
    }

    pub(crate) fn receive_abandon_with(
        &mut self,
        admissions: &mut PathAdmissions,
        frame: &PathAbandonFrame,
        now: I,
        pto: Duration,
        checked_add: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Result<Abandonment, ConnectionError> {
        let path = frame.path_id().get();
        self.check_limit(path, frame.type_value())?;
        self.first_ids.forget(path);
        let Some(state) = self.nodes.get_mut(&path) else {
            return Ok(
                if path > self.prepared_through && self.skipped.insert(path) {
                    self.abandonments.respond(path);
                    Abandonment::Respond
                } else {
                    Abandonment::Ignore
                },
            );
        };
        let action = match state {
            State::Retaining { .. } => return Ok(Abandonment::Ignore),
            State::AwaitingPeer => Abandonment::Answered,
            State::Open | State::Prepared => Abandonment::Respond,
        };
        if action == Abandonment::Respond {
            self.abandonments.respond(path);
        }
        admissions.pending.remove(&path);
        *state = State::Retaining {
            until: pto.checked_mul(3).and_then(|by| checked_add(now, by)),
        };
        Ok(action)
    }

    /// Once the last link's settlement window has ended, remove the node
    /// when due. Only the successful removal hands outstanding packets to
    /// loss processing.
    pub fn remove_settled(&mut self, path: PathId, now: I, settle: impl FnOnce(PathId)) -> bool {
        if !matches!(self.state(path), Some(State::Retaining { until: Some(until) }) if now >= until)
        {
            return false;
        }
        self.nodes.remove(&path);
        settle(path);
        self.request_increase(Demand::Reclaimed);
        true
    }
}

#[cfg(test)]
mod tests;
