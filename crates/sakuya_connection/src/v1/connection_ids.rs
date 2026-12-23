//! The connection's destination IDs live on a path entry's send side. A
//! peer can disclose IDs before a logical path or receiver exists. The
//! first such frame builds the strategy in the connection's factory state,
//! processes it immediately, then requests installation of that same
//! instance. The send side, with the strategy and its reset tokens, ends
//! when the path is abandoned; what still refers to the path then finds
//! no destination and does nothing.
//!
//! A logical path keeps its own local issuance strategy. Only the initial
//! path consumes the handshake registrations. Additional paths bind their
//! own weak posting handle before receiving their first issuance event.
//!
//! A client's destination strategy starts with the CID the client chose.
//! The strategy learns
//! the connection ID the peer chose for the handshake once: the Source
//! Connection ID of the first Initial packet that opens from the peer (RFC
//! 9000 §7.2), whether a server's first flight was read before the
//! connection was made or by the receiving call. The handshake checks it
//! and the client's first destination IDs ([`InitialDestinationConnectionIds`])
//! against the peer's transport parameters (§7.3). The receiver still needs
//! [`PeerHandshakeConnectionId`] for long headers until the connection ends.
//!
//! The open node keeps the [`ConnectionResetTokenRegistry`]. Each
//! link path makes its [`LinkPathResetTokenRegistrar`] from it when it is
//! built, for its link's peer and its logical path's
//! [`StatelessResetSignal`], and tells the strategy when it is added and
//! when it ends.

pub mod delivery;
pub(super) mod driver;
pub(super) mod initial_destination_driver;
pub(super) mod local_driver;
#[doc(hidden)]
pub mod receive_driver;
pub(super) mod reset_token_driver;
pub(super) mod timer;

use crate::connection_id::factory::{
    ConnectionIdFactory, LocalConnectionIdFactory, LocalConnectionIdStart,
    PendingDestinationStrategies,
};
pub use crate::v1::state_choices::ConnectionIdFactoryOf;
use crate::v1::state_choices::StateMakerChoices;
use core::fmt;
use std::sync::Arc;

use bytes::Bytes;

use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameters,
        preferred_address::{PreferredAddress, PreferredAddressFamilies},
    },
};

use super::{
    Choices, Side, component_events::DestinationConnectionIdsChanged,
    parameters::LocalTransportParameters, stateless_reset::StatelessResetSignal,
};
use crate::v1::{DestinationConnectionIdStrategyOf, LocalConnectionIdStrategyOf};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    component_event::Happened,
    connection_id::{
        DestinationConnectionIdStrategy, NewConnectionId,
        local::{
            ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
            LocalConnectionIdStrategy, RetiredByPeerViolationError,
        },
        reset_token::{ResetTokenRegistrar, ResetTokenRegistry},
        violation::NewConnectionIdViolationError,
    },
};
use sakuya_link::Link;

/// The peer of a link of the choices `T`.
pub type PeerOf<T> = <<T as ConnectionChoices>::Link as Link>::Peer;

/// The registrar each link path of the choices `T` makes from the
/// connection's registry.
pub type ResetTokenRegistrarOf<T> =
    <<T as StateMakerChoices>::ResetTokenRegistry as ResetTokenRegistry<
        PeerOf<T>,
        Arc<StatelessResetSignal>,
    >>::Registrar;

/// What keeps a connection ID the issuer of the choices `T` issued
/// registered with routing, until it is dropped.
pub type LocalConnectionIdRegistrationOf<T> =
    <<T as StateMakerChoices>::ConnectionIdIssuer as ConnectionIdIssuer>::Registration;

/// Clonable settings used to create a single factory for this connection.
pub type ConnectionIdFactoryConfigOf<T> = <ConnectionIdFactoryOf<T> as ConnectionIdFactory>::Config;

/// The running factory and the peer strategies awaiting installation
/// at the end of the current loan. One instance per connection.
pub struct ConnectionIdFactoryState<F, K, D> {
    factory: F,
    pending: PendingDestinationStrategies<K, D>,
}

impl<F, K, D> ConnectionIdFactoryState<F, K, D> {
    /// Borrow this connection's factory to decide which paths to prepare.
    #[doc(hidden)]
    pub fn factory_mut(&mut self) -> &mut F {
        &mut self.factory
    }
}

/// The factory state for the choices and path keys of this composition.
pub type ConnectionIdFactoryStateOf<T, P> = ConnectionIdFactoryState<
    ConnectionIdFactoryOf<T>,
    crate::share::PathKey<P>,
    DestinationConnectionIdStrategyOf<T>,
>;

/// The first of this side's connection IDs, as the connection was made
/// with it, kept during the handshake: the Source Connection ID of the
/// long headers this side sends, and the transport parameters' Initial
/// Source Connection ID (RFC 9000 §7.3).
///
/// A connection that chose a zero-length connection ID for this side has
/// no stateless reset token for it (RFC 9000 §5.1, §10.3); any other has
/// the one it was issued with, which a server sends as its
/// `stateless_reset_token` (§18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub enum FirstLocalConnectionId {
    /// This side chose a zero-length connection ID.
    ZeroLength,
    /// A connection ID issued with its stateless reset token.
    Issued {
        /// The connection ID.
        id: NonEmptyCid,
        /// Its stateless reset token.
        reset_token: StatelessResetToken,
    },
}

impl FirstLocalConnectionId {
    /// The connection ID, of zero length when this side chose none.
    pub fn id(&self) -> ConnectionId {
        match self {
            Self::ZeroLength => ConnectionId::EMPTY,
            Self::Issued { id, .. } => id.get(),
        }
    }

    /// Its stateless reset token, if it has one.
    pub fn reset_token(&self) -> Option<StatelessResetToken> {
        match self {
            Self::ZeroLength => None,
            Self::Issued { reset_token, .. } => Some(*reset_token),
        }
    }
}

/// What issues this side's connection IDs after the first, `C`, kept in the
/// open node and lent to the events of the local connection ID
/// strategy, with the registration of the first local connection ID with
/// routing until the first logical path's strategy takes it.
///
/// The connection is made with one ([`StateConnectionArgs::local_connection_id_issuer`](super::state_args::StateConnectionArgs::local_connection_id_issuer)),
/// which the open node takes from its start.
///
/// A server may issue the preferred address ID before building the connection
/// node, so acceptance can fail when the address is required. This ID has
/// sequence number 1 (RFC 9000 §5.1.1). It and its stateless reset
/// token go into the parameter, and the first logical path's strategy takes
/// it with its registration. A connection that issues no other connection
/// ID, with a zero-length one or without the first one's registration,
/// sends no preferred address (§18.2); nor does a client, which never sends
/// one.
pub struct LocalConnectionIdIssuer<C: ConnectionIdIssuer> {
    /// `None` only in the start once the open node took the issuer.
    issuer: Option<C>,
    first_registration: Option<C::Registration>,
    /// The connection ID of the preferred address, until the first logical
    /// path's strategy takes it.
    preferred: Option<PreferredRegistration<C::Registration>>,
}

struct PreferredRegistration<R> {
    addresses: PreferredAddressFamilies,
    issued: Result<IssuedConnectionId<R>, ConnectionIdGenerationError>,
}

impl<C: ConnectionIdIssuer> LocalConnectionIdIssuer<C> {
    /// `issuer`, with `first_registration`, the registration of the first
    /// local connection ID: `Some` when that connection ID is
    /// [`Issued`](FirstLocalConnectionId::Issued), and then the local
    /// connection ID strategy keeps it; `None` for a zero-length one, whose
    /// registration by its local end whoever made the connection keeps. A
    /// connection whose first local connection ID was issued and is made
    /// without its registration issues no other, as one with a zero-length
    /// connection ID; a registration given with a zero-length one is
    /// dropped.
    pub fn new(issuer: C, first_registration: Option<C::Registration>) -> Self {
        Self {
            issuer: Some(issuer),
            first_registration,
            preferred: None,
        }
    }

    /// Move the issuer and the registration out into a new value, leaving
    /// this one empty.
    fn moved(&mut self) -> Self {
        Self {
            issuer: self.issuer.take(),
            first_registration: self.first_registration.take(),
            preferred: self.preferred.take(),
        }
    }

    pub(super) fn issuer(&self) -> &C {
        // The open node took ownership during its own construction.
        self.issuer.as_ref().expect("the open node owns the issuer")
    }

    /// The issuer, to lend to an event of the local connection ID strategy.
    pub fn issuer_mut(&mut self) -> &mut C {
        // Only the consumed start is left without its issuer.
        self.issuer
            .as_mut()
            .expect("the open node keeps its connection ID issuer")
    }

    /// The registration of the first local connection ID, the first time
    /// it is asked for; `None` afterwards.
    fn take_first_registration(&mut self) -> Option<C::Registration> {
        self.first_registration.take()
    }

    /// The connection ID of the preferred address, the first time it is
    /// asked for; `None` afterwards, and without one.
    fn take_preferred(&mut self) -> Option<IssuedConnectionId<C::Registration>> {
        self.preferred.take()?.issued.ok()
    }

    /// Reserve the preferred address ID before the server commits to accepting
    /// this connection. Subsequent calls return the original outcome.
    ///
    /// # Errors
    ///
    /// Returns the generation failure when the parameter cannot be supplied.
    /// A best-effort server can still use the issuer and the handshake ID.
    pub fn prepare_preferred_address(
        &mut self,
        addresses: PreferredAddressFamilies,
    ) -> Result<(), ConnectionIdGenerationError> {
        if self.preferred.is_none() {
            let issued = self.issuer_mut().issue();
            self.preferred = Some(PreferredRegistration { addresses, issued });
        }
        match &self.preferred {
            Some(PreferredRegistration {
                issued: Err(reason),
                ..
            }) => Err(*reason),
            _ => Ok(()),
        }
    }

    fn configure_preferred_address(
        &mut self,
        role: Role,
        first_local: FirstLocalConnectionId,
        slots: &mut TransportParameterSlots,
    ) -> Result<(), ConnectionIdGenerationError> {
        let mut parameters = TransportParameters::<Bytes>::new();
        parameters.known = *slots;
        let slot = parameters.slot_mut::<PreferredAddress, _>();
        let requested = slot.take();
        *slots = parameters.known;
        if role != Role::Server
            || !matches!(first_local, FirstLocalConnectionId::Issued { .. })
            || self.first_registration.is_none()
        {
            return Ok(());
        }
        // Direct driver users can supply the address through the parameter.
        // The endpoint already requested its ID before returning the driver.
        if let Some(requested) = requested {
            self.prepare_preferred_address(requested.addresses)?;
        }
        if let Some(preferred) = &self.preferred {
            let issued = preferred.issued.as_ref().map_err(|reason| *reason)?;
            parameters.set(PreferredAddress {
                addresses: preferred.addresses,
                connection_id: issued.id,
                stateless_reset_token: issued.token,
            });
            *slots = parameters.known;
        }
        Ok(())
    }
}

/// The routing registration `R` a server's connection starts with, under the
/// destination connection ID of the client's first Initial packets.
///
/// The connection node keeps it, apart from the datagram receiver it leads
/// to, and revokes it once neither Initial nor 0-RTT packets are read any
/// more, the last ones that can carry that connection ID (RFC 9000 §7.2),
/// unless it began to close before. The end of its first logical path revokes
/// it in any case. A client's connection has none.
pub struct InitialDestinationRegistration<R>(Option<R>);

impl<R> InitialDestinationRegistration<R> {
    pub(super) fn new(registration: Option<R>) -> Self {
        Self(registration)
    }

    /// Drops the registration, which revokes it.
    fn revoke(&mut self) {
        drop(self.0.take());
    }

    /// Whether the connection keeps a registration.
    pub fn is_registered(&self) -> bool {
        self.0.is_some()
    }
}

impl<R> fmt::Debug for InitialDestinationRegistration<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InitialDestinationRegistration")
            .field(&self.is_registered())
            .finish()
    }
}

impl<C: ConnectionIdIssuer> fmt::Debug for LocalConnectionIdIssuer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalConnectionIdIssuer")
            .field("first_registration", &self.first_registration.is_some())
            .field("preferred", &self.preferred.is_some())
            .finish_non_exhaustive()
    }
}

/// The Destination Connection IDs of the client's first Initial packets,
/// kept during the handshake: what the transport parameters state of
/// them is checked against, or made from (RFC 9000 §7.3). A server knows
/// them when the connection is made; a client learns the Retry's when it
/// goes on after one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct InitialDestinationConnectionIds {
    made_with: ConnectionId,
    before_retry: Option<ConnectionId>,
}

impl InitialDestinationConnectionIds {
    /// The one the connection was made with, which the Initial keys are
    /// derived from: the one a client chose, or the one a server found in
    /// the first datagrams.
    pub fn made_with(&self) -> ConnectionId {
        self.made_with
    }

    pub(in crate::v1) fn made_with_ref(&self) -> &ConnectionId {
        &self.made_with
    }

    /// The client's first one: the one before a Retry, when the server
    /// sent one before the connection was made or the client went on after
    /// one; the one the connection was made with otherwise. It is the
    /// `original_destination_connection_id` a server sends.
    pub fn original(&self) -> ConnectionId {
        self.before_retry.unwrap_or(self.made_with)
    }

    /// The Source Connection ID of the Retry: the one a server sent before
    /// the connection was made, which is the one the connection was made
    /// with, or the one a client went on after. It is the
    /// `retry_source_connection_id` a server sends. `None` without a Retry.
    pub fn retry_source(&self) -> Option<ConnectionId> {
        self.before_retry.map(|_| self.made_with)
    }

    /// A client went on after a Retry whose Source Connection ID is
    /// `source`: its Initial keys are derived from it now, and its first
    /// one is the original (RFC 9000 §7.3).
    pub(super) fn retried(&mut self, source: ConnectionId) {
        self.before_retry = Some(self.made_with);
        self.made_with = source;
    }
}

/// The Source Connection ID of the first Initial packet opened from the
/// peer, kept until the connection ends: the connection ID the
/// peer chose for the handshake, which its `initial_source_connection_id`
/// must state (RFC 9000 §7.2, §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, nitori_driver::id::Numbered)]
pub struct PeerHandshakeConnectionId(Option<ConnectionId>);

impl PeerHandshakeConnectionId {
    /// The connection ID, once an Initial packet from the peer opened.
    pub fn get(&self) -> Option<ConnectionId> {
        self.0
    }

    /// An Initial packet from the peer with the Source Connection ID `id`
    /// opened; only the first counts.
    pub(super) fn opened(&mut self, id: ConnectionId) {
        self.0.get_or_insert(id);
    }
}

/// The connection ID this side puts in the Source Connection ID of its
/// long headers, kept in the connection node: the first local connection
/// ID ([`FirstLocalConnectionId`]), fixed from the connection's making,
/// whatever its paths issue on 1-RTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LocalHandshakeConnectionId(ConnectionId);

impl LocalHandshakeConnectionId {
    pub(super) fn new(first: &FirstLocalConnectionId) -> Self {
        Self(first.id())
    }

    /// The connection ID, of zero length when this side chose none.
    pub fn get(&self) -> ConnectionId {
        self.0
    }
}

/// What the connection holds to register the reset tokens of the peer's
/// connection IDs, kept in the connection node.
pub struct ConnectionResetTokenRegistry<R>(R);

impl<R> fmt::Debug for ConnectionResetTokenRegistry<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionResetTokenRegistry")
            .finish_non_exhaustive()
    }
}

// ---- the path entry's send side and its prepared logical path ----

/// The peer strategy on a path entry's send side.
pub struct PathDestinationConnectionIds<D> {
    destination: D,
    handshake_known: bool,
    /// Whether the send side ends after the current loan.
    ending: bool,
}

/// Local issuance exists only while the logical path exists. Pre-reserving
/// a peer ID does not construct this state or allocate a receive area.
pub struct PathLocalConnectionIds<Lo, Target> {
    delivery: delivery::Destination<Target>,
    local_strategy: Lo,
    peer_limit_told: PeerLimitTold,
    confirmation_told: bool,
}

/// Which `active_connection_id_limit` of the peer the local strategy was
/// told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerLimitTold {
    /// None: the strategy holds the protocol's minimum of 2.
    NotYet,
    /// The remembered one, which a client's 0-RTT keeps to (RFC 9000
    /// §7.4.1).
    Remembered,
    /// The one of this connection's handshake.
    Known,
}

impl<D> fmt::Debug for PathDestinationConnectionIds<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathDestinationConnectionIds")
            .field("handshake_known", &self.handshake_known)
            .field("ending", &self.ending)
            .finish_non_exhaustive()
    }
}

impl<D> PathDestinationConnectionIds<D> {
    /// The destination connection ID strategy.
    pub fn destination(&self) -> &D {
        &self.destination
    }

    /// The destination connection ID strategy, to tell it of an event or to
    /// choose a datagram's connection ID with.
    pub fn destination_mut(&mut self) -> &mut D {
        &mut self.destination
    }

    /// The send side ends after the current loan, as when the peer has
    /// abandoned its path (RFC 10069 §3.4). The frames for the path's
    /// connection IDs that the rest of the loan receives, such as those
    /// later in the packet that carried the abandonment, are ignored as
    /// after the send side has ended (§4).
    #[doc(hidden)]
    pub fn end_after_loan(&mut self) {
        self.ending = true;
    }

    /// Whether the send side ends after the current loan
    /// ([`end_after_loan`](Self::end_after_loan)).
    #[doc(hidden)]
    pub fn ends_after_loan(&self) -> bool {
        self.ending
    }

    /// The peer chose `id` for the handshake; only the first time counts
    /// (RFC 9000 §7.2). What happened, when the destination strategy
    /// reports that this changed its queries.
    #[must_use = "what happened is to be published in the lend"]
    pub(super) fn handshake_connection_id<Id, I, R>(
        &mut self,
        id: ConnectionId,
    ) -> Option<Happened<DestinationConnectionIdsChanged>>
    where
        D: DestinationConnectionIdStrategy<Id, I, R>,
        R: ResetTokenRegistrar,
    {
        if self.handshake_known {
            return None;
        }
        self.handshake_known = true;
        self.destination
            .on_handshake_connection_id(id)
            .then(Happened::new)
    }
}

impl<Lo, Target> PathLocalConnectionIds<Lo, Target> {
    /// The local connection ID strategy.
    pub fn local_strategy(&self) -> &Lo {
        &self.local_strategy
    }

    /// The local connection ID strategy, to tell it of an event or to
    /// write its NEW_CONNECTION_ID frames with.
    pub fn local_strategy_mut(&mut self) -> &mut Lo {
        &mut self.local_strategy
    }
}

/// Destination IDs and handshake facts for one path entry.
pub type PathDestinationConnectionIdsOf<T> =
    PathDestinationConnectionIds<DestinationConnectionIdStrategyOf<T>>;

/// The local issuance state of a prepared logical path.
pub type PathLocalConnectionIdsOf<T> = PathLocalConnectionIds<
    LocalConnectionIdStrategyOf<T>,
    <T as super::MakerChoices>::PathDelivery,
>;

fn initial_local_ids<T: Choices>(
    factory: &mut ConnectionIdFactoryOf<T>,
    first_local: Option<FirstLocalConnectionId>,
    issuer: &mut LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
) -> PathLocalConnectionIdsOf<T> {
    let first_issued = match first_local {
        Some(FirstLocalConnectionId::Issued { id, reset_token }) => issuer
            .take_first_registration()
            .map(|registration| IssuedConnectionId {
                id,
                token: reset_token,
                registration,
            }),
        Some(FirstLocalConnectionId::ZeroLength) | None => None,
    };
    let start = match first_issued {
        Some(first) => LocalConnectionIdStart::Initial {
            first,
            preferred: issuer.take_preferred(),
        },
        None => LocalConnectionIdStart::Disabled,
    };
    let local_strategy = LocalConnectionIdFactory::<
        LinkIdOf<T>,
        InstantOf<T>,
        LocalConnectionIdRegistrationOf<T>,
    >::create_local(factory, start);
    PathLocalConnectionIds {
        delivery: delivery::Destination::Initial,
        local_strategy,
        peer_limit_told: PeerLimitTold::NotYet,
        confirmation_told: false,
    }
}

fn initial_peer_ids<T: Choices>(
    mut destination: DestinationConnectionIdStrategyOf<T>,
    made_with: ConnectionId,
) -> PathDestinationConnectionIdsOf<T> {
    if let Some(id) = <T::Side as Side>::initial_destination_connection_id(made_with) {
        DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_handshake_connection_id(
            &mut destination,
            id,
        );
    }
    PathDestinationConnectionIds {
        destination,
        handshake_known: false,
        ending: false,
    }
}

fn path_handshake_connection_id<T: Choices>(
    ids: &mut PathDestinationConnectionIdsOf<T>,
    peer: &mut PeerHandshakeConnectionId,
    id: ConnectionId,
) {
    peer.opened(id);
    // The path entry is still being built. Other components see its IDs
    // once the node starts.
    drop(ids.handshake_connection_id::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>(id));
}

// ---- the strategies' events that retire and issue connection IDs ----

// ---- the link path ----

/// The registrar of a link path's reset tokens: for its link's peer, and
/// for resets of its logical path.
pub struct LinkPathResetTokenRegistrar<R> {
    registrar: R,
    peer_switched_local_id: bool,
}

impl<R> fmt::Debug for LinkPathResetTokenRegistrar<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkPathResetTokenRegistrar")
            .finish_non_exhaustive()
    }
}

impl<R> LinkPathResetTokenRegistrar<R> {
    /// The registrar, to lend to the destination connection ID strategy.
    pub fn registrar_mut(&mut self) -> &mut R {
        &mut self.registrar
    }
}

/// The connection ID of this side's that the peer last sent to on a link
/// path; `None` before the link path processed a packet, and always on a
/// connection whose connection IDs are zero-length, between which the peer
/// never switches.
///
/// The logical path's receiving call compares each processed packet's
/// Destination Connection ID with it, and with the active link path's for a
/// new link path's first packet: a change goes to the local connection ID
/// strategy ([`LocalConnectionIdStrategy::on_used_by_peer`]) and tells the
/// migration policy whether the peer switched (RFC 9000 §9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalConnectionIdUsedByPeer(Option<ConnectionId>);

impl LocalConnectionIdUsedByPeer {
    /// The connection ID, once the peer sent to one on the link path.
    pub fn get(&self) -> Option<ConnectionId> {
        self.0
    }

    /// The peer sent to `id` on the link path.
    pub(super) fn set(&mut self, id: ConnectionId) {
        self.0 = Some(id);
    }
}
