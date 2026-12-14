//! The kinds of node of a connection's tree as the nitori driver runs it,
//! and the requests each kind handles.
//!
//! The connection is the root. Under it are the established layer (at most
//! one), the entries of the logical links by link and the path entries by
//! key. An entry keeps at most one logical path, which keeps its link
//! paths by link and at most one retention, and at most one send side and
//! at most one local abandonment beside it. A link path keeps at most one
//! recovery layer. The connection creates a logical link's
//! entry before the first path over that link and releases the entry when
//! no path uses it.
//!
//! Every kind is generic over the choices `T` and the list of parts `L`:
//! the key of a logical path follows from the parts
//! ([`PathKey`]), the identity of a link and the
//! instants of a link path's role from the choices.
//!
//! A kind handles the requests for its own subtree: the connection adds
//! and ends the established layer and logical paths, adds link paths,
//! releases unused link entries, and ends itself. A logical path ends
//! its link paths and moves a recovery layer
//! between them; a link path adds and ends its recovery layer. The
//! handlers ignore requests made obsolete by shutdown or prior edits.
//! Violations of the connection's structural invariants stop the driver,
//! as does exhaustion of the process-wide node serials. A new logical
//! path starts its calls at receive priority; other children start at
//! normal priority.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::{ClockOf, Composition, PartsOf},
    component::ArgsOf,
    driver::{
        AddChildError, Driver, Edit, HandlerFor, OperateError, ReplaceChildError, ScopedOperation,
    },
    id::Numbered,
    need::{At, EmptyPos, Members, Mut, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeEnding, Reaction},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{AtMostOne, KeyAddress, KeyRoute, KindFor, MoveError, NodeKind, SlotVec},
};
use nitori_driver_timer::TimerCallPriority;
use sakuya_link::Link;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    layer::EstablishedEnd,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathAdmission, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::{confirmation::HandshakeConfirmation, link::LinkClone},
};

/// The order in which a connection's driver handles ready work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionPriority {
    /// Sending, advancing the handshake, and other ordinary work.
    Normal,
    /// The root's timer call and components woken for their deadlines.
    Timer,
    /// Processing received datagrams, which can move a deadline.
    Receive,
}

impl TimerCallPriority for ConnectionPriority {
    const TIMER_CALL: Self = Self::Timer;
}

/// The connection: the root.
pub struct Connection<T, L>(PhantomData<fn() -> (T, L)>);
/// The entry of a logical link: one for each logical link the connection
/// uses, built with its first link path and ended after its last.
pub struct LinkEntry<T, L>(PhantomData<fn() -> (T, L)>);
/// The connection's persistent entry for a logical path key. Its peer
/// connection IDs can arrive before a receiver is needed. The logical
/// path, once prepared, and the send side are its children; each has the
/// unit key.
pub struct PathEntry<T, L>(PhantomData<fn() -> (T, L)>);
/// A logical path.
pub struct LogicalPath<T, L>(PhantomData<fn() -> (T, L)>);
/// The send side of a path entry, beside its logical path: the peer's
/// connection IDs for the path and their deadlines. It exists from the
/// peer's first connection ID or the local preparation, whichever comes
/// first, until the path is abandoned. The path can send only while it
/// exists, and it is never built again for the same key.
pub struct SendSide<T, L>(PhantomData<fn() -> (T, L)>);
/// The retention of a logical path the peer abandoned: a child of the
/// logical path, at most one, built on the peer's first PATH_ABANDON with
/// the end of the retention interval. Once the interval has passed, the
/// logical path ends with its last link path, and the entry with it when
/// its send side has ended too.
pub struct Retention<T, L>(PhantomData<fn() -> (T, L)>);
/// This endpoint's abandonment of a path entry's path: a child of the
/// entry, at most one, from the decision to abandon the path, its own or
/// in answer to the peer's, until the packet carrying its PATH_ABANDON is
/// acknowledged. It starts with the error code of the frame. The entry
/// stays while it, the logical path or the send side does.
pub struct LocalAbandon<T, L>(PhantomData<fn() -> (T, L)>);
/// A link path: a logical path over one logical link.
pub struct LinkPath<T, L>(PhantomData<fn() -> (T, L)>);
/// The established layer: a child of the connection, at most one, with
/// what the connection has once the peer's transport parameters are
/// known, until it starts closing.
pub struct Established<T, L>(PhantomData<fn() -> (T, L)>);
/// The recovery layer: a child of a link path, at most one, with the link
/// path's loss recovery while the link path is in use.
pub struct Recovery<T, L>(PhantomData<fn() -> (T, L)>);

mod numbers {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LogicalPathAdmissions;

    #[derive(Numbered)]
    pub struct PathEntryKey;

    // A composition uses the same choices and parts for all ten kinds.
    // Each of its kinds has a number independent of those parameters.
    macro_rules! number_kinds {
        ($($kind:ident),* $(,)?) => {$(
            #[derive(Numbered)]
            pub struct $kind;

            impl<T, L> Numbered for super::$kind<T, L> {
                type Number = <$kind as Numbered>::Number;
            }
        )*};
    }

    number_kinds!(
        Connection,
        LinkEntry,
        PathEntry,
        LogicalPath,
        LinkPath,
        Established,
        Recovery,
        SendSide,
        Retention,
        LocalAbandon
    );
}

/// The path key on the permanent entry. A prepared logical path has the
/// unit key and borrows this component from its parent.
pub struct PathEntryKey<P: LogicalPathKeys>(pub PathKey<P>);

/// `key` as the key type that an `EachChild` scope over the connection's
/// path entries looks a child up with.
///
/// This works around a nitori limit: `Scope::with_key` takes the key type
/// of the scope's lend position, `<<I as Pos>::Scope as ScopeSource>::Key`,
/// and the needs that call it are generic over that position `I`. nitori
/// gives no bound that equates the position's key type with the key of the
/// child store the scope walks, so `PathKey<P>` cannot be passed as it is.
///
/// The keys agree by construction: the connection keeps its `PathEntry`
/// children in a `SlotVec<PathKey<P>, _>`, whatever path the loan is lent
/// from, and every caller scopes those children. A scope over another
/// store fails the downcast on its first lookup, which every caller's
/// tests reach.
///
/// It goes once nitori lets a need state its scope's key type, for example
/// with a bound `<I::Scope as ScopeSource>::Key = PathKey<P>` that the
/// lend position satisfies, or a `with_key` that takes the child store's
/// key: the callers then pass `key` itself.
pub(crate) fn entry_key<P: LogicalPathKeys, K: 'static>(key: &PathKey<P>) -> &K {
    (key as &dyn core::any::Any)
        .downcast_ref()
        .expect("the path-entry scope uses logical path keys")
}

impl<P: LogicalPathKeys> Numbered for PathEntryKey<P> {
    type Number = <numbers::PathEntryKey as Numbered>::Number;
}

impl<P: LogicalPathKeys + 'static> nitori_driver::need::AtTarget for PathEntryKey<P> {
    type Count = nitori_driver::need::ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Build<O, L, PathEntry<T, P>> for PathEntryKey<P>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
    type BuildNeeds = OwnKey<PathKey<P>>;
    fn build<I: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        key: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(key)
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Component<O, L, PathEntry<T, P>> for PathEntryKey<P>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
}

impl<T, P> LogicalPath<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The prepared logical path belonging to this path key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        Self::below(key, KeyAddress::here())
    }

    /// Address a descendant relative to this logical path's entry.
    pub fn below<N>(
        key: PathKey<P>,
        below: KeyAddress<Self, N>,
    ) -> KeyAddress<Connection<T, P>, N> {
        KeyAddress::below::<PathEntry<T, P>, _, _>(key, KeyAddress::below::<Self, _, _>((), below))
    }
}

impl<T, P> SendSide<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The send side belonging to this path key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        KeyAddress::below::<PathEntry<T, P>, _, _>(key, KeyAddress::child::<Self, _>(()))
    }
}

impl<T, P> Retention<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The retention of the logical path belonging to this path key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        LogicalPath::<T, P>::below(key, KeyAddress::child::<Self, _>(()))
    }
}

impl<T, P> LocalAbandon<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The local abandonment of the path kept under this key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        KeyAddress::below::<PathEntry<T, P>, _, _>(key, KeyAddress::child::<Self, _>(()))
    }
}

/// Path reservations held at the connection until the driver processes
/// their requests. Installation of a destination strategy does not
/// authorize a receive queue or any local issuance.
pub struct LogicalPathAdmissions<L: LogicalPathKeys> {
    /// Permissions to construct the logical path itself.
    pub paths: L::Admission,
    // Shutdown invalidates both kinds of queued construction.
    pub(crate) installations: Option<alloc::collections::BTreeSet<PathKey<L>>>,
}

impl<L: LogicalPathKeys> Numbered for LogicalPathAdmissions<L> {
    type Number = <numbers::LogicalPathAdmissions as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> nitori_driver::component::Build<O, L, Connection<T, Parts>>
    for LogicalPathAdmissions<Parts>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + PartStarts<T, Parts> + 'static,
{
    fn build<P: Pos>(
        _: &mut ConnectionStartOf<T, Parts>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self {
            paths: Default::default(),
            installations: Some(Default::default()),
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, Parts> nitori_driver::component::Component<O, L, Connection<T, Parts>>
    for LogicalPathAdmissions<Parts>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    Parts: LogicalPathKeys + PartStarts<T, Parts> + 'static,
{
}

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for Connection<T, L>
{
    type Children = ::nitori_driver::nitori_hetero::List![
        AtMostOne<Established<T, L>>,
        SlotVec<LinkIdOf<T>, LinkEntry<T, L>>,
        SlotVec<PathKey<L>, PathEntry<T, L>>,
    ];
    type Start = ConnectionStartOf<T, L>;
    type Request = ConnectionRequest<PathKey<L>, LinkIdOf<T>, T::Link, InstantOf<T>>;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkEntry<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The connection's clone of the logical link, from the first link
    /// path over it, taken once by the entry's link component.
    type Start = Option<T::Link>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for PathEntry<T, L> {
    type Children = ::nitori_driver::nitori_hetero::List![
        AtMostOne<LogicalPath<T, L>>,
        AtMostOne<SendSide<T, L>>,
        AtMostOne<LocalAbandon<T, L>>,
    ];
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for SendSide<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LocalAbandon<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The error code of the PATH_ABANDON frame.
    type Start = TransportErrorCode;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LogicalPath<T, L> {
    type Children = ::nitori_driver::nitori_hetero::List![
        SlotVec<LinkIdOf<T>, LinkPath<T, L>>,
        AtMostOne<Retention<T, L>>,
    ];
    type Request = LogicalPathRequest<LinkIdOf<T>>;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Retention<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The end of the retention interval; `None` if the clock cannot
    /// represent it, and the interval does not pass.
    type Start = Option<InstantOf<T>>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkPath<T, L> {
    type Children = ::nitori_driver::nitori_hetero::List![AtMostOne<Recovery<T, L>>];
    /// The request handler attaches the parent path key to the request's
    /// [`LinkPathStart`] before construction.
    type Start = LinkPathBuildStartOf<T, L>;
    type Request = LinkPathRequest;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Established<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    type EndReason = EstablishedEnd;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Recovery<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The request handler pairs the supplied [`RecoveryStart`] with the
    /// link from the entry under the enclosing link path's key.
    type Start = RecoveryBuildStart<T::Link>;
}

/// What a link path starts from, which whoever asks for it gives; its
/// logical path and its logical link are its keys.
///
/// `Lk` is the link type, `I` an instant of the connection's clock.
#[derive(Clone, Debug)]
pub struct LinkPathStart<Lk, I> {
    /// The connection's clone of the logical link. A new entry takes its
    /// own clone when this is the first path over the link. The start value
    /// is dropped after the path starts, including when the entry already exists.
    pub link: Lk,
    /// The role the link path starts in: [`LinkPathRole::Active`] for the
    /// connection's first link path, which the handshake runs over.
    pub role: LinkPathRole<I>,
    /// Whether the peer, on this link path, uses another of this side's
    /// connection IDs than on the link path it came from; when it does
    /// not, RFC 9000 §9.5 lets this side keep its connection ID towards the
    /// new remote address. `false` for the connection's first link path.
    pub peer_switched_local_id: bool,
}

/// Inputs prepared by the connection before building a link path.
///
/// The request handler sets the private path key from the parent it edits.
/// Builders consume the request's initial state without choosing that key.
#[doc(hidden)]
pub struct LinkPathBuildStart<K, Lk, I> {
    path: K,
    /// Starting link and state from the request.
    pub initial: LinkPathStart<Lk, I>,
}

impl<K, Lk, I> LinkPathBuildStart<K, Lk, I> {
    /// The key of the parent that creates this path.
    pub fn path(&self) -> &K {
        &self.path
    }
}

/// The construction input for a link path of this connection.
///
/// This type is internal to driver construction. Callers supply
/// [`LinkPathStart`] in [`ConnectionRequest::AddLinkPath`].
#[doc(hidden)]
pub type LinkPathBuildStartOf<T, P> =
    LinkPathBuildStart<PathKey<P>, <T as ConnectionChoices>::Link, InstantOf<T>>;

/// Inputs prepared by a link path before building its recovery layer.
///
/// The handler obtains the private link from the entry that matches the
/// path's key. Builders can read that link and consume the supplied RTT.
/// Callers supply a [`RecoveryStart`] in [`LinkPathRequest::AddRecovery`].
#[doc(hidden)]
pub struct RecoveryBuildStart<Lk> {
    link: Lk,
    /// RTT measured before construction, if available.
    pub initial_rtt: Option<Duration>,
}

impl<Lk> RecoveryBuildStart<Lk> {
    /// The link held by the entry at the link path's key.
    pub fn link(&self) -> &Lk {
        &self.link
    }
}

/// The payload of [`LinkPathRequest::AddRecovery`].
#[derive(Clone, Debug, Default)]
pub struct RecoveryStart {
    /// The RTT measured before the layer is built: for a link path whose
    /// new address was validated, the interval between sending a
    /// PATH_CHALLENGE and receiving its PATH_RESPONSE on it (RFC 9002
    /// §6.2.2); `None` for the connection's first link path.
    pub initial_rtt: Option<Duration>,
}

/// Structural changes handled by the connection. `K` is the key of a
/// logical path, `Id` identifies a logical link, `Lk` is the type of the
/// link and `I` is an instant of the connection's clock.
///
/// The hidden variants are for extension parts, such as multipath's: they
/// change a path entry as the protocol's abandonment does, and a host that
/// sent them would end or keep a path without its PATH_ABANDON (RFC 10069
/// §3.4).
#[derive(Clone, Debug)]
pub enum ConnectionRequest<K, Id, Lk, I> {
    /// Install a peer strategy if its reservation is still live: build the
    /// entry with its send side, unless the entry already exists.
    #[doc(hidden)]
    InstallPathEntry(K),
    /// Build the logical path kept under the key. An absent entry is built
    /// first, with its send side.
    AddLogicalPath(K),
    /// End the entry kept under the key: its logical path with the link
    /// paths, and its send side.
    EndLogicalPath(K),
    /// End the send side kept under the key: the path no longer sends.
    /// The entry ends with it when it keeps no logical path and no local
    /// abandonment.
    #[doc(hidden)]
    EndSendSide(K),
    /// Build the retention of the logical path kept under the key, ending
    /// at `until`, unless the path is gone or already retained.
    #[doc(hidden)]
    AddRetention {
        /// The key of the retained logical path.
        path: K,
        /// The end of the retention interval, if the clock represents it;
        /// `None` passes the interval at once.
        until: Option<I>,
    },
    /// End the retained logical path kept under the key, with its link
    /// paths. The entry ends with it when it keeps no send side and no
    /// local abandonment. A path without a retention is left as it is.
    #[doc(hidden)]
    EndRetainedPath(K),
    /// This endpoint abandons the path kept under the key with the error
    /// code: build the entry's local abandonment, unless the path has no
    /// entry, no longer sends, or is already being abandoned.
    #[doc(hidden)]
    AbandonPath {
        /// The key of the abandoned path.
        path: K,
        /// The error code of the PATH_ABANDON frame.
        error: TransportErrorCode,
    },
    /// Answer the peer's abandonment of the path kept under the key with
    /// a local abandonment, unless the path already has one or has ended
    /// its send side for an earlier abandonment. An absent entry is built
    /// for the answer alone, without a send side.
    #[doc(hidden)]
    AnswerAbandon(K),
    /// The PATH_ABANDON of the path kept under the key was acknowledged:
    /// end its local abandonment. The entry ends with it when it keeps no
    /// logical path and no send side.
    #[doc(hidden)]
    EndLocalAbandon(K),
    /// Build a link path, creating its logical link entry first if needed.
    /// A path whose send side has ended, abandoned, builds none: the
    /// request is dropped.
    AddLinkPath {
        /// The logical path under which to build the link path.
        path: K,
        /// The logical link that carries the path.
        link: Id,
        /// The link path's initial state, including the link to clone if
        /// the connection needs a new entry.
        start: LinkPathStart<Lk, I>,
    },
    /// End the link's entry if no remaining link path uses it.
    ReleaseEntryIfUnused(Id),
    /// Build the established layer.
    AddEstablished,
    /// End the established layer: the connection closes, drains or ends.
    EndEstablished,
    /// The server rejected the client's 0-RTT: end the established layer,
    /// whose end actions are told [`EstablishedEnd::ZeroRttRejected`], and
    /// build a new one in its place at once, so that nothing in between
    /// sees the handshake completed with the rejected layer still there.
    /// Requires an established layer to replace.
    RebuildEstablished,
    /// End the connection: every node, from the bottom up, at once.
    EndConnection,
}
// Build a path entry's local abandonment. An earlier abandonment of the
// same path already supplies the frame.
macro_rules! add_local_abandon {
    ($entry:ident, $T:ty, $L:ty, $error:expr) => {
        match $entry.add_at::<LocalAbandon<$T, $L>, _>((), $error, ConnectionPriority::Normal) {
            Ok(()) | Err(AddChildError::Occupied { .. }) => {}
            Err(AddChildError::SerialsExhausted { .. }) => {
                panic!("process-wide node serials exhausted")
            }
        }
    };
}

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    HandleRequest<Self, ConnectionPriority> for Connection<T, L>
{
    // Look for paths across the connection. The role selects LinkPath
    // members, since LinkEntry also has LinkIdOf<T> as its key type.
    type Needs = nitori_hetero::List![
        Mut<LogicalPathAdmissions<L>>,
        Under<
            HandshakeConfirmation,
            nitori_hetero::List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>],
        >,
    ];

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: <Self as NodeKind>::Request,
    ) {
        match request {
            ConnectionRequest::InstallPathEntry(key) => {
                if edit.lend(|nitori_hetero::list_pat![admissions, _]| {
                    admissions
                        .installations
                        .as_mut()
                        .is_some_and(|keys| keys.remove(&key))
                }) {
                    ensure_path_entry(&mut edit, &key);
                }
            }
            ConnectionRequest::AddLogicalPath(key) => {
                if !edit.lend(|nitori_hetero::list_pat![admissions, _]| {
                    let Some(keys) = &mut admissions.installations else {
                        return false;
                    };
                    if !admissions.paths.admit(&key) {
                        return false;
                    }
                    // Preparation may precede the queued installation. The
                    // entry's build takes the same staged strategy either way.
                    keys.remove(&key);
                    true
                }) {
                    return;
                }
                ensure_path_entry(&mut edit, &key);
                let mut entry = edit
                    .child::<PathEntry<T, L>, _>(&key)
                    .expect("the path entry was just ensured in this edit");
                match entry.add_at::<LogicalPath<T, L>, _>((), (), ConnectionPriority::Receive) {
                    Ok(()) => {}
                    Err(AddChildError::Occupied { .. }) => {
                        panic!("logical path key is already occupied")
                    }
                    Err(AddChildError::SerialsExhausted { .. }) => {
                        panic!("process-wide node serials exhausted")
                    }
                }
            }
            ConnectionRequest::EndLogicalPath(key) => {
                // Edit::end ensures the key is empty. An absent path already
                // satisfies the request, including a reservation with no child.
                if let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) {
                    entry.end::<LogicalPath<T, L>, _>(&(), ());
                }
                edit.end::<PathEntry<T, L>, _>(&key, ());
            }
            ConnectionRequest::EndSendSide(key) => {
                // An earlier end of the whole entry, or of the send side,
                // already satisfies the request.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) else {
                    return;
                };
                entry.end::<SendSide<T, L>, _>(&(), ());
                end_entry_if_empty(&mut edit, &key);
            }
            ConnectionRequest::AddRetention { path, until } => {
                // A path already ended, or retained by an earlier
                // abandonment, keeps what it has.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&path) else {
                    return;
                };
                let Some(mut logical) = entry.child::<LogicalPath<T, L>, _>(&()) else {
                    return;
                };
                match logical.add_at::<Retention<T, L>, _>((), until, ConnectionPriority::Normal) {
                    Ok(()) | Err(AddChildError::Occupied { .. }) => {}
                    Err(AddChildError::SerialsExhausted { .. }) => {
                        panic!("process-wide node serials exhausted")
                    }
                }
            }
            ConnectionRequest::EndRetainedPath(key) => {
                // The retention and the last link path can each queue the
                // end, and an earlier end already satisfies it.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) else {
                    return;
                };
                let retained = entry
                    .child::<LogicalPath<T, L>, _>(&())
                    .is_some_and(|mut logical| logical.child::<Retention<T, L>, _>(&()).is_some());
                if !retained {
                    return;
                }
                entry.end::<LogicalPath<T, L>, _>(&(), ());
                end_entry_if_empty(&mut edit, &key);
            }
            ConnectionRequest::AbandonPath { path, error } => {
                // Only a path that still sends can start abandoning; a
                // peer's abandonment ended the send side and answered it.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&path) else {
                    return;
                };
                if entry.child::<SendSide<T, L>, _>(&()).is_none() {
                    return;
                }
                add_local_abandon!(entry, T, L, error);
            }
            ConnectionRequest::AnswerAbandon(key) => {
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) else {
                    edit.add::<PathEntry<T, L>, _>(key.clone(), ())
                        .expect("a vacant entry is built once, barring node serial exhaustion");
                    let mut entry = edit
                        .child::<PathEntry<T, L>, _>(&key)
                        .expect("the path entry was just built in this edit");
                    add_local_abandon!(entry, T, L, TransportErrorCode::NO_ERROR);
                    return;
                };
                // Without its send side, the path has already sent, or is
                // answering, an earlier abandonment.
                if entry.child::<SendSide<T, L>, _>(&()).is_some() {
                    add_local_abandon!(entry, T, L, TransportErrorCode::NO_ERROR);
                }
            }
            ConnectionRequest::EndLocalAbandon(key) => {
                // Acknowledgments of several copies can each queue the end.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) else {
                    return;
                };
                entry.end::<LocalAbandon<T, L>, _>(&(), ());
                end_entry_if_empty(&mut edit, &key);
            }
            ConnectionRequest::AddLinkPath { path, link, start } => {
                // An abandoned path admits no link path: its send side has
                // ended, and with it any link path, candidate or switch back
                // (RFC 10069 §3.4). A request made before the abandonment,
                // such as a connect that completes after it, is dropped.
                let abandoned = edit
                    .child::<PathEntry<T, L>, _>(&path)
                    .is_some_and(|mut entry| entry.child::<SendSide<T, L>, _>(&()).is_none());
                if !abandoned {
                    add_link_path(&mut edit, path, link, start);
                }
            }
            ConnectionRequest::ReleaseEntryIfUnused(link) => {
                let in_use = edit.lend(|nitori_hetero::list_pat![_, paths]| {
                    paths
                        .iter()
                        .any(|(_, nitori_hetero::list_pat![key, _])| key == &link)
                });
                if !in_use {
                    // Several paths on the link can end in one edit. The
                    // first release removes the entry, and the rest find
                    // it gone and still unused.
                    edit.end::<LinkEntry<T, L>, _>(&link, ());
                }
            }
            ConnectionRequest::AddEstablished => {
                match edit.add_at::<Established<T, L>, _>((), (), ConnectionPriority::Normal) {
                    Ok(()) => {}
                    Err(AddChildError::Occupied { .. }) => {
                        panic!("established layer already exists")
                    }
                    Err(AddChildError::SerialsExhausted { .. }) => {
                        panic!("process-wide node serials exhausted")
                    }
                }
            }
            ConnectionRequest::EndEstablished => {
                // The connection can close before it establishes a layer.
                // With the layer absent, there is nothing to shut down.
                edit.end::<Established<T, L>, _>(&(), EstablishedEnd::ConnectionClosed);
            }
            ConnectionRequest::RebuildEstablished => {
                match edit.replace_at::<Established<T, L>, _>(
                    (),
                    (),
                    EstablishedEnd::ZeroRttRejected,
                    ConnectionPriority::Normal,
                ) {
                    Ok(()) => {}
                    Err(ReplaceChildError::NoChild { .. }) => {
                        // client_finish_driver only queues the rebuild while the
                        // close record is unwritten, so closing has not ended the layer.
                        panic!("a rebuild request needs the established layer it replaces")
                    }
                    Err(ReplaceChildError::SerialsExhausted { .. }) => {
                        panic!("process-wide node serials exhausted")
                    }
                }
            }
            ConnectionRequest::EndConnection => edit.end_self(()),
        }
    }

    fn undelivered<R: NodeKind>(request: NodeRequest<R, Self>, reason: UndeliveredReason) {
        match reason {
            UndeliveredReason::NoNode => {
                panic!("a connection request lost its root without the root ending in this batch")
            }
            UndeliveredReason::EndedThisBatch => match request.request {
                ConnectionRequest::ReleaseEntryIfUnused(_) => {
                    // The path queued this release while the root was ending.
                    // The link entry has since ended with the rest of the tree.
                }
                ConnectionRequest::EndLogicalPath(_)
                | ConnectionRequest::EndSendSide(_)
                | ConnectionRequest::EndRetainedPath(_)
                | ConnectionRequest::EndLocalAbandon(_)
                | ConnectionRequest::EndEstablished
                | ConnectionRequest::EndConnection => {
                    // Another shutdown request already ended the whole tree.
                }
                ConnectionRequest::InstallPathEntry(_) | ConnectionRequest::AddLogicalPath(_) => {
                    // Shutdown can overtake a deferred preparation. No receiver
                    // has been allocated and the root's reservations are gone.
                }
                ConnectionRequest::AddRetention { .. } => {
                    // Shutdown ended the logical path the retention was for.
                }
                ConnectionRequest::AbandonPath { .. } | ConnectionRequest::AnswerAbandon(_) => {
                    // Shutdown ended every path: nothing more is sent.
                }
                ConnectionRequest::AddEstablished => {
                    panic!("cannot add an established layer after the connection ended")
                }
                ConnectionRequest::AddLinkPath { .. } => {
                    panic!("cannot add a link path after the connection ended")
                }
                ConnectionRequest::RebuildEstablished => {
                    panic!("cannot rebuild the established layer after the connection ended")
                }
            },
            UndeliveredReason::DriverDropped => {
                // The driver will deliver no further requests.
            }
            reason => panic!("unhandled undelivered reason for a connection request: {reason:?}"),
        }
    }
}

// An entry ends once it keeps none of its children.
fn end_entry_if_empty<T, L, P>(edit: &mut Edit<'_, Connection<T, L>, P>, key: &PathKey<L>)
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(key) else {
        return;
    };
    if entry.child::<LogicalPath<T, L>, _>(&()).is_none()
        && entry.child::<SendSide<T, L>, _>(&()).is_none()
        && entry.child::<LocalAbandon<T, L>, _>(&()).is_none()
    {
        edit.end::<PathEntry<T, L>, _>(key, ());
    }
}

// A new entry starts with its send side. An existing entry keeps the send
// side it has: one that ended is not built again.
fn ensure_path_entry<T, L, P>(edit: &mut Edit<'_, Connection<T, L>, P>, key: &PathKey<L>)
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    if edit.child::<PathEntry<T, L>, _>(key).is_some() {
        return;
    }
    edit.add::<PathEntry<T, L>, _>(key.clone(), ())
        .expect("a vacant entry is built once, barring node serial exhaustion");
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(key)
        .expect("the path entry was just built in this edit");
    match entry.add_at::<SendSide<T, L>, _>((), (), ConnectionPriority::Normal) {
        Ok(()) => {}
        Err(AddChildError::Occupied { .. }) => {
            unreachable!("a new path entry has no send side")
        }
        Err(AddChildError::SerialsExhausted { .. }) => {
            panic!("process-wide node serials exhausted")
        }
    }
}

fn add_link_path<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    path: PathKey<L>,
    link: LinkIdOf<T>,
    start: LinkPathStart<T::Link, InstantOf<T>>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(&path)
        .expect("cannot add a link path without its logical path (missing entry)");
    let mut parent = entry
        .child::<LogicalPath<T, L>, _>(&())
        .expect("cannot add a link path without its logical path");
    assert!(
        parent.child::<LinkPath<T, L>, _>(&link).is_none(),
        "link path key is already occupied"
    );

    if edit.child::<LinkEntry<T, L>, _>(&link).is_none() {
        match edit.add_at::<LinkEntry<T, L>, _>(
            link.clone(),
            Some(start.link.clone()),
            ConnectionPriority::Normal,
        ) {
            Ok(()) => {}
            Err(AddChildError::Occupied { .. }) => {
                panic!("link entry key must remain vacant until the entry is added")
            }
            Err(AddChildError::SerialsExhausted { .. }) => {
                panic!("process-wide node serials exhausted")
            }
        }
    }
    // Adding the sibling entry can enqueue requests, but the driver
    // applies them after this edit. The same parent and vacant key remain.
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(&path)
        .expect("cannot add a link path without its logical path (missing entry)");
    let mut parent = entry
        .child::<LogicalPath<T, L>, _>(&())
        .expect("the logical path must remain present while adding its link entry");
    match parent.add_at::<LinkPath<T, L>, _>(
        link,
        LinkPathBuildStart {
            path,
            initial: start,
        },
        ConnectionPriority::Normal,
    ) {
        Ok(()) => {}
        Err(AddChildError::Occupied { .. }) => panic!("link path key is already occupied"),
        Err(AddChildError::SerialsExhausted { .. }) => {
            panic!("process-wide node serials exhausted")
        }
    }
}

/// The connection's reaction to a link path ending. The release request
/// runs after the edit, when the connection can check which paths remain.
pub struct ReleaseLinkEntry<T, L>(PhantomData<fn() -> (T, L)>);

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    Reaction<NodeEnding<LinkPath<T, L>>> for ReleaseLinkEntry<T, L>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Requests<NodeRequest<kind::Connection<T, L>, kind::Connection<T, L>>>
    ];

    fn run<P: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![link, requests]: View<'_, Self::Needs, P>,
        _: (),
    ) {
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::ReleaseEntryIfUnused(link),
        ));
    }
}

/// What a logical path is asked: its link paths ended, and a recovery
/// layer moved between them. `Id` identifies a logical link.
#[derive(Clone, Debug)]
pub enum LogicalPathRequest<Id> {
    /// End the link path over the link; the entry of its logical link ends
    /// after the last link path over it.
    EndLinkPath(Id),
    /// Move the recovery layer of the link path over `from`, by value, to
    /// the link path over `to`, which has none.
    MoveRecovery {
        /// The logical link of the link path it is on.
        from: Id,
        /// The logical link of the link path it goes to.
        to: Id,
    },
}
#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> HandleRequest<Self, ConnectionPriority>
    for LogicalPath<T, L>
{
    type Needs = nitori_hetero::List![];

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: LogicalPathRequest<LinkIdOf<T>>,
    ) {
        match request {
            LogicalPathRequest::EndLinkPath(link) => {
                // Expiry, validation, and shutdown can each queue an end.
                // An earlier end already removed the path and its recovery.
                edit.end::<LinkPath<T, L>, _>(&link, ());
            }
            LogicalPathRequest::MoveRecovery { from, to } => {
                match edit.move_grandchild::<LinkPath<T, L>, _, Recovery<T, L>, _>(&from, &(), &to)
                {
                    Ok(()) => {}
                    Err(MoveError::NoSource) => {
                        panic!("recovery move source has no recovery layer")
                    }
                    Err(MoveError::NoDestination) => {
                        panic!("recovery move destination link path does not exist")
                    }
                    Err(MoveError::Occupied { .. }) => {
                        panic!("recovery move destination already has a recovery layer")
                    }
                }
            }
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, Self>, reason: UndeliveredReason) {
        match reason {
            UndeliveredReason::EndedThisBatch => {
                // Shutdown already ended the logical path and its whole
                // subtree. There is no link path to end or recovery to move.
            }
            UndeliveredReason::NoNode => {
                panic!("a logical path request must name a live path in its batch")
            }
            UndeliveredReason::DriverDropped => {
                // The driver will deliver no further requests.
            }
            reason => panic!("unhandled undelivered reason for a logical path request: {reason:?}"),
        }
    }
}

/// What a link path is asked: its recovery layer added and ended.
#[derive(Clone, Debug)]
pub enum LinkPathRequest {
    /// Build the recovery layer with the supplied initial RTT, if any.
    AddRecovery(RecoveryStart),
    /// End the recovery layer.
    EndRecovery,
}

/// Requests to build the initial logical path, its active link and recovery.
#[doc(hidden)]
pub type StartInitialPath<T, P> = ::nitori_driver::nitori_hetero::List![
    Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>,
    Requests<NodeRequest<Connection<T, P>, LinkPath<T, P>>>,
];

/// Build the driver and start its first active path in a single request batch.
///
/// If a root-start reaction already ended the connection, the ended driver is
/// returned as it is.
#[doc(hidden)]
pub fn driver_with_initial_path<Q, T, P, Scope>(
    clock: ClockOf<Q>,
    start: <Q::Root as NodeKind>::Start,
    args: ArgsOf<PartsOf<Q>>,
    path: PathKey<P>,
    link: T::Link,
) -> Driver<Q>
where
    Q: Composition<Root = Connection<T, P>, Priority = ConnectionPriority>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Connection<T, P>: KindFor<PartsOf<Q>>,
    Scope: for<'a> ScopedOperation<
            Q,
            Connection<T, P>,
            View<'a> = View<'a, StartInitialPath<T, P>, EmptyPos>,
        >,
{
    let mut driver = Driver::new(clock, start, args, ConnectionPriority::Normal);
    match driver.run_scoped::<Connection<T, P>, Scope, _>(&KeyAddress::here(), |requests| {
        start_initial_path::<T, P, EmptyPos>(requests, path, link);
    }) {
        Ok(Some(())) | Err(OperateError::Ended) => driver,
        // A panic in `Driver::new` unwinds out of it, so a fresh driver has not
        // panicked, and a driver that has not ended still has its root.
        Ok(None) | Err(OperateError::Panicked) => {
            unreachable!("a fresh driver that has not ended has its root")
        }
    }
}

/// Build the first path and recovery before the driver is first polled.
#[doc(hidden)]
pub fn start_initial_path<T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![root_requests, link_requests]: View<
        '_,
        StartInitialPath<T, P>,
        I,
    >,
    path: PathKey<P>,
    link: T::Link,
) where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let id = link.id().clone();
    let root = KeyAddress::<Connection<T, P>, Connection<T, P>>::here();
    let active = LogicalPath::<T, P>::below(
        path.clone(),
        KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(id.clone()),
    );
    root_requests.push(NodeRequest::new(
        root.clone(),
        ConnectionRequest::AddLogicalPath(path.clone()),
    ));
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: id,
            start: LinkPathStart {
                link,
                role: LinkPathRole::Active,
                peer_switched_local_id: false,
            },
        },
    ));
    link_requests.push(NodeRequest::new(
        active,
        LinkPathRequest::AddRecovery(RecoveryStart::default()),
    ));
}

/// Selects the entry kept under the link path's link key.
#[doc(hidden)]
pub fn link_entry_at<T, P>(
    from: &KeyRoute<Connection<T, P>>,
) -> KeyAddress<Connection<T, P>, LinkEntry<T, P>>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    use nitori_driver::driver::child_key_step;

    let entry = child_key_step::<Connection<T, P>, PathEntry<T, P>, _>(from)
        .expect("a link-entry loan must start below a path entry");
    let path = child_key_step::<PathEntry<T, P>, LogicalPath<T, P>, _>(entry.below)
        .expect("a link-entry loan must start below a logical path");
    let link = child_key_step::<LogicalPath<T, P>, LinkPath<T, P>, _>(path.below)
        .expect("a link-entry loan must start at or below a link path");
    KeyAddress::child::<LinkEntry<T, P>, _>(link.key.clone())
}

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> HandleRequest<Self, ConnectionPriority>
    for LinkPath<T, L>
{
    #[rustfmt::skip]
    type Needs = At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>;

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: LinkPathRequest,
    ) {
        match request {
            LinkPathRequest::AddRecovery(start) => {
                // Link paths keep their same-key entry live until they end.
                let link = edit.lend(|entry| entry.0.clone());
                let start = RecoveryBuildStart {
                    link,
                    initial_rtt: start.initial_rtt,
                };
                match edit.add_at::<Recovery<T, L>, _>((), start, ConnectionPriority::Normal) {
                    Ok(()) => {}
                    Err(AddChildError::Occupied { .. }) => {
                        panic!("recovery layer already exists on the link path")
                    }
                    Err(AddChildError::SerialsExhausted { .. }) => {
                        panic!("process-wide node serials exhausted")
                    }
                }
            }
            LinkPathRequest::EndRecovery => {
                // An earlier recovery move can already have removed the
                // layer. The closing path can continue without recovery.
                edit.end::<Recovery<T, L>, _>(&(), ());
            }
        }
    }

    fn undelivered<R: NodeKind>(request: NodeRequest<R, Self>, reason: UndeliveredReason) {
        match reason {
            UndeliveredReason::EndedThisBatch => match request.request {
                LinkPathRequest::AddRecovery(_) | LinkPathRequest::EndRecovery => {
                    // Validation or shutdown already ended the link path and
                    // its children. There is no recovery layer to add or end.
                }
            },
            UndeliveredReason::NoNode => match request.request {
                LinkPathRequest::AddRecovery(_) => {
                    panic!("recovery add request targets a nonexistent link path")
                }
                LinkPathRequest::EndRecovery => {
                    panic!("recovery end request targets a nonexistent link path")
                }
            },
            UndeliveredReason::DriverDropped => {
                // The driver will deliver no further requests.
            }
            reason => panic!("unhandled undelivered reason for a link path request: {reason:?}"),
        }
    }
}
