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

use core::marker::PhantomData;

use nitori_driver::{
    component::ArgsOf,
    driver::{AddChildError, Edit, HandlerFor, ReplaceChildError},
    id::Numbered,
    need::{Defer, EachChild, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{AtMostOne, KeyAddress, MoveError, NodeKind, SlotVec},
};
use nitori_driver_timer::TimerCallPriority;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    layer::EstablishedEnd,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathAdmission, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::{
        component_events::ProbePingsChanged, confirmation::HandshakeConfirmation,
        send::PendingProbePings,
    },
};

mod initial_path;
mod link_path;
mod path_entry;

pub use initial_path::{
    StartInitialPath, driver_with_initial_path, link_entry_at, start_initial_path,
};
use link_path::add_link_path;
pub use link_path::{
    __nitori_HandleRequest_LinkPath, __nitori_Reaction_ReleaseLinkEntry, LinkEntryStart,
    LinkPathBuildStart, LinkPathBuildStartOf, LinkPathRequest, LinkPathStart, RecoveryBuildStart,
    RecoveryStart, ReleaseLinkEntry,
};
pub(crate) use path_entry::entry_key;
pub use path_entry::{
    __nitori_Build_PathEntryKey, __nitori_Component_PathEntryKey, LocalAbandon, PathEntry,
    PathEntryKey, Retention, RetentionStart, SendSide,
};
use path_entry::{end_entry_if_empty, ensure_path_entry};

/// The order in which a connection's driver handles ready work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionPriority {
    /// Sending, advancing the handshake, and other ordinary work.
    Normal,
    /// The root's timer call and components woken for their deadlines.
    Timer,
    /// Processing received datagrams, which can move a deadline.
    Receive,
    /// Report the start and apply an application close before receiving.
    /// The start is queued at construction, before any such close.
    StartOrClose,
}

impl TimerCallPriority for ConnectionPriority {
    const TIMER_CALL: Self = Self::Timer;
}

/// The connection: the root.
pub struct Connection<T, L>(PhantomData<fn() -> (T, L)>);
/// The entry of a logical link: one for each logical link the connection
/// uses, built with its first link path and ended after its last.
pub struct LinkEntry<T, L>(PhantomData<fn() -> (T, L)>);
/// A logical path.
pub struct LogicalPath<T, L>(PhantomData<fn() -> (T, L)>);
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
    /// What the first link path over the logical link was asked for.
    type Start = LinkEntryStart<T::Link>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LogicalPath<T, L> {
    type Children = ::nitori_driver::nitori_hetero::List![
        SlotVec<LinkIdOf<T>, LinkPath<T, L>>,
        AtMostOne<Retention<T, L>>,
    ];
    type Request = LogicalPathRequest<LinkIdOf<T>>;
    type Handler = Self;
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
    ///
    /// The retention starts with `until` and `error` as a
    /// [`RetentionStart`], which a component of the node reads when it is
    /// built. A logical path that is gone, or already retained, builds no
    /// node, and `error` does not appear in a
    /// [`NodeStarted`](nitori_driver::react::NodeStarted) of the
    /// retention: this endpoint abandoned that path earlier.
    #[doc(hidden)]
    AddRetention {
        /// The key of the retained logical path.
        path: K,
        /// The end of the retention interval, if the clock represents it;
        /// `None` passes the interval at once.
        until: Option<I>,
        /// The error code of the peer's PATH_ABANDON frame.
        error: TransportErrorCode,
    },
    /// End the retained logical path kept under the key, with its link
    /// paths. The entry ends with it when it keeps no send side and no
    /// local abandonment. A path without a retention is left as it is.
    #[doc(hidden)]
    EndRetainedPath(K),
    /// Request one PING in a normal 1-RTT packet on the link path active
    /// when the request is handled. Requests coalesce until the PING is
    /// sealed. Leaving the active role or abandoning the path cancels it.
    /// The request grants no probe allowance and loss does not requeue it.
    ///
    /// A path with no active link path, already being abandoned or no
    /// longer sending ignores the request. There is no reply.
    PingPath {
        /// The key of the logical path.
        path: K,
    },
    /// A component of the connection abandons the path kept under the
    /// key with the error code, as the application asks for (RFC 10069
    /// §4.2.1): build the entry's local abandonment, which sends the
    /// PATH_ABANDON frame and, once written, stops the path's send side.
    ///
    /// A path with no entry, whose send side has ended, or that is
    /// already being abandoned ignores the request. The request has no
    /// reply.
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

// Scope by logical path first: the same logical link can carry several paths.
fn set_path_ping<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    path: &PathKey<L>,
    pending: bool,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    edit.lend(|steps| {
        steps.skip().skip().next(|mut entries| {
            entries.with_key(entry_key::<L, _>(path), |mut links| {
                for (_, nitori_hetero::list_pat![role, pings, notify]) in links.iter_mut() {
                    if matches!(role, LinkPathRole::Active) {
                        if pings.set_requested(pending).is_some() {
                            notify.defer();
                        }
                        break;
                    }
                }
            });
        });
    });
}

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    HandleRequest<Self, ConnectionPriority> for Connection<T, L>
{
    // Look for paths across the connection. The role selects LinkPath
    // members, since LinkEntry also has LinkIdOf<T> as its key type.
    type Needs = SequentialNeeds<
        nitori_hetero::List![
            Mut<LogicalPathAdmissions<L>>,
            Under<
                HandshakeConfirmation,
                nitori_hetero::List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>],
            >,
            EachChild<HandshakeConfirmation, PathEntryKey<L>,
                Under<PathEntryKey<L>, nitori_hetero::List![
                    Ref<LinkPathRole<InstantOf<T>>>, Mut<PendingProbePings>, Defer<ProbePingsChanged>,
                ]>,
            >,
        ],
    >;

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: <Self as NodeKind>::Request,
    ) {
        match request {
            ConnectionRequest::InstallPathEntry(key) => {
                if edit.lend(|steps| {
                    steps
                        .next(|admissions| {
                            admissions
                                .installations
                                .as_mut()
                                .is_some_and(|keys| keys.remove(&key))
                        })
                        .0
                }) {
                    ensure_path_entry(&mut edit, &key);
                }
            }
            ConnectionRequest::AddLogicalPath(key) => {
                if !edit.lend(|steps| {
                    steps
                        .next(|admissions| {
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
                        })
                        .0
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
                set_path_ping(&mut edit, &key, false);
                // An earlier end of the whole entry, or of the send side,
                // already satisfies the request.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&key) else {
                    return;
                };
                entry.end::<SendSide<T, L>, _>(&(), ());
                end_entry_if_empty(&mut edit, &key);
            }
            ConnectionRequest::AddRetention { path, until, error } => {
                // A path already ended, or retained by an earlier
                // abandonment, keeps what it has.
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&path) else {
                    return;
                };
                let Some(mut logical) = entry.child::<LogicalPath<T, L>, _>(&()) else {
                    return;
                };
                match logical.add_at::<Retention<T, L>, _>(
                    (),
                    RetentionStart { until, error },
                    ConnectionPriority::Normal,
                ) {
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
            ConnectionRequest::PingPath { path } => {
                let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&path) else {
                    return;
                };
                if entry.child::<SendSide<T, L>, _>(&()).is_some()
                    && entry.child::<LocalAbandon<T, L>, _>(&()).is_none()
                {
                    set_path_ping(&mut edit, &path, true);
                }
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
                set_path_ping(&mut edit, &path, false);
            }
            ConnectionRequest::AnswerAbandon(key) => {
                set_path_ping(&mut edit, &key, false);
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
                let in_use = edit.lend(|steps| {
                    steps
                        .skip()
                        .next(|paths| {
                            paths
                                .iter()
                                .any(|(_, nitori_hetero::list_pat![key, _])| key == &link)
                        })
                        .0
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
                ConnectionRequest::PingPath { .. }
                | ConnectionRequest::AbandonPath { .. }
                | ConnectionRequest::AnswerAbandon(_) => {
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
