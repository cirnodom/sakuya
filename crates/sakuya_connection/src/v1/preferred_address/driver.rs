//! Migrate the client after handshake confirmation.

use crate::kind::PathEntryKey;
use core::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::pin,
    task::{Poll, Waker},
};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, ClockOf, Composition, Declared, LoanHost, LoanNeeds},
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Cap, Clock, Members, Mut, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeStarted, Point, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::list::{List0, list_pat};
use sakuya_link::Link;
use sakuya_wire::parts::{List, Lookup};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest, LinkPathStart},
    part::{BaseTransportParameterPosition, DriverPart},
    role::LinkPathRole,
    share::{InitialLogicalPathKey, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, EventsOf, MakerChoices, MigrationPolicyOf,
        Part,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        confirmation::{HandshakeConfirmation, HandshakePhase},
        connection_ids::{LocalHandshakeConnectionId, PathDestinationConnectionIdsOf},
        events::{ConnectionEventSink, ConnectionEvents},
        key_phase::KeyPhaseNumbers,
        link::LinkClone,
        migration::{
            MigrationPolicy, PreferredAddressContext, SwitchRecovery,
            rules::{ConnectionMigrationOf, LinkPathMigrationOf},
        },
        parameters::PeerTransportParameters,
        socket_link_connector::{ConnectionSocketLinkConnector, SocketLinkConnector},
    },
};

use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
    },
};

mod learning;

#[doc(hidden)]
#[nitori_driver::reexport_declarations(Reaction)]
pub use learning::{LearnPeerIdsOnPathStart, LearnPreferredAddressIdWithNeeds};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PreferredAddressMigration;
}

/// The wake for the logical path's migration call, or the candidate it requested.
pub struct PreferredAddressMigration<Id>(MigrationState<Id>);

enum MigrationState<Id> {
    Idle,
    Waiting(Waker),
    StartingLink(Id),
}

impl<Id> Numbered for PreferredAddressMigration<Id> {
    type Number = <number::PreferredAddressMigration as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PreferredAddressMigration<LinkIdOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(MigrationState::Idle)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PreferredAddressMigration<LinkIdOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Poll pending preferred address migration after confirmation or closure.
pub struct WakePreferredAddressMigration<T, E>(PhantomData<fn() -> (T, E)>);

#[nitori_driver::export_needs(export)]
impl<T, E> Reaction<E> for WakePreferredAddressMigration<T, E>
where
    T: Choices,
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = Under<DatagramAcceptance, Mut<PreferredAddressMigration<LinkIdOf<T>>>>;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        for (_, state) in paths.iter_mut() {
            if let MigrationState::Waiting(waker) = &state.0 {
                waker.wake_by_ref();
                state.0 = MigrationState::Idle;
            }
        }
    }
}

/// Register the switch before any receive or send call can use the candidate.
pub struct AwaitPreferredAddressValidation<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<NodeStarted<kind::LinkPath<T, P>>>
    for AwaitPreferredAddressValidation<T, P>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<PreferredAddressMigration<LinkIdOf<T>>>,
        OwnKey<LinkIdOf<T>>,
        Mut<LinkPathMigrationOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![preferred, link, migration]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: (),
    ) {
        if matches!(&preferred.0, MigrationState::StartingLink(expected) if expected == &link) {
            migration.await_validation(SwitchRecovery::New);
            preferred.0 = MigrationState::Idle;
        }
    }
}

type PreferredAddressSlot<P> = <P as BaseTransportParameterPosition<PreferredAddress>>::Index;

/// Migrate a logical path to the server’s preferred address.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct PreferredAddressMigrationWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

macro_rules! preferred_address_needs {
    ([$($fields:tt)+]) => {
        type PreferredAddressNeeds<T, P, Q> = List![$($fields)+];

        #[nitori_driver::export_needs(export)]
        impl<Q, T, P> CallKind<Q, kind::LogicalPath<T, P>> for PreferredAddressMigrationWithNeeds<T, P>
        where
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            T: Choices<Clock: 'static>,
            P: ConnectionErrorsOf
                + InitialLogicalPathKey
                + PartStarts<T, P>
                + ParametersOf<TransportParameterSpace>
                + BaseTransportParameterPosition<PreferredAddress>
                + 'static,
            TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
            T::SocketLinkConnector: SocketLinkConnector<T::Link>,
            MigrationPolicyOf<T>:
                MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
            EventsOf<T, P>: 'static,
        {
            type Needs = List![$($fields)+];
            type Plan = Declared<Self>;
            type Op = FollowPreferredAddress<T, P>;

            fn start(_: &mut crate::start::InitialPathStartOf<T, P>) -> Self::Op {
                FollowPreferredAddress::new()
            }
        }
    };
}

preferred_address_needs! { [
        Mut<PreferredAddressMigration<LinkIdOf<T>>>,
        // The send side, a sibling of the logical path, holds both.
        Under<PathEntryKey<P>, List![Mut<ConnectionMigrationOf<T>>, Ref<PathDestinationConnectionIdsOf<T>>]>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Cap<HandshakePhase>,
        Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        Ref<ConnectionSocketLinkConnector<<T as MakerChoices>::SocketLinkConnector>>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<ClockOf<Q>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
        Under<KeyPhaseNumbers, List![OwnKey<LinkIdOf<T>>, Ref<LinkPathRole<InstantOf<T>>>]>,
        Under<DatagramAcceptance, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
        Ref<LocalHandshakeConnectionId>,
] }

/// Connect to the preferred address using the connection’s socket.
#[doc(hidden)]
#[call]
pub async fn follow_preferred_address<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + InitialLogicalPathKey
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<PreferredAddress>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    T::SocketLinkConnector: SocketLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    W: CallFamily<
            C = PreferredAddressMigrationWithNeeds<T, P>,
            K = kind::LogicalPath<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
{
    migrate_to_offered_address::<T, P, W>(host).await;
}

async fn migrate_to_offered_address<T, P, W>(host: &mut impl LentAccess<Family = W>)
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf
        + InitialLogicalPathKey
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<PreferredAddress>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>> + 'static,
    T::SocketLinkConnector: SocketLinkConnector<T::Link>,
    MigrationPolicyOf<T>:
        MigrationPolicy<<T::Link as Link>::Local, <T::Link as Link>::Peer, InstantOf<T>>,
    EventsOf<T, P>: 'static,
    W: CallFamily<
            K = kind::LogicalPath<T, P>,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        >,
    W::C: CallKind<W::Q, W::K, Needs = PreferredAddressNeeds<T, P, W::Q>>,
{
    host.with(|mut view| view.set_wake_priority(ConnectionPriority::Normal));
    let offered =
        poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![
                    state, sides, closing, confirmed, peer, _, _, _, _, path, _, _, local
                ] = view.needs();
                // The preferred address CID belongs to the initial path (RFC 10069 §2.2).
                if path != &P::initial_key() || closing.is_written() {
                    state.0 = MigrationState::Idle;
                    return Poll::Ready(None);
                }
                if *confirmed != HandshakeConfirmation::Confirmed {
                    state.0 = MigrationState::Waiting(cx.waker().clone());
                    return Poll::Pending;
                }
                state.0 = MigrationState::Idle;
                let offered = peer
                    .iter()
                    .next()
                    .and_then(|(_, parameters)| parameters.known())
                    .and_then(|slots| *Lookup::<_, PreferredAddressSlot<P>>::get(slots))
                    .map(|preferred| preferred.addresses);
                // An abandoned path has no send side, and does not migrate.
                Poll::Ready(offered.filter(|_| {
                    sides.iter().next().is_some() && local.get() != ConnectionId::EMPTY
                }))
            })
        })
        .await;
    let Some(offered) = offered else {
        return;
    };

    let mut failed = Vec::new();
    while let Some((address, connect)) = host.with(|mut view| {
        let list_pat![_, sides, _, _, _, connector, _, _, _, _, links, entries, _] = view.needs();
        // An abandoned path no longer migrates.
        let (_, list_pat![migration, _]) = sides.iter_mut().next()?;
        let address =
            migration
                .policy_mut()
                .choose_preferred_address(&PreferredAddressContext {
                    offered: &offered,
                    failed: &failed,
                })?;
        if failed.contains(&address) {
            return None;
        }
        let active = links
            .iter()
            .find_map(|(_, list_pat![id, role])| (**role == LinkPathRole::Active).then_some(id))?;
        let beside = entries
            .iter()
            .find_map(|(_, list_pat![id, entry])| (id == active).then_some(entry))?;
        Some((
            address,
            connector.connector().connect_beside(&beside.0, address),
        ))
    }) {
        let mut connect = pin!(connect);
        let result = poll_fn(|cx| {
            let closed = host.with(|mut view| {
                let list_pat![state, _, closing, _, _, _, _, _, _, _, _, _, _] = view.needs();
                if closing.is_written() {
                    state.0 = MigrationState::Idle;
                    true
                } else {
                    state.0 = MigrationState::Waiting(cx.waker().clone());
                    false
                }
            });
            if closed {
                return Poll::Ready(None);
            }
            let result = connect.as_mut().poll(cx);
            if result.is_ready() {
                host.with(|mut view| {
                    let list_pat![state, _, _, _, _, _, _, _, _, _, _, _, _] = view.needs();
                    state.0 = MigrationState::Idle;
                });
            }
            result.map(Some)
        })
        .await;
        match result {
            None => return,
            Some(Ok(link)) => {
                host.with(|mut view| {
                    let list_pat![state, sides, _, _, _, _, _, _, requests, path, links, _, _] =
                        view.needs();
                    // The path may have been abandoned while the link
                    // connected: it takes no candidate (RFC 10069 §3.4).
                    if sides.is_empty() {
                        return;
                    }
                    let id = link.id().clone();
                    if links.iter().any(|(_, list_pat![key, _])| key == &id) {
                        return;
                    }
                    state.0 = MigrationState::StartingLink(id.clone());
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        ConnectionRequest::AddLinkPath {
                            path: path.clone(),
                            link: id,
                            start: LinkPathStart {
                                link,
                                role: LinkPathRole::Candidate,
                                // A new server address needs a fresh destination connection ID.
                                peer_switched_local_id: true,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: false,
                            },
                        },
                    ));
                });
                return;
            }
            Some(Err(error)) => {
                host.with(|mut view| {
                    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
                        let list_pat![_, _, _, _, _, _, events, clock, _, _, _, _, _] =
                            view.needs();
                        if let Some(events) = events.active() {
                            events.preferred_address_connect_failed(clock.now(), address, &error);
                        }
                    }
                });
                failed.push(address);
            }
        }
    }
}
