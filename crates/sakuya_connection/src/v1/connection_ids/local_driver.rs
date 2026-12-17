//! Deliver the handshake's issuance limits and confirmation to path-local CID strategies.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    need::{Cap, Defer, EachChild, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::ActiveConnectionIdLimit,
    },
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::local::LocalConnectionIdStrategy,
    kind,
    part::BaseTransportParameterPosition,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, MakerChoices,
        close_request::DatagramAcceptance,
        component_events::{
            HandshakeConfirmed, LocalConnectionIdsChanged, PeerTransportParametersKnown,
            ZeroRttRejected,
        },
        confirmation::{HandshakeConfirmation, HandshakePhase},
        input::LogicalPathInput,
        parameters::PeerTransportParameters,
        state_choices::StateMakerChoices,
    },
};

use super::{
    LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf, PathLocalConnectionIdsOf,
    PeerLimitTold,
    delivery::{Destination, PathDelivery},
    timer::ConnectionIdDeadlinesChanged,
};

type ActiveConnectionIdLimitSlot<P> =
    <P as BaseTransportParameterPosition<ActiveConnectionIdLimit>>::Index;

type Update<T, P> = SequentialNeeds<
    List![
        List![
            Mut<PathLocalConnectionIdsOf<T>>,
            Under<DatagramAcceptance, List![
                Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
            ]>,
            Cap<HandshakePhase>,
            Defer<ConnectionIdDeadlinesChanged>,
        ],
        Fire<LocalConnectionIdsChanged>,
    ],
>;

trait LocalIdInputPoint: for<'a> ReactionPoint<Payload<'a> = ()> {
    const REJECTED: bool = false;

    fn confirmation(current: HandshakeConfirmation) -> HandshakeConfirmation {
        current
    }
}

impl LocalIdInputPoint for PeerTransportParametersKnown {}
impl LocalIdInputPoint for HandshakeConfirmed {
    fn confirmation(_: HandshakeConfirmation) -> HandshakeConfirmation {
        HandshakeConfirmation::Confirmed
    }
}
impl LocalIdInputPoint for ZeroRttRejected {
    const REJECTED: bool = true;
}

type LocalIdReactionTypes<T, P, E> = fn() -> (T, P, E);

/// Refresh the local CID strategies when handshake inputs change.
#[doc(hidden)]
pub struct RefreshLocalConnectionIds<T, P, E>(PhantomData<LocalIdReactionTypes<T, P, E>>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for RefreshLocalConnectionIds<T, P, E>
where
    T: Choices,
    P: LogicalPathKeys
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<ActiveConnectionIdLimit>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
    E: LocalIdInputPoint,
{
    type Needs = EachChild<
        DatagramAcceptance,
        PathEntryKey<P>,
        EachChild<
            PathEntryKey<P>,
            PathLocalConnectionIdsOf<T>,
            SequentialNeeds<
                List![
                    List![
                        Mut<PathLocalConnectionIdsOf<T>>,
                        Under<DatagramAcceptance, List![
                            Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
                            Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                        ]>,
                        Cap<HandshakePhase>,
                        Defer<ConnectionIdDeadlinesChanged>,
                    ],
                    Fire<LocalConnectionIdsChanged>,
                ],
            >,
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut children| {
            children.for_each_mut(|_, update| refresh::<T, P, E, <I::Inner as Pos>::Inner>(update))
        });
    }
}

/// Apply already available handshake inputs when a logical path starts.
#[doc(hidden)]
pub struct StartLocalConnectionIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for StartLocalConnectionIds<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ProtocolList
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<ActiveConnectionIdLimit>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<
                    LogicalPathInput<
                        <T as crate::clock::ConnectionChoices>::Link,
                        <T as MakerChoices>::Receiver,
                        VersionOf<P>,
                    >,
                >,
                Mut<PathLocalConnectionIdsOf<T>>,
                Under<DatagramAcceptance, List![
                    Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
                    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
                ]>,
                Cap<HandshakePhase>,
                Defer<ConnectionIdDeadlinesChanged>,
            ],
            Fire<LocalConnectionIdsChanged>,
        ],
    >;

    fn run<I: Pos>(update: View<'_, Self::Needs, I>, _: ()) {
        let (changed, local) =
            update.next(|list_pat![input, ids, mut open, confirmed, deadlines]| {
                if matches!(ids.delivery, Destination::AwaitingReceiver) {
                    let Some(receiver) = input.receiver() else {
                        return false;
                    };
                    ids.delivery = Destination::Additional(T::PathDelivery::for_receiver(receiver));
                }
                let Some((_, list_pat![issuer, peer])) = open.iter_mut().next() else {
                    return false;
                };
                let changed = apply_inputs::<T, P>(ids, issuer, peer, confirmed, false);
                deadlines.defer();
                changed
            });
        if changed {
            local.next(|mut firing| firing.fire(()));
        }
    }
}

fn refresh<T, P, E: LocalIdInputPoint, I>(update: View<'_, Update<T, P>, I>)
where
    T: Choices,
    P: ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<ActiveConnectionIdLimit>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
    I: Pos,
{
    let (changed, local) = update.next(|list_pat![ids, mut open, confirmed, deadlines]| {
        let Some((_, list_pat![issuer, peer])) = open.iter_mut().next() else {
            return false;
        };
        let changed =
            apply_inputs::<T, P>(ids, issuer, peer, E::confirmation(confirmed), E::REJECTED);
        deadlines.defer();
        changed
    });
    if changed {
        local.next(|mut firing| firing.fire(()));
    }
}

fn apply_inputs<T, P>(
    ids: &mut PathLocalConnectionIdsOf<T>,
    issuer: &mut LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
    peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    confirmed: HandshakeConfirmation,
    rejected: bool,
) -> bool
where
    T: Choices,
    P: ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<ActiveConnectionIdLimit>
        + 'static,
    TransportParameterSlots<P>:
        Lookup<Option<ActiveConnectionIdLimit>, ActiveConnectionIdLimitSlot<P>> + 'static,
{
    let Some(mut bound) = ids.delivery.bind::<T>(issuer.issuer_mut()) else {
        return false;
    };
    let limit_of = |slots: &TransportParameterSlots<P>| {
        u64::from(
            Lookup::<_, ActiveConnectionIdLimitSlot<P>>::get(slots)
                .unwrap_or_default()
                .get(),
        )
    };
    // Rejection returns early frame feedback before the received parameters
    // become known. Use those received values when withdrawing early CIDs.
    let known = if rejected {
        peer.remembered_and_received()
            .map(|(_, received)| received)
            .or(peer.known())
    } else {
        peer.known()
    };
    let mut changed = false;
    if ids.peer_limit_told != PeerLimitTold::Known {
        if let Some(slots) = known {
            let withdraw = rejected && ids.peer_limit_told == PeerLimitTold::Remembered;
            ids.peer_limit_told = PeerLimitTold::Known;
            let limit = limit_of(slots);
            changed = if withdraw {
                LocalConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    LocalConnectionIdRegistrationOf<T>,
                >::on_zero_rtt_rejected(&mut ids.local_strategy, &mut bound, limit)
            } else {
                LocalConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    LocalConnectionIdRegistrationOf<T>,
                >::on_issuable(&mut ids.local_strategy, &mut bound, limit)
            };
        } else if ids.peer_limit_told == PeerLimitTold::NotYet
            && let Some(slots) = peer.slots()
        {
            ids.peer_limit_told = PeerLimitTold::Remembered;
            changed =
                LocalConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    LocalConnectionIdRegistrationOf<T>,
                >::on_issuable(&mut ids.local_strategy, &mut bound, limit_of(slots));
        }
    }
    if !ids.confirmation_told && confirmed == HandshakeConfirmation::Confirmed {
        ids.confirmation_told = true;
        changed |= LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::on_handshake_confirmed(&mut ids.local_strategy, &mut bound);
    }
    changed
}
