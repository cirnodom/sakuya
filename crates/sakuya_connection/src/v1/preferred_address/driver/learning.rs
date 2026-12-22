//! Deliver the server's handshake reset token and preferred-address ID.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    need::{Defer, EachChild, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::list_pat;
use sakuya_wire::parts::{List, Lookup};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
        stateless_reset_token::StatelessResetToken,
    },
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{
        DestinationConnectionIdStrategy, NewConnectionId, reset_token::ResetTokenRegistrar,
    },
    kind,
    part::BaseTransportParameterPosition,
    share::{InitialLogicalPathKey, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::{DestinationConnectionIdsChanged, PeerTransportParametersKnown},
        connection_ids::{
            PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
            timer::ConnectionIdDeadlinesChanged,
        },
        parameters::PeerTransportParameters,
    },
};

type PreferredAddressSlot<P> = <P as BaseTransportParameterPosition<PreferredAddress>>::Index;
type HandshakeResetTokenSlot<P> = <P as BaseTransportParameterPosition<StatelessResetToken>>::Index;

struct PeerIds {
    preferred: Option<PreferredAddress>,
    handshake_token: Option<StatelessResetToken>,
}

type AfterParameters<I> = <<<I as Pos>::Inner as Pos>::Tail as Pos>::Head;

type Update<T, P> = List![
    nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
    Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
    Defer<ConnectionIdDeadlinesChanged>,
    Defer<DestinationConnectionIdsChanged>,
];

/// Give the destination ID strategy the server's handshake token and preferred-address ID.
#[doc(hidden)]
pub struct LearnPreferredAddressIdWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PeerTransportParametersKnown> for LearnPreferredAddressIdWithNeeds<T, P>
where
    T: Choices,
    P: InitialLogicalPathKey
        + ParametersOf<TransportParameterSpace>
        + PartStarts<T, P>
        + BaseTransportParameterPosition<PreferredAddress>
        + BaseTransportParameterPosition<StatelessResetToken>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>
        + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
            EachChild<DatagramAcceptance, PathEntryKey<P>, List![
                nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
                Defer<ConnectionIdDeadlinesChanged>,
                Defer<DestinationConnectionIdsChanged>,
            ]>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE != Role::Client {
            return;
        }
        let (peer, paths) = steps.next(|open| {
            open.iter()
                .next()
                .and_then(|(_, parameters)| peer_ids::<P>(parameters))
        });
        if let Some(peer) = peer {
            paths.next(|mut paths| {
                paths.for_each_mut(|_, update| {
                    update_ids::<T, P, <AfterParameters<I> as Pos>::Inner>(update, &peer)
                });
            });
        }
    }
}

/// Apply the server's already known connection IDs when the initial logical path starts.
#[doc(hidden)]
pub struct LearnPeerIdsOnPathStart<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for LearnPeerIdsOnPathStart<T, P>
where
    T: Choices,
    P: InitialLogicalPathKey
        + ParametersOf<TransportParameterSpace>
        + PartStarts<T, P>
        + BaseTransportParameterPosition<PreferredAddress>
        + BaseTransportParameterPosition<StatelessResetToken>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>
        + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
            List![
                nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
                Defer<ConnectionIdDeadlinesChanged>,
                Defer<DestinationConnectionIdsChanged>,
            ],
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if <T::Side as CommonSide>::ROLE == Role::Client {
            let (peer, update) = steps.next(|open| {
                open.iter()
                    .next()
                    .and_then(|(_, parameters)| peer_ids::<P>(parameters))
            });
            if let Some(peer) = peer {
                update.next(|update| update_ids::<T, P, AfterParameters<I>>(update, &peer));
            }
        }
    }
}

fn update_ids<T: Choices, P: InitialLogicalPathKey + 'static, I: Pos>(
    list_pat![key, mut sides, deadlines, destination]: View<'_, Update<T, P>, I>,
    peer: &PeerIds,
) {
    // The handshake precedes any abandonment, but an entry may already
    // have lost its send side when another path's parameters arrive.
    let Some((_, ids)) = sides.iter_mut().next() else {
        return;
    };
    let Some(changed) = learn_ids::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>, _>(
        &key,
        &P::initial_key(),
        ids.destination_mut(),
        peer,
    ) else {
        return;
    };
    deadlines.defer();
    if changed {
        destination.defer();
    }
}

fn peer_ids<P>(peer: &PeerTransportParameters<TransportParameterSlots<P>>) -> Option<PeerIds>
where
    P: ParametersOf<TransportParameterSpace>
        + BaseTransportParameterPosition<PreferredAddress>
        + BaseTransportParameterPosition<StatelessResetToken>,
    TransportParameterSlots<P>: Lookup<Option<PreferredAddress>, PreferredAddressSlot<P>>
        + Lookup<Option<StatelessResetToken>, HandshakeResetTokenSlot<P>>,
{
    let slots = peer.known()?;
    let preferred = *Lookup::<_, PreferredAddressSlot<P>>::get(slots);
    let handshake_token = *Lookup::<_, HandshakeResetTokenSlot<P>>::get(slots);
    (preferred.is_some() || handshake_token.is_some()).then_some(PeerIds {
        preferred,
        handshake_token,
    })
}

fn learn_ids<Id, I, R: ResetTokenRegistrar, K: Eq>(
    key: &K,
    initial_key: &K,
    destination: &mut impl DestinationConnectionIdStrategy<Id, I, R>,
    peer: &PeerIds,
) -> Option<bool> {
    if key != initial_key {
        return None;
    }
    // Teach the handshake token before checking the preferred address's one.
    let token_changed = peer
        .handshake_token
        .is_some_and(|token| destination.on_handshake_reset_token(token.get()));
    let id_changed = peer.preferred.as_ref().is_some_and(|preferred| {
        let issued = NewConnectionId::preferred_address(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        // A server without a connection ID was refused with the parameters. A
        // sequence number or a reset token that contradicts an earlier one is
        // ignored: RFC 9000 §19.15 lets a receiver close on it, not must.
        destination.on_new_connection_id(issued).unwrap_or(false)
    });
    Some(token_changed || id_changed)
}

#[cfg(test)]
mod tests;
