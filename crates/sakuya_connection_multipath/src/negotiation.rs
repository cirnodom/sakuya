//! Use this handshake's transport parameters, whichever becomes known last.

use alloc::sync::Arc;
use core::marker::PhantomData;
use nitori_driver::{
    need::{Cap, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use sakuya_connection::{
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    kind,
    part::{BaseTransportParameterPosition, FirstParameterPosition},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        close::{
            LocalCloseCause,
            roles_driver::{CloseDisposition, CloseFromAnyNode},
        },
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::{LocalTransportParametersSent, PeerTransportParametersKnown},
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
        },
        parameters::{LocalTransportParameters, PeerTransportParameters},
        preferred_address::offered_addresses,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup, PartsError};
use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        disable_active_migration::DisableActiveMigration, preferred_address::PreferredAddress,
    },
};

use crate::{
    MultipathChoices, Part,
    error::ConnectionError,
    paths::{handshake_address::HandshakeAddressOf, preferred_address::PreferredAddressesOf},
    preparation::PathTableOf,
};

// Modify only the connection's unsent slots. The endpoint's budget may
// still be used by the next connection, including a zero-valued limit.
fn restrict_offer(local: &mut LocalTransportParameters<Part>, id: ConnectionId) {
    if id.is_empty()
        && let LocalTransportParameters::Configured(slots) = local
    {
        slots.0 = None;
    }
}

/// Apply the connection's ID choice before the handshake writes parameters.
pub struct ConfigurePathOffer<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Handshake<T, P>>> for ConfigurePathOffer<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Mut<LocalTransportParameters<sakuya_connection_multipath::Part>>,
        Ref<FirstLocalConnectionId>,
        Ref<InitialDestinationConnectionIds>,
    ];

    fn run<I: Pos>(list_pat![local, first, initial]: View<'_, Self::Needs, I>, _: ()) {
        restrict_offer(local, first.id());
        if <T::Side as CommonSide>::ROLE == Role::Client {
            restrict_offer(local, initial.made_with());
        }
    }
}

trait NegotiationPoint: for<'a> ReactionPoint<Payload<'a> = ()> {}
impl NegotiationPoint for PeerTransportParametersKnown {}
impl NegotiationPoint for LocalTransportParametersSent {}

type NegotiationTypes<T, P, E> = fn() -> (T, P, E);

/// A client knows its own parameters first. A server can learn the peer's
/// parameters before it sends its response. A repeated notification does
/// not replace live path state.
pub struct NegotiatePaths<T, P, E>(PhantomData<NegotiationTypes<T, P, E>>);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for NegotiatePaths<T, P, E>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + FirstParameterPosition<Part>
        + BaseTransportParameterPosition<DisableActiveMigration>
        + BaseTransportParameterPosition<PreferredAddress>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<InitialMaxPathId>, <P as FirstParameterPosition<Part>>::Index>
        + Lookup<
            Option<DisableActiveMigration>,
            <P as BaseTransportParameterPosition<DisableActiveMigration>>::Index,
        > + Lookup<
            Option<PreferredAddress>,
            <P as BaseTransportParameterPosition<PreferredAddress>>::Index,
        > + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    E: NegotiationPoint,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Under<DatagramAcceptance, List![Ref<FirstLocalConnectionId>, Ref<InitialDestinationConnectionIds>]>,
                Ref<PeerHandshakeConnectionId>,
            ],
            Under<DatagramAcceptance, List![
                Mut<PathTableOf<T>>,
                Mut<HandshakeAddressOf<T>>,
                Mut<PreferredAddressesOf<T>>,
                Mut<LocalTransportParameters<sakuya_connection_multipath::Part>>,
                Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
            ]>,
            Cap<CloseFromAnyNode<T, P>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        // Read the handshake facts before borrowing the open node mutably.
        // Both steps are in this notification, before any structural edits.
        let (ids, steps) = steps.next(|list_pat![handshake, chosen]| {
            let (_, list_pat![first, initial]) = handshake.iter().next()?;
            let source = chosen.get()?;
            // The client used its chosen destination or the Retry source,
            // not the server's subsequent choice of ID.
            let destination = match <T::Side as CommonSide>::ROLE {
                Role::Client => first.id(),
                Role::Server => initial.made_with(),
            };
            Some((source, destination))
        });
        let Some((source, destination)) = ids else {
            return;
        };
        let (result, after) = steps.next(|mut open| {
            let Some((_, list_pat![table, address, preferred, local, peer])) =
                open.iter_mut().next()
            else {
                return Ok(());
            };
            let Some(peer) = peer.known() else {
                return Ok(());
            };
            if <T::Side as CommonSide>::ROLE == Role::Server {
                // The client's source is the server's destination. It is
                // known before the server writes its response.
                restrict_offer(local, source);
            }
            let received = *Lookup::<
                Option<InitialMaxPathId>,
                <P as FirstParameterPosition<Part>>::Index,
            >::get(peer);
            let Some(sent) = local.sent() else {
                return crate::paths::check_peer_offer(received, source, destination);
            };
            table.negotiate(sent.0, received, source, destination)?;
            if !table.is_negotiated() {
                return Ok(());
            }
            if Lookup::<
                Option<DisableActiveMigration>,
                <P as BaseTransportParameterPosition<DisableActiveMigration>>::Index,
            >::get(peer)
            .is_some()
            {
                address.forbid_additional_paths();
            }
            if let Some(offered) = Lookup::<
                Option<PreferredAddress>,
                <P as BaseTransportParameterPosition<PreferredAddress>>::Index,
            >::get(peer)
            {
                preferred.note_offered(offered_addresses(offered.addresses));
            }
            Ok(())
        });
        if let Err(error) = result {
            after.next(|mut closing| {
                let error = PartsError(P::ConnectionErrors::inject(error));
                let cause = LocalCloseCause::Connection(error);
                if closing.write_reason(CloseReason::Local(Arc::new(cause))) {
                    closing.notify_close();
                    closing.begin_closing();
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::budget::PathBudget;
    use sakuya_connection::v1::parameters::LocalTransportParametersArgs;
    use sakuya_wire_multipath::path_id::PathId;

    #[test]
    fn an_empty_id_suppresses_only_this_connections_offer() {
        let budget = Some(PathBudget::new(core::num::NonZeroU64::MIN, None).unwrap());
        let mut omitted = LocalTransportParameters::<Part>::Configured(budget.configured());
        restrict_offer(&mut omitted, ConnectionId::new(&[]).unwrap());
        assert_eq!(omitted.configured().unwrap().0, None);

        let mut offered = LocalTransportParameters::<Part>::Configured(budget.configured());
        restrict_offer(&mut offered, ConnectionId::new(b"cid").unwrap());
        assert_eq!(
            offered.configured().unwrap().0,
            Some(InitialMaxPathId::new(PathId::ZERO))
        );
    }

    #[test]
    fn a_peer_offer_is_checked_even_when_our_own_offer_was_suppressed() {
        let id = ConnectionId::new(b"cid").unwrap();
        let empty = ConnectionId::new(&[]).unwrap();
        for (source, destination) in [(empty, id), (id, empty)] {
            crate::paths::check_peer_offer(None, source, destination).unwrap();
            assert!(matches!(
                crate::paths::check_peer_offer(
                    Some(InitialMaxPathId::new(PathId::ZERO)),
                    source,
                    destination,
                ),
                Err(ConnectionError::ZeroLengthConnectionId)
            ));
        }
    }
}
