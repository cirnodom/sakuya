//! Install the v1 stream set and refresh it when the peer's parameters settle.

use core::marker::PhantomData;

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    need::{Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::Reaction,
};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        close_request::DatagramAcceptance,
        component_events::{PeerTransportParametersKnown, SendIntentsChanged},
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            FlowControlParameterSlots, PlacementOf, StreamsOf, control::Control, send::StreamIntent,
        },
    },
};

use super::{
    DriverStreamSetOf, State, StreamSetPositions,
    peer_reset_support::{PeerResetReaderLoan, ReadersOf, ReadingOf, read_peer_reset_support},
};

type StreamRefreshComposition<T, P, Q> = fn() -> (T, P, Q);

/// Once the peer's parameters are known, give the established layer's
/// stream set, if present, the peer's flow control limits and what it allows the resets,
/// and hand on what that changed in the send intents.
pub struct RefreshStreamSetFromPeer<T, P, Q>(PhantomData<StreamRefreshComposition<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<PeerTransportParametersKnown> for RefreshStreamSetFromPeer<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + StreamSetPositions
        + 'static,
    Q: CompositionContributions<ReadersOf<P>> + 'static,
    ContributionsOf<Q, ReadersOf<P>>: for<'s> EachByPart<PeerResetReaderLoan, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<P::Peer> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: 'static
        + Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
            List![
                Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
                Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
            ],
            Fire<SendIntentsChanged>,
        ],
    >;

    fn run<I: Pos>(needs: View<'_, Self::Needs, I>, _: ()) {
        let (limits, next) = needs.next(|parameters| {
            let (_, parameters) = parameters.iter().next()?;
            let slots = parameters.known()?;
            let granted = slots.flow_control_parameters();
            let support = read_peer_reset_support::<Q, _, _>(slots);
            Some((granted, support))
        });
        let Some((granted, support)) = limits else {
            return;
        };
        let (changed, notify) = next.next(|list_pat![mut layers, mut publishers]| {
            let Some((_, publisher)) = publishers.iter_mut().next() else {
                return false;
            };
            if let Some((_, set)) = layers.iter_mut().next() {
                match &mut set.streams {
                    State::Waiting(inputs) => {
                        inputs.facts.granted_by_peer = granted;
                        inputs.facts.peer_reset_support = support;
                    }
                    State::Active(streams) => {
                        streams.peer_transport_parameters_known::<P::Intent, _>(
                            publisher.publisher_mut(),
                            granted,
                            support,
                        );
                    }
                    State::Starting => unreachable!("construction has the exclusive borrow"),
                }
            }
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
    }
}
