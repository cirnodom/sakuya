//! Receive RESET_STREAM_AT through the established layer's stream set.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Contribute,
    need::{At, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorPosition, ConnectionErrorsOf},
    part::FirstParameterPosition,
    protocol::StreamResetsOfParts,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, SendParametersOf, StreamSetFamilyOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        packet_service::{Application, frame::ReceiveWith},
        parameters::LocalTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            PlacementOf,
            access::{Access, InDriver, Receive},
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire::parts::{Alternative, Lookup, PartsError};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};
use snafu::ResultExt as _;

use crate::{
    NoEstablishedLayerSnafu, Part, ResetStreamAtConnectionErrorOf, ResetStreamAtFrame,
    ResetStreamAtParameter, StreamSetSnafu, check_announced,
};

/// The reliable reset extension's receiver.
///
/// A base part alone does not select the reliable reset rules.
///
/// ```compile_fail,E0271
/// use sakuya_connection::{protocol::StreamResetsOf, v1};
/// use sakuya_connection_reset_stream_at::ReliableStreamResets;
/// use sakuya_wire::parts::List;
/// fn reliable<P: StreamResetsOf<StreamResets = ReliableStreamResets>>() {}
/// reliable::<List![v1::Part]>();
/// ```
///
/// The base must precede the extension.
///
/// ```compile_fail,E0277
/// use sakuya_connection::{protocol::ProtocolList, v1};
/// use sakuya_connection_reset_stream_at::Part;
/// use sakuya_wire::parts::List;
/// fn protocol<P: ProtocolList>() {}
/// protocol::<List![Part, v1::Part]>();
/// ```
pub struct ReceiveResetStreamAt<T, P>(PhantomData<fn() -> (T, P)>);

// Both entry points use the contribution's original sequential view.
// Keep the position inferred by the frame_receiver declaration.
macro_rules! receive_reset {
    ($p:ident, $needs:ident, $access:expr, $frame:ident, $closing:ident) => {{
        let (announced, sequence) =
            $needs.next(|open| open.iter().next().map(|(_, local)| check_announced(local)));
        let Some(announced) = announced else {
            // The stream set ends with the open node.
            return if $closing {
                Ok(())
            } else {
                NoEstablishedLayerSnafu
                    .fail()
                    .map_err($p::ConnectionErrors::inject)
                    .map_err(PartsError)
            };
        };
        announced
            .map_err($p::ConnectionErrors::inject)
            .map_err(PartsError)?;
        let (received, notify) = sequence.next(|list_pat![mut streams, mut publishers]| {
            let (_, stream_set) = streams.iter_mut().next()?;
            let (_, publisher) = publishers.iter_mut().next()?;
            let received = $access.receive(
                stream_set,
                publisher.publisher_mut(),
                Receive::Reset($frame),
            )?;
            Some((received, publisher.take_changed().is_some()))
        });
        let Some((received, changed)) = received else {
            return if $closing {
                Ok(())
            } else {
                NoEstablishedLayerSnafu
                    .fail()
                    .map_err($p::ConnectionErrors::inject)
                    .map_err(PartsError)
            };
        };
        let result = received
            .context(StreamSetSnafu)
            .map_err($p::ConnectionErrors::inject)
            .map_err(PartsError);
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
        result
    }};
}

sakuya_connection::__native_composition! {
    @frame_receiver
    impl<T, P> for ReceiveResetStreamAt<T, P>
    where [
        T: Choices,
        P: LogicalPathKeys + ConnectionErrorsOf + StreamSetPositions + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    ]
    needs {
        SequentialNeeds<
            List![
                Under<DatagramAcceptance, Ref<LocalTransportParameters<sakuya_connection_reset_stream_at::Part>>>,
                List![
                    Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
                    Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
                ],
                At<DatagramAcceptance, Fire<SendIntentsChanged>>,
            ],
        >
    }

    receive (ResetStreamAtFrame)
    where [
        P: ParametersOf<TransportParameterSpace>
            + FirstParameterPosition<Part>
            + ConnectionErrorPosition<Part>,
        TransportParameterSlots<P>:
            Lookup<Option<ResetStreamAtParameter>, <P as FirstParameterPosition<Part>>::Index>,
        P::ConnectionErrors:
            Alternative<ResetStreamAtConnectionErrorOf<P>, <P as ConnectionErrorPosition<Part>>::Index>,
        StreamResetsOfParts<P>: StreamResets<ResetFrame = ResetStreamAtFrame>,
        PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        InDriver: Access<T, P, PlacementOf<T>>,
    ]
    |needs, frame, _, closing| {
        receive_reset!(P, needs, &mut InDriver, frame, closing)
    }
}

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

impl<T, P, A, D>
    ReceiveWith<
        Application<A, D>,
        ResetStreamAtFrame,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveResetStreamAt<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + StreamSetPositions
        + ParametersOf<TransportParameterSpace>
        + FirstParameterPosition<Part>
        + ConnectionErrorPosition<Part>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    TransportParameterSlots<P>:
        Lookup<Option<ResetStreamAtParameter>, <P as FirstParameterPosition<Part>>::Index>,
    P::ConnectionErrors:
        Alternative<ResetStreamAtConnectionErrorOf<P>, <P as ConnectionErrorPosition<Part>>::Index>,
    StreamResetsOfParts<P>: StreamResets<ResetFrame = ResetStreamAtFrame>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    A: Access<T, P, PlacementOf<T>>,
{
    fn receive_with<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        application: &mut Application<A, D>,
        frame: ResetStreamAtFrame,
        (_, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        receive_reset!(P, needs, application.streams_mut(), frame, closing)
    }
}
