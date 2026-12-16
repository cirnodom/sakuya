//! Receive RESET_STREAM_AT through the established layer's stream set.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Contribute,
    need::{At, Fire, Members, Mut, Ref, SequentialNeeds, Under},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    dispatch::FrameReceivers,
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    part::FirstParameterPosition,
    protocol::StreamResetsOfParts,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        confirmation::HandshakeConfirmation,
        parameters::LocalTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions, receive_stream_reset_fields},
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
    NoEstablishedLayerSnafu, Part, ResetStreamAt, ResetStreamAtConnectionErrorOf,
    ResetStreamAtFrame, StreamSetSnafu, check_announced,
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
                Ref<LocalTransportParameters<sakuya_connection_reset_stream_at::Part>>,
                List![
                    Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
                    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                ],
                At<HandshakeConfirmation, Fire<SendIntentsChanged>>,
            ],
        >
    }

    receive (ResetStreamAtFrame)
    where [
        P: ParametersOf<TransportParameterSpace>
            + FirstParameterPosition<Part>
            + ConnectionErrorPosition<Part>,
        TransportParameterSlots<P>:
            Lookup<Option<ResetStreamAt>, <P as FirstParameterPosition<Part>>::Index>,
        P::ConnectionErrors:
            Alternative<ResetStreamAtConnectionErrorOf<P>, <P as ConnectionErrorPosition<Part>>::Index>,
        StreamResetsOfParts<P>: StreamResets<ResetFrame = ResetStreamAtFrame>,
        PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
    ]
    |needs, frame, _, closing| {
        let (announced, sequence) = needs.next(check_announced);
        announced
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError)?;
        let (received, notify) = sequence.next(|list_pat![mut streams, publisher]| {
            streams.iter_mut().next().map(|(_, stream_set)| {
                receive_stream_reset_fields::<T, P>(stream_set, publisher, frame)
            })
        });
        let Some((received, changed)) = received else {
            return if closing {
                Ok(())
            } else {
                NoEstablishedLayerSnafu
                    .fail()
                    .map_err(P::ConnectionErrors::inject)
                    .map_err(PartsError)
            };
        };
        let result = received
            .context(StreamSetSnafu)
            .map_err(P::ConnectionErrors::inject)
            .map_err(PartsError);
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
        result
    }
}
