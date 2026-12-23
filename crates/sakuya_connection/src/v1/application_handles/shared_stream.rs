//! What the application borrows of an established layer to reach its streams
//! ([`StreamAccess`]), through the shared connection.

use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::List,
};

use super::connection::ConnectionAccess;
use crate::{
    kind,
    protocol::StreamResetsOfParts,
    v1::{
        CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
        },
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

/// What the entry to an established layer's streams borrows of the layer: the
/// stream set and the send strategy's publisher, and then, when the publisher
/// changed, the reactions to the changed send intents.
#[doc(hidden)]
pub type HeldSetNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverStreamSetOf<T, L>>,
            Mut<SendStrategyPublisher<PublisherOf<T, L>>>,
        ],
        At<DatagramAcceptance, Fire<SendIntentsChanged>>,
    ],
>;

/// A composition whose connections' streams the application reaches through the
/// shared connection (`StreamAccess`): the connection handle works with
/// it ([`ConnectionAccess`]), and its established layer lends the stream
/// set with the send strategy's publisher, and the reactions to the
/// changed send intents ([`HeldSetNeeds`]). Every composition
/// `composition!` writes is one.
pub trait StreamAccess:
    ConnectionAccess<
        Protocol: StreamSetPositions,
        Driver: Lend<
            kind::Established<Self::Choices, Self::Protocol>,
            HeldSetNeeds<Self::Choices, Self::Protocol>,
        >,
    >
where
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
{
    /// Obtain the concrete set for an operation on a live established layer.
    /// The composition supplies the proof that the saved inputs match it.
    fn streams_mut(
        layer: &mut DriverStreamSetOf<Self::Choices, Self::Protocol>,
    ) -> &mut StreamsOf<Self::Choices, Self::Protocol>;
}

impl<C> StreamAccess for C
where
    C: ConnectionAccess<
            Protocol: StreamSetPositions,
            Driver: Lend<
                kind::Established<Self::Choices, Self::Protocol>,
                HeldSetNeeds<Self::Choices, Self::Protocol>,
            >,
        >,
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: StreamSet<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
            StreamResetsOfParts<Self::Protocol>,
            Config = crate::v1::StreamSetConfigOf<Self::Choices>,
            Events = crate::v1::SharedEventsOf<Self::Choices, Self::Protocol>,
            Intake = <StreamSetFamilyOf<Self::Choices> as ComponentPublishing<
                SendTypes<Self::Choices, Self::Protocol>,
                StreamIntent<SendParametersOf<Self::Choices>>,
            >>::Intake,
        > + 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
{
    fn streams_mut(
        layer: &mut DriverStreamSetOf<Self::Choices, Self::Protocol>,
    ) -> &mut StreamsOf<Self::Choices, Self::Protocol> {
        layer.streams_mut()
    }
}
