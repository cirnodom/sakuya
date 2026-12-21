//! Access to the DATAGRAM queues during one packet operation.
//!
//! Frame dispatch checks the locally announced limit before calling the
//! receiver. Only a receive may construct queues. A send uses the active
//! layer's existing queues or returns the unchanged packet.

use core::marker::PhantomData;

use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::driver::PacketForFrameSource,
    v1::{
        Choices, CloseCauseOf,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            SendStrategyPublisher, StrategyPublisherFor,
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_wire_datagram::DatagramFrame;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    ConnectionError, DatagramChoices, DatagramQueues, DatagramQueuesFamily, DatagramQueuesFamilyOf,
    DatagramQueuesOf, DatagramSide, NoEstablishedLayerSnafu,
    control::{ByOwner, Control, InTree, PlacementOf},
    driver::{DatagramWriter, DriverDatagramQueuesOf},
    send::{DatagramIntent, DatagramSummary},
};

/// Packet access for the selected placement. The layer is borrowed only for
/// this operation. An owner must use queues belonging to this layer.
pub trait Access<T, P, Placement>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>>,
{
    /// Whether receiving can also publish or withdraw send intents.
    const MAY_PUBLISH: bool = true;

    /// Deliver a validated frame, constructing the layer's queues if needed.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::NoEstablishedLayer`] if no recipient is available
    /// and the connection is not closing.
    fn receive(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        closing: bool,
        level: EncryptionLevel,
        frame: DatagramFrame<&[u8]>,
    ) -> Result<(), ConnectionError>;

    /// Supply an intent from existing queues. Return the packet unchanged
    /// when the owner has no active queues for this layer.
    fn write<I, S, W, Position>(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
        intent: &DatagramIntent<Urgency>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        PublisherOf<T, P>:
            StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, S>,
        Position: PacketPosition;
}

/// The connection driver's own access, without a separate queue owner.
pub use sakuya_connection::v1::streams::access::InDriver;

impl<T, P> Access<T, P, InTree> for InDriver
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: DatagramQueuesFamily<Placement = InTree>
        + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
{
    const MAY_PUBLISH: bool = false;

    fn receive(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        _: &mut PublisherOf<T, P>,
        closing: bool,
        level: EncryptionLevel,
        frame: DatagramFrame<&[u8]>,
    ) -> Result<(), ConnectionError> {
        receive_datagram::<T, P, _>(Some(layer.queues_mut()), closing, level, frame)
    }

    fn write<I, S, W, Position>(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
        intent: &DatagramIntent<Urgency>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        PublisherOf<T, P>:
            StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, S>,
        Position: PacketPosition,
    {
        write_datagram::<T, P, I, S, _, _, _>(layer.initialized_mut(), publisher, intent, packet)
    }
}

impl<T, P> Access<T, P, ByOwner> for InDriver
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: DatagramQueuesFamily<Placement = ByOwner>
        + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, ByOwner>,
{
    const MAY_PUBLISH: bool = false;

    fn receive(
        &mut self,
        _: &mut DriverDatagramQueuesOf<T, P>,
        _: &mut PublisherOf<T, P>,
        closing: bool,
        _: EncryptionLevel,
        frame: DatagramFrame<&[u8]>,
    ) -> Result<(), ConnectionError> {
        unavailable(closing, &frame)
    }

    fn write<I, S, W, Position>(
        &mut self,
        _: &mut DriverDatagramQueuesOf<T, P>,
        _: &mut SendStrategyPublisher<PublisherOf<T, P>>,
        _: &DatagramIntent<Urgency>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        W: PacketWriting,
        Position: PacketPosition,
    {
        packet.unchanged()
    }
}

// A valid incoming frame can reach a driver without its optional owner.
pub(crate) fn unavailable(
    closing: bool,
    frame: &DatagramFrame<&[u8]>,
) -> Result<(), ConnectionError> {
    if closing {
        return Ok(());
    }
    NoEstablishedLayerSnafu {
        has_length: frame.length().is_right(),
    }
    .fail()
}

/// Give a validated DATAGRAM to the actual queues of this layer.
///
/// # Errors
///
/// [`ConnectionError::NoEstablishedLayer`] when the queues are absent
/// outside closing.
pub fn receive_datagram<T, P, Q>(
    queues: Option<&mut Q>,
    closing: bool,
    level: EncryptionLevel,
    frame: DatagramFrame<&[u8]>,
) -> Result<(), ConnectionError>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    Q: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
{
    let Some(queues) = queues else {
        return unavailable(closing, &frame);
    };
    queues.on_datagram_frame(level, frame);
    Ok(())
}

/// Supply a planned frame through the layer's actual queues and publisher.
/// An absent queue leaves the packet unchanged.
pub fn write_datagram<T, P, I, S, Q, W, Position>(
    queues: Option<&mut Q>,
    publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    intent: &DatagramIntent<Urgency>,
    packet: PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, ClassOfSource, Position>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Q: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<DatagramSummary, S>,
    Position: PacketPosition,
{
    let Some(queues) = queues else {
        return packet.unchanged();
    };
    packet.supply::<_, S>(
        &mut DatagramWriter::<T, P, I, S, Q> {
            queues: Some(queues),
            publisher,
            positions: PhantomData,
        },
        intent,
    )
}
