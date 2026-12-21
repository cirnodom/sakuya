//! Receive and supply stream frames with the component selected for this layer.

use super::{
    StreamSet, StreamSetFrameErrorOf, StreamsOf,
    control::{ByOwner, InTree},
    native_set::{DriverStreamSetOf, StreamSetPositions, supply_stream_frame},
    send::{StreamFrameKind, StreamIntent},
};
use crate::{
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::driver::PacketForFrameSource,
    protocol::{StreamResetsOf, StreamResetsOfParts},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, SharedEventsOf, StreamSetConfigOf,
        StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

pub use super::native_set::Receive;

/// Keep the implementation selected at construction or leave an unused
/// early slot for a later selection. A deferred slot cannot be left empty
/// when application data may arrive.
pub struct InDriver;

/// Access to the active component. A writer must never start a dormant
/// layer just because it was offered an item that might be stale.
#[doc(hidden)]
pub trait Access<T: Choices, P, Placement>
where
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn receive(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        frame: Receive<'_, StreamResetsOfParts<P>>,
    ) -> Option<Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>>;

    fn supply<F, W, Position, S>(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        item: F::Item<'_>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        F: StreamFrameKind,
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<F::FrameSummary, S>;
}

impl<T: Choices, P> Access<T, P, InTree> for InDriver
where
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
            Config = StreamSetConfigOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = <StreamSetFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                StreamIntent<SendParametersOf<T>>,
            >>::Intake,
        > + 'static,
{
    fn receive(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        frame: Receive<'_, StreamResetsOfParts<P>>,
    ) -> Option<Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>> {
        Some(frame.apply::<T, P, _>(set.streams_mut(), publisher))
    }

    fn supply<F, W, Position, S>(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        item: F::Item<'_>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        F: StreamFrameKind,
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<F::FrameSummary, S>,
    {
        let Some(current) = set.active_mut() else {
            return packet.unchanged();
        };
        supply_stream_frame::<T, P, F, _, _, S, _>(current, publisher, item, packet)
    }
}

// A poll before a stream implementation has been attached still handles
// the other frames. The normal receive path diagnoses a missing layer.
impl<T: Choices, P> Access<T, P, ByOwner> for InDriver
where
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn receive(
        &mut self,
        _: &mut DriverStreamSetOf<T, P>,
        _: &mut PublisherOf<T, P>,
        _: Receive<'_, StreamResetsOfParts<P>>,
    ) -> Option<Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>> {
        None
    }
    fn supply<F, W, Position, S>(
        &mut self,
        _: &mut DriverStreamSetOf<T, P>,
        _: &mut PublisherOf<T, P>,
        _: F::Item<'_>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        F: StreamFrameKind,
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<F::FrameSummary, S>,
    {
        packet.unchanged()
    }
}
