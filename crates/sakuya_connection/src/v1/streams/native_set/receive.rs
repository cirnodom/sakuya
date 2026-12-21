//! Lend the stream set and its publisher for a frame.

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        data_blocked::DataBlockedFrame, max_data::MaxDataFrame,
        max_stream_data::MaxStreamDataFrame, max_streams::MaxStreamsFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
        stream_data_blocked::StreamDataBlockedFrame, streams_blocked::StreamsBlockedFrame,
    },
};

use crate::{
    error::ConnectionErrorsOf,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{StreamSet, StreamSetFrameErrorOf, StreamsOf, send::StreamIntent},
    },
};

use super::{DriverStreamSetOf, StreamSetPositions};

/// One incoming stream or flow-control frame. STREAM data stays borrowed
/// from the packet for this operation only.
#[doc(hidden)]
pub enum Receive<'a, X: StreamResets> {
    Stream(EncryptionLevel, StreamFrame<&'a [u8]>),
    ResetStream(ResetStreamFrame),
    Reset(X::ResetFrame),
    StopSending(StopSendingFrame),
    MaxData(MaxDataFrame),
    MaxStreamData(MaxStreamDataFrame),
    MaxStreams(MaxStreamsFrame),
    DataBlocked(DataBlockedFrame),
    StreamDataBlocked(StreamDataBlockedFrame),
    StreamsBlocked(StreamsBlockedFrame),
}

impl<X: StreamResets> Receive<'_, X> {
    /// Apply the frame to the selected set with the connection's publisher.
    ///
    /// # Errors
    ///
    /// Return the original stream or flow-control violation to the receiver.
    pub fn apply<T, P, S>(
        self,
        streams: &mut S,
        publish: &mut PublisherOf<T, P>,
    ) -> Result<(), StreamSetFrameErrorOf<X>>
    where
        T: Choices,
        P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
        SendTypes<T, P>: HostSendStrategyTypes,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        S: StreamSet<CloseCauseOf<T, P>, SendTypes<T, P>, X, SendParameters = SendParametersOf<T>>,
    {
        match self {
            Self::Stream(level, frame) => {
                streams.on_stream_frame::<P::Intent, _>(publish, level, frame)
            }
            Self::ResetStream(frame) => streams.on_reset_stream::<P::Intent, _>(publish, frame),
            Self::Reset(frame) => streams.on_reset_frame::<P::Intent, _>(publish, frame),
            Self::StopSending(frame) => streams.on_stop_sending::<P::Intent, _>(publish, frame),
            Self::MaxData(frame) => streams.on_max_data::<P::Intent, _>(publish, frame),
            Self::MaxStreamData(frame) => {
                streams.on_max_stream_data::<P::Intent, _>(publish, frame)
            }
            Self::MaxStreams(frame) => streams.on_max_streams::<P::Intent, _>(publish, frame),
            Self::DataBlocked(frame) => streams.on_data_blocked::<P::Intent, _>(publish, frame),
            Self::StreamDataBlocked(frame) => {
                streams.on_stream_data_blocked::<P::Intent, _>(publish, frame)
            }
            Self::StreamsBlocked(frame) => {
                streams.on_streams_blocked::<P::Intent, _>(publish, frame)
            }
        }
    }
}

/// Apply a reset using the named established stream set and root publisher.
/// The result includes whether the publisher's reaction should run after this borrow.
#[doc(hidden)]
pub fn receive_stream_reset_fields<T, P>(
    set: &mut DriverStreamSetOf<T, P>,
    publish: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    frame: <StreamResetsOfParts<P> as StreamResets>::ResetFrame,
) -> (
    Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>,
    bool,
)
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
            Config = crate::v1::StreamSetConfigOf<T>,
            Events = crate::v1::SharedEventsOf<T, P>,
            Intake = <StreamSetFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                StreamIntent<SendParametersOf<T>>,
            >>::Intake,
        > + 'static,
{
    let received = Receive::<StreamResetsOfParts<P>>::Reset(frame)
        .apply::<T, P, _>(set.streams_mut(), publish.publisher_mut());
    (received, publish.take_changed().is_some())
}
