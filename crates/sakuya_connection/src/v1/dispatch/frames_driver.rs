//! Version 1's contribution to frame receiving.

use crate::protocol::StreamResetsOf;
use nitori_hetero::sum::Alternative;
use sakuya_wire_v1::frame::{
    FrameRun, ack::AckFrame, connection_close::ConnectionCloseFrame, crypto::CryptoFrame,
    new_token::NewTokenFrame, path_challenge::PathChallengeFrame, path_response::PathResponseFrame,
};
use snafu::ResultExt as _;

use crate::{
    clock::InstantOf,
    connection_id::{
        NewConnectionId, local::RetiredByPeerViolationError,
        violation::NewConnectionIdViolationError,
    },
    dispatch::DispatchFacts,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::BasePartIndex,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, SendParametersOf, StreamSetFamilyOf,
        ack::AckError,
        error::{self, V1ConnectionErrorOf},
        receive::v1_error,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            PlacementOf,
            access::{Access, Receive},
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::frame_type_value;

mod declared;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Contribute)]
pub use declared::ReceiveFrames;
#[doc(hidden)]
pub use declared::{ReceiveAck, receive_ack_on_path};
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::{ReceiveCryptoFrame, ReceiveValidationFrame};

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

/// Short loans selected by the decoded v1 frame.
trait V1FramePhases<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn ack(&mut self, frame: &AckFrame, packet: &Facts<T, P>) -> Result<(), AckError>;
    fn crypto(
        &mut self,
        frame: CryptoFrame<&[u8]>,
        packet: &Facts<T, P>,
    ) -> Result<(), V1ConnectionErrorOf<P>>;
    fn handshake_done(&mut self, at: InstantOf<T>);
    fn peer_close(&mut self, frame: ConnectionCloseFrame<&[u8]>);
    fn new_token(&mut self, frame: NewTokenFrame<&[u8]>);
    fn new_id(&mut self, issued: NewConnectionId) -> Result<(), NewConnectionIdViolationError>;
    fn retire_id(
        &mut self,
        sequence: u64,
        packet: &Facts<T, P>,
    ) -> Result<(), RetiredByPeerViolationError>;
    fn path_challenge(&mut self, frame: PathChallengeFrame, packet: &Facts<T, P>);
    fn path_response(&mut self, frame: PathResponseFrame, packet: &Facts<T, P>);
    fn streams<R>(
        &mut self,
        f: impl FnOnce(&mut DriverStreamSetOf<T, P>, &mut SendStrategyPublisher<PublisherOf<T, P>>) -> R,
    ) -> Option<R>;
    fn send_intents_changed(&mut self);
}

fn dispatch_frame<T, P, A>(
    needs: &mut impl V1FramePhases<T, P>,
    access: &mut A,
    frame: FrameRun<&[u8]>,
    packet: &Facts<T, P>,
    closing: bool,
) -> Result<(), ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + StreamResetsOf + StreamSetPositions + ConnectionErrorsOf + 'static,
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    A: Access<T, P, PlacementOf<T>>,
{
    macro_rules! receive_stream {
        ($frame:ident, $kind:ident $(, $level:expr)?) => {{
            let frame_type = frame_type_value($frame.type_value());
            let received = needs
                .streams(|set, publish| {
                    let received = access.receive(
                        set,
                        publish.publisher_mut(),
                        Receive::$kind($($level,)? $frame),
                    )?;
                    Some((received, publish.take_changed().is_some()))
                })
                .flatten();
            let Some((received, changed)) = received else {
                return if closing {
                    Ok(())
                } else {
                    error::NoEstablishedLayerSnafu { frame_type }
                        .fail()
                        .map_err(v1_error::<P, BasePartIndex>)
                };
            };
            if changed {
                needs.send_intents_changed();
            }
            received.context(error::StreamSetSnafu { frame_type })
        }};
    }
    let received = match frame {
        FrameRun::Padding(_) | FrameRun::Ping(_) => Ok(()),
        FrameRun::Ack(frame) => needs.ack(&frame, packet).context(error::AckSnafu),
        FrameRun::Crypto(frame) => needs.crypto(frame, packet),
        FrameRun::HandshakeDone(_) => {
            needs.handshake_done(packet.at());
            Ok(())
        }
        FrameRun::ConnectionClose(frame) => {
            needs.peer_close(frame);
            Ok(())
        }
        FrameRun::NewToken(frame) => {
            needs.new_token(frame);
            Ok(())
        }
        FrameRun::NewConnectionId(frame) => needs
            .new_id(NewConnectionId::from(&frame))
            .context(error::NewConnectionIdSnafu),
        FrameRun::RetireConnectionId(frame) => needs
            .retire_id(frame.sequence_number().get().get(), packet)
            .context(error::RetireConnectionIdSnafu),
        FrameRun::PathChallenge(frame) => {
            needs.path_challenge(frame, packet);
            Ok(())
        }
        FrameRun::PathResponse(frame) => {
            needs.path_response(frame, packet);
            Ok(())
        }
        FrameRun::Stream(frame) => receive_stream!(frame, Stream, packet.level()),
        FrameRun::ResetStream(frame) => receive_stream!(frame, ResetStream),
        FrameRun::StopSending(frame) => receive_stream!(frame, StopSending),
        FrameRun::MaxData(frame) => receive_stream!(frame, MaxData),
        FrameRun::MaxStreamData(frame) => receive_stream!(frame, MaxStreamData),
        FrameRun::MaxStreams(frame) => receive_stream!(frame, MaxStreams),
        FrameRun::DataBlocked(frame) => receive_stream!(frame, DataBlocked),
        FrameRun::StreamDataBlocked(frame) => receive_stream!(frame, StreamDataBlocked),
        FrameRun::StreamsBlocked(frame) => receive_stream!(frame, StreamsBlocked),
    };
    received.map_err(v1_error::<P, BasePartIndex>)
}
