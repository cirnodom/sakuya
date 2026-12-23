//! The operations of a stream set run as calls over a real connection.

use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    prelude::*,
    shared::SharedConnection,
    v1::{
        SendParametersOf, StreamSetFamilyOf,
        application_handles::{
            connection::LayerSelectionOf,
            established_layer::{EstablishedLayerHandle, LayerSelection},
            layer_call::{LayerCall, LayerLender},
            shared_stream::StreamAccess,
            stream_layer::{ApplicationStreams, StreamLayerLender},
        },
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes, PublisherOf},
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_wire_v1::stream_count::StreamCount;

use super::{
    fixtures::{Waiting, poll_now, ready},
    loopback::{Options, handshake},
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type SetOf<S> = StreamsOf<ChoicesOf<S>, ProtocolOf<S>>;
type PlaceOf<S> = <ProtocolOf<S> as StreamSetPositions>::Intent;
type RoleOf<S> = <LayerSelectionOf<ChoicesOf<S>> as LayerSelection>::Role;
type AcceptUniOf<S> = LayerCall<
    StreamLayerLender<S>,
    <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::AcceptUni,
>;

/// Accept a unidirectional stream on `layer`, whatever the composition and
/// its stream set.
fn accept_uni<S>(layer: &EstablishedLayerHandle<S>) -> AcceptUniOf<S>
where
    S: SharedConnection<Composition: StreamAccess>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    SetOf<S>: ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>> + 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
    StreamLayerLender<S>: LayerLender<Set = SetOf<S>>,
{
    LayerCall::new(
        StreamLayerLender::new(layer.reach().clone()),
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::accept_uni(),
    )
}

/// The future may be stored and given away.
fn is_static<F: Future + 'static>(future: F) -> F {
    future
}

#[test]
fn a_call_accepts_a_stream_of_the_peer_and_its_reader_reads_it() {
    let mut client_writer = None;
    let mut accept = None;
    let mut reader = None;
    let mut read = Vec::new();
    let mut waited = false;
    let mut ended = false;
    let options = Options {
        server_max_streams_uni: Some(StreamCount::new(1).expect("a stream count")),
        ..Options::default()
    };
    handshake(options, |run| {
        if accept.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            accept = Some(Waiting::new(is_static(accept_uni(&layer))));
        }
        let Some(accept) = &mut accept else {
            return false;
        };
        if reader.is_none() {
            match accept.poll() {
                Poll::Ready(accepted) => reader = Some(accepted.expect("the layer is open")),
                Poll::Pending => waited = true,
            }
        }
        // only once the server waits
        if client_writer.is_none()
            && let Poll::Ready(layer) = poll_now(run.client_handle.established())
        {
            let layer = layer.expect("the client's handshake completed");
            let mut writer = layer.try_open_uni().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("open");
            client_writer = Some(writer);
        }
        let Some(reader) = &mut reader else {
            return false;
        };
        let maximum = NonZeroUsize::new(64).expect("not zero");
        while !ended && let Poll::Ready(chunk) = poll_now(reader.read_chunk_unpin(maximum)) {
            match chunk {
                Ok(Some(segment)) => read.extend_from_slice(&segment.chunk),
                Ok(None) => ended = true,
                Err(ReadError::LayerEnded { .. }) => panic!("the layer is open"),
                Err(_) => panic!("the stream was not reset"),
            }
        }
        ended
    });
    assert!(waited, "the accept waited for the stream");
    assert!(ended, "the stream was read to its end within 3 s");
    assert_eq!(read, b"ping");
}
