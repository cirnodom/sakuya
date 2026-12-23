//! Opening and accepting over a real connection, whatever its stream set.

use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::prelude::*;
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_wire_v1::stream_count::StreamCount;

use super::{
    fixtures::{Waiting, poll_now, ready},
    loopback::{Options, handshake},
};

/// Accept a unidirectional stream on `layer`, as an application does that
/// knows neither the composition nor its stream set.
fn accept_uni<L: AcceptStreams>(layer: &L) -> L::AcceptUni {
    layer.accept_uni()
}

/// The future may be stored and given away.
fn is_static<F: Future + 'static>(future: F) -> F {
    future
}

#[test]
fn a_stored_accept_takes_a_stream_of_the_peer_and_its_reader_reads_it() {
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
