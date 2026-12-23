//! A panic of the driver, over a real connection, whatever its stream set.

use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    prelude::*, v1::application_handles::established_layer::TryOpenStreamError,
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason},
    receive::read::ReadError,
    send::{finish::CloseError, write::WriteError},
};

use super::{
    fixtures::{Waiting, panicked, poll_now, ready},
    loopback::{Options, handshake, panic_on_client_send},
};

/// Over the tests' in-memory link, a client completes the handshake and
/// waits on its layer: to read a stream, to write past the stream's limit,
/// to open a stream past the server's limit, and to accept one. Then a
/// poll of the client's connection panics, the host catches the panic and
/// drops the driver, which runs no end action: every wait that was pending
/// is woken and ends with the layer's end, the driver's panic.
#[test]
fn a_panic_in_the_clients_poll_ends_every_wait_on_its_streams() {
    let maximum = NonZeroUsize::new(64).expect("not zero");
    let mut layer = None;
    let mut read = None;
    let mut write = None;
    let mut open = None;
    let mut accept = None;
    let mut others = Vec::new();
    let run = handshake(Options::default(), |run| {
        if run.client_panicked() {
            return true;
        }
        if layer.is_some() {
            return false;
        }
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let (mut writer, mut reader) = client.try_open_bi().expect("the server grants streams");
        // the server grants four bidirectional streams
        for _ in 0..3 {
            others.push(client.try_open_bi().expect("the server grants streams"));
        }
        let mut reading = Waiting::new(async move { reader.read_chunk_unpin(maximum).await });
        // past the 16 KiB the server grants the stream
        let mut writing = Waiting::new(async move {
            writer
                .write_all_unpin(Bytes::from(vec![7; 20_000]), ())
                .await
        });
        let mut opening = Waiting::new(client.open_bi());
        let mut accepting = Waiting::new(client.accept_bi());
        assert!(reading.poll().is_pending(), "the server sent nothing");
        assert!(writing.poll().is_pending(), "the stream's limit holds it");
        assert!(opening.poll().is_pending(), "the server's limit holds it");
        assert!(accepting.poll().is_pending(), "the server opened nothing");
        panic_on_client_send();
        (read, write, open, accept) =
            (Some(reading), Some(writing), Some(opening), Some(accepting));
        layer = Some(client);
        false
    });
    assert!(run.client_panicked(), "the client's poll panicked");
    let (mut read, mut write, mut open, mut accept) = (
        read.expect("waits"),
        write.expect("waits"),
        open.expect("waits"),
        accept.expect("waits"),
    );
    assert!(matches!(
        ready(run.client_handle.closed()),
        CloseReason::Aborted(AbortCause::Panicked)
    ));
    let layer = layer.expect("the client's layer");
    assert!(panicked(&ready(layer.ended())));
    for (wait, wakes) in [
        ("read", read.wakes()),
        ("write", write.wakes()),
        ("open", open.wakes()),
        ("accept", accept.wakes()),
    ] {
        assert!(wakes > 0, "the {wait} is woken");
    }
    let Poll::Ready(Err(error)) = read.poll() else {
        panic!("the read ends");
    };
    assert!(
        matches!(&error, ReadError::LayerEnded { source } if panicked(source.end())),
        "{error:?}"
    );
    let Poll::Ready(Err(error)) = write.poll() else {
        panic!("the write ends");
    };
    assert!(
        matches!(error.host_error(), Some(WriteError::LayerEnded { source }) if panicked(source.end())),
        "{error:?}"
    );
    assert!(matches!(open.poll(), Poll::Ready(Err(error)) if panicked(error.end())));
    assert!(matches!(accept.poll(), Poll::Ready(Err(error)) if panicked(error.end())));
    // every later operation reports the end at once
    let (mut writer, _) = others.pop().expect("a stream");
    assert!(matches!(
        writer.close(),
        Err(CloseError::LayerEnded { source }) if panicked(source.end())
    ));
    assert!(matches!(
        layer.try_open_uni(),
        Err(TryOpenStreamError::LayerEnded { source }) if panicked(source.end())
    ));
}
