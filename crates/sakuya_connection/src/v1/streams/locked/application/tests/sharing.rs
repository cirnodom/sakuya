//! Sharing the handles of a stream: what each requirement asks of them, who
//! gives a part up, and what a handle still tells once the layer ended.

use nitori_sync::{IsExclusive, LocalShare, SendShare};

use super::*;
use crate::v1::application_handles::stream::StreamIdAccess;

/// The keys of the frames that give a part of stream 0 up, in `published`.
fn given_up(published: &[StreamIntentKey]) -> (usize, usize) {
    let count = |of| published.iter().filter(|key| **key == of).count();
    (
        count(StreamIntentKey::ResetStream(id(0))),
        count(StreamIntentKey::StopSending(id(0))),
    )
}

/// The handles stand alone and lock what they reach, so they are shared by
/// every requirement.
#[test]
fn a_handle_is_shared_by_every_requirement() {
    fn shares<R, H: IntoShared<R>>() {}
    type Reader =
        TestReader<Option<kasen_handshake::extension::alpn::ProtocolName<Bytes>>, NoEvents>;
    shares::<LocalShare, Writer>();
    shares::<SendShare, Writer>();
    shares::<SyncShare, Writer>();
    shares::<LocalShare, Reader>();
    shares::<SendShare, Reader>();
    shares::<SyncShare, Reader>();
}

/// The writing and the reading are given up apart, each once, by the last
/// copy, whichever thread it is dropped on.
#[test]
fn the_last_copy_of_each_part_gives_it_up_once() {
    let (_set, layer, intake, _publish) = client(100, 1000);
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    assert!(writer.is_exclusive() && reader.is_exclusive());
    let writer = IntoShared::<SyncShare>::into_shared(writer);
    let reader = IntoShared::<SyncShare>::into_shared(reader);
    let writers: Vec<_> = (0..16).map(|_| writer.clone()).collect();
    let readers: Vec<_> = (0..16).map(|_| reader.clone()).collect();
    assert!(!writer.is_exclusive() && !reader.is_exclusive());
    intake.published();
    thread::scope(|scope| {
        for copies in writers.into_iter().zip(readers) {
            scope.spawn(move || drop(copies));
        }
    });
    assert_eq!(
        given_up(&intake.published()),
        (0, 0),
        "a copy of each is left"
    );
    assert!(writer.is_exclusive() && reader.is_exclusive());
    drop(writer);
    assert_eq!(given_up(&intake.published()), (1, 0));
    drop(reader);
    assert_eq!(given_up(&intake.published()).1, 1);
}

/// Dropped on many threads at once, one copy is the last.
#[test]
fn copies_dropped_at_once_give_the_part_up_once() {
    let (_set, layer, intake, _publish) = client(100, 1000);
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let first = IntoShared::<SyncShare>::into_shared(writer);
    let copies: Vec<_> = (0..64).map(|_| first.clone()).collect();
    drop(first);
    intake.published();
    thread::scope(|scope| {
        for copy in copies {
            scope.spawn(move || drop(copy));
        }
    });
    assert_eq!(given_up(&intake.published()), (1, 0));
}

/// The stream ID is in the handle: it is told also once the stream was reset,
/// and once it was reclaimed.
#[test]
fn a_handle_tells_its_stream_id_once_its_stream_was_reset_or_reclaimed() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (mut writer, _reader) = layer.try_open_bi().expect("a stream");
    writer
        .reset(ApplicationErrorCode::new(v(3)))
        .expect("the stream was open");
    assert_eq!(writer.stream_id(), id(0));

    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(3, 0, 4))
        .expect("taken");
    let mut reader = now(layer.accept_uni()).expect("the peer opened a stream");
    let maximum = NonZeroUsize::new(64).expect("not zero");
    assert!(
        now(reader.read_chunk_unpin(maximum))
            .expect("read")
            .is_some()
    );
    assert_eq!(now(reader.read_chunk_unpin(maximum)).expect("read"), None);
    assert!(is_reclaimed(&set, 3));
    assert_eq!(reader.stream_id(), id(3));
}

/// The stream ID is told also once the layer ended.
#[test]
fn a_handle_tells_its_stream_id_once_the_layer_ended() {
    let (mut set, layer, _intake, _publish) = client(100, 1000);
    let (writer, reader) = layer.try_open_bi().expect("a stream");
    lent(&mut set).layer_ended(&mut publisher(), idle_end());
    assert!(matches!(
        layer.try_open_bi(),
        Err(TryOpenStreamError::LayerEnded { .. })
    ));
    // through the trait, as code over any handle asks
    fn told(handle: &impl StreamIdAccess) -> StreamId {
        handle.stream_id()
    }
    assert_eq!((told(&writer), told(&reader)), (id(0), id(0)));
    let shared = IntoShared::<LocalShare>::into_shared(reader);
    assert_eq!(shared.clone().stream_id(), id(0));
}
