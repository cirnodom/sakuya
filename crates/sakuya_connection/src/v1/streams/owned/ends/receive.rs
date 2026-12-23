//! The receiving part of a stream in the application's hands
//! ([`LentStreamReceive`]), and what the set does for it.

use core::{
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use bytes::BufMut;
use kasen_handshake::role;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::stop::StopError,
    send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency},
};
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::super::{
    ChunkOf, IntentPublisher, OwnedStreamSet, PlacedPublisher, ReadErrorOf, SharedEvents,
    StrategyPublisherForTicket, StreamIntent, placed, wake_part_waiters,
};
use crate::v1::application_handles::{
    layer_call::LayerLender,
    stream::{AbortReading, StopStream, StreamIdAccess},
};

/// What the holder of a receiving part has the set do, besides reading.
impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    pub(in crate::v1::streams::owned) fn stop_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.change_held_receiving(id, publish, |end, _, _| end.receiver.stop(code))?
    }

    pub(in crate::v1::streams::owned) fn abort_reading_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        code: ApplicationErrorCode,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let readers = self.change_held_receiving(id, publish, |end, _, _| {
            end.receiver.abort_reading(code);
            end.take_readers()
        });
        if let Ok(readers) = readers {
            wake_part_waiters(readers);
        }
    }

    /// Whether the stream `id`, whose receiving part is held, had data in a
    /// 0-RTT packet.
    pub(in crate::v1::streams::owned) fn held_received_zero_rtt(&self, id: StreamId) -> bool {
        self.set
            .receivers
            .get(&id)
            .or_else(|| self.set.held_receivers.get(&id))
            .is_some_and(|part| part.held && part.end.receiver.received_zero_rtt())
    }
}

/// The reader of a stream of an [`OwnedStreamSet`] (`LentStreamReceive`): it
/// keeps the entry `A` to its layer, and each operation borrows the layer
/// once.
///
/// `Ij` is where the stream intents are in the composition's sum of intents,
/// and `Ro` this side's role. Dropping it gives the reading up, which borrows
/// the layer too: it is not dropped while the connection is borrowed (see
/// [`layer_call`](crate::v1::application_handles::layer_call)).
#[must_use = "dropping a reader gives the reading up"]
pub struct LentStreamReceive<A, Ij, Ro> {
    lender: A,
    stream_id: StreamId,
    give_back: fn(&A, StreamId),
    /// Whether the stream was seen to have had data in a 0-RTT packet: known
    /// also once the layer ended.
    zero_rtt: AtomicBool,
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<A, Ij, Ro> LentStreamReceive<A, Ij, Ro> {
    /// The reader of `stream_id`, whose receiving part the set holds for it
    /// from now on.
    pub(super) fn new<Lc, K, Rs, P, E>(lender: A, stream_id: StreamId) -> Self
    where
        A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
        A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        E: SharedEvents,
    {
        Self {
            lender,
            stream_id,
            // once the layer ended there is nothing to give back to
            give_back: |lender, id| {
                let _ = lender.with(|set, publish| {
                    set.reclaim_reader_through(&mut placed::<_, P, Ij>(publish), id);
                });
            },
            zero_rtt: AtomicBool::new(false),
            places: PhantomData,
        }
    }

    /// Keep whether the stream had data in a 0-RTT packet, as `set` knows it.
    pub(super) fn keep_zero_rtt<Lc, K, Rs, P, E>(&self, set: &OwnedStreamSet<Lc, K, Rs, P, E>)
    where
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        E: SharedEvents,
    {
        if !self.zero_rtt.load(Ordering::Relaxed) && set.held_received_zero_rtt(self.stream_id) {
            self.zero_rtt.store(true, Ordering::Relaxed);
        }
    }
}

/// What the operations of a reader reach.
impl<A, Lc, K, Rs, P, E, Ij, Ro> LentStreamReceive<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Borrow the layer once for `op`, with the set and its publisher, after
    /// keeping whether the stream had data in a 0-RTT packet.
    fn with_set<R>(
        &self,
        op: impl FnOnce(
            &mut OwnedStreamSet<Lc, K, Rs, P, E>,
            &mut PlacedPublisher<'_, A::Publisher, StreamIntent<P>, Ij>,
            StreamId,
        ) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        self.lender.with(|set, publish| {
            self.keep_zero_rtt(set);
            op(set, &mut placed::<_, P, Ij>(publish), self.stream_id)
        })
    }
}

/// A server's reader tells whether the stream had data in 0-RTT packets; a
/// client's has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::streams::owned::ends::LentStreamReceive;
/// # use kasen_handshake::role::Client;
/// fn ask<A, Ij>(reader: &LentStreamReceive<A, Ij, Client>) -> bool {
///     reader.received_zero_rtt()
/// }
/// ```
impl<A, Lc, K, Rs, P, E, Ij> LentStreamReceive<A, Ij, role::Server>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2). Once the layer ended, as an operation on the
    /// stream last found it.
    pub fn received_zero_rtt(&self) -> bool {
        // once the layer ended there is nothing more to learn
        let _ = self.with_set(|_, _, _| ());
        self.zero_rtt.load(Ordering::Relaxed)
    }
}

/// Nothing of it is pinned.
impl<A, Ij, Ro> Unpin for LentStreamReceive<A, Ij, Ro> {}

nitori_call::family_receiver!(impl [A, Ij, Ro] for LentStreamReceive<A, Ij, Ro>);

/// The set hears that the application no longer holds the receiving part.
impl<A, Ij, Ro> Drop for LentStreamReceive<A, Ij, Ro> {
    fn drop(&mut self) {
        (self.give_back)(&self.lender, self.stream_id);
    }
}

impl<A, Ij, Ro> StreamIdAccess for LentStreamReceive<A, Ij, Ro> {
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<A, Ij, Ro> fmt::Debug for LentStreamReceive<A, Ij, Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentStreamReceive")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> Read for LentStreamReceive<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Error = ReadErrorOf<Lc, Rs>;
    type Metadata = ();

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        host.get_pin_mut()
            .get_mut()
            .with_set(|set, publish, id| set.poll_read_into_through(publish, id, cx, destination))
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|count| {
                NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

/// Blocks as the set keeps them, cut at the maximum.
impl<A, Lc, K, Rs, P, E, Ij, Ro> ReadChunk for LentStreamReceive<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Chunk = ChunkOf;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Self::Chunk, ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        host.get_pin_mut()
            .get_mut()
            .with_set(|set, publish, id| set.poll_read_chunk_through(publish, id, cx, maximum))
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> StopStream for LentStreamReceive<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type CloseCause = Lc;

    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Lc>> {
        self.with_set(|set, publish, id| set.stop_through(publish, id, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> AbortReading for LentStreamReceive<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        // once the layer ended there is nothing left to abandon
        let _ = self.with_set(|set, publish, id| set.abort_reading_through(publish, id, code));
    }
}
