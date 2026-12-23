//! The streams the set gives the application: handles that keep the entry to
//! the layer and borrow it once for each operation, and the operations that
//! give them.

use core::{
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::BufMut;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::urgency::SendUrgency;
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

use super::{
    ChunkOf, OwnedStreamSet, ReadErrorOf, SharedEvents, StrategyPublisherForTicket, StreamIntent,
    StreamWaiter, StreamWaiterToken, placed,
};
use crate::v1::application_handles::{
    layer_call::{LayerLender, LayerOperation},
    stream_layer::ApplicationStreams,
};

/// Whatever the strategy, whose publisher takes the stream intents at `Ij`
/// and gives the set's tickets for them.
impl<A, Lc, K, Rs, P, E, Ij, Ro> ApplicationStreams<A, Ij, Ro> for OwnedStreamSet<Lc, K, Rs, P, E>
where
    A: LayerLender<Set = Self, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type ReceiveStream = LentStreamReceive<A, Ij, Ro>;
    type AcceptUni = AcceptUni<Ij, Ro>;

    fn accept_uni() -> AcceptUni<Ij, Ro> {
        AcceptUni {
            places: PhantomData,
        }
    }
}

/// Accepting the next unidirectional stream the peer opened (`AcceptUni`).
pub struct AcceptUni<Ij, Ro> {
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<Ij, Ro> fmt::Debug for AcceptUni<Ij, Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptUni").finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> LayerOperation<A> for AcceptUni<Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Output = LentStreamReceive<A, Ij, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        _: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<LentStreamReceive<A, Ij, Ro>> {
        set.accept_next(
            Directionality::Unidirectional,
            StreamWaiter::new(wait, waker),
        )
        .map(|id| LentStreamReceive::new(lender.clone(), id))
    }

    fn cancel_wait(
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        let cancelled = set.set.cancel_wait(wait);
        drop(cancelled.removed);
        cancelled.next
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
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<A, Ij, Ro> LentStreamReceive<A, Ij, Ro> {
    /// The reader of `stream_id`, whose receiving part the set holds for it
    /// from now on.
    fn new<Lc, K, Rs, P, E>(lender: A, stream_id: StreamId) -> Self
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
            places: PhantomData,
        }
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
        let reader = host.get_pin_mut().get_mut();
        let id = reader.stream_id;
        reader
            .lender
            .with(|set, publish| {
                set.poll_read_into_through(&mut placed::<_, P, Ij>(publish), id, cx, destination)
            })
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
        let reader = host.get_pin_mut().get_mut();
        let id = reader.stream_id;
        reader
            .lender
            .with(|set, publish| {
                set.poll_read_chunk_through(&mut placed::<_, P, Ij>(publish), id, cx, maximum)
            })
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}
