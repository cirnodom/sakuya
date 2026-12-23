//! The capabilities of a stream's parts through the shared connection
//! ([`SharedStreamSend`], [`SharedStreamReceive`]), and opening and
//! accepting streams with them on the handle of an established layer
//! ([`OpenStreams`], [`AcceptStreams`]).
//!
//! Such a capability holds the connection in its wrapper, the identity of
//! its layer and the pointer to the credential of what it holds
//! ([`CredentialPointer`]), which names the stream
//! ([`StreamWriterCredential`], [`StreamReaderCredential`]); each operation
//! borrows the connection once, is lent the established layer while it is
//! the capability's own, and finds the part by the stream's ID in the
//! stream set. The set keeps
//! the part for it until the credential comes back, with its last result
//! once the stream was reclaimed: the last holder
//! of it hands it back to the set ([`StreamSet::reclaim_writer`],
//! [`StreamSet::reclaim_reader`]) when it drops its capability, through
//! the connection as well; once the layer ended there is nothing to hand
//! it back to. Opening, accepting and what the capabilities do on a stream
//! are written once, for every stream set: an operation names the part to
//! the set by lending it the credential, and the set does it ([`StreamSet::poll_write`] and the
//! others), lent the send strategy's publisher.

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use crate::v1::close_request::DatagramAcceptance;
use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::waker_registration::WakerRegistration;
use sakuya_var_int::VarInt;

use bytes::{Buf, BufMut};
use kasen_handshake::role;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::{read::ReadError, stop::StopError},
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::destination::AnyActiveLinkPath,
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};

use super::{
    connection::{ConnectionAccess, LayerSelectionOf},
    credential::CredentialPointer,
    entry::LayerLoan,
    established_layer::{
        AcceptStreams, EstablishedLayerHandle, LayerSelection, OpenStreams, SharedEstablishedLayer,
        TryOpenStreamError,
    },
    stream::{
        AbortReading, AllAcknowledgedError, ResetStream, StopStream, StreamWrite, StreamWriter,
    },
};
use crate::{
    SAKUYA_AUTH,
    connection_driver::ConnectionComposition,
    kind,
    shared::SharedConnection,
    v1::{
        CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{
            StreamReaderCredential, StreamSet, StreamWaiter, StreamWaiterToken,
            StreamWriterCredential, StreamsOf, held_part_gone,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

/// What hands a credential `Cr` back to the stream set: the layer it is of,
/// with its connection, and the credential, which names the stream.
type Reclaim<S, Cr> = fn(&SharedEstablishedLayer<S>, Cr);

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// The capability of a stream's sending part through the shared
/// connection (`SharedStreamSend`), which a [`StreamWriter`] holds.
///
/// `S` is the connection in the wrapper the host chose, `I` the place of
/// the stream intents in the composition's sum of intents, which follows
/// from its parts ([`StreamSetPositions`]), and `C` the pointer to the
/// writer's credential. It can be cloned where `C` can: opened or accepted
/// with the credential itself, it is turned into one with a shared
/// credential by [`into_shared`](Self::into_shared). Once the last holder
/// of the credential drops its capability, the writer gives the stream up.
pub struct SharedStreamSend<S, I, C: CredentialPointer<StreamWriterCredential>> {
    layer: SharedEstablishedLayer<S>,
    /// `None` only once it was handed back or moved on.
    credential: Option<C>,
    reclaim: Reclaim<S, StreamWriterCredential>,
    places: PhantomData<fn() -> I>,
}

/// The capability of a stream's receiving part through the shared
/// connection (`SharedStreamReceive`), the reader of the stream, as
/// [`SharedStreamSend`] is of a sending part.
///
/// `Ro` is the role of this side, [`role::Client`] or [`role::Server`]: a
/// server's reader also tells whether the stream had data in 0-RTT
/// packets.
///
/// [`role::Client`]: kasen_handshake::role::Client
/// [`role::Server`]: kasen_handshake::role::Server
pub struct SharedStreamReceive<S, I, C: CredentialPointer<StreamReaderCredential>, Ro> {
    layer: SharedEstablishedLayer<S>,
    credential: Option<C>,
    reclaim: Reclaim<S, StreamReaderCredential>,
    places: PhantomData<fn() -> (I, Ro)>,
}

impl<S, I, C: CredentialPointer<StreamWriterCredential>> SharedStreamSend<S, I, C> {
    /// The capability of the sending part `credential` names, on the
    /// layer `layer`, handed back through `reclaim`.
    fn new(
        layer: SharedEstablishedLayer<S>,
        credential: C,
        reclaim: Reclaim<S, StreamWriterCredential>,
    ) -> Self {
        Self {
            layer,
            credential: Some(credential),
            reclaim,
            places: PhantomData,
        }
    }

    /// The stream's ID, while the capability holds its credential.
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.credential.as_ref()?.credential().stream_id())
    }
}

impl<S, I, C: CredentialPointer<StreamReaderCredential>, Ro> SharedStreamReceive<S, I, C, Ro> {
    /// The capability of the receiving part `credential` names, as
    /// [`SharedStreamSend::new`].
    fn new(
        layer: SharedEstablishedLayer<S>,
        credential: C,
        reclaim: Reclaim<S, StreamReaderCredential>,
    ) -> Self {
        Self {
            layer,
            credential: Some(credential),
            reclaim,
            places: PhantomData,
        }
    }

    /// The stream's ID, while the capability holds its credential.
    fn stream_id(&self) -> Option<StreamId> {
        Some(self.credential.as_ref()?.credential().stream_id())
    }
}

impl<S: Clone, I> SharedStreamSend<S, I, StreamWriterCredential> {
    /// The same capability with the credential behind the shared pointer
    /// `Q` ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it
    /// can be cloned.
    pub fn into_shared<Q>(mut self) -> SharedStreamSend<S, I, Q>
    where
        Q: CredentialPointer<StreamWriterCredential> + From<StreamWriterCredential>,
    {
        SharedStreamSend {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<S: Clone, I, Ro> SharedStreamReceive<S, I, StreamReaderCredential, Ro> {
    /// The same capability with the credential behind the shared pointer
    /// `Q` ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it
    /// can be cloned.
    pub fn into_shared<Q>(mut self) -> SharedStreamReceive<S, I, Q, Ro>
    where
        Q: CredentialPointer<StreamReaderCredential> + From<StreamReaderCredential>,
    {
        SharedStreamReceive {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<S: Clone, I, C: CredentialPointer<StreamWriterCredential> + Clone> Clone
    for SharedStreamSend<S, I, C>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

impl<S: Clone, I, C: CredentialPointer<StreamReaderCredential> + Clone, Ro> Clone
    for SharedStreamReceive<S, I, C, Ro>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            reclaim: self.reclaim,
            places: PhantomData,
        }
    }
}

/// Nothing of it is pinned.
impl<S, I, C: CredentialPointer<StreamWriterCredential>> Unpin for SharedStreamSend<S, I, C> {}

/// Nothing of it is pinned.
impl<S, I, C: CredentialPointer<StreamReaderCredential>, Ro> Unpin
    for SharedStreamReceive<S, I, C, Ro>
{
}

/// The last holder of the credential hands it back, and the writer gives
/// the stream up; once the layer ended, nothing is done.
impl<S, I, C: CredentialPointer<StreamWriterCredential>> Drop for SharedStreamSend<S, I, C> {
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.reclaim)(&self.layer, credential);
        }
    }
}

/// The last holder of the credential hands it back, and the reader gives
/// the reading up; once the layer ended, nothing is done.
impl<S, I, C: CredentialPointer<StreamReaderCredential>, Ro> Drop
    for SharedStreamReceive<S, I, C, Ro>
{
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.reclaim)(&self.layer, credential);
        }
    }
}

impl<S, I, C: CredentialPointer<StreamWriterCredential>> fmt::Debug for SharedStreamSend<S, I, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamSend")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

impl<S, I, C: CredentialPointer<StreamReaderCredential>, Ro> fmt::Debug
    for SharedStreamReceive<S, I, C, Ro>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedStreamReceive")
            .field("id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

/// A writer through the shared connection turns into one with a shared
/// credential, which can be cloned.
impl<S: Clone, I> StreamWriter<SharedStreamSend<S, I, StreamWriterCredential>>
where
    SharedStreamSend<S, I, StreamWriterCredential>: StreamWrite,
{
    /// The same writer with the credential behind the shared pointer `Q`
    /// ([`SharedStreamSend::into_shared`]).
    pub fn into_shared<Q>(self) -> StreamWriter<SharedStreamSend<S, I, Q>>
    where
        Q: CredentialPointer<StreamWriterCredential> + From<StreamWriterCredential>,
        SharedStreamSend<S, I, Q>: StreamWrite<
                Parameters = <SharedStreamSend<S, I, StreamWriterCredential> as StreamWrite>::Parameters,
                Destination = <SharedStreamSend<S, I, StreamWriterCredential> as StreamWrite>::Destination,
            >,
{
        self.map_share(SharedStreamSend::into_shared)
    }
}

// ---- opening, accepting, and handing the credentials back ----

/// What the capabilities through the shared connection, and opening and
/// accepting with them, borrow of the established layer: the stream set
/// and the send strategy's publisher it is lent, and then, when the
/// publisher changed, the reactions to the changed send intents.
#[doc(hidden)]
pub type HeldSetNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverStreamSetOf<T, L>>,
            Mut<SendStrategyPublisher<PublisherOf<T, L>>>,
        ],
        At<DatagramAcceptance, Fire<SendIntentsChanged>>,
    ],
>;

/// A composition whose connections the streams through the shared
/// connection work with (`StreamAccess`): the connection handle works with
/// it ([`ConnectionAccess`]), and its established layer lends the stream
/// set with the send strategy's publisher, and the reactions to the
/// changed send intents ([`HeldSetNeeds`]). Every composition
/// `composition!` writes is one.
pub trait StreamAccess:
    ConnectionAccess<
        Protocol: StreamSetPositions,
        Driver: Lend<
            kind::Established<Self::Choices, Self::Protocol>,
            HeldSetNeeds<Self::Choices, Self::Protocol>,
        >,
    >
where
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
{
    /// Obtain the concrete set for an operation on a live established layer.
    /// The composition supplies the proof that the saved inputs match it.
    fn streams_mut(
        layer: &mut DriverStreamSetOf<Self::Choices, Self::Protocol>,
    ) -> &mut StreamsOf<Self::Choices, Self::Protocol>;
}

impl<C> StreamAccess for C
where
    C: ConnectionAccess<
            Protocol: StreamSetPositions,
            Driver: Lend<
                kind::Established<Self::Choices, Self::Protocol>,
                HeldSetNeeds<Self::Choices, Self::Protocol>,
            >,
        >,
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: StreamSet<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
            StreamResetsOfParts<Self::Protocol>,
            Config = crate::v1::StreamSetConfigOf<Self::Choices>,
            Events = crate::v1::SharedEventsOf<Self::Choices, Self::Protocol>,
            Intake = <StreamSetFamilyOf<Self::Choices> as ComponentPublishing<
                SendTypes<Self::Choices, Self::Protocol>,
                StreamIntent<SendParametersOf<Self::Choices>>,
            >>::Intake,
        > + 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
{
    fn streams_mut(
        layer: &mut DriverStreamSetOf<Self::Choices, Self::Protocol>,
    ) -> &mut StreamsOf<Self::Choices, Self::Protocol> {
        layer.streams_mut()
    }
}

/// The sending capability the handle of an established layer opens and
/// accepts, with the stream intents at the place `I`.
type SendOf<S, I> = SharedStreamSend<S, I, StreamWriterCredential>;

/// The receiving capability, as [`SendOf`], on the side of the connection's
/// layer selection.
type ReceiveOf<S, I> = SharedStreamReceive<
    S,
    I,
    StreamReaderCredential,
    <LayerSelectionOf<ChoicesOf<S>> as LayerSelection>::Role,
>;

/// The close cause of the connection behind `S`.
type CloseCauseOfShared<S> = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

/// The layer-ended error of the connection behind `S`.
type LayerEndedOf<S> = LayerEndedError<CloseCauseOfShared<S>>;

/// The reset-request error of the connection behind `S`.
type ResetRequestErrorOf<S> =
    <StreamResetsOfParts<ProtocolOf<S>> as StreamResets>::ResetRequestError<CloseCauseOfShared<S>>;

/// Lend the layer `layer` once to `op`, with the stream set and the send
/// strategy's publisher it is lent; when the publisher changed there, the
/// reactions to the changed send intents run afterwards. Otherwise how the
/// layer ended.
fn with_held_set<S, R, I>(
    layer: &SharedEstablishedLayer<S>,
    op: impl FnOnce(
        &mut StreamsOf<ChoicesOf<S>, ProtocolOf<S>>,
        &mut PublisherOf<ChoicesOf<S>, ProtocolOf<S>>,
    ) -> R,
) -> Result<R, LayerEndedOf<S>>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    layer.lend_layer_with::<HeldSetNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        list![list![SAKUYA_AUTH, SAKUYA_AUTH], SAKUYA_AUTH],
        (),
        |loan| match loan {
            LayerLoan::Live(needs) => {
                let ((result, changed), notify) = needs.next(|list_pat![set, publisher]| {
                    let result = op(
                        <S::Composition as StreamAccess>::streams_mut(set),
                        publisher.publisher_mut(),
                    );
                    (result, publisher.take_changed().is_some())
                });
                if changed {
                    notify.next(|mut firing| firing.fire(()));
                }
                Ok(result)
            }
            LayerLoan::Ended(ended) => Err(LayerEndedError::new(ended.end)),
        },
    )
}

/// Opening, accepting and handing back, written once for every stream set.
///
/// `I` is the place of the stream intents in the composition's sum of
/// intents, which follows from its parts.
impl<S: SharedConnection<Composition: StreamAccess>> EstablishedLayerHandle<S>
where
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
{
    /// Hand the writer's `credential` back to the stream set.
    fn reclaim_writer<I>(layer: &SharedEstablishedLayer<S>, credential: StreamWriterCredential)
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    {
        let _ = with_held_set::<S, _, I>(layer, |set, publish| {
            set.reclaim_writer::<I, _>(publish, credential);
        });
    }

    /// Hand the reader's `credential` back to the stream set.
    fn reclaim_reader<I>(layer: &SharedEstablishedLayer<S>, credential: StreamReaderCredential)
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    {
        let _ = with_held_set::<S, _, I>(layer, |set, publish| {
            set.reclaim_reader::<I, _>(publish, credential);
        });
    }

    /// The writer of `id`.
    fn held_writer<I>(&self, id: StreamId) -> StreamWriter<SendOf<S, I>>
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    {
        StreamWriter::new(SharedStreamSend::new(
            self.reach().clone(),
            StreamWriterCredential::new(id),
            Self::reclaim_writer::<I>,
        ))
    }

    /// The reader of `credential`.
    fn held_reader<I>(&self, credential: StreamReaderCredential) -> ReceiveOf<S, I>
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
        LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
    {
        SharedStreamReceive::new(self.reach().clone(), credential, Self::reclaim_reader::<I>)
    }

    /// Open a stream of `directionality` now; at the limit, have `waiter`
    /// wait, if one is given.
    fn open_held_now<I>(
        &self,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<StreamId, TryOpenStreamError<CloseCauseOfShared<S>>>
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    {
        with_held_set::<S, _, I>(self.reach(), |set, publish| {
            set.open_held::<I, _>(publish, directionality, waiter)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }

    /// The next stream of `directionality` the peer opened, or `Pending`
    /// with `waiter` waiting.
    fn poll_accept_held_now<I>(
        &self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Result<StreamReaderCredential, LayerEndedOf<S>>>
    where
        ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
        I: 'static,
        StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                StreamResetsOfParts<ProtocolOf<S>>,
                SendParameters = SendParametersOf<ChoicesOf<S>>,
            >,
        PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    {
        with_held_set::<S, _, I>(self.reach(), |set, _| {
            set.poll_accept_held(directionality, waiter).map_ok(|id| {
                let credential = StreamReaderCredential::new(id);
                if set.received_zero_rtt(&credential) {
                    credential.note_zero_rtt();
                }
                credential
            })
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended)))
    }
}

/// What a wait to open gives for one try: at the limit it waits.
fn waited<X, C>(opened: Result<X, TryOpenStreamError<C>>) -> Poll<Result<X, LayerEndedError<C>>> {
    match opened {
        Ok(opened) => Poll::Ready(Ok(opened)),
        Err(TryOpenStreamError::AtLimit) => Poll::Pending,
        Err(TryOpenStreamError::LayerEnded { source }) => Poll::Ready(Err(source)),
    }
}

/// The handle of an established layer opens this side's streams through
/// the shared connection, whatever its stream set: each try, and each poll
/// of a wait, lends the layer once and has the set open a stream whose
/// parts it keeps for their holders, lent the send strategy's publisher, with
/// `I` the place of the stream intents, which follows from the
/// composition's parts. What it opens holds the connection, the layer's
/// identity, the stream's ID and the credential itself.
impl<S, I> OpenStreams<I> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
{
    type SendCapability = SendOf<S, I>;
    type ReceiveCapability = ReceiveOf<S, I>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type OpenBi<'a>
        = impl Future<
            Output = Result<
                (StreamWriter<Self::SendCapability>, Self::ReceiveCapability),
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;
    type OpenUni<'a>
        = impl Future<
            Output = Result<
                StreamWriter<Self::SendCapability>,
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn open_bi(&self) -> Self::OpenBi<'_> {
        HeldStreamFuture::new(self, |handle, waiter| {
            waited(handle.open_held_now::<I>(Directionality::Bidirectional, Some(waiter))).map_ok(
                |id| {
                    (
                        handle.held_writer::<I>(id),
                        handle.held_reader::<I>(StreamReaderCredential::new(id)),
                    )
                },
            )
        })
    }

    fn open_uni(&self) -> Self::OpenUni<'_> {
        HeldStreamFuture::new(self, |handle, waiter| {
            waited(handle.open_held_now::<I>(Directionality::Unidirectional, Some(waiter)))
                .map_ok(|id| handle.held_writer::<I>(id))
        })
    }

    fn try_open_bi(
        &self,
    ) -> Result<
        (StreamWriter<Self::SendCapability>, Self::ReceiveCapability),
        TryOpenStreamError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
    > {
        self.open_held_now::<I>(Directionality::Bidirectional, None)
            .map(|id| {
                (
                    self.held_writer(id),
                    self.held_reader(StreamReaderCredential::new(id)),
                )
            })
    }

    fn try_open_uni(
        &self,
    ) -> Result<
        StreamWriter<Self::SendCapability>,
        TryOpenStreamError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
    > {
        self.open_held_now::<I>(Directionality::Unidirectional, None)
            .map(|id| self.held_writer(id))
    }
}

/// One try of a wait to open or to accept a stream through the handle given.
type HeldStreamTry<S, R> = fn(
    &EstablishedLayerHandle<S>,
    StreamWaiter<'_>,
) -> Poll<Result<R, LayerEndedError<CloseCauseOfShared<S>>>>;

/// The wait to open or to accept a stream through the shared connection:
/// each poll lends the layer once, and dropping it withdraws its
/// registration.
struct HeldStreamFuture<'a, S: SharedConnection, I, R>
where
    S::Composition: StreamAccess,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    handle: &'a EstablishedLayerHandle<S>,
    waiting: Option<StreamWaiterToken>,
    completed: bool,
    attempt: HeldStreamTry<S, R>,
    _marker: PhantomData<fn() -> I>,
}

impl<'a, S: SharedConnection, I, R> HeldStreamFuture<'a, S, I, R>
where
    S::Composition: StreamAccess,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    fn new(handle: &'a EstablishedLayerHandle<S>, attempt: HeldStreamTry<S, R>) -> Self {
        Self {
            handle,
            waiting: None,
            completed: false,
            attempt,
            _marker: PhantomData,
        }
    }
}

impl<S: SharedConnection, I, R> Unpin for HeldStreamFuture<'_, S, I, R>
where
    S::Composition: StreamAccess,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
}

impl<S: SharedConnection, I, R> Future for HeldStreamFuture<'_, S, I, R>
where
    S::Composition: StreamAccess,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type Output = Result<R, LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.completed {
            return Poll::Pending;
        }
        let this = &mut *self;
        let poll = (this.attempt)(
            this.handle,
            StreamWaiter::new(&mut this.waiting, cx.waker()),
        );
        if poll.is_ready() {
            this.completed = true;
            this.waiting = None;
        }
        poll
    }
}

impl<S: SharedConnection, I, R> Drop for HeldStreamFuture<'_, S, I, R>
where
    S::Composition: StreamAccess,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    fn drop(&mut self) {
        if let Some(waiting) = self.waiting.take() {
            let next =
                with_held_set::<S, _, I>(self.handle.reach(), |set, _| set.cancel_wait(waiting))
                    .ok()
                    .flatten();
            if let Some(waker) = next {
                waker.wake();
            }
        }
    }
}

/// The handle of an established layer accepts the peer's streams through
/// the shared connection, whatever its stream set, in the order they opened;
/// each poll lends the layer once, and `I` is as for opening.
impl<S, I> AcceptStreams<I> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
    LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
{
    type SendCapability = SendOf<S, I>;
    type ReceiveCapability = ReceiveOf<S, I>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type AcceptBi<'a>
        = impl Future<
            Output = Result<
                (StreamWriter<Self::SendCapability>, Self::ReceiveCapability),
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;
    type AcceptUni<'a>
        = impl Future<
            Output = Result<
                Self::ReceiveCapability,
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn accept_bi(&self) -> Self::AcceptBi<'_> {
        HeldStreamFuture::new(self, |handle, waiter| {
            handle
                .poll_accept_held_now::<I>(Directionality::Bidirectional, waiter)
                .map_ok(|credential| {
                    (
                        handle.held_writer::<I>(credential.stream_id()),
                        handle.held_reader::<I>(credential),
                    )
                })
        })
    }

    fn accept_uni(&self) -> Self::AcceptUni<'_> {
        HeldStreamFuture::new(self, |handle, waiter| {
            handle
                .poll_accept_held_now::<I>(Directionality::Unidirectional, waiter)
                .map_ok(|credential| handle.held_reader::<I>(credential))
        })
    }
}

// ---- the operations of the capabilities ----

/// The stream set of `S`'s composition, as the capabilities name it.
type HeldSetOf<S> = StreamsOf<ChoicesOf<S>, ProtocolOf<S>>;

/// The failure of a read through the shared connection, in the stream set
/// of `S`'s composition.
type SharedReadErrorOf<S> = ReadError<
    <HeldSetOf<S> as StreamSet<
        CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        StreamResetsOfParts<ProtocolOf<S>>,
    >>::ReceiveTerminationReason,
    CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
    <StreamResetsOfParts<ProtocolOf<S>> as StreamResets>::Remote,
>;

/// What the operations of a sending capability reach, whatever the stream
/// set: the layer is lent once, with the set and the send strategy's
/// publisher it is lent, and the set finds the part by the stream's ID the
/// credential lent to it names; when the set published there, the
/// reactions to the changed send intents run afterwards. Once the layer
/// ended, how it ended.
///
/// `C` lends the credential it points to
/// ([`CredentialPointer::credential`]), as the credential itself,
/// [`Arc`](alloc::sync::Arc) and [`Rc`](alloc::rc::Rc) do.
impl<S, C, I> SharedStreamSend<S, I, C>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamWriterCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    /// Lend the layer once to `op`, with the stream set, the publisher it
    /// is lent and the part this capability holds; otherwise how the layer
    /// ended.
    fn with_held<R>(
        &self,
        op: impl FnOnce(
            &mut HeldSetOf<S>,
            &mut PublisherOf<ChoicesOf<S>, ProtocolOf<S>>,
            &StreamWriterCredential,
        ) -> R,
    ) -> Result<R, LayerEndedOf<S>> {
        // invariant: the credential leaves the capability only when it is
        // dropped or turned into another
        let Some(pointer) = self.credential.as_ref() else {
            return Err(held_part_gone(None));
        };
        let held = pointer.credential();
        with_held_set::<S, _, I>(&self.layer, |set, publish| op(set, publish, held))
    }

    /// Resets the stream as `request` asks, a request of the reset kind
    /// ([`StreamResets::ResetRequest`]), through the stream set
    /// ([`StreamSet::reset_with`]). A part that adds the request gives the
    /// writer its capability through this.
    ///
    /// # Errors
    ///
    /// As [`StreamSet::reset_with`], and how the layer ended.
    pub fn reset_with(
        &mut self,
        request: <StreamResetsOfParts<ProtocolOf<S>> as StreamResets>::ResetRequest,
    ) -> Result<(), ResetRequestErrorOf<S>> {
        self.with_held(|set, publish, held| set.reset_with::<I, _>(publish, held, request))
            .unwrap_or_else(|ended| Err(ended.into()))
    }

    /// One poll of a wait for the reliable part of the stream, and the frame
    /// that ends it, to be acknowledged: the reliable size then. While they
    /// are not, the waker of `cx` is registered in `registration`; dropping
    /// that withdraws the wait. A part that adds resets with a reliable size
    /// gives the writer its wait through this.
    ///
    /// # Errors
    ///
    /// How the layer ended, if it did before.
    pub fn poll_reliable_acknowledged(
        &mut self,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedOf<S>>> {
        // dropped while nothing is borrowed
        let earlier = registration.take();
        let polled = self
            .with_held(|set, _, held| set.poll_reliable_acknowledged(held, registration, cx))
            .unwrap_or_else(|ended| Poll::Ready(Err(ended)));
        drop(earlier);
        polled
    }
}

/// What the operations of a receiving capability reach, as for a sending
/// one; each also keeps whether the stream had data in 0-RTT packets.
impl<S, C, I, Ro> SharedStreamReceive<S, I, C, Ro>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    /// Whether the shared credential has already recorded 0-RTT data.
    fn cached_zero_rtt(&self) -> bool {
        self.credential
            .as_ref()
            .is_some_and(|pointer| pointer.credential().received_zero_rtt())
    }

    /// Lend the layer once to `op`, as [`SharedStreamSend::with_held`]
    /// does, after keeping whether the stream had data in 0-RTT packets on
    /// the shared credential.
    fn with_held<R>(
        &self,
        op: impl FnOnce(
            &mut HeldSetOf<S>,
            &mut PublisherOf<ChoicesOf<S>, ProtocolOf<S>>,
            &StreamReaderCredential,
        ) -> R,
    ) -> Result<R, LayerEndedOf<S>> {
        // invariant: as for the sending capability
        let Some(pointer) = self.credential.as_ref() else {
            return Err(held_part_gone(None));
        };
        let held = pointer.credential();
        with_held_set::<S, _, I>(&self.layer, |set, publish| {
            if set.received_zero_rtt(held) {
                held.note_zero_rtt();
            }
            op(set, publish, held)
        })
    }
}

/// A writer through the shared connection writes through the stream set,
/// whatever it is ([`StreamSet::poll_write`] and the others).
impl<S, C, I> StreamWrite for SharedStreamSend<S, I, C>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamWriterCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type Parameters = SendParametersOf<ChoicesOf<S>>;
    type Destination = AnyActiveLinkPath;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type WriteLimitReason = <HeldSetOf<S> as StreamSet<
        CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        StreamResetsOfParts<ProtocolOf<S>>,
    >>::WriteLimitReason;
    type Flush<'a>
        =
        impl Future<Output = Result<(), FlushError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>> + 'a
    where
        Self: 'a;
    type AllAcknowledged<'a>
        = impl Future<Output = Result<(), AllAcknowledgedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>>
        + 'a
    where
        Self: 'a;

    fn poll_write_with<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        parameters: &SendParametersOf<ChoicesOf<S>>,
        destination: &AnyActiveLinkPath,
    ) -> Poll<
        Result<
            WriteReport,
            WriteError<Self::WriteLimitReason, CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
        >,
    > {
        self.with_held(|set, publish, held| {
            set.poll_write::<I, _, B>(publish, held, cx, input, parameters, destination)
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    fn close(&mut self) -> Result<(), CloseError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        self.with_held(|set, publish, held| set.close::<I, _>(publish, held))
            .unwrap_or_else(|ended| Err(ended.into()))
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        poll_fn(|cx| {
            self.with_held(|set, _, held| set.poll_flushed(held, cx))
                .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
        })
    }

    fn all_acknowledged(&mut self) -> Self::AllAcknowledged<'_> {
        let mut registration = None;
        poll_fn(move |cx| {
            // dropped while nothing is borrowed
            let earlier = registration.take();
            let polled = self
                .with_held(|set, _, held| set.poll_all_acknowledged(held, &mut registration, cx))
                .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())));
            drop(earlier);
            polled
        })
    }
}

/// A writer through the shared connection resets through the stream set.
impl<S, C, I> ResetStream for SharedStreamSend<S, I, C>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamWriterCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn reset(
        &mut self,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        self.with_held(|set, publish, held| set.reset::<I, _>(publish, held, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

/// A reader through the shared connection stops through the stream set.
impl<S, C, I, Ro> StopStream for SharedStreamReceive<S, I, C, Ro>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn stop(
        &mut self,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        self.with_held(|set, publish, held| set.stop::<I, _>(publish, held, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

/// A reader through the shared connection abandons reading through the stream
/// set.
impl<S, C, I, Ro> AbortReading for SharedStreamReceive<S, I, C, Ro>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        // once the layer ended there is nothing left to abandon
        let _ = self.with_held(|set, publish, held| set.abort_reading::<I, _>(publish, held, code));
    }
}

nitori_call::family_receiver!(
    impl [S, I, C: CredentialPointer<StreamReaderCredential>, Ro] for SharedStreamReceive<S, I, C, Ro>
);

/// A reader through the shared connection reads through the stream set.
impl<S, C, I, Ro> Read for SharedStreamReceive<S, I, C, Ro>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type Error = SharedReadErrorOf<S>;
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
            .with_held(|set, publish, held| {
                set.poll_read_into::<I, _, Output>(publish, held, cx, destination)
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

/// A reader through the shared connection reads blocks through the stream
/// set, cut at the maximum.
impl<S, C, I, Ro> ReadChunk for SharedStreamReceive<S, I, C, Ro>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    type Chunk = <HeldSetOf<S> as StreamSet<
        CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        StreamResetsOfParts<ProtocolOf<S>>,
    >>::Chunk;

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
            .with_held(|set, publish, held| set.poll_read_chunk::<I, _>(publish, held, cx, maximum))
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}

/// A server's reader through the shared connection tells whether the
/// stream had data in 0-RTT packets; a client's has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::application_handles::{
/// #     shared_stream::SharedStreamReceive,
/// # };
/// # use kasen_handshake::role::Client;
/// fn ask<S, I, C>(reader: &SharedStreamReceive<S, I, C, Client>) -> bool
/// where
///     C: sakuya_connection::v1::application_handles::credential::CredentialPointer<
///         sakuya_connection::v1::streams::StreamReaderCredential,
///     >,
/// {
///     reader.received_zero_rtt()
/// }
/// ```
impl<S, C, I> SharedStreamReceive<S, I, C, role::Server>
where
    S: SharedConnection<Composition: StreamAccess>,
    ProtocolOf<S>: StreamResetsOf + StreamSetPositions<Intent = I>,
    I: 'static,
    C: CredentialPointer<StreamReaderCredential>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: StreamSet<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamResetsOfParts<ProtocolOf<S>>,
            SendParameters = SendParametersOf<ChoicesOf<S>>,
        >,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>:
        StrategyPublisherFor<StreamIntent<SendParametersOf<ChoicesOf<S>>>, I>,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2), as the stream set tells it
    /// ([`StreamSet::received_zero_rtt`]). Once the layer ended, as any
    /// shared reader holding this stream's credential last read it from the
    /// set; every read and stop reads it too.
    pub fn received_zero_rtt(&self) -> bool {
        self.with_held(|set, _, held| set.received_zero_rtt(held))
            .unwrap_or_else(|_| self.cached_zero_rtt())
    }
}
