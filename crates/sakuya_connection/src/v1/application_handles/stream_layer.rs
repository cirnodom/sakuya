//! The streams of an established layer as its stream set gives them to the
//! application ([`ApplicationStreams`]), and the entry to the layer they are
//! reached through ([`StreamLayerLender`]); the handle of the layer opens and
//! accepts them with these.

use core::fmt;
use std::panic::resume_unwind;

use nitori_driver::nitori_hetero::{list, list_pat};
use sakuya_stream_v1::connection::LayerEndedError;

use super::{
    connection::LayerSelectionOf,
    entry::LayerLoan,
    established_layer::{
        AcceptStreams, EstablishedLayerHandle, LayerSelection, OpenStreams, SharedEstablishedLayer,
        TryOpenStreamError,
    },
    layer_call::{LayerCall, LayerLender, LayerOperation},
    shared_stream::{HeldSetNeeds, StreamAccess},
    stream::{StreamWrite, StreamWriter},
};
use crate::{
    SAKUYA_AUTH,
    connection_driver::ConnectionComposition,
    shared::SharedConnection,
    v1::{
        CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes, PublisherOf},
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// What a stream set gives the application of its streams
/// (`ApplicationStreams`): the operations that open and accept streams, each
/// run by a [`LayerCall`], and the handles they
/// give.
///
/// `A` is the entry to the layer the set is lent through, which a handle may
/// keep; `Ij` is where the stream intents are in the composition's sum of
/// intents
/// ([`StreamSetPositions`]),
/// and `Ro` this side's role
/// ([`LayerSelection`]).
///
/// The set is lent only while its layer has not ended
/// ([`LayerLender::with`]), so no operation gives that end. A handle may
/// borrow the layer again as it is dropped: the set makes one as the last
/// step of an operation, and gives it out at once.
pub trait ApplicationStreams<A: LayerLender<Set = Self>, Ij, Ro>: Sized {
    /// The share of a stream's sending part, which its writer holds.
    type SendStream: StreamWrite<CloseCause = A::CloseCause>;
    /// The reader of a stream, which holds its receiving part.
    type ReceiveStream;
    /// Opening a bidirectional stream.
    type OpenBi: LayerOperation<A, Output = (StreamWriter<Self::SendStream>, Self::ReceiveStream)>
        + 'static;
    /// Opening a unidirectional stream.
    type OpenUni: LayerOperation<A, Output = StreamWriter<Self::SendStream>> + 'static;
    /// Accepting the next bidirectional stream the peer opened.
    type AcceptBi: LayerOperation<A, Output = (StreamWriter<Self::SendStream>, Self::ReceiveStream)>
        + 'static;
    /// Accepting the next unidirectional stream the peer opened.
    type AcceptUni: LayerOperation<A, Output = Self::ReceiveStream> + 'static;

    /// Open a bidirectional stream, waiting while the peer's limit on this
    /// side's streams allows none.
    fn open_bi() -> Self::OpenBi;

    /// Open a unidirectional stream, waiting as [`open_bi`](Self::open_bi)
    /// does.
    fn open_uni() -> Self::OpenUni;

    /// Accept the next bidirectional stream the peer opened, in the order
    /// they opened.
    fn accept_bi() -> Self::AcceptBi;

    /// Accept the next unidirectional stream the peer opened, in the order
    /// they opened.
    fn accept_uni() -> Self::AcceptUni;

    /// Open a bidirectional stream at once. At the peer's limit the peer is
    /// told that this side is blocked (STREAMS_BLOCKED, RFC 9000 §4.6), as it
    /// is when [`open_bi`](Self::open_bi) waits.
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit.
    #[allow(clippy::type_complexity)] // a writer and a reader
    fn try_open_bi(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<
        (StreamWriter<Self::SendStream>, Self::ReceiveStream),
        TryOpenStreamError<A::CloseCause>,
    >;

    /// Open a unidirectional stream at once, as
    /// [`try_open_bi`](Self::try_open_bi) does.
    ///
    /// # Errors
    ///
    /// As [`try_open_bi`](Self::try_open_bi).
    fn try_open_uni(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<StreamWriter<Self::SendStream>, TryOpenStreamError<A::CloseCause>>;
}

/// The entry to an established layer that lends its stream set, with the send
/// strategy's publisher (`StreamLayerLender`), through the shared connection.
/// A clone is an entry to the same layer.
pub struct StreamLayerLender<S> {
    layer: SharedEstablishedLayer<S>,
}

impl<S> StreamLayerLender<S> {
    /// The entry to the streams of `layer`.
    pub fn new(layer: SharedEstablishedLayer<S>) -> Self {
        Self { layer }
    }
}

impl<S: Clone> Clone for StreamLayerLender<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
        }
    }
}

impl<S> fmt::Debug for StreamLayerLender<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamLayerLender")
            .field("layer", &self.layer)
            .finish()
    }
}

/// When the publisher changed, the reactions to the changed send intents run
/// before the layer is let go.
///
/// A panic of the operation, of a reaction or of a waker stops the driver, and
/// the connection ends for it. It goes on to the caller of
/// [`with`](LayerLender::with) once the connection is let go and what `op`
/// gave is dropped.
impl<S> LayerLender for StreamLayerLender<S>
where
    S: SharedConnection<Composition: StreamAccess>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
{
    type Set = StreamsOf<ChoicesOf<S>, ProtocolOf<S>>;
    type Publisher = PublisherOf<ChoicesOf<S>, ProtocolOf<S>>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut Self::Publisher) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        // A handle in what `op` gives borrows the connection again as it is
        // dropped, and `op` is not the last to run while it is borrowed: a
        // panic after it must find the handle out here.
        let mut output = None;
        let lent = self
            .layer
            .try_lend_layer_with::<HeldSetNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                list![list![SAKUYA_AUTH, SAKUYA_AUTH], SAKUYA_AUTH],
                (),
                |loan| match loan {
                    LayerLoan::Live(needs) => {
                        let (changed, notify) = needs.next(|list_pat![set, publisher]| {
                            output = Some(Ok(op(
                                <S::Composition as StreamAccess>::streams_mut(set),
                                publisher.publisher_mut(),
                            )));
                            publisher.take_changed().is_some()
                        });
                        if changed {
                            notify.next(|mut firing| firing.fire(()));
                        }
                    }
                    LayerLoan::Ended(ended) => {
                        output = Some(Err(LayerEndedError::new(ended.end)));
                    }
                },
            );
        if let Err(panic) = lent {
            // before the panic goes on, as a drop that panicked too would
            // abort the process
            drop(output);
            resume_unwind(panic);
        }
        // invariant: the loan ran one of its branches, or panicked
        output.expect("the layer was lent, or has its end")
    }
}

type SetOf<S> = StreamsOf<ChoicesOf<S>, ProtocolOf<S>>;
/// Where the stream intents are in the composition's sum of intents.
type PlaceOf<S> = <ProtocolOf<S> as StreamSetPositions>::Intent;
/// This side's role.
type RoleOf<S> = <LayerSelectionOf<ChoicesOf<S>> as LayerSelection>::Role;

impl<S: SharedConnection> EstablishedLayerHandle<S> {
    /// The entry to the layer's streams.
    fn streams(&self) -> StreamLayerLender<S> {
        StreamLayerLender::new(self.reach().clone())
    }
}

/// The layer's stream set opens the streams, whatever the set.
impl<S> OpenStreams for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: StreamAccess> + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    SetOf<S>: ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>> + 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
    StreamLayerLender<S>: LayerLender<
            Set = SetOf<S>,
            Publisher = PublisherOf<ChoicesOf<S>, ProtocolOf<S>>,
            CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type SendStream =
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::SendStream;
    type ReceiveStream = <SetOf<S> as ApplicationStreams<
        StreamLayerLender<S>,
        PlaceOf<S>,
        RoleOf<S>,
    >>::ReceiveStream;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type OpenBi = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::OpenBi,
    >;
    type OpenUni = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::OpenUni,
    >;

    fn open_bi(&self) -> Self::OpenBi {
        LayerCall::new(self.streams(), <SetOf<S>>::open_bi())
    }

    fn open_uni(&self) -> Self::OpenUni {
        LayerCall::new(self.streams(), <SetOf<S>>::open_uni())
    }

    fn try_open_bi(
        &self,
    ) -> Result<
        (StreamWriter<Self::SendStream>, Self::ReceiveStream),
        TryOpenStreamError<Self::CloseCause>,
    > {
        let lender = self.streams();
        lender.with(|set, publish| <SetOf<S>>::try_open_bi(set, publish, &lender))?
    }

    fn try_open_uni(
        &self,
    ) -> Result<StreamWriter<Self::SendStream>, TryOpenStreamError<Self::CloseCause>> {
        let lender = self.streams();
        lender.with(|set, publish| <SetOf<S>>::try_open_uni(set, publish, &lender))?
    }
}

/// The layer's stream set accepts the streams, whatever the set.
impl<S> AcceptStreams for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: StreamAccess> + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    SetOf<S>: ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>> + 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    LayerSelectionOf<ChoicesOf<S>>: LayerSelection,
    StreamLayerLender<S>: LayerLender<
            Set = SetOf<S>,
            Publisher = PublisherOf<ChoicesOf<S>, ProtocolOf<S>>,
            CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type SendStream =
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::SendStream;
    type ReceiveStream = <SetOf<S> as ApplicationStreams<
        StreamLayerLender<S>,
        PlaceOf<S>,
        RoleOf<S>,
    >>::ReceiveStream;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type AcceptBi = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::AcceptBi,
    >;
    type AcceptUni = LayerCall<
        StreamLayerLender<S>,
        <SetOf<S> as ApplicationStreams<StreamLayerLender<S>, PlaceOf<S>, RoleOf<S>>>::AcceptUni,
    >;

    fn accept_bi(&self) -> Self::AcceptBi {
        LayerCall::new(self.streams(), <SetOf<S>>::accept_bi())
    }

    fn accept_uni(&self) -> Self::AcceptUni {
        LayerCall::new(self.streams(), <SetOf<S>>::accept_uni())
    }
}
