//! The streams of an established layer as its stream set gives them to the
//! application ([`ApplicationStreams`]), and the entry to the layer they are
//! reached through ([`StreamLayerLender`]).

use core::fmt;

use nitori_driver::nitori_hetero::{list, list_pat};
use sakuya_stream_v1::connection::LayerEndedError;

use super::{
    entry::LayerLoan,
    established_layer::SharedEstablishedLayer,
    layer_call::{LayerLender, LayerOperation},
    shared_stream::{HeldSetNeeds, StreamAccess},
};
use crate::{
    SAKUYA_AUTH,
    connection_driver::ConnectionComposition,
    shared::SharedConnection,
    v1::{
        CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes, PublisherOf},
        streams::{StreamsOf, send::StreamIntent},
    },
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// What a stream set gives the application of its streams
/// (`ApplicationStreams`): the operations that open and accept streams, each
/// run by a [`LayerCall`](super::layer_call::LayerCall), and the handles they
/// give.
///
/// `A` is the entry to the layer the set is lent through, which a handle may
/// keep; `Ij` is where the stream intents are in the composition's sum of
/// intents
/// ([`StreamSetPositions`](crate::v1::streams::native_set::StreamSetPositions)),
/// and `Ro` this side's role
/// ([`LayerSelection`](super::established_layer::LayerSelection)).
pub trait ApplicationStreams<A: LayerLender<Set = Self>, Ij, Ro>: Sized {
    /// The reader of a stream, which holds its receiving part.
    type ReceiveStream;
    /// Accepting the next unidirectional stream the peer opened.
    type AcceptUni: LayerOperation<A, Output = Self::ReceiveStream>;

    /// Accept the next unidirectional stream the peer opened, in the order
    /// they opened.
    fn accept_uni() -> Self::AcceptUni;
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
        self.layer
            .lend_layer_with::<HeldSetNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                list![list![SAKUYA_AUTH, SAKUYA_AUTH], SAKUYA_AUTH],
                (),
                |loan| match loan {
                    LayerLoan::Live(needs) => {
                        let ((result, changed), notify) =
                            needs.next(|list_pat![set, publisher]| {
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
}
