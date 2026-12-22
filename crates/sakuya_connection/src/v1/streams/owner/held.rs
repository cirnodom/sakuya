//! Credentials for the stream halves of a selected set.

use core::task::{Poll, Waker};
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

use super::{NoticesOf, SelectedSetOf, notices::Notice};
use crate::{
    error::ConnectionErrorsOf,
    protocol::StreamResetsOfParts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf,
        application_handles::established_layer::TryOpenStreamError,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamReaderCredential, StreamSet, StreamSetFamily, StreamWaiter, StreamWaiterToken,
            StreamWriterCredential, native_set::StreamSetPositions, send::StreamIntent,
        },
    },
};

type Accepted<T, P> = Result<HeldStream<T, P>, LayerEndedError<CloseCauseOf<T, P>>>;

/// The halves held for an opened or accepted stream. Each half may be
/// handed to its own task. Dropping it returns that credential to the set.
pub enum HeldStream<T: Choices, P: ConnectionErrorsOf> {
    /// A bidirectional stream opened by either side.
    Bidirectional {
        /// This endpoint's sending half.
        writer: HeldWriter<T, P>,
        /// This endpoint's receiving half.
        reader: HeldReader<T, P>,
    },
    /// A unidirectional stream opened locally.
    Sending(HeldWriter<T, P>),
    /// A unidirectional stream opened by the peer.
    Receiving(HeldReader<T, P>),
}

macro_rules! held_half {
    ($name:ident, $credential:ident, $notice:ident, $doc:literal) => {
        #[doc = $doc]
        pub struct $name<T: Choices, P: ConnectionErrorsOf> {
            notices: NoticesOf<T, P>,
            // Taken exactly once, on drop.
            credential: Option<$credential>,
        }

        impl<T: Choices, P: ConnectionErrorsOf> $name<T, P> {
            fn new(notices: &NoticesOf<T, P>, id: StreamId) -> Self {
                Self {
                    notices: notices.share(),
                    credential: Some($credential::new(id)),
                }
            }

            /// The stream identifier within the originating layer.
            pub fn stream_id(&self) -> StreamId {
                self.credential
                    .as_ref()
                    .expect("the half is still held")
                    .stream_id()
            }

            /// The original layer's end, including rejection of early data.
            /// The reason remains available after a new layer starts.
            pub fn end(&self) -> Option<LayerEnd<CloseCauseOf<T, P>>> {
                self.notices.end()
            }
        }

        impl<T: Choices, P: ConnectionErrorsOf> Drop for $name<T, P> {
            fn drop(&mut self) {
                if let Some(credential) = self.credential.take() {
                    self.notices.reclaim(Notice::$notice(credential));
                }
            }
        }
    };
}

held_half!(
    HeldWriter,
    StreamWriterCredential,
    ReclaimWriter,
    "A sending half, usable through the originating layer's stream access."
);
held_half!(
    HeldReader,
    StreamReaderCredential,
    ReclaimReader,
    "A receiving half, usable through the originating layer's stream access."
);

/// A short borrow of the active stream set and its publisher. Credentials
/// follow the layer through a representation change, but cannot be used
/// through a different connection or a replacement layer.
pub struct SelectedStreamAccess<'a, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    pub(super) streams: &'a mut SelectedSetOf<T, P, F>,
    pub(super) publisher: &'a mut PublisherOf<T, P>,
    pub(super) notices: &'a NoticesOf<T, P>,
}

impl<T, P, F> SelectedStreamAccess<'_, T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    pub(in crate::v1) fn with_set<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedSetOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> O {
        op(self.streams, self.publisher)
    }

    fn bidirectional(&self, id: StreamId) -> HeldStream<T, P> {
        HeldStream::Bidirectional {
            writer: HeldWriter::new(self.notices, id),
            reader: HeldReader::new(self.notices, id),
        }
    }

    /// Open a local stream; at the peer's limit, `waiter` waits if one is
    /// given.
    ///
    /// # Errors
    ///
    /// Returns the set's limit or layer-end error unchanged.
    pub fn open_held(
        &mut self,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<HeldStream<T, P>, TryOpenStreamError<CloseCauseOf<T, P>>> {
        let id = self
            .streams
            .open_held::<P::Intent, _>(self.publisher, directionality, waiter)?;
        Ok(match directionality {
            Directionality::Bidirectional => self.bidirectional(id),
            Directionality::Unidirectional => {
                HeldStream::Sending(HeldWriter::new(self.notices, id))
            }
        })
    }

    /// Accept the peer's next stream, in the order they opened; `waiter`
    /// waits while there is none.
    ///
    /// # Errors
    ///
    /// Returns the originating layer's end if the set has stopped.
    pub fn poll_accept_held(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Accepted<T, P>> {
        let id = core::task::ready!(self.streams.poll_accept_held(directionality, waiter))?;
        Poll::Ready(Ok(match directionality {
            Directionality::Bidirectional => self.bidirectional(id),
            Directionality::Unidirectional => {
                HeldStream::Receiving(HeldReader::new(self.notices, id))
            }
        }))
    }

    /// Give up a wait to open or to accept a stream, by its registration.
    /// The waker returned, if any, is of the task to be woken in its place,
    /// once this borrow ends.
    pub fn cancel_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        self.streams.cancel_wait(wait)
    }

    /// Lend a writer to an operation on this set. Returns `None` for a
    /// writer from another activation. The borrowed raw credential must
    /// only be passed to the set supplied to this callback.
    pub fn with_writer<O>(
        &mut self,
        writer: &HeldWriter<T, P>,
        op: impl FnOnce(
            &mut SelectedSetOf<T, P, F>,
            &mut PublisherOf<T, P>,
            &StreamWriterCredential,
        ) -> O,
    ) -> Option<O> {
        if !self.notices.same_layer(&writer.notices) {
            return None;
        }
        Some(op(
            self.streams,
            self.publisher,
            writer.credential.as_ref()?,
        ))
    }

    /// Lend a reader to an operation on this set. Returns `None` for a
    /// reader from another activation. The borrowed raw credential must
    /// only be passed to the set supplied to this callback.
    pub fn with_reader<O>(
        &mut self,
        reader: &HeldReader<T, P>,
        op: impl FnOnce(
            &mut SelectedSetOf<T, P, F>,
            &mut PublisherOf<T, P>,
            &StreamReaderCredential,
        ) -> O,
    ) -> Option<O> {
        if !self.notices.same_layer(&reader.notices) {
            return None;
        }
        Some(op(
            self.streams,
            self.publisher,
            reader.credential.as_ref()?,
        ))
    }
}
