//! The handle of an established layer ([`EstablishedLayerHandle`]) and
//! what it can do with the streams of its layer: through the shared
//! connection ([`OpenStreams`], [`AcceptStreams`]), and, where the stream
//! set gives them, with independent shares ([`OpenDetachedStreams`],
//! [`AcceptDetachedStreams`]).
//!
//! A handle is tied to one established layer: it ends with that layer, and
//! so do the streams opened or accepted through it. It keeps what it reads
//! of the layer, its application protocol and on a server the selected
//! target, also after the layer ended. It holds the connection in its
//! wrapper and the layer's identity; each operation borrows the connection
//! once and is lent the established layer while it is the handle's own.
//! Opening and accepting are capabilities version 1 gives the handle, a
//! trait each: through the shared connection for every stream set, with
//! independent shares for a stream set that gives them; the trait's
//! parameter is the place of the stream intent in the composition's sum
//! of intents, which follows from the composition's parts. Their futures
//! borrow the handle; the futures of the `Owned` traits
//! ([`OpenStreamsOwned`], [`AcceptStreamsOwned`] and their detached forms)
//! hold a clone of it instead.

use alloc::sync::Arc;
use core::{fmt, future::Future};

use bytes::Bytes;
use kasen_handshake::{extension::alpn::ProtocolName, role, server::targets::SelectedTarget};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, LayerEnd, LayerEndedError},
    send_options::NoSendOptions,
};
use snafu::Snafu;

use super::{
    connection::{LayerId, LayerSelectionOf},
    stream::{StreamReader, StreamWriter},
};
use crate::{
    connection_driver::ConnectionComposition,
    shared::SharedConnection,
    v1::{V1Choices, common_choices::CommonSide},
};

/// The handle of an established layer in the application's hands
/// (`EstablishedLayerHandle`).
///
/// `S` is the connection in the wrapper the host chose ([`SharedConnection`]);
/// the composition's choices give what the layer runs with of the handshake's
/// selection. A clone is the same handle.
pub struct EstablishedLayerHandle<S: SharedConnection> {
    layer: SharedEstablishedLayer<S>,
    selection: Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
}

impl<S: SharedConnection> EstablishedLayerHandle<S> {
    /// The handle of the layer `id` of `connection`, which runs with
    /// `selection`.
    pub(crate) fn new(
        connection: S,
        id: LayerId,
        selection: Arc<LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>>,
    ) -> Self {
        Self {
            layer: SharedEstablishedLayer { connection, id },
            selection,
        }
    }
}

/// One established layer of a connection, reached through the shared
/// connection (`SharedEstablishedLayer`): the connection in the wrapper the
/// host chose, and the layer's identity among the layers of that
/// connection.
///
/// The two are made together, as the connection gives the layer's handle,
/// and cannot be taken apart and paired anew, so a lend of the layer names
/// a layer of the connection it borrows. A capability through the shared
/// connection holds one; a clone is the same layer.
#[derive(Clone)]
pub struct SharedEstablishedLayer<S> {
    pub(super) connection: S,
    pub(super) id: LayerId,
}

impl<S> SharedEstablishedLayer<S> {
    /// The layer's identity among the layers of its connection.
    pub fn id(&self) -> LayerId {
        self.id
    }
}

/// It shows which layer it is, not the connection.
impl<S> fmt::Debug for SharedEstablishedLayer<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedEstablishedLayer")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<S: SharedConnection> EstablishedLayerHandle<S> {
    /// The layer reached through the shared connection: the connection in
    /// its wrapper and the layer's identity.
    pub fn reach(&self) -> &SharedEstablishedLayer<S> {
        &self.layer
    }
}

/// The end of a layer whose end is not kept.
pub(crate) fn unknown_end<C>() -> LayerEnd<C> {
    // invariant: a layer is reached only with the connection that built it
    // (`SharedEstablishedLayer` pairs the two as the handle is given), and a
    // layer that is no longer the connection's has its end kept, as has
    // every layer once the connection ended
    debug_assert!(false, "a layer that is gone has no end kept");
    LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::DriverDropped))
}

impl<S: SharedConnection> EstablishedLayerHandle<S>
where
    LayerSelectionOf<<S::Composition as ConnectionComposition>::Choices>: LayerSelection,
{
    /// The application protocol the layer uses, also after it ended.
    pub fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.selection.application_protocol()
    }
}

/// A server's layer runs with the target and application protocol its
/// handshake selected, from its ServerHello on.
impl<S, X> EstablishedLayerHandle<S>
where
    S: SharedConnection,
    <S::Composition as ConnectionComposition>::Choices:
        V1Choices<Side: CommonSide<LayerSelection = SelectedTarget<X>>>,
{
    /// The target the layer serves and its application protocol, also
    /// after it ended.
    ///
    /// A client's layer has no selected target, so calling `selected` on a
    /// client handle fails to compile:
    ///
    /// ```compile_fail,E0599
    /// use bytes::Bytes;
    /// use kasen_handshake::extension::alpn::ProtocolName;
    /// use sakuya_connection::{
    ///     connection_driver::ConnectionComposition,
    ///     shared::SharedConnection,
    ///     v1::{
    ///         application_handles::established_layer::EstablishedLayerHandle,
    ///         common_choices::{CommonSide, V1Choices},
    ///     },
    /// };
    ///
    /// fn call_selected<S>(layer: &EstablishedLayerHandle<S>)
    /// where
    ///     S: SharedConnection,
    ///     <S::Composition as ConnectionComposition>::Choices:
    ///         V1Choices<Side: CommonSide<LayerSelection = Option<ProtocolName<Bytes>>>>,
    /// {
    ///     let _ = layer.selected();
    /// }
    /// ```
    pub fn selected(&self) -> &SelectedTarget<X> {
        &self.selection
    }
}

/// A clone is the same handle.
impl<S: SharedConnection> Clone for EstablishedLayerHandle<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            selection: Arc::clone(&self.selection),
        }
    }
}

impl<S: SharedConnection> fmt::Debug for EstablishedLayerHandle<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstablishedLayerHandle")
            .field("id", &self.layer.id)
            .finish_non_exhaustive()
    }
}

/// What a layer runs with of the handshake's selection (`LayerSelection`),
/// and so which side the layer is of: `Role` is
/// [`role::Client`] or [`role::Server`]. The handle's capabilities give
/// what they make the side, as a stream reader that tells a server
/// whether the stream had data in 0-RTT packets.
pub trait LayerSelection {
    /// The side's role.
    type Role: role::HandshakeRole;

    /// The application protocol the layer uses.
    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>>;
}

/// A client's layer runs with the application protocol alone.
impl LayerSelection for Option<ProtocolName<Bytes>> {
    type Role = role::Client;

    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.as_ref()
    }
}

/// A server's layer runs with the selected target.
impl<T> LayerSelection for SelectedTarget<T> {
    type Role = role::Server;

    fn application_protocol(&self) -> Option<&ProtocolName<Bytes>> {
        self.application_protocol.as_ref()
    }
}

// ---- the capabilities of streams ----

/// Opening this side's streams on a layer through the shared connection
/// (`OpenStreams`): what version 1 gives the handle of an established
/// layer, whatever its stream set. Each part of a stream opened comes with
/// the credential itself, and the set keeps it for its holders until the
/// credential comes back.
///
/// `I` is where the stream intents are in the composition's sum of
/// intents, which follows from the composition's parts. The futures borrow
/// the handle: several tasks may open streams on the same handle at once.
/// A stream comes with [`NoSendOptions`]: its parameters and destination
/// are set before it is written to, unless they have defaults.
pub trait OpenStreams<I> {
    /// The capability of a stream's sending part through the shared
    /// connection, which its writer holds.
    type SendCapability;
    /// The capability of a stream's receiving part through the shared
    /// connection, which its reader holds.
    type ReceiveCapability;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`open_bi`](Self::open_bi).
    #[allow(clippy::type_complexity)]
    type OpenBi<'a>: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'a
    where
        Self: 'a;
    /// The future of [`open_uni`](Self::open_uni).
    type OpenUni<'a>: Future<
            Output = Result<
                StreamWriter<Self::SendCapability, NoSendOptions>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'a
    where
        Self: 'a;

    /// Opens a bidirectional stream, waiting while the peer's limit on this
    /// side's streams allows none (the peer's MAX_STREAMS raises it).
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_bi(&self) -> Self::OpenBi<'_>;

    /// Opens a unidirectional stream, waiting as
    /// [`open_bi`](Self::open_bi) does.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_uni(&self) -> Self::OpenUni<'_>;

    /// Opens a bidirectional stream at once, or fails when the peer's limit
    /// allows none; the peer is then told this side is blocked
    /// (STREAMS_BLOCKED, RFC 9000 §4.6).
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit,
    /// [`TryOpenStreamError::LayerEnded`] once the layer ended.
    #[allow(clippy::type_complexity)]
    fn try_open_bi(
        &self,
    ) -> Result<
        (
            StreamWriter<Self::SendCapability, NoSendOptions>,
            StreamReader<Self::ReceiveCapability>,
        ),
        TryOpenStreamError<Self::CloseCause>,
    >;

    /// Opens a unidirectional stream at once, as
    /// [`try_open_bi`](Self::try_open_bi) does.
    ///
    /// # Errors
    ///
    /// As [`try_open_bi`](Self::try_open_bi).
    fn try_open_uni(
        &self,
    ) -> Result<
        StreamWriter<Self::SendCapability, NoSendOptions>,
        TryOpenStreamError<Self::CloseCause>,
    >;
}

/// Accepting the streams the peer opens on a layer through the shared
/// connection (`AcceptStreams`), as [`OpenStreams`] opens them.
///
/// `I` is as for [`OpenStreams`]. Streams of a type are accepted in
/// the order of their IDs, which is the order they open in: one that opened
/// with a higher one (RFC 9000 §3.2) is accepted before its own first frame
/// arrives. Several tasks may wait on the same handle: they are woken in the
/// order they began to wait, one task for each stream that opens. One that
/// finds its stream taken by another try waits again, behind the others, and
/// a wait dropped leaves nothing behind.
pub trait AcceptStreams<I> {
    /// The capability of a stream's sending part through the shared
    /// connection, which its writer holds.
    type SendCapability;
    /// The capability of a stream's receiving part through the shared
    /// connection, which its reader holds.
    type ReceiveCapability;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`accept_bi`](Self::accept_bi).
    #[allow(clippy::type_complexity)]
    type AcceptBi<'a>: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'a
    where
        Self: 'a;
    /// The future of [`accept_uni`](Self::accept_uni).
    type AcceptUni<'a>: Future<
            Output = Result<
                StreamReader<Self::ReceiveCapability>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'a
    where
        Self: 'a;

    /// The next bidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_bi(&self) -> Self::AcceptBi<'_>;

    /// The next unidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_uni(&self) -> Self::AcceptUni<'_>;
}

/// [`OpenStreams::try_open_bi`] and [`OpenStreams::try_open_uni`], or
/// their detached forms, opened no stream; `C` is this endpoint's reason
/// for closing.
#[derive(Debug, Snafu)]
pub enum TryOpenStreamError<C> {
    /// The peer's limit on this side's streams of the type allows no more.
    #[snafu(display("the peer's limit on streams is reached"))]
    AtLimit,
    /// The layer ended.
    #[snafu(transparent)]
    LayerEnded {
        /// How it ended.
        source: LayerEndedError<C>,
    },
}

/// Opening streams with futures that do not borrow the handle
/// (`OpenStreamsOwned`): they hold a clone of it, and may go to another
/// task. Every handle that opens streams, can be cloned and is `'static`
/// has it.
pub trait OpenStreamsOwned<I>: OpenStreams<I> {
    /// The future of [`open_bi_owned`](Self::open_bi_owned).
    #[allow(clippy::type_complexity)]
    type OpenBiOwned: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`open_uni_owned`](Self::open_uni_owned).
    type OpenUniOwned: Future<
            Output = Result<
                StreamWriter<Self::SendCapability, NoSendOptions>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    /// As [`OpenStreams::open_bi`], with a future of its own.
    fn open_bi_owned(&self) -> Self::OpenBiOwned;

    /// As [`OpenStreams::open_uni`], with a future of its own.
    fn open_uni_owned(&self) -> Self::OpenUniOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> OpenStreamsOwned<I> for H
where
    H: OpenStreams<I> + Clone + 'static,
    I: 'static,
{
    type OpenBiOwned = impl Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    type OpenUniOwned = impl Future<
            Output = Result<
                StreamWriter<Self::SendCapability, NoSendOptions>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    fn open_bi_owned(&self) -> Self::OpenBiOwned {
        let handle = self.clone();
        async move { handle.open_bi().await }
    }

    fn open_uni_owned(&self) -> Self::OpenUniOwned {
        let handle = self.clone();
        async move { handle.open_uni().await }
    }
}

/// Accepting streams with futures that do not borrow the handle
/// (`AcceptStreamsOwned`), as [`OpenStreamsOwned`] opens them.
pub trait AcceptStreamsOwned<I>: AcceptStreams<I> {
    /// The future of [`accept_bi_owned`](Self::accept_bi_owned).
    #[allow(clippy::type_complexity)]
    type AcceptBiOwned: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`accept_uni_owned`](Self::accept_uni_owned).
    type AcceptUniOwned: Future<
            Output = Result<
                StreamReader<Self::ReceiveCapability>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    /// As [`AcceptStreams::accept_bi`], with a future of its own.
    fn accept_bi_owned(&self) -> Self::AcceptBiOwned;

    /// As [`AcceptStreams::accept_uni`], with a future of its own.
    fn accept_uni_owned(&self) -> Self::AcceptUniOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> AcceptStreamsOwned<I> for H
where
    H: AcceptStreams<I> + Clone + 'static,
    I: 'static,
{
    type AcceptBiOwned = impl Future<
            Output = Result<
                (
                    StreamWriter<Self::SendCapability, NoSendOptions>,
                    StreamReader<Self::ReceiveCapability>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    type AcceptUniOwned = impl Future<
            Output = Result<
                StreamReader<Self::ReceiveCapability>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    fn accept_bi_owned(&self) -> Self::AcceptBiOwned {
        let handle = self.clone();
        async move { handle.accept_bi().await }
    }

    fn accept_uni_owned(&self) -> Self::AcceptUniOwned {
        let handle = self.clone();
        async move { handle.accept_uni().await }
    }
}

// ---- the capabilities of streams with independent shares ----

/// Opening this side's streams on a layer with independent shares
/// (`OpenDetachedStreams`): what version 1 gives the handle of an
/// established layer whose stream set gives shares that are held apart
/// from the connection, as [`OpenStreams`] opens them through the shared
/// connection.
///
/// `I` is where the stream intents are in the composition's sum of
/// intents, which follows from the composition's parts. The futures borrow
/// the handle: several tasks may open streams on the same handle at once.
/// A stream comes with [`NoSendOptions`]: its parameters and destination
/// are set before it is written to, unless they have defaults.
pub trait OpenDetachedStreams<I> {
    /// This side's share of a stream's sending part, which its writer holds.
    type SendShare;
    /// This side's share of a stream's receiving part, which its reader
    /// holds.
    type ReceiveShare;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`open_bi_detached`](Self::open_bi_detached).
    #[allow(clippy::type_complexity)]
    type OpenBiDetached<'a>: Future<
        Output = Result<
            (
                StreamWriter<Self::SendShare, NoSendOptions>,
                StreamReader<Self::ReceiveShare>,
            ),
            LayerEndedError<Self::CloseCause>,
        >,
    >
    where
        Self: 'a;
    /// The future of [`open_uni_detached`](Self::open_uni_detached).
    type OpenUniDetached<'a>: Future<
        Output = Result<
            StreamWriter<Self::SendShare, NoSendOptions>,
            LayerEndedError<Self::CloseCause>,
        >,
    >
    where
        Self: 'a;

    /// Opens a bidirectional stream, waiting while the peer's limit on this
    /// side's streams allows none (the peer's MAX_STREAMS raises it).
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_bi_detached(&self) -> Self::OpenBiDetached<'_>;

    /// Opens a unidirectional stream, waiting as
    /// [`open_bi_detached`](Self::open_bi_detached) does.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn open_uni_detached(&self) -> Self::OpenUniDetached<'_>;

    /// Opens a bidirectional stream at once, or fails when the peer's limit
    /// allows none; the peer is then told this side is blocked
    /// (STREAMS_BLOCKED, RFC 9000 §4.6).
    ///
    /// # Errors
    ///
    /// [`TryOpenStreamError::AtLimit`] at the limit,
    /// [`TryOpenStreamError::LayerEnded`] once the layer ended.
    #[allow(clippy::type_complexity)]
    fn try_open_bi_detached(
        &self,
    ) -> Result<
        (
            StreamWriter<Self::SendShare, NoSendOptions>,
            StreamReader<Self::ReceiveShare>,
        ),
        TryOpenStreamError<Self::CloseCause>,
    >;

    /// Opens a unidirectional stream at once, as
    /// [`try_open_bi_detached`](Self::try_open_bi_detached) does.
    ///
    /// # Errors
    ///
    /// As [`try_open_bi_detached`](Self::try_open_bi_detached).
    fn try_open_uni_detached(
        &self,
    ) -> Result<StreamWriter<Self::SendShare, NoSendOptions>, TryOpenStreamError<Self::CloseCause>>;
}

/// Accepting the streams the peer opens on a layer with independent shares
/// (`AcceptDetachedStreams`), as [`AcceptStreams`] accepts them through the
/// shared connection.
///
/// `I` is as for [`OpenStreams`]. Streams of a type are accepted in
/// the order of their IDs, which is the order they open in: one that opened
/// with a higher one (RFC 9000 §3.2) is accepted before its own first frame
/// arrives. Several tasks may wait on the same handle: they are woken in the
/// order they began to wait, one task for each stream that opens. One that
/// finds its stream taken by another try waits again, behind the others, and
/// a wait dropped leaves nothing behind.
pub trait AcceptDetachedStreams<I> {
    /// This side's share of a stream's sending part, which its writer holds.
    type SendShare;
    /// This side's share of a stream's receiving part, which its reader
    /// holds.
    type ReceiveShare;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`accept_bi_detached`](Self::accept_bi_detached).
    #[allow(clippy::type_complexity)]
    type AcceptBiDetached<'a>: Future<
        Output = Result<
            (
                StreamWriter<Self::SendShare, NoSendOptions>,
                StreamReader<Self::ReceiveShare>,
            ),
            LayerEndedError<Self::CloseCause>,
        >,
    >
    where
        Self: 'a;
    /// The future of [`accept_uni_detached`](Self::accept_uni_detached).
    type AcceptUniDetached<'a>: Future<
        Output = Result<StreamReader<Self::ReceiveShare>, LayerEndedError<Self::CloseCause>>,
    >
    where
        Self: 'a;

    /// The next bidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_bi_detached(&self) -> Self::AcceptBiDetached<'_>;

    /// The next unidirectional stream the peer opened.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended.
    fn accept_uni_detached(&self) -> Self::AcceptUniDetached<'_>;
}

/// Opening streams with independent shares and futures that do not borrow
/// the handle (`OpenDetachedStreamsOwned`), as [`OpenStreamsOwned`] opens
/// them.
pub trait OpenDetachedStreamsOwned<I>: OpenDetachedStreams<I> {
    /// The future of [`open_bi_detached_owned`](Self::open_bi_detached_owned).
    #[allow(clippy::type_complexity)]
    type OpenBiDetachedOwned: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendShare, NoSendOptions>,
                    StreamReader<Self::ReceiveShare>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`open_uni_detached_owned`](Self::open_uni_detached_owned).
    type OpenUniDetachedOwned: Future<
            Output = Result<
                StreamWriter<Self::SendShare, NoSendOptions>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    /// As [`OpenDetachedStreams::open_bi_detached`], with a future of its own.
    fn open_bi_detached_owned(&self) -> Self::OpenBiDetachedOwned;

    /// As [`OpenDetachedStreams::open_uni_detached`], with a future of its own.
    fn open_uni_detached_owned(&self) -> Self::OpenUniDetachedOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> OpenDetachedStreamsOwned<I> for H
where
    H: OpenDetachedStreams<I> + Clone + 'static,
    I: 'static,
{
    type OpenBiDetachedOwned = impl Future<
            Output = Result<
                (
                    StreamWriter<Self::SendShare, NoSendOptions>,
                    StreamReader<Self::ReceiveShare>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    type OpenUniDetachedOwned = impl Future<
            Output = Result<
                StreamWriter<Self::SendShare, NoSendOptions>,
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;

    fn open_bi_detached_owned(&self) -> Self::OpenBiDetachedOwned {
        let handle = self.clone();
        async move { handle.open_bi_detached().await }
    }

    fn open_uni_detached_owned(&self) -> Self::OpenUniDetachedOwned {
        let handle = self.clone();
        async move { handle.open_uni_detached().await }
    }
}

/// Accepting streams with independent shares and futures that do not
/// borrow the handle (`AcceptDetachedStreamsOwned`), as
/// [`AcceptStreamsOwned`] accepts them.
pub trait AcceptDetachedStreamsOwned<I>: AcceptDetachedStreams<I> {
    /// The future of [`accept_bi_detached_owned`](Self::accept_bi_detached_owned).
    #[allow(clippy::type_complexity)]
    type AcceptBiDetachedOwned: Future<
            Output = Result<
                (
                    StreamWriter<Self::SendShare, NoSendOptions>,
                    StreamReader<Self::ReceiveShare>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    /// The future of [`accept_uni_detached_owned`](Self::accept_uni_detached_owned).
    type AcceptUniDetachedOwned: Future<Output = Result<StreamReader<Self::ReceiveShare>, LayerEndedError<Self::CloseCause>>>
        + 'static;

    /// As [`AcceptDetachedStreams::accept_bi_detached`], with a future of its own.
    fn accept_bi_detached_owned(&self) -> Self::AcceptBiDetachedOwned;

    /// As [`AcceptDetachedStreams::accept_uni_detached`], with a future of its own.
    fn accept_uni_detached_owned(&self) -> Self::AcceptUniDetachedOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> AcceptDetachedStreamsOwned<I> for H
where
    H: AcceptDetachedStreams<I> + Clone + 'static,
    I: 'static,
{
    type AcceptBiDetachedOwned = impl Future<
            Output = Result<
                (
                    StreamWriter<Self::SendShare, NoSendOptions>,
                    StreamReader<Self::ReceiveShare>,
                ),
                LayerEndedError<Self::CloseCause>,
            >,
        > + 'static;
    type AcceptUniDetachedOwned = impl Future<Output = Result<StreamReader<Self::ReceiveShare>, LayerEndedError<Self::CloseCause>>>
        + 'static;

    fn accept_bi_detached_owned(&self) -> Self::AcceptBiDetachedOwned {
        let handle = self.clone();
        async move { handle.accept_bi_detached().await }
    }

    fn accept_uni_detached_owned(&self) -> Self::AcceptUniDetachedOwned {
        let handle = self.clone();
        async move { handle.accept_uni_detached().await }
    }
}
