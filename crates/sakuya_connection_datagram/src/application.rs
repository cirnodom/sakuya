//! What the application does with datagrams: the capability the handle of
//! an established layer gives for the layer's queues ([`Datagrams`],
//! [`DatagramsOwned`]), the writer that
//! sends ([`DatagramWriter`]) and what it sends through ([`DatagramSend`]).
//!
//! Every implementation of the queues gives the same capability, so that
//! the application's code does not change with the implementation; an
//! implementation may add traits of its own. [`Datagrams`] sends and
//! receives through the shared connection; queues that give a share of
//! their send queue apart from the connection also give
//! [`DetachedDatagrams`]. The place of the datagram intent in the
//! composition's sum of intents is the capability's parameter `I`, which
//! follows from where the part is in the composition's parts; the writer
//! keeps it in its type, so that it need not be named.
//!
//! A writer carries the send parameters and destination its datagrams are
//! sent with: [`NoSendOptions`] as made, a [`SendOptions`] once set
//! ([`DatagramWriter::with_send_options`]), as a stream writer does.

use core::{fmt, future::Future};

use bytes::{Buf, Bytes};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send_options::{NoSendOptions, SendOptions, destination::AnyActiveLinkPath},
};
use snafu::Snafu;

/// What a datagram may hold (`DatagramFrameLimits`), in bytes of payload:
/// two values that stay as they are while the layer lives.
///
/// A link path's size is no limit of a datagram: the link paths, their
/// sizes and which of them a datagram goes to change while it waits. A
/// datagram up to `guaranteed` fits any link path in use; one up to `peer`
/// is taken, and waits until a link path its destination allows can carry
/// it, which the application ends with its own timer and a withdrawal.
/// Both are 0 when the peer takes no DATAGRAM frames, and once the layer
/// ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatagramFrameLimits {
    /// What fits any link path in use: every one carries UDP payloads of
    /// 1200 bytes (RFC 9000 §14), and this much fits one such datagram in
    /// any packet version 1 puts a DATAGRAM frame in; never above `peer`.
    pub guaranteed: usize,
    /// The limit the peer's `max_datagram_frame_size` sets, counted with a
    /// Length field: a larger datagram is not taken (RFC 9221 §3).
    pub peer: usize,
}

/// [`DatagramSend::send_with`] did not take the datagram; `C` is this
/// endpoint's reason for closing, which the layer's end carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum SendDatagramError<C> {
    /// The peer did not send a `max_datagram_frame_size` other than 0: no
    /// DATAGRAM frame may be sent to it (RFC 9221 §3).
    #[snafu(display("the peer does not take DATAGRAM frames"))]
    NotSupportedByPeer,
    /// The datagram is larger than the peer's `max_datagram_frame_size`
    /// allows (RFC 9221 §3).
    #[snafu(display("a datagram larger than the {limit} bytes the peer takes"))]
    TooLarge {
        /// The largest payload the peer takes, in bytes.
        limit: usize,
    },
    /// The send queue is full, and it takes no new datagram then
    /// ([`DatagramOverflow::RejectNew`](super::DatagramOverflow::RejectNew)).
    #[snafu(display("the datagram send queue is full"))]
    QueueFull,
    /// The layer ended.
    #[snafu(transparent)]
    LayerEnded {
        /// How it ended.
        source: LayerEndedError<C>,
    },
}

/// What a datagram writer sends through (`DatagramSend`): the capability
/// of the send queue, through the shared connection or apart from it.
pub trait DatagramSend {
    /// The parameters a datagram is sent with.
    type Parameters;
    /// Where a datagram is sent.
    type Destination;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// What a datagram taken gives back: its ticket.
    type Ticket;

    /// Takes `payload` as one datagram, sent with `parameters` to
    /// `destination`, and gives back its ticket.
    ///
    /// # Errors
    ///
    /// [`SendDatagramError`]; nothing is taken then.
    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Self::Parameters,
        destination: &Self::Destination,
    ) -> Result<Self::Ticket, SendDatagramError<Self::CloseCause>>;

    /// What a datagram may hold: what fits any link path in use, and the
    /// peer's limit.
    fn datagram_limits(&self) -> DatagramFrameLimits;
}

/// A borrowed share sends as the share does.
impl<E: DatagramSend + ?Sized> DatagramSend for &E {
    type Parameters = E::Parameters;
    type Destination = E::Destination;
    type CloseCause = E::CloseCause;
    type Ticket = E::Ticket;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &E::Parameters,
        destination: &E::Destination,
    ) -> Result<E::Ticket, SendDatagramError<E::CloseCause>> {
        (**self).send_with(payload, parameters, destination)
    }

    fn datagram_limits(&self) -> DatagramFrameLimits {
        (**self).datagram_limits()
    }
}

/// A send capability that can ask the strategy how much a datagram can
/// hold now (`DatagramPayloadSize`). A detached queue has no access to
/// the connection's link paths or its send strategy.
pub trait DatagramPayloadSize: DatagramSend {
    /// The largest payload in bytes for this destination, or `None` if
    /// no eligible link path can carry a frame or the layer ended.
    fn max_payload_for(&self, destination: &Self::Destination) -> Option<usize>;
}

impl<E: DatagramPayloadSize + ?Sized> DatagramPayloadSize for &E {
    fn max_payload_for(&self, destination: &Self::Destination) -> Option<usize> {
        (**self).max_payload_for(destination)
    }
}

/// A send capability that can wait for a possible change to the largest
/// payload (`WatchDatagramPayloadSize`).
pub trait WatchDatagramPayloadSize: DatagramPayloadSize {
    /// The wait returned by [`payload_size_changed`](Self::payload_size_changed).
    type PayloadSizeChanged<'a>: Future<Output = ()> + 'a
    where
        Self: 'a;

    /// Wait from the time of this call, even if first polled later.
    fn payload_size_changed(&self) -> Self::PayloadSizeChanged<'_>;
}

impl<E: WatchDatagramPayloadSize + ?Sized> WatchDatagramPayloadSize for &E {
    type PayloadSizeChanged<'a>
        = E::PayloadSizeChanged<'a>
    where
        Self: 'a;

    fn payload_size_changed(&self) -> Self::PayloadSizeChanged<'_> {
        (**self).payload_size_changed()
    }
}

/// A datagram writer (`DatagramWriter`): what the application sends
/// datagrams with.
///
/// `E` is what it sends through ([`DatagramSend`]), or a borrow of it
/// ([`borrow_with_send_options`](Self::borrow_with_send_options)); `O` the
/// send parameters and destination its datagrams are sent with,
/// [`NoSendOptions`] until set. A clone sends to the same queue, with the
/// same options.
#[derive(Clone)]
pub struct DatagramWriter<E, O> {
    share: E,
    options: O,
}

impl<E> DatagramWriter<E, NoSendOptions> {
    /// The writer of the share `share`, with no send options.
    pub(crate) fn new(share: E) -> Self {
        Self {
            share,
            options: NoSendOptions,
        }
    }
}

impl<E: DatagramSend, O> DatagramWriter<E, O> {
    /// This writer with `parameters` and `destination` for its datagrams
    /// from now on.
    pub fn with_send_options(
        self,
        parameters: E::Parameters,
        destination: E::Destination,
    ) -> DatagramWriter<E, SendOptions<E::Parameters, E::Destination>> {
        DatagramWriter {
            share: self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// A writer of the same share with `parameters` and `destination`, for
    /// some datagrams; this one keeps its own afterwards.
    pub fn borrow_with_send_options(
        &self,
        parameters: E::Parameters,
        destination: E::Destination,
    ) -> DatagramWriter<&E, SendOptions<E::Parameters, E::Destination>> {
        DatagramWriter {
            share: &self.share,
            options: SendOptions::new(parameters, destination),
        }
    }

    /// What a datagram may hold: what fits any link path in use, and the
    /// peer's limit.
    pub fn datagram_limits(&self) -> DatagramFrameLimits {
        self.share.datagram_limits()
    }
}

impl<E, P, D> DatagramWriter<E, SendOptions<P, D>> {
    /// The send parameters and destination of the datagrams from now on;
    /// those sent keep the ones they were sent with.
    pub fn send_options_mut(&mut self) -> &mut SendOptions<P, D> {
        &mut self.options
    }
}

impl<E, P, D> DatagramWriter<E, SendOptions<P, D>>
where
    E: DatagramSend<Parameters = P, Destination = D>,
{
    /// Send `payload` as one datagram, with the writer's options.
    ///
    /// # Errors
    ///
    /// As [`DatagramSend::send_with`].
    pub fn send(&self, payload: Bytes) -> Result<E::Ticket, SendDatagramError<E::CloseCause>> {
        self.share.send_with(
            payload,
            self.options.parameters(),
            self.options.destination(),
        )
    }
}

impl<E> DatagramWriter<E, NoSendOptions>
where
    E: DatagramSend<Parameters: Default, Destination: From<AnyActiveLinkPath>>,
{
    /// Send `payload` as one datagram, with the default parameters, to any
    /// active link path.
    ///
    /// # Errors
    ///
    /// As [`DatagramSend::send_with`].
    pub fn send(&self, payload: Bytes) -> Result<E::Ticket, SendDatagramError<E::CloseCause>> {
        self.share.send_with(
            payload,
            &E::Parameters::default(),
            &AnyActiveLinkPath.into(),
        )
    }
}

impl<E: WatchDatagramPayloadSize, O> DatagramWriter<E, O> {
    /// Wait until the largest payload may have changed, or the layer
    /// ends. Make the wait **before** reading the size, then await it
    /// and read again. Even a change before the first poll ends the
    /// wait. The wake carries no size and the answer may be unchanged.
    pub fn max_datagram_payload_changed(&self) -> E::PayloadSizeChanged<'_> {
        self.share.payload_size_changed()
    }
}

impl<E, P, D> DatagramWriter<E, SendOptions<P, D>>
where
    E: DatagramPayloadSize<Parameters = P, Destination = D>,
{
    /// The largest payload in bytes for the writer's current destination
    /// in a 1-RTT packet now, capped by [`DatagramFrameLimits::peer`].
    /// The size can change before sending. It is zero if the peer takes
    /// no DATAGRAM frames, and `None` if no eligible link path can carry
    /// a frame or the layer ended.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.share.max_payload_for(self.options.destination())
    }
}

impl<E> DatagramWriter<E, NoSendOptions>
where
    E: DatagramPayloadSize<Destination: From<AnyActiveLinkPath>>,
{
    /// The largest payload in bytes for any active link path in a 1-RTT
    /// packet now, capped by [`DatagramFrameLimits::peer`]. It is zero
    /// if the peer takes no DATAGRAM frames, and `None` if no active
    /// link path can carry a frame or the layer ended.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        self.share.max_payload_for(&AnyActiveLinkPath.into())
    }
}

impl<E, O: fmt::Debug> fmt::Debug for DatagramWriter<E, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramWriter")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

// ---- the capability ----

/// Sending and receiving datagrams on a layer (`Datagrams`): what the
/// DATAGRAM extension gives the handle of an established layer, for the
/// layer's queues, through the shared connection.
///
/// `I` is where the datagram intents are in the composition's sum of
/// intents, which follows from where the part is in the composition's
/// parts. The future of
/// [`recv_datagram`](Self::recv_datagram) borrows the handle: several tasks
/// may receive on the same handle at once; [`DatagramsOwned`] gives one
/// that holds a clone of it instead.
pub trait Datagrams<I> {
    /// What the application reads of one datagram received.
    type Received: Buf;
    /// The capability of the send queue through the shared connection,
    /// which a writer holds.
    type SendCapability: DatagramSend;
    /// This endpoint's reason for closing, which the layer's end carries.
    type CloseCause;
    /// The future of [`recv_datagram`](Self::recv_datagram).
    type RecvDatagram<'a>: Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>>
        + 'a
    where
        Self: 'a;

    /// A writer that sends on the layer, with no send options.
    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability, NoSendOptions>;

    /// The next datagram received, in the order they arrived.
    ///
    /// # Errors
    ///
    /// [`LayerEndedError`] once the layer ended and every datagram it
    /// received was read.
    fn recv_datagram(&self) -> Self::RecvDatagram<'_>;
}

/// Receiving datagrams with a future that does not borrow the handle
/// (`DatagramsOwned`): it holds a clone of it, and may go to another task.
/// Every handle that has datagrams, can be cloned and is `'static` has it.
pub trait DatagramsOwned<I>: Datagrams<I> {
    /// The future of [`recv_datagram_owned`](Self::recv_datagram_owned).
    type RecvDatagramOwned: Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>>
        + 'static;

    /// As [`Datagrams::recv_datagram`], with a future of its own.
    fn recv_datagram_owned(&self) -> Self::RecvDatagramOwned;
}

/// A clone of the handle goes into the future.
impl<H, I> DatagramsOwned<I> for H
where
    H: Datagrams<I> + Clone + 'static,
    I: 'static,
{
    type RecvDatagramOwned =
        impl Future<Output = Result<Self::Received, LayerEndedError<Self::CloseCause>>> + 'static;

    fn recv_datagram_owned(&self) -> Self::RecvDatagramOwned {
        let handle = self.clone();
        async move { handle.recv_datagram().await }
    }
}

/// How many datagrams a layer received were dropped because the receive
/// queue was full (`DroppedDatagrams`); it only grows, and is still read
/// once the layer ended.
///
/// `I` is as for [`Datagrams`].
pub trait DroppedDatagrams<I> {
    /// How many datagrams the layer received were dropped.
    fn dropped_datagrams(&self) -> u64;
}

/// Sending datagrams on a layer with an independent share of its send
/// queue (`DetachedDatagrams`): what queues that give one add to
/// [`Datagrams`]. The writer and the tickets it gives hold the share apart
/// from the connection.
///
/// `I` is as for [`Datagrams`].
pub trait DetachedDatagrams<I> {
    /// This side's share of the send queue, which a writer holds.
    type SendShare: DatagramSend;

    /// A writer that sends on the layer with an independent share, with no
    /// send options; one taken once the layer ended reports the end.
    fn datagram_writer_detached(&self) -> DatagramWriter<Self::SendShare, NoSendOptions>;
}
