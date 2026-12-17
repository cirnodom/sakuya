//! The capability of the queues of an established layer through the shared
//! connection, written once for every queues: sending and receiving on the
//! handle of the layer ([`Datagrams`]), what a writer sends through
//! ([`SharedDatagramSend`]), and the ticket of a datagram sent
//! ([`SharedDatagramTicket`]).
//!
//! Such a capability holds the connection in its wrapper and the identity
//! of its layer; a ticket also holds the pointer to its credential
//! ([`CredentialPointer`]), which names its datagram's key
//! ([`DatagramTicketCredential`]). Each operation first borrows the
//! connection to be lent the established layer while it is the
//! capability's own, and has the layer's queues do it
//! ([`DatagramQueues::send_held`] and the others), lent the send
//! strategy's publisher; when it changed, the reactions to the changed
//! send intents run afterwards; a ticket names its datagram to the queues by lending them
//! its credential. The last holder of a
//! ticket's credential hands it back to the queues when it drops its
//! ticket, which withdraws the datagram, or when it releases it, which
//! does not.
//!
//! Once the layer ended, a capability reads what its queues left
//! ([`DatagramLayerRemains`]), lent by the same entry: at the connection
//! node, or, once the tree ended, in the part's cell outside it, held by
//! the connection's driver. A receive drains the unread datagrams, then
//! reports the end. Who waits on the queues is woken by the queues as their
//! layer ends, also after a panic.
//!
//! The capabilities work with every composition `composition!` writes
//! with the extension ([`DatagramAccess`]); the trait parameter `I` of
//! [`Datagrams`] and the others is the place of the datagram intents in
//! the composition's sum of intents, which follows from where the part is
//! in the composition's parts.

mod room;

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    task::Poll,
};
use sakuya_connection::v1::common_choices::V1Choices;

use bytes::Bytes;
use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Cap, Mut, Ref, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::{NoSendOptions, urgency::Urgency},
};
use sakuya_wire::parts::In;

use super::{
    DATAGRAM_AUTH, DatagramChoices, DatagramLayerRemains, DatagramLayerRemainsOf, DatagramQueues,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Part,
    application::{
        DatagramFrameLimits, DatagramSend, DatagramWriter, Datagrams, DroppedDatagrams,
        SendDatagramError,
    },
    driver::DriverDatagramQueuesOf,
    send::{
        DatagramIntent, DatagramSettlement, DatagramState, DatagramTicketCredential,
        DatagramWithdrawCause, WithdrawReport,
    },
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    part::PartPosition,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        application_handles::{
            atomic_caps::{
                NotifySendIntentsCap, ScopedSendIntentPublisher, SendIntentPublisherCap,
            },
            credential::CredentialPointer,
            entry::{LayerEnded, LayerLoan},
            established_layer::{EstablishedLayerHandle, SharedEstablishedLayer},
            shared_stream::StreamAccess,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            StrategyPublisherFor,
        },
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// What a datagram received is on the side of the choices `T`.
type ReceivedOf<T> = <<T as V1Choices>::Side as DatagramSide>::Received;

/// What the capabilities of the queues through the shared connection
/// borrow of the established layer: the queues and the send strategy's
/// publisher capability they are lent; and then, when the publisher changed,
/// the reactions to the changed send intents.
#[doc(hidden)]
pub type QueuesNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverDatagramQueuesOf<T, L>>,
            Cap<SendIntentPublisherCap<T, L>>,
        ],
        Cap<NotifySendIntentsCap>,
    ],
>;

/// What they borrow of the connection node once their layer is gone: what
/// it keeps of the queues of the layers that ended.
#[doc(hidden)]
pub type KeptQueuesNeeds<T> = List![Mut<DatagramQueuesRemainsOf<T>>];

/// A composition whose connections the DATAGRAM capabilities through the
/// shared connection work with (`DatagramAccess`): the streams through the
/// shared connection work with it ([`StreamAccess`]), its established
/// layer lends the queues with the send strategy's publisher capability and
/// the reactions to the changed send intents ([`QueuesNeeds`]), and the
/// layer's entry lends what the part keeps of the layers that ended, at
/// its connection node ([`KeptQueuesNeeds`]) or outside the tree, in the
/// part's cell among its parts' ([`FindPartRetained`]). Every composition
/// `composition!` writes with the extension is one.
pub trait DatagramAccess: StreamAccess<
        Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
        Protocol: FindPartRetained<Part, Self::Choices, Self::Protocol>,
        Driver: Lend<
            kind::Established<Self::Choices, Self::Protocol>,
            QueuesNeeds<Self::Choices, Self::Protocol>,
        > + Lend<RootOf<Self::Driver>, List![Ref<DatagramQueuesRemainsOf<Self::Choices>>]>
                    + Lend<RootOf<Self::Driver>, List![Mut<DatagramQueuesRemainsOf<Self::Choices>>]>,
    >
where
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
    DatagramQueuesFamilyOf<Self::Choices>:
        ComponentPublishing<SendTypes<Self::Choices, Self::Protocol>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<Self::Choices, Self::Protocol>: 'static,
{
}

impl<C> DatagramAccess for C
where
    C: StreamAccess<
            Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
            Protocol: FindPartRetained<Part, Self::Choices, Self::Protocol>,
            Driver: Lend<
                kind::Established<Self::Choices, Self::Protocol>,
                QueuesNeeds<Self::Choices, Self::Protocol>,
            > + Lend<
                RootOf<Self::Driver>,
                List![Ref<DatagramQueuesRemainsOf<Self::Choices>>],
            > + Lend<
                RootOf<Self::Driver>,
                List![Mut<DatagramQueuesRemainsOf<Self::Choices>>],
            >,
        >,
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    StreamSetFamilyOf<Self::Choices>: ComponentPublishing<
            SendTypes<Self::Choices, Self::Protocol>,
            StreamIntent<SendParametersOf<Self::Choices>>,
        >,
    StreamsOf<Self::Choices, Self::Protocol>: 'static,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
    DatagramQueuesFamilyOf<Self::Choices>:
        ComponentPublishing<SendTypes<Self::Choices, Self::Protocol>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<Self::Choices, Self::Protocol>: 'static,
{
}

/// What an operation through the shared connection reaches of the queues
/// of a layer: the queues and the scoped publisher they are lent, while
/// the layer is there; otherwise how it ended and what its queues left,
/// which is there unless the layer had no queues.
enum QueuesReach<'a, T: Choices<Side: DatagramSide, Host: DatagramChoices>, L: ConnectionErrorsOf>
where
    SendTypes<T, L>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
{
    Queues(
        &'a mut DatagramQueuesOf<T, L>,
        ScopedSendIntentPublisher<'a, PublisherOf<T, L>, DatagramIntent<Urgency>>,
    ),
    Gone(
        Option<&'a mut DatagramLayerRemainsOf<T>>,
        LayerEnd<CloseCauseOf<T, L>>,
    ),
}

/// Lend what `op` reaches of the queues of the layer `layer` once, through
/// the layer's entry: see [`QueuesReach`]. When the publisher changed
/// there, the reactions to the changed send intents run afterwards.
fn reach_queues<S, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl FnOnce(QueuesReach<'_, ChoicesOf<S>, ProtocolOf<S>>) -> R,
) -> R
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
{
    layer.lend_layer_with::<QueuesNeeds<ChoicesOf<S>, ProtocolOf<S>>, DatagramQueuesRemainsOf<ChoicesOf<S>>, _>(
        list![list![DATAGRAM_AUTH, ()], ()],
        DATAGRAM_AUTH,
        |loan| match loan {
            LayerLoan::Live(needs) => {
                let ((result, changed), notify) = needs.next(|list_pat![queues, mut publisher]| {
                    let result = op(QueuesReach::Queues(
                        queues.queues_mut(),
                        publisher.scoped::<DatagramIntent<Urgency>>(DATAGRAM_AUTH),
                    ));
                    (result, publisher.take_changed())
                });
                if let Some(changed) = changed {
                    notify.next(|mut firing| firing.notify(changed));
                }
                result
            }
            LayerLoan::Ended(LayerEnded { end, left }) => op(QueuesReach::Gone(left, end)),
        },
    )
}

/// Reading how many datagrams were dropped on the handle of the
/// established layer `S`, whatever its queues, and `I` as for [`Datagrams`].
/// Once the connection's tree ended, it reads the part's cell.
impl<S, Ix> DroppedDatagrams<(Ix, In<0>)> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
{
    fn dropped_datagrams(&self) -> u64 {
        reach_queues::<S, _>(self.reach(), |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.dropped_datagrams(),
            QueuesReach::Gone(kept, _) => kept.map_or(0, |kept| kept.dropped()),
        })
    }
}

/// The capability of the queues through the shared connection, on the
/// handle of an established layer, whatever its queues: each call, and
/// each poll of a receive, lends the layer once. The writer holds the
/// connection and the layer's identity; a ticket also holds its datagram's
/// key and its credential. Once the layer ended, a receive reads what the
/// queues left until nothing is left, then reports the end; once the
/// connection's tree ended, it reads the part's cell.
/// `I`, the place of the datagram intents in the composition's sum of
/// intents, is that of the part's first intent.
impl<S, Ix> Datagrams<(Ix, In<0>)> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            Received = ReceivedOf<ChoicesOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains<Received = ReceivedOf<ChoicesOf<S>>>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type Received = ReceivedOf<ChoicesOf<S>>;
    type SendCapability = SharedDatagramSend<S, (Ix, In<0>)>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type RecvDatagram<'a>
        = impl Future<
            Output = Result<
                ReceivedOf<ChoicesOf<S>>,
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability, NoSendOptions> {
        DatagramWriter::new(SharedDatagramSend {
            layer: self.reach().clone(),
            places: PhantomData,
        })
    }

    fn recv_datagram(&self) -> Self::RecvDatagram<'_> {
        poll_fn(move |cx| {
            reach_queues::<S, _>(self.reach(), |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.poll_receive(cx),
                QueuesReach::Gone(kept, end) => Poll::Ready(
                    kept.and_then(|kept| kept.pop_received())
                        .ok_or_else(|| LayerEndedError::new(end)),
                ),
            })
        })
    }
}

/// The capability of the send queue through the shared connection
/// (`SharedDatagramSend`), which a [`DatagramWriter`] holds: the connection
/// in its wrapper and the layer's identity. `I` is the place of the
/// datagram intents, as [`Datagrams`] names it. It holds no credential: dropping it means nothing to the
/// protocol. A clone sends to the same queue.
pub struct SharedDatagramSend<S, I> {
    layer: SharedEstablishedLayer<S>,
    places: PhantomData<fn() -> I>,
}

impl<S: Clone, I> Clone for SharedDatagramSend<S, I> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            places: PhantomData,
        }
    }
}

impl<S, I> fmt::Debug for SharedDatagramSend<S, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramSend").finish_non_exhaustive()
    }
}

/// Datagrams use the send strategy's destination and an urgency; each send
/// lends the layer once, and the queues keep the datagram for its ticket.
impl<S, Ix> DatagramSend for SharedDatagramSend<S, (Ix, In<0>)>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type Parameters = Urgency;
    type Destination = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type Ticket = SharedDatagramTicket<S, (Ix, In<0>), DatagramTicketCredential>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
    ) -> Result<Self::Ticket, SendDatagramError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        let key = reach_queues::<S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, mut publish) => queues.send_held::<(Ix, In<0>), _, _>(
                &mut publish,
                payload,
                parameters,
                destination,
            ),
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end).into()),
        })?;
        Ok(SharedDatagramTicket {
            layer: self.layer.clone(),
            credential: Some(DatagramTicketCredential::new(key)),
            give_back: SharedDatagramTicket::<S, (Ix, In<0>), DatagramTicketCredential>::give_back,
            places: PhantomData,
        })
    }

    /// Nothing fits once the layer ended.
    fn datagram_limits(&self) -> DatagramFrameLimits {
        reach_queues::<S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.limits(),
            QueuesReach::Gone(..) => DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            },
        })
    }
}

/// What hands a ticket's credential back to the queues: the layer, with
/// its connection, and the credential, which names the datagram's key; the
/// datagram is withdrawn.
type GiveBack<S> = fn(&SharedEstablishedLayer<S>, DatagramTicketCredential);

/// The ticket of one datagram sent through the shared connection
/// (`SharedDatagramTicket`): the connection in its wrapper, the layer's
/// identity and the pointer `C` to the ticket's credential, which names
/// the datagram's key in the queues. It tells where the datagram stands and waits for
/// it to be settled, as a [`DatagramTicket`](super::send::DatagramTicket)
/// does; each call, and each poll of a wait, lends the layer once, and once
/// the layer ended reads what the queues left.
///
/// It can be cloned where `C` can: sent with the credential itself, it is
/// turned into one with a shared credential by
/// [`into_shared`](Self::into_shared). Once the last holder of the
/// credential drops its ticket, the datagram is withdrawn, if it was not
/// written into a packet yet; [`release`](Self::release) lets it go
/// without withdrawing it.
#[must_use = "dropping the ticket withdraws the datagram; `release` lets it go without that"]
pub struct SharedDatagramTicket<S, I, C: CredentialPointer<DatagramTicketCredential>> {
    layer: SharedEstablishedLayer<S>,
    /// `None` once it was handed back, by a release, a withdrawal or a
    /// move to a shared pointer.
    credential: Option<C>,
    give_back: GiveBack<S>,
    places: PhantomData<fn() -> I>,
}

impl<S: Clone, I, C: CredentialPointer<DatagramTicketCredential> + Clone> Clone
    for SharedDatagramTicket<S, I, C>
{
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            credential: self.credential.clone(),
            give_back: self.give_back,
            places: PhantomData,
        }
    }
}

impl<S, I, C: CredentialPointer<DatagramTicketCredential>> fmt::Debug
    for SharedDatagramTicket<S, I, C>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramTicket")
            .field(
                "key",
                &self
                    .credential
                    .as_ref()
                    .map(|pointer| pointer.credential().key()),
            )
            .finish_non_exhaustive()
    }
}

/// The last holder of the credential hands it back when it drops its
/// ticket, and the datagram is withdrawn.
impl<S, I, C: CredentialPointer<DatagramTicketCredential>> Drop for SharedDatagramTicket<S, I, C> {
    fn drop(&mut self) {
        if let Some(credential) = self.credential.take().and_then(C::into_credential) {
            (self.give_back)(&self.layer, credential);
        }
    }
}

impl<S: Clone, I> SharedDatagramTicket<S, I, DatagramTicketCredential> {
    /// The same ticket with the credential behind the shared pointer `Q`
    /// ([`Arc`](alloc::sync::Arc) or [`Rc`](alloc::rc::Rc)), so that it can
    /// be cloned.
    pub fn into_shared<Q>(mut self) -> SharedDatagramTicket<S, I, Q>
    where
        Q: CredentialPointer<DatagramTicketCredential> + From<DatagramTicketCredential>,
    {
        SharedDatagramTicket {
            layer: self.layer.clone(),
            credential: self.credential.take().map(Q::from),
            give_back: self.give_back,
            places: PhantomData,
        }
    }
}

/// What a ticket of a datagram the layer's queues left nothing of reads:
/// withdrawn as the layer ended.
const GONE: DatagramWithdrawCause = DatagramWithdrawCause::LayerEnded;

/// The ticket's operations, whatever the queues; `I` is as for
/// [`Datagrams`]. Once the connection's tree ended, they read what the
/// queues left in the part's cell. `C` lends the credential it points to
/// ([`CredentialPointer::credential`]), as the credential itself,
/// [`Arc`](alloc::sync::Arc) and [`Rc`](alloc::rc::Rc) do.
impl<S, C, Ix> SharedDatagramTicket<S, (Ix, In<0>), C>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
    C: CredentialPointer<DatagramTicketCredential>,
{
    /// Hand `credential` back: the queues forget the datagram it names for
    /// its holder and withdraw it, if it was not written into a packet yet;
    /// once the layer ended, what its queues left of it is forgotten.
    fn give_back(layer: &SharedEstablishedLayer<S>, credential: DatagramTicketCredential) {
        let _ = Self::withdraw_now(layer, &credential);
    }

    /// Withdraw the datagram `held` names for its holder, who hands it
    /// back.
    fn withdraw_now(
        layer: &SharedEstablishedLayer<S>,
        held: &DatagramTicketCredential,
    ) -> WithdrawReport {
        let key = held.key();
        reach_queues::<S, _>(layer, |reach| match reach {
            QueuesReach::Queues(queues, mut publish) => {
                queues.withdraw_held::<(Ix, In<0>), _, _>(&mut publish, held)
            }
            QueuesReach::Gone(Some(kept), _) => {
                kept.take_ticket(key).unwrap_or(WithdrawReport::Withdrawn)
            }
            QueuesReach::Gone(None, _) => WithdrawReport::Withdrawn,
        })
    }

    /// Let the datagram go without withdrawing it, if this holder is the
    /// last of its credential: it is still sent, and nothing hears whether
    /// it is acknowledged or lost. Otherwise only this holder lets go.
    pub fn release(mut self) {
        let Some(credential) = self.credential.take().and_then(C::into_credential) else {
            return;
        };
        let key = credential.key();
        let held = &credential;
        reach_queues::<S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.release_held(held),
            QueuesReach::Gone(Some(kept), _) => {
                let _ = kept.take_ticket(key);
            }
            QueuesReach::Gone(None, _) => {}
        });
    }
}

/// What the ticket reads and waits for borrows its credential.
impl<S, C, Ix> SharedDatagramTicket<S, (Ix, In<0>), C>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
    C: CredentialPointer<DatagramTicketCredential>,
{
    /// The datagram as this holder names it to the queues.
    fn held(&self) -> Option<&DatagramTicketCredential> {
        // invariant: the credential leaves the ticket only when it is
        // dropped, released, withdrawn or turned into another
        Some(self.credential.as_ref()?.credential())
    }

    /// Where the datagram stands now: a datagram that waits may wait as too
    /// large for now ([`DatagramState::WaitingTooLarge`]); once the layer
    /// ended, as its queues left it, or withdrawn as the layer ended if they
    /// left nothing of it.
    pub fn state(&self) -> DatagramState {
        let Some(held) = self.held() else {
            return DatagramState::Withdrawn(GONE);
        };
        reach_queues::<S, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => queues.ticket_state::<_, _>(&publish, held),
            QueuesReach::Gone(Some(kept), _) => kept
                .ticket_state(held.key())
                .unwrap_or(DatagramState::Withdrawn(GONE)),
            QueuesReach::Gone(None, _) => DatagramState::Withdrawn(GONE),
        })
    }

    /// Done once the datagram was acknowledged, declared lost, or withdrawn
    /// without its holder asking, as
    /// [`DatagramTicket::settled`](super::send::DatagramTicket::settled)
    /// is; a datagram that waits as too large for now goes on waiting. Once
    /// the layer ended, as its queues left it.
    pub fn settled(&mut self) -> impl Future<Output = DatagramSettlement> + '_ {
        poll_fn(move |cx| {
            let Some(held) = self.held() else {
                return Poll::Ready(DatagramSettlement::Withdrawn(GONE));
            };
            reach_queues::<S, _>(&self.layer, |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.poll_ticket_settled(held, cx),
                QueuesReach::Gone(Some(kept), _) => Poll::Ready(
                    kept.ticket_settlement(held.key())
                        .unwrap_or(DatagramSettlement::Withdrawn(GONE)),
                ),
                QueuesReach::Gone(None, _) => Poll::Ready(DatagramSettlement::Withdrawn(GONE)),
            })
        })
    }
}

impl<S, Ix> SharedDatagramTicket<S, (Ix, In<0>), DatagramTicketCredential>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + StreamSetPositions
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    StreamSetFamilyOf<ChoicesOf<S>>: ComponentPublishing<
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            StreamIntent<SendParametersOf<ChoicesOf<S>>>,
        >,
    StreamsOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    /// Withdraw the datagram, as
    /// [`DatagramTicket::withdraw`](super::send::DatagramTicket::withdraw)
    /// does, handing the credential back; once the layer ended, what
    /// withdrawing would have reported then. Only the one holder of the
    /// credential itself withdraws.
    pub fn withdraw(mut self) -> WithdrawReport {
        let Some(credential) = self.credential.take() else {
            // invariant: as for the reads
            return WithdrawReport::Withdrawn;
        };
        Self::withdraw_now(&self.layer, &credential)
    }
}
