use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    task::Poll,
};

use sakuya_connection::{
    error::ConnectionErrorsOf,
    part::PartPosition,
    send_strategy::{KnownSendIntent, SendStrategyTypes},
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            credential::CredentialPointer, established_layer::SharedEstablishedLayer,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            StrategyPublisherFor,
        },
    },
};
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_wire::parts::In;

use super::{ChoicesOf, DatagramAccess, ProtocolOf, QueuesReach, reach_queues};
use crate::{
    DatagramChoices, DatagramLayerRemains, DatagramLayerRemainsOf, DatagramQueues,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramSide, Part,
    send::{
        DatagramIntent, DatagramSettlement, DatagramState, DatagramTicketCredential,
        DatagramWithdrawCause, WithdrawReport,
    },
};

/// What hands a ticket's credential back to the queues: the layer, with
/// its connection, and the credential, which names the datagram's key; the
/// datagram is withdrawn.
pub(super) type GiveBack<S> = fn(&SharedEstablishedLayer<S>, DatagramTicketCredential);

/// The ticket of one datagram sent through the shared connection
/// (`SharedDatagramTicket`): the connection in its wrapper, the layer's
/// identity and the pointer `C` to the ticket's credential, which names
/// the datagram's key in the queues. It tells where the datagram stands and waits for
/// it to be settled, as a [`DatagramTicket`](crate::send::DatagramTicket)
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
    pub(super) layer: SharedEstablishedLayer<S>,
    /// `None` once it was handed back, by a release, a withdrawal or a
    /// move to a shared pointer.
    pub(super) credential: Option<C>,
    pub(super) give_back: GiveBack<S>,
    pub(super) places: PhantomData<fn() -> I>,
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
/// [`Datagrams`](crate::application::Datagrams). Once the connection's tree ended,
/// they read what the queues left in the part's cell. `C` lends the credential it
/// points to ([`CredentialPointer::credential`]), as the credential itself,
/// [`Arc`](alloc::sync::Arc) and [`Rc`](alloc::rc::Rc) do.
impl<S, C, Ix> SharedDatagramTicket<S, (Ix, In<0>), C>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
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
    pub(super) fn give_back(
        layer: &SharedEstablishedLayer<S>,
        credential: DatagramTicketCredential,
    ) {
        let _ = Self::withdraw_now(layer, &credential);
    }

    /// Withdraw the datagram `held` names for its holder, who hands it
    /// back.
    fn withdraw_now(
        layer: &SharedEstablishedLayer<S>,
        held: &DatagramTicketCredential,
    ) -> WithdrawReport {
        let key = held.key();
        reach_queues::<S, Ix, _>(layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => queues
                .queues_mut()
                .withdraw_held::<(Ix, In<0>), _, _>(publish, held),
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
        reach_queues::<S, Ix, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, ..) => queues.queues_mut().release_held(held),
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
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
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
        reach_queues::<S, Ix, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => {
                queues.queues_mut().ticket_state::<_, _>(publish, held)
            }
            QueuesReach::Gone(Some(kept), _) => kept
                .ticket_state(held.key())
                .unwrap_or(DatagramState::Withdrawn(GONE)),
            QueuesReach::Gone(None, _) => DatagramState::Withdrawn(GONE),
        })
    }

    /// Done once the datagram was acknowledged, declared lost, or withdrawn
    /// without its holder asking, as
    /// [`DatagramTicket::settled`](crate::send::DatagramTicket::settled)
    /// is; a datagram that waits as too large for now goes on waiting. Once
    /// the layer ended, as its queues left it.
    pub fn settled(&mut self) -> impl Future<Output = DatagramSettlement> + '_ {
        poll_fn(move |cx| {
            let Some(held) = self.held() else {
                return Poll::Ready(DatagramSettlement::Withdrawn(GONE));
            };
            reach_queues::<S, Ix, _>(&self.layer, |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.queues_mut().poll_ticket_settled(held, cx),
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
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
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
    /// [`DatagramTicket::withdraw`](crate::send::DatagramTicket::withdraw)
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
