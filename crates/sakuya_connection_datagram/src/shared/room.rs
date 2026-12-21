//! What the writer can send now, through one loan of the established
//! layer. The layer keeps the peer's limit and the strategy answers for
//! the destination. A change to either can end the same wait.

use core::{
    future::{Future, poll_fn},
    task::Poll,
};

use nitori_driver::{
    driver::Lend,
    need::{Cap, Mut, Ref},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    send_strategy::{
        SendStrategyTypes,
        datagram_room::{AnswerDatagramRoom, WatchDatagramRoom},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::WatchDatagramRoomCap, connection::ConnectionAccess, entry::LayerLoan,
        },
        datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, SendDestinationOf, SendStrategyOf,
        },
    },
};
use sakuya_stream_v1::send_options::{destination::SendDestination, urgency::Urgency};

use super::SharedDatagramSend;
use crate::{
    DATAGRAM_AUTH, DatagramChoices, DatagramQueues, DatagramQueuesFamilyOf, DatagramQueuesOf,
    DatagramSide,
    application::{DatagramPayloadSize, DatagramSend, WatchDatagramPayloadSize},
    driver::DriverDatagramQueuesOf,
    send::DatagramIntent,
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;
type DriverOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Driver;

type ReadQueues<T, L> = Ref<DriverDatagramQueuesOf<T, L>>;
type ReadRoom<T, L> = DatagramRoomNeeds<T, L, ReadQueues<T, L>>;

impl<S, I> DatagramPayloadSize for SharedDatagramSend<S, I>
where
    Self: DatagramSend<Destination = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>>,
    S: SharedConnection<
        Composition: ConnectionAccess<
            Driver: LendDatagramRoom<
                ChoicesOf<S>,
                ProtocolOf<S>,
                ReadQueues<ChoicesOf<S>, ProtocolOf<S>>,
            >,
        >,
    >,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>:
        LogicalPathKeys + PartStarts<ChoicesOf<S>, ProtocolOf<S>> + ConnectionErrorsOf + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes
        + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<ChoicesOf<S>, ProtocolOf<S>>>,
    SendStrategyOf<ChoicesOf<S>, ProtocolOf<S>>:
        AnswerDatagramRoom<SendTypes<ChoicesOf<S>, ProtocolOf<S>>>,
    SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>:
        SendDestination<Current = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>>,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
{
    fn max_payload_for(&self, destination: &Self::Destination) -> Option<usize> {
        let current = destination.current();
        self.layer
            .lend_layer::<ReadRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(|loan| {
                let LayerLoan::Live(view) = loan else {
                    return None;
                };
                let (peer, frame) = DriverOf::<S>::answer_datagram_room(
                    view,
                    |queues| {
                        queues
                            .limits::<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>, SendTypes<ChoicesOf<S>, ProtocolOf<S>>>()
                            .peer
                    },
                    &current,
                );
                // Last in the packet, a DATAGRAM needs only its one-byte
                // type. The peer limit already counts a Length field.
                Some(frame?.checked_sub(1)?.min(peer))
            })
    }
}

type WatchRoom<T, L> = List![
    Mut<DriverDatagramQueuesOf<T, L>>,
    Cap<WatchDatagramRoomCap<T, L>>,
];

struct Generations {
    strategy: u64,
    peer: u64,
}

impl<S, I> WatchDatagramPayloadSize for SharedDatagramSend<S, I>
where
    Self: DatagramPayloadSize,
    S: SharedConnection<
        Composition: ConnectionAccess<
            Driver: Lend<
                kind::Established<ChoicesOf<S>, ProtocolOf<S>>,
                WatchRoom<ChoicesOf<S>, ProtocolOf<S>>,
            >,
        >,
    >,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + FindPartRetained<crate::Part, ChoicesOf<S>, ProtocolOf<S>>
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    SendStrategyOf<ChoicesOf<S>, ProtocolOf<S>>:
        WatchDatagramRoom<SendTypes<ChoicesOf<S>, ProtocolOf<S>>> + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
{
    type PayloadSizeChanged<'a>
        = impl Future<Output = ()> + 'a
    where
        Self: 'a;

    fn payload_size_changed(&self) -> Self::PayloadSizeChanged<'_> {
        // Take both counts at construction, before the caller reads the
        // size. A change before the first poll must finish the wait too.
        let seen = self
            .layer
            .lend_layer_with::<WatchRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                list![DATAGRAM_AUTH, ()],
                (),
                |loan| {
                    let LayerLoan::Live(list_pat![queues, mut core]) = loan else {
                        return None;
                    };
                    Some(Generations {
                        strategy: core.watch_datagram_room::<
                            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                            crate::Part,
                        >(DATAGRAM_AUTH),
                        peer: queues.2.peer_generation(),
                    })
                },
            );
        let mut registration = None;
        poll_fn(move |cx| {
            let Some(seen) = &seen else {
                return Poll::Ready(());
            };
            let result = self
                .layer
                .lend_layer_with::<WatchRoom<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
                    list![DATAGRAM_AUTH, ()],
                    (),
                    |loan| {
                        let LayerLoan::Live(list_pat![queues, mut core]) = loan else {
                            return Poll::Ready(());
                        };
                        if core.datagram_room_generation::<
                            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                            crate::Part,
                        >(DATAGRAM_AUTH)
                            != seen.strategy
                            || queues.2.peer_generation() != seen.peer
                        {
                            return Poll::Ready(());
                        }
                        let wake = queues.2.register(&mut registration, cx.waker());
                        core.wake_on_datagram_room_change::<
                            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                            crate::Part,
                        >(DATAGRAM_AUTH, &wake);
                        // The peer limit cannot change during the loan, but an
                        // independent intake may have changed the strategy.
                        if core.datagram_room_generation::<
                            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
                            crate::Part,
                        >(DATAGRAM_AUTH)
                            == seen.strategy
                        {
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    },
                );
            if result.is_ready() {
                registration = None;
            }
            result
        })
    }
}
