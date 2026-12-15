//! What the writer can send now, through one loan of the established
//! layer. The queues give the peer's limit and the strategy answers for
//! the destination. A change to either can end the same wait.

use core::{
    future::{Future, poll_fn},
    task::Poll,
};

use nitori_driver::{
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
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
        application_handles::{connection::ConnectionAccess, entry::LayerLoan},
        datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, SendDestinationOf, SendStrategyCore,
            SendStrategyOf,
        },
    },
};
use sakuya_stream_v1::send_options::{destination::SendDestination, urgency::Urgency};

use super::SharedDatagramSend;
use crate::{
    DatagramChoices, DatagramQueues, DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramSide,
    application::{DatagramPayloadSize, DatagramSend, WatchDatagramPayloadSize},
    driver::DriverDatagramQueuesOf,
    send::DatagramIntent,
};

type ReadQueues<T, L> = Ref<DriverDatagramQueuesOf<T, L>>;
type ReadRoom<T, L> = DatagramRoomNeeds<T, L, ReadQueues<T, L>>;

impl<T, L, S, Q, I> DatagramPayloadSize for SharedDatagramSend<T, L, S, I>
where
    Self: DatagramSend<Destination = SendDestinationOf<T, L>>,
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L> + LendDatagramRoom<T, L, ReadQueues<T, L>>,
    SendTypes<T, L>:
        HostSendStrategyTypes + SendStrategyTypes<LinkPathIdentifier = LinkPathIdentifierOf<T, L>>,
    SendStrategyOf<T, L>: AnswerDatagramRoom<SendTypes<T, L>>,
    SendDestinationOf<T, L>: SendDestination<Current = SendDestinationOf<T, L>>,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: DatagramQueues<CloseCauseOf<T, L>, SendTypes<T, L>> + 'static,
{
    fn max_payload_for(&self, destination: &Self::Destination) -> Option<usize> {
        let current = destination.current();
        self.layer.lend_layer::<ReadRoom<T, L>, (), _>(|loan| {
            let LayerLoan::Live(view) = loan else {
                return None;
            };
            let (peer, frame) =
                Q::answer_datagram_room(view, |queues| queues.0.limits().peer, &current);
            // Last in the packet, a DATAGRAM needs only its one-byte
            // type. The peer limit already counts a Length field.
            Some(frame?.checked_sub(1)?.min(peer))
        })
    }
}

type WatchRoom<T, L> = List![
    Mut<DriverDatagramQueuesOf<T, L>>,
    Mut<SendStrategyCore<SendStrategyOf<T, L>>>,
];

struct Generations {
    strategy: u64,
    peer: u64,
}

impl<T, L, S, Q, I> WatchDatagramPayloadSize for SharedDatagramSend<T, L, S, I>
where
    Self: DatagramPayloadSize,
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
    S: SharedConnection<Driver = ConnectionDriver<Q>>,
    Q: ConnectionAccess<T, L> + Lend<kind::Established<T, L>, WatchRoom<T, L>>,
    SendTypes<T, L>: HostSendStrategyTypes,
    SendStrategyOf<T, L>: WatchDatagramRoom<SendTypes<T, L>> + 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: 'static,
{
    type PayloadSizeChanged<'a>
        = impl Future<Output = ()> + 'a
    where
        Self: 'a;

    fn payload_size_changed(&self) -> Self::PayloadSizeChanged<'_> {
        // Take both counts at construction, before the caller reads the
        // size. A change before the first poll must finish the wait too.
        let seen = self.layer.lend_layer::<WatchRoom<T, L>, (), _>(|loan| {
            let LayerLoan::Live(list_pat![queues, core]) = loan else {
                return None;
            };
            Some(Generations {
                strategy: core.watch_datagram_room::<SendTypes<T, L>>()?,
                peer: queues.2.peer_generation(),
            })
        });
        let mut registration = None;
        poll_fn(move |cx| {
            let Some(seen) = &seen else {
                return Poll::Ready(());
            };
            let result = self.layer.lend_layer::<WatchRoom<T, L>, (), _>(|loan| {
                let LayerLoan::Live(list_pat![queues, core]) = loan else {
                    return Poll::Ready(());
                };
                let Some(strategy) = core.strategy_mut() else {
                    return Poll::Ready(());
                };
                if strategy.datagram_room_generation() != seen.strategy
                    || queues.2.peer_generation() != seen.peer
                {
                    return Poll::Ready(());
                }
                let wake = queues.2.register(&mut registration, cx.waker());
                strategy.wake_on_datagram_room_change(&wake);
                // The peer limit cannot change during the loan, but an
                // independent intake may have changed the strategy.
                if strategy.datagram_room_generation() == seen.strategy {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            });
            if result.is_ready() {
                registration = None;
            }
            result
        })
    }
}
