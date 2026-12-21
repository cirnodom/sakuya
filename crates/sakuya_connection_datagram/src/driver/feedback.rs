//! Return feedback to the DATAGRAM queues of the current established layer.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun, EachRun},
    need::{At, Fire, Members, Mut, Pos, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    part::PartPosition,
    send_strategy::SendIntentsOf,
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        driver_declarations::EndedIntentFeedback,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            SendStrategyPublisher, StrategyPublisherFor,
        },
    },
};
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire::parts::{Alternative, In, Sum1, get};

use crate::control::{Control, PlacementOf};
use crate::{
    DatagramChoices, DatagramIntent, DatagramQueuesFamilyOf, DatagramSide, DatagramSummary, Part,
    Urgency,
};

use super::{DriverDatagramQueuesOf, Queues};

/// The DATAGRAM part of the driver's frame feedback.
pub struct DatagramFrameFeedback<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
{
    type Needs = Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>;
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum1<DatagramSummary>>, A, ()>
    for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
{
    fn dispatch_run<J: Pos>(
        mut queues: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Sum1<DatagramSummary>>,
        _: A,
    ) {
        // Established is an optional child of the connection, so there is at most one queue row.
        Self::return_feedback(
            queues.iter_mut().next().map(|(_, queue)| &mut **queue),
            feedback,
        );
    }
}

impl<T, P> DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
{
    /// Return a summary to the queue held by a combined journal and feedback loan.
    #[doc(hidden)]
    pub fn return_feedback(
        queues: Option<&mut DriverDatagramQueuesOf<T, P>>,
        feedback: SummaryFeedback<'_, Sum1<DatagramSummary>>,
    ) {
        let Some(queues) = queues.and_then(|queues| queues.initialized_mut()) else {
            return;
        };
        match feedback {
            SummaryFeedback::Delivered(summary) => queues.on_frame_delivered(summary.extract()),
            SummaryFeedback::Lost(Sum1::V0(summary)) => queues.on_frame_lost(*summary),
            SummaryFeedback::Lost(Sum1::Next(none)) => match *none {},
        }
    }
}

/// Return an ended DATAGRAM intent to the established queue.
#[doc(hidden)]
pub struct ReturnDatagramEndedIntent<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<EndedIntentFeedback> for ReturnDatagramEndedIntent<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>,
                Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
            ],
            At<DatagramAcceptance, Fire<SendIntentsChanged>>,
        ],
    >;
}

type DatagramIntentSlot<P> = (<P as PartPosition<Part>>::Index, In<0>);

impl<T, P> EachRun<EndedIntentFeedback, &P::SendIntents> for ReturnDatagramEndedIntent<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf
        + PartPosition<Part>
        + SendIntentsOf<
            SendIntents: Alternative<
                Sum1<DatagramIntent<Urgency>>,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            DatagramIntentSlot<P>,
            SendDestinationOf<T, P>,
        > + 'static,
{
    fn each_run<I: Pos>(needs: View<'_, Self::Needs, I>, intent: &mut &P::SendIntents) {
        let Some(Sum1::V0(datagram)) =
            get::<Sum1<DatagramIntent<Urgency>>, <P as PartPosition<Part>>::Index, _>(*intent)
        else {
            return;
        };
        let (changed, notify) = needs.next(|list_pat![mut queues, mut publishers]| {
            let Some((_, publisher)) = publishers.iter_mut().next() else {
                return false;
            };
            let Some((_, queue)) = queues.iter_mut().next() else {
                return false;
            };
            let Some(queue) = queue.initialized_mut() else {
                return false;
            };
            queue.on_intent_unfulfilled::<DatagramIntentSlot<P>, _>(
                publisher.publisher_mut(),
                datagram.key(),
                Unfulfilled::Ended,
            );
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
    }
}
