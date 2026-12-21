//! Notifications for a DATAGRAM layer and its published send intents.
//!
//! These operations need no frame reader, packet writer or application
//! handle. A family selects the recipient with [`DatagramQueuesFamily::Placement`].

use sakuya_connection::v1::send_planning::{
    HostSendStrategyTypes, StrategyDestinationOf, StrategyPublisherForTicket, StrategyPublisherOf,
};
use sakuya_stream_v1::{
    connection::LayerEnd,
    send_options::{destination::Unfulfilled, urgency::Urgency},
};
use sakuya_wire_datagram::MaxDatagramFrameSize;

use crate::{
    DatagramQueues, DatagramQueuesFamily, DatagramQueuesFamilyOf,
    send::{DatagramIntent, DatagramKey, DatagramSummary},
};

pub use sakuya_connection::v1::streams::control::{ByOwner, InTree};

/// Where the queue family chosen by `T` handles notifications.
pub type PlacementOf<T> = <DatagramQueuesFamilyOf<T> as DatagramQueuesFamily>::Placement;

/// The control operations required while building, updating and ending a
/// DATAGRAM layer. `Placement` distinguishes direct delivery to in-tree
/// queues from delivery through a separate owner's control state.
///
/// Every [`DatagramQueues`] implements this trait for [`InTree`].
pub trait Control<Lc, I: HostSendStrategyTypes, Placement> {
    /// Configuration kept until the first use of the layer.
    type Config;
    /// The connection's shared event sink type.
    type Events;
    /// The send strategy intake prepared for this layer.
    type Intake;
    /// Records retained for the application after this layer ends.
    type Remains;

    /// Replace the remembered peer limit with the negotiated one.
    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize);

    /// End the layer and withdraw outstanding intents through `publish`.
    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;

    /// Record an end during unwinding. This must not panic or use the publisher.
    fn driver_panicked(&mut self, end: LayerEnd<Lc>);

    /// Transfer the layer's remaining records once after either end notification.
    /// This must also work without panicking while unwinding.
    fn remains(&mut self) -> Self::Remains;

    /// A packet carrying this frame was acknowledged, possibly after a loss.
    fn on_frame_delivered(&mut self, summary: DatagramSummary);

    /// A frame was lost. A later acknowledgment is still possible.
    fn on_frame_lost(&mut self, summary: DatagramSummary);

    /// Reconsider a send intent the planner could not fulfill.
    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>;
}

impl<Lc, I, S> Control<Lc, I, InTree> for S
where
    I: HostSendStrategyTypes,
    S: DatagramQueues<Lc, I>,
{
    type Config = S::Config;
    type Events = S::Events;
    type Intake = S::Intake;
    type Remains = S::Remains;

    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize) {
        DatagramQueues::<Lc, I>::peer_transport_parameters_known(self, peer);
    }

    fn layer_ended<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        DatagramQueues::<Lc, I>::layer_ended::<Ij, Kp>(self, publish, end);
    }

    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        DatagramQueues::<Lc, I>::driver_panicked(self, end);
    }

    fn remains(&mut self) -> Self::Remains {
        DatagramQueues::<Lc, I>::remains(self)
    }

    fn on_frame_delivered(&mut self, summary: DatagramSummary) {
        DatagramQueues::<Lc, I>::on_frame_delivered(self, summary);
    }

    fn on_frame_lost(&mut self, summary: DatagramSummary) {
        DatagramQueues::<Lc, I>::on_frame_lost(self, summary);
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        DatagramQueues::<Lc, I>::on_intent_unfulfilled::<Ij, Kp>(self, publish, key, cause);
    }
}
