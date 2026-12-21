//! The tree records only the notifications of this established layer.

use core::marker::PhantomData;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use sakuya_connection::v1::send_planning::{
    HostSendStrategyTypes, StrategyDestinationOf, StrategyPublisherForTicket, StrategyPublisherOf,
};
use sakuya_stream_v1::{
    connection::LayerEnd,
    send_options::{destination::Unfulfilled, urgency::Urgency},
};
use sakuya_wire_datagram::MaxDatagramFrameSize;

use crate::{
    control::{ByOwner, Control},
    send::{DatagramIntent, DatagramKey, DatagramSummary},
};

pub(super) enum Notice {
    Peer(MaxDatagramFrameSize),
    Delivered(DatagramSummary),
    Lost(DatagramSummary),
    Unfulfilled(DatagramKey, Unfulfilled),
}

pub(super) enum Stop<Lc> {
    End(LayerEnd<Lc>),
    Panic(LayerEnd<Lc>),
}

pub(super) struct Pending<Lc> {
    pub(super) changes: VecDeque<Notice>,
    // The end always follows all ordinary notifications. Recording it
    // during unwinding must not need a new queue allocation.
    pub(super) stop: Option<Stop<Lc>>,
}

impl<Lc> Default for Pending<Lc> {
    fn default() -> Self {
        Self {
            changes: VecDeque::new(),
            stop: None,
        }
    }
}

pub(super) type Inbox<Lc> = Arc<Mutex<Pending<Lc>>>;

pub(super) fn lock<Lc>(inbox: &Inbox<Lc>) -> MutexGuard<'_, Pending<Lc>> {
    inbox.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The per-layer control state kept in the tree for a separate owner.
#[doc(hidden)]
pub struct Notifications<Lc, E> {
    pub(super) inbox: Inbox<Lc>,
    events: PhantomData<fn() -> E>,
}

impl<Lc, E> Notifications<Lc, E> {
    pub(super) fn new(inbox: Inbox<Lc>) -> Self {
        Self {
            inbox,
            events: PhantomData,
        }
    }

    fn push(&self, notice: Notice) {
        let mut pending = lock(&self.inbox);
        if pending.stop.is_none() {
            pending.changes.push_back(notice);
        }
    }
}

impl<Lc, E, I: HostSendStrategyTypes> Control<Lc, I, ByOwner> for Notifications<Lc, E> {
    type Config = ();
    type Events = E;
    type Intake = ();
    type Remains = ();

    fn peer_transport_parameters_known(&mut self, peer: MaxDatagramFrameSize) {
        self.push(Notice::Peer(peer));
    }

    fn layer_ended<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, end: LayerEnd<Lc>)
    where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        let mut pending = lock(&self.inbox);
        if pending.stop.is_none() {
            pending.stop = Some(Stop::End(end));
        }
    }

    fn driver_panicked(&mut self, end: LayerEnd<Lc>) {
        let mut pending = lock(&self.inbox);
        pending.stop = Some(match pending.stop.take() {
            Some(Stop::End(first) | Stop::Panic(first)) => Stop::Panic(first),
            None => Stop::Panic(end),
        });
    }

    // The concrete remains are available only to the selected owner.
    fn remains(&mut self) {}

    fn on_frame_delivered(&mut self, summary: DatagramSummary) {
        self.push(Notice::Delivered(summary));
    }

    fn on_frame_lost(&mut self, summary: DatagramSummary) {
        self.push(Notice::Lost(summary));
    }

    fn on_intent_unfulfilled<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        key: DatagramKey,
        cause: Unfulfilled,
    ) where
        StrategyPublisherOf<I>:
            StrategyPublisherForTicket<DatagramIntent<Urgency>, Ij, Kp, StrategyDestinationOf<I>>,
    {
        self.push(Notice::Unfulfilled(key, cause));
    }
}
