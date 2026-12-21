//! A host-owned input queue and the library's queues behind the same UDP fixture.

use super::*;
use core::sync::atomic::AtomicBool;
use sakuya_endpoint_v1::{
    choices::DatagramOf,
    unmatched::{
        ReceiveUnmatched, RetainedDatagram, UnclaimedInitial, UnmatchedDatagram, UnmatchedReason,
        queue::{InitialQueue, PendingInitial, QueueControl, QueuedReceiver, VersionQueue, queued},
    },
};
use tokio::sync::mpsc;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Host,
    Library,
}

pub(super) struct Receiver {
    destination: Destination,
    // Sent after the synchronous callback returns from queueing or declining
    // an attempt. No consumer needs to poll an empty queue to infer readiness.
    observed: Option<mpsc::Sender<ConnectionId>>,
}

pub(super) fn unobserved(receiver: QueuedReceiver<Udp>) -> Receiver {
    Receiver {
        destination: Destination::Library(receiver),
        observed: None,
    }
}

enum Destination {
    Host {
        inputs: mpsc::Sender<UnclaimedInitial<Udp>>,
        paused: Arc<AtomicBool>,
    },
    Library(QueuedReceiver<Udp>),
}

impl ReceiveUnmatched<Udp> for Receiver {
    fn receive(&self, input: UnmatchedDatagram<'_, Udp>) {
        let dcid = match input.reason() {
            UnmatchedReason::Initial(initial) => Some(*initial.dcid()),
            UnmatchedReason::Other(_) => None,
        };
        match &self.destination {
            Destination::Host { inputs, paused } => {
                if dcid.is_some() && !paused.load(Ordering::Acquire) {
                    let RetainedDatagram::Initial(kept) = input.try_keep().unwrap() else {
                        panic!("expected the original Initial or 0-RTT");
                    };
                    inputs.try_send(kept).expect("space in the host queue");
                }
            }
            Destination::Library(receiver) => receiver.receive(input),
        }
        if let (Some(dcid), Some(observer)) = (dcid, &self.observed) {
            observer
                .try_send(dcid)
                .expect("the test is still observing");
        }
    }

    fn close(&self) {
        if let Destination::Library(receiver) = &self.destination {
            receiver.close();
        }
    }
}

pub(super) enum Inputs {
    Host {
        queue: mpsc::Receiver<UnclaimedInitial<Udp>>,
        current: Option<UnclaimedInitial<Udp>>,
        paused: Arc<AtomicBool>,
    },
    Library {
        initials: InitialQueue<Udp>,
        versions: VersionQueue<Udp>,
        control: QueueControl<Udp>,
    },
}

pub(super) struct Fixture {
    pub(super) receiver: Receiver,
    pub(super) inputs: Inputs,
    pub(super) observed: mpsc::Receiver<ConnectionId>,
}

pub(super) fn fixture(kind: Kind) -> Fixture {
    let (seen, observed) = mpsc::channel(8);
    let (destination, inputs) = match kind {
        Kind::Host => {
            let (inputs, queue) = mpsc::channel(4);
            let paused = Arc::new(AtomicBool::new(false));
            (
                Destination::Host {
                    inputs,
                    paused: Arc::clone(&paused),
                },
                Inputs::Host {
                    queue,
                    current: None,
                    paused,
                },
            )
        }
        Kind::Library => {
            let parts = queued::<Udp>(NonZeroUsize::MIN);
            (
                Destination::Library(parts.receiver),
                Inputs::Library {
                    initials: parts.initials,
                    versions: parts.versions,
                    control: parts.control,
                },
            )
        }
    };
    Fixture {
        receiver: Receiver {
            destination,
            observed: Some(seen),
        },
        inputs,
        observed,
    }
}

pub(super) enum Loan<'a> {
    Host(&'a mut Option<UnclaimedInitial<Udp>>),
    Library(PendingInitial<'a, Udp>),
}

impl Loan<'_> {
    pub(super) fn datagram(&self) -> &DatagramOf<Udp> {
        match self {
            Self::Host(slot) => slot.as_ref().unwrap().datagram(),
            Self::Library(loan) => loan.datagram(),
        }
    }

    pub(super) fn take(self) -> UnclaimedInitial<Udp> {
        match self {
            Self::Host(slot) => slot.take().unwrap(),
            Self::Library(loan) => loan.take(),
        }
    }
}

impl Inputs {
    pub(super) async fn next(&mut self) -> Option<Loan<'_>> {
        match self {
            Self::Host { queue, current, .. } => {
                if current.is_none() {
                    *current = Some(queue.recv().await?);
                }
                Some(Loan::Host(current))
            }
            Self::Library { initials, .. } => initials.next().await.map(Loan::Library),
        }
    }

    pub(super) fn pause(&self) {
        match self {
            Self::Host { paused, .. } => paused.store(true, Ordering::Release),
            Self::Library { control, .. } => {
                control.pause();
                assert!(control.is_paused());
            }
        }
    }
}
