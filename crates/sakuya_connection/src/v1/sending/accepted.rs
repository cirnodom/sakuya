//! Enter the packets the link accepted into the journals and loss detection.

use core::{ops::Add, time::Duration};

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::RemovedPacket,
    loss_detection::LossDetectionState,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    send_journals::SendJournals,
};

use crate::v1::{datagram_batch::BatchedDatagram, ecn::LinkPathEcnState};

use super::{packets_of, removed_packet};

type Flight<Sealed, State> = BatchedDatagram<Sealed, Sealed, Sealed, State>;

pub(super) struct Accepted<S> {
    pub(super) sent: bool,
    pub(super) ack_eliciting: bool,
    pub(super) retired: Vec<RemovedPacket<S>>,
    marked: Vec<(PacketNumberSpaceKind, EcnMarking)>,
}

impl<S> Accepted<S> {
    pub(super) fn mark_numbers(&self, numbers: &mut PacketNumberSpaces<PacketNumberSpaceState>) {
        for &(space, marking) in &self.marked {
            if let Some(numbers) = numbers.get_mut(space) {
                numbers.marked_sent(marking);
            }
        }
    }
}

/// Take the packet that loss detection forgets, if it does, out of the
/// journals and the marked packets outstanding too. Returns what leaves the
/// bytes in flight with it.
///
/// The packet had only ACK frames, or PADDING with them, and their sources
/// hear nothing of it. The newer packets repeat what it reported, except for
/// an ACK sent for another logical path: if that one is lost, the peer's
/// probes bring it again.
fn forget_excess_non_ack_eliciting<I, J, Summary, Link, S, Ls>(
    journal: &mut J,
    detection: &mut LossDetectionState<I, S, Ls>,
    ecn: Option<&mut LinkPathEcnState<I>>,
    space: PacketNumberSpaceKind,
) -> Option<RemovedPacket<S>>
where
    I: Ord + Copy + Add<Duration, Output = I>,
    J: SendJournals<Summary, I, Link>,
{
    let packet = detection.forget_excess_non_ack_eliciting()?;
    let marked = journal
        .take_acknowledged(&(packet.number..=packet.number))
        .filter(|record| record.ecn != EcnMarking::NotEct)
        .count();
    if let Some(ecn) = ecn {
        ecn.on_left_without_signal(space, u64::try_from(marked).unwrap_or(u64::MAX));
    }
    packet.in_flight.map(removed_packet)
}

pub(super) fn accept_records<I, J, Summary, Link, S, Ls>(
    journals: &mut PacketNumberSpaces<J>,
    mut detections: Option<&mut PacketNumberSpaces<LossDetectionState<I, S, Ls>>>,
    mut ecn: Option<&mut LinkPathEcnState<I>>,
    datagrams: impl IntoIterator<Item = Flight<J::SealedPacket, S>>,
    at: I,
    zero_rtt_rejected: bool,
) -> Accepted<S>
where
    I: Ord + Copy + Add<Duration, Output = I>,
    J: SendJournals<Summary, I, Link>,
{
    let mut accepted = Accepted {
        sent: false,
        ack_eliciting: false,
        retired: Vec::new(),
        marked: Vec::new(),
    };
    for datagram in datagrams {
        accepted.sent = true;
        let early_rejected = zero_rtt_rejected && datagram.carries_zero_rtt();
        for (space, packet) in packets_of(datagram) {
            let journal = journals
                .get_mut(space)
                .filter(|_| !(early_rejected && space == PacketNumberSpaceKind::ApplicationData));
            let Some(journal) = journal else {
                accepted
                    .retired
                    .extend(packet.in_flight.map(removed_packet));
                continue;
            };
            let record = journal.sent(packet.sealed, at);
            accepted.ack_eliciting |= record.ack_eliciting;
            if record.ecn != EcnMarking::NotEct {
                accepted.marked.push((space, record.ecn));
            }
            if let Some(detection) = detections.as_mut().and_then(|spaces| spaces.get_mut(space)) {
                detection.accept(
                    record.number,
                    at,
                    record.ack_eliciting,
                    record.pmtu_probe,
                    packet.in_flight,
                );
                if let Some(ecn) = ecn.as_mut() {
                    ecn.on_accepted(space, record.ecn);
                }
                let forgotten =
                    forget_excess_non_ack_eliciting(journal, detection, ecn.as_deref_mut(), space);
                accepted.retired.extend(forgotten);
            }
        }
    }
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::datagram_batch::BatchedPacket;
    use sakuya_recovery_v1::{
        loss_detection::InFlightCharge,
        send_journals::{DequeSendJournals, PacketSendAttempt},
    };

    /// The link accepts packets with only ACK frames: every other one is
    /// marked, every fourth padded, and none is acknowledged.
    #[test]
    fn a_forgotten_packet_leaves_everything_that_counts_it() {
        let mut journals = PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: DequeSendJournals::<Duration, (), u8>::new(),
        };
        let mut detections = PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: LossDetectionState::<Duration, (), ()>::new(),
        };
        let mut ecn = LinkPathEcnState::new();
        let marking = |n: u64| match n % 2 {
            0 => EcnMarking::Ect0,
            _ => EcnMarking::NotEct,
        };
        let bytes = |n: u64| (n % 4 == 0).then_some(40 + usize::try_from(n).unwrap());
        let (mut accepted, mut retired) = (0, Vec::new());
        while accepted < 10_000 {
            // the link takes several datagrams at once
            let datagrams: Vec<_> = (accepted..accepted + 10)
                .map(|n| {
                    let mut attempt = journals.application_data.start_attempt(1);
                    attempt.record_frame((), false, false);
                    BatchedDatagram::with_application_data(BatchedPacket {
                        sealed: attempt.seal(40, false, marking(n)).unwrap(),
                        in_flight: bytes(n).map(|bytes| InFlightCharge {
                            bytes,
                            app_limited: false,
                            sent_state: (),
                        }),
                    })
                })
                .collect();
            accepted += 10;
            let settled = accept_records(
                &mut journals,
                Some(&mut detections),
                Some(&mut ecn),
                datagrams,
                Duration::ZERO,
                false,
            );
            retired.extend(settled.retired.into_iter().map(|packet| packet.bytes));
        }

        let detection = detections.application_data;
        let outstanding: Vec<_> = detection.outstanding().map(|p| p.number.get()).collect();
        let first = outstanding[0];
        assert!(first > 0, "the oldest are forgotten");
        assert_eq!(outstanding, Vec::from_iter(first..accepted));
        let mut journal = journals.application_data;
        let recorded: Vec<_> = journal.take_link_path(&1).map(|r| r.number.get()).collect();
        assert_eq!(recorded, outstanding);
        let marked = outstanding
            .iter()
            .filter(|n| marking(**n) != EcnMarking::NotEct);
        assert_eq!(ecn.marked_outstanding(), marked.count() as u64);
        assert_eq!(retired, Vec::from_iter((0..first).filter_map(bytes)));
    }
}
