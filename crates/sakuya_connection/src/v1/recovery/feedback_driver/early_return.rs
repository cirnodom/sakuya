//! Hand back the content of packets that are still in flight, ahead of their fate.
//!
//! A packet whose content went back to its frame sources stays in its
//! journal: a late acknowledgment still settles it, and its content is not
//! handed back a second time when the packet is declared lost or its link
//! path ends ([`SentPacketRecord::content_handed_back`]). Two situations
//! hand back everything that is not acknowledged yet, so that another link
//! path can carry it:
//!
//! - A link path whose probe timeout expired
//!   [`STALLED_PROBE_TIMEOUT_BACKOFF`](DatagramLimits::STALLED_PROBE_TIMEOUT_BACKOFF)
//!   times in a row, while another link path is active ([`gives_way`]).
//!   [`FillProbeDatagrams`](super::FillProbeDatagrams) does it.
//! - The send side of a logical path ends while the connection is open, as a
//!   path abandonment does: nothing more goes out on the path, and waiting
//!   for the retention to pass would hold the content back for as long
//!   ([`ReturnEndedSendSideContents`]). The packets the link accepts
//!   after that, such as the datagram that carried the abandonment, go back
//!   as it accepts them: the sender does it right after accepting the
//!   datagrams, which the send side's end cannot reach before.
//!
//! The journal of a logical path holds the packets of all its link paths,
//! and the content of the whole logical path goes back together. A stalled
//! link path therefore only gives way when it is the active one of its
//! logical path and another logical path has an active link path
//! ([`ActiveLinkPaths`]): a connection of one logical path, a migrating one
//! included, keeps what each probe timeout hands back as it was.

use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{At, EachChild, Fire, Members, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{NodeEnding, Reaction, ReactionPoint},
};
use sakuya_recovery_v1::{
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    send_journals::{SendJournals, SentPacketRecord},
};

use super::LostPacketContents;
use crate::{
    kind::{self, PathEntryKey},
    send_strategy::DatagramLimits,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, advancing::cancel_driver::HandshakeCancellation,
        close_request::DatagramAcceptance, spaces::driver::PacketNumbers,
    },
};

/// Where the active link paths are, as seen from one link path: gathered
/// from each path entry's key and active link path ([`see`](Self::see)).
#[derive(Debug, Default)]
pub(super) struct ActiveLinkPaths {
    /// The link path is the active one of its logical path.
    own: bool,
    /// Another logical path has an active link path.
    on_another_path: bool,
}

impl ActiveLinkPaths {
    /// The entry `entry` has `active` as its active link path, if any; the
    /// link path asked about is `own` (path key and link).
    pub(super) fn see<K: PartialEq, L: PartialEq>(
        &mut self,
        entry: &K,
        active: Option<&L>,
        own: (&K, &L),
    ) {
        if entry == own.0 {
            self.own = active == Some(own.1);
        } else {
            self.on_another_path |= active.is_some();
        }
    }

    /// Whether the link path is active while another logical path has an
    /// active link path too, which could carry in its place.
    pub(super) fn own_beside_another(&self) -> bool {
        self.own && self.on_another_path
    }
}

/// Whether a link path gives way to the others: its probe timeout expired
/// `backoff` times in a row, no acknowledgment since, and it is active
/// beside the active link path of another logical path
/// ([`ActiveLinkPaths::own_beside_another`]).
pub(super) fn gives_way(backoff: u32, active_beside_another: bool) -> bool {
    active_beside_another && backoff >= DatagramLimits::STALLED_PROBE_TIMEOUT_BACKOFF
}

/// Hands back to `report` the content of every ack-eliciting packet in the
/// journals that is not acknowledged, declared lost, or handed back yet, in
/// each space from the oldest packet.
pub(in crate::v1) fn hand_back_all_unacknowledged<I, S, Path, J>(
    spaces: &mut PacketNumberSpaces<J>,
    at: I,
    mut report: impl FnMut(LostPacketContents<'_, I, S>),
) where
    I: Copy,
    J: SendJournals<S, I, Path>,
{
    for space in PacketNumberSpaceKind::ALL {
        let Some(journal) = spaces.get_mut(space) else {
            continue;
        };
        while let Some(SentPacketRecord { summaries, .. }) =
            journal.hand_back_oldest_ack_eliciting_content()
        {
            report(LostPacketContents {
                at,
                space,
                summaries,
            });
        }
    }
}

/// The content of a logical path's packets is to go back to its frame
/// sources: fired at the logical path.
#[derive(Numbered)]
pub struct ReturnPathContents;

impl ReactionPoint for ReturnPathContents {
    type Payload<'a> = ();
}

/// Ask for the content of the logical path of an ending send side to go back
/// to its frame sources, if the connection is open.
///
/// With the connection closing, nothing is left to send, and the closing
/// reactions settle the path.
#[doc(hidden)]
pub struct ReturnEndedSendSideContents<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::SendSide<T, P>>> for ReturnEndedSendSideContents<T, P>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
            ],
            EachChild<
                DatagramAcceptance,
                PathEntryKey<P>,
                SequentialNeeds<
                    List![
                        Ref<PathEntryKey<P>>,
                        EachChild<PathEntryKey<P>, PacketNumbers, Fire<ReturnPathContents>>,
                    ],
                >,
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let ((path, open_alive), steps) =
            steps.next(|list_pat![path, open]| (path.clone(), !open.is_empty()));
        if !open_alive {
            return;
        }
        steps.next(|mut entries| {
            entries.for_each_mut(|_, steps| {
                let (ending, logicals) = steps.next(|entry| entry.0 == path);
                if ending {
                    logicals.next(|mut logicals| {
                        logicals.for_each_mut(|_, mut firing| firing.fire(()));
                    });
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_link::EcnMarking;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, PacketSendAttempt};

    type Journals = DequeSendJournals<u64, u8, u8>;

    fn send(journals: &mut Journals, link: u8, summary: u8, ack_eliciting: bool) {
        let mut attempt = journals.start_attempt(link);
        attempt.record_frame(summary, ack_eliciting, true);
        let packet = attempt.seal(1200, false, EcnMarking::NotEct).unwrap();
        journals.sent(packet, 1);
    }

    fn spaces_with(journals: Journals) -> PacketNumberSpaces<Journals> {
        PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: journals,
        }
    }

    fn handed_back(spaces: &mut PacketNumberSpaces<Journals>) -> Vec<(PacketNumberSpaceKind, u8)> {
        let mut handed = Vec::new();
        hand_back_all_unacknowledged(spaces, 7, |contents: LostPacketContents<'_, u64, u8>| {
            assert_eq!(contents.at, 7);
            handed.extend(contents.summaries.iter().map(|&s| (contents.space, s)));
        });
        handed
    }

    #[test]
    fn a_link_path_gives_way_from_the_stalled_backoff_when_another_link_path_is_active() {
        let stalled = DatagramLimits::STALLED_PROBE_TIMEOUT_BACKOFF;
        assert!(!gives_way(stalled - 1, true), "one expiry is a lost tail");
        assert!(gives_way(stalled, true));
        assert!(gives_way(stalled + 1, true), "every later expiry too");
        assert!(!gives_way(stalled, false), "not beside another active one");
        assert!(!gives_way(u32::MAX, false));
        assert!(!gives_way(0, true));
    }

    fn seen(entries: &[(u8, Option<char>)], own: (u8, char)) -> bool {
        let mut active = ActiveLinkPaths::default();
        for (entry, link) in entries {
            active.see(entry, link.as_ref(), (&own.0, &own.1));
        }
        active.own_beside_another()
    }

    #[test]
    fn a_link_path_is_beside_another_when_it_is_active_and_another_logical_path_has_an_active_one()
    {
        let own = (1, 'a');
        assert!(seen(&[(1, Some('a')), (2, Some('b'))], own));
        assert!(
            seen(&[(2, Some('a')), (1, Some('a'))], own),
            "the same link"
        );
        assert!(
            !seen(&[(1, Some('a'))], own),
            "the only logical path: nothing else could carry"
        );
        assert!(
            !seen(&[(1, Some('a')), (2, None)], own),
            "the other logical path has no active link path"
        );
        assert!(
            !seen(&[(1, Some('b')), (2, Some('c'))], own),
            "a link path that is not the active one of its logical path"
        );
        assert!(!seen(&[(1, None), (2, Some('c'))], own));
        assert!(!seen(&[(2, Some('c'))], own), "its entry is gone");
    }

    #[test]
    fn every_unacknowledged_ack_eliciting_packet_of_every_space_is_handed_back_once() {
        let mut spaces = PacketNumberSpaces {
            initial: Some(Journals::new()),
            handshake: None,
            application_data: Journals::new(),
        };
        send(spaces.initial.as_mut().unwrap(), 1, 10, true);
        send(&mut spaces.application_data, 1, 20, true);
        send(&mut spaces.application_data, 2, 21, false);
        send(&mut spaces.application_data, 2, 22, true);
        assert_eq!(
            handed_back(&mut spaces),
            [
                (PacketNumberSpaceKind::Initial, 10),
                (PacketNumberSpaceKind::ApplicationData, 20),
                (PacketNumberSpaceKind::ApplicationData, 22),
            ]
        );
        assert_eq!(handed_back(&mut spaces), [], "nothing is handed back twice");
        send(&mut spaces.application_data, 1, 23, true);
        assert_eq!(
            handed_back(&mut spaces),
            [(PacketNumberSpaceKind::ApplicationData, 23)],
            "a packet sent later is a new one"
        );
    }

    #[test]
    fn a_packet_whose_content_was_handed_back_by_a_probe_is_not_handed_back_again() {
        let mut journals = Journals::new();
        for summary in 0..3 {
            send(&mut journals, 1, summary, true);
        }
        let probed = journals
            .hand_back_oldest_ack_eliciting_content()
            .map(|record| record.summaries[0]);
        assert_eq!(probed, Some(0));
        let mut spaces = spaces_with(journals);
        assert_eq!(
            handed_back(&mut spaces),
            [
                (PacketNumberSpaceKind::ApplicationData, 1),
                (PacketNumberSpaceKind::ApplicationData, 2),
            ]
        );
    }

    #[test]
    fn a_packet_handed_back_is_kept_for_a_late_acknowledgment_and_its_ending_link_path() {
        let mut journals = Journals::new();
        for summary in 0..2 {
            send(&mut journals, 1, summary, true);
        }
        let mut spaces = spaces_with(journals);
        assert_eq!(handed_back(&mut spaces).len(), 2);
        let journal = &mut spaces.application_data;
        let first = sakuya_wire_v1::packet_number::PacketNumber::ZERO;
        let acknowledged: Vec<_> = journal
            .take_acknowledged(&(first..=first))
            .map(|record| (record.summaries[0], record.content_handed_back))
            .collect();
        assert_eq!(
            acknowledged,
            [(0, true)],
            "a late acknowledgment settles it"
        );
        let ending: Vec<_> = journal
            .take_link_path(&1)
            .map(|record| (record.summaries[0], record.content_handed_back))
            .collect();
        assert_eq!(
            ending,
            [(1, true)],
            "the ending link path takes the record, marked: it hands nothing back again"
        );
    }
}
