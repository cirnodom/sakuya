//! What tells the datagrams of an incoming attempt from those of others under
//! the same destination connection ID.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use sakuya_datagram_routing_v1::route::interpretation::{
    FirstPacketInterpretation, RecognizedInitial,
};
use sakuya_link::{Link as _, LinkId, ReceivedDatagram};
use sakuya_wire::{header::codec::read_long_header, version::Version};
use sakuya_wire_v1::{connection_id::ConnectionId, header::LongPacketType};

use super::{EndpointChoices, LinkOf, LocalOf, PeerOf};

/// What the first datagram of an incoming attempt says about the ones after
/// it, all read from plaintext, for the deliverer of its route entry.
///
/// The client chooses the destination connection ID the entry is under, so
/// other clients can use the same one. Until the attempt starts sending, a
/// datagram is the attempt's when it arrives over the same link and its
/// first packet is an Initial or 0-RTT packet of the same version from the
/// same source connection ID. Once it started, the client may change its
/// address, and the connection judges what it reads.
pub(super) struct AttemptMatch<E: EndpointChoices> {
    link: LinkId<LocalOf<E>, PeerOf<E>>,
    scid: ConnectionId,
    version: Version,
    judged_by_reader: JudgedByReader,
}

/// What a deliverer does with a datagram and its candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Judgment {
    /// The datagram is the receiver's: claim it, then queue it.
    Claim,
    /// The receiver judges as it reads: queue the datagram undecided.
    LeaveToReader,
    /// The datagram is not the receiver's: queue nothing.
    Decline,
}

/// Whether the receiver of an incoming attempt judges its datagrams as it
/// reads them, shared by the receiver and the deliverer of its entry. It is
/// set once and never cleared.
///
/// The deliverer reads it once for each datagram, so each is judged one way
/// or the other. Either is right while the switch happens: a connection
/// reads a datagram claimed before it like one claimed by itself, and
/// nothing but the connection reads after it. A datagram declined just
/// before the switch is one that would have been declined had it arrived a
/// moment earlier.
#[derive(Clone, Default)]
pub(super) struct JudgedByReader(Arc<AtomicBool>);

impl JudgedByReader {
    pub(super) fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl<E: EndpointChoices> AttemptMatch<E> {
    /// The match for the attempt whose first datagram arrived over `link`
    /// with the first packet `initial`.
    pub(super) fn new(
        link: &LinkOf<E>,
        initial: &RecognizedInitial<LocalOf<E>>,
        judged_by_reader: JudgedByReader,
    ) -> Self {
        Self {
            link: link.id().clone(),
            scid: *initial.scid(),
            version: initial.version(),
            judged_by_reader,
        }
    }

    /// `interpretation` is how routing read the first packet of `datagram`.
    pub(super) fn judge(
        &self,
        datagram: &ReceivedDatagram<&[u8], LinkOf<E>>,
        interpretation: FirstPacketInterpretation,
    ) -> Judgment {
        let mut bytes: &[u8] = datagram.payload();
        // the source connection ID is where every version has it
        let same_source = read_long_header(&mut bytes)
            .ok()
            .map(|header| header.scid().as_bytes() == self.scid.as_bytes());
        if self.judged_by_reader.get() {
            // a short header states no source to compare
            return if same_source.unwrap_or(true) {
                Judgment::LeaveToReader
            } else {
                Judgment::Decline
            };
        }
        let may_start = matches!(
            interpretation,
            FirstPacketInterpretation::Long {
                version,
                packet_type: LongPacketType::Initial | LongPacketType::ZeroRtt,
            } if version == self.version
        );
        if may_start && same_source == Some(true) && datagram.link().id() == &self.link {
            Judgment::Claim
        } else {
            Judgment::Decline
        }
    }
}
