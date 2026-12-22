//! What the plaintext headers of a datagram say about the attempt to
//! connect it belongs to.

use bytes::Bytes;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongHeaderVersion, TypeFields, VersionRecognizer, codec::read_long_packet_for},
};

/// The packets of one attempt in a datagram, as far as the stateless steps
/// read them.
///
/// The first packet, an Initial or 0-RTT packet, names the attempt: its
/// version and both its connection IDs. The packets after it are found by
/// the Length field of the long headers. Those that differ in any of the
/// three are ignored (RFC 9000 §7.2, §12.2), and so are those whose Fixed
/// Bit is 0 (§17.2). Reading stops at the first packet that tells no
/// boundary. This is how a connection cuts the same datagram, so both read
/// the same Initial first.
pub(crate) enum AttemptPackets<V> {
    /// The first Initial of the attempt, wherever it is in the datagram.
    Initial(AttemptInitial<V>),
    /// 0-RTT and no Initial that counts: a server ignores one in a datagram
    /// shorter than [`MIN_DATAGRAM_SIZE`] (RFC 9000 §14.1).
    ZeroRtt { version: V, dcid: ConnectionId },
    /// Nothing but an Initial in a datagram too short for it.
    SmallInitial { version: V },
}

/// An Initial packet in a datagram large enough for it.
pub(crate) struct AttemptInitial<V> {
    pub(crate) version: V,
    pub(crate) dcid: ConnectionId,
    pub(crate) scid: ConnectionId,
    pub(crate) token: Bytes,
}

impl<V: LongHeaderVersion> AttemptPackets<V> {
    /// The version of the attempt.
    pub(crate) fn version(&self) -> V {
        match self {
            Self::Initial(initial) => initial.version,
            Self::ZeroRtt { version, .. } | Self::SmallInitial { version } => *version,
        }
    }

    /// `None` when the first packet is not a readable Initial or 0-RTT
    /// packet of a version `recognizer` recognizes.
    pub(crate) fn read<R: VersionRecognizer<Version = V>>(
        datagram: &[u8],
        recognizer: &R,
    ) -> Option<Self> {
        let mut input = datagram;
        let first = LongPacketFields::read(&mut input, recognizer)?;
        let (version, dcid, scid) = (first.version, first.dcid, first.scid);
        let mut zero_rtt = false;
        let mut next = match first.kind {
            PacketKind::Initial(_) | PacketKind::ZeroRtt => Some(first),
            PacketKind::Other => return None,
        };
        while let Some(packet) = next {
            if (packet.version, packet.dcid, packet.scid) == (version, dcid, scid) {
                match packet.kind {
                    PacketKind::Initial(token) if datagram.len() >= MIN_DATAGRAM_SIZE => {
                        return Some(Self::Initial(AttemptInitial {
                            version,
                            dcid,
                            scid,
                            token: Bytes::copy_from_slice(token),
                        }));
                    }
                    PacketKind::ZeroRtt => zero_rtt = true,
                    PacketKind::Initial(_) | PacketKind::Other => {}
                }
            }
            next = LongPacketFields::read(&mut input, recognizer);
        }
        Some(if zero_rtt {
            Self::ZeroRtt { version, dcid }
        } else {
            Self::SmallInitial { version }
        })
    }
}

/// The plaintext fields of one long header packet.
struct LongPacketFields<'a, V> {
    version: V,
    dcid: ConnectionId,
    scid: ConnectionId,
    kind: PacketKind<'a>,
}

enum PacketKind<'a> {
    /// With its token.
    Initial(&'a [u8]),
    ZeroRtt,
    /// Another type, or not a valid packet: its Fixed Bit is 0.
    Other,
}

impl<'a, V: LongHeaderVersion> LongPacketFields<'a, V> {
    /// Reads the packet at the start of `input` and leaves what follows it.
    fn read<R: VersionRecognizer<Version = V>>(
        input: &mut &'a [u8],
        recognizer: &R,
    ) -> Option<Self> {
        let header = read_long_header(input).ok()?;
        let packet = read_long_packet_for(input, header, recognizer).ok()?;
        let version = packet.version_tag();
        let (dcid, scid) = (*packet.dcid(), *packet.scid());
        let fixed_bit = packet.fixed_bit();
        let kind = match packet.into_fields() {
            _ if !fixed_bit => PacketKind::Other,
            TypeFields::Initial { token, .. } => PacketKind::Initial(token),
            TypeFields::ZeroRtt { .. } => PacketKind::ZeroRtt,
            TypeFields::Handshake { .. } | TypeFields::Retry { .. } => PacketKind::Other,
        };
        Some(Self {
            version,
            dcid,
            scid,
            kind,
        })
    }
}
