#![allow(dead_code)]

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_packet_protection_v1::{
    header_protection::HeaderProtection as _,
    initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey as _,
    retry::compute_retry_integrity_tag_for,
    version::{VersionCryptoLabels, VersionProtection},
};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::{
    connection_id::RawConnectionId, header::codec::write_version_negotiation, version::Version,
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength},
    header::{
        LongHeaderVersion, LongPacketHeader, VersionRecognizer,
        codec::{write_long_packet_header, write_retry_packet_without_tag_for},
    },
    packet_number::{PacketNumber, PacketNumberLength},
    protected_packet::{Packet, ProtectedPacket, into_packets_with},
    role::Role,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WirePacketKind {
    Initial,
    ZeroRtt,
    Handshake,
    OneRtt,
    Retry,
    VersionNegotiation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WirePacketInfo {
    pub kind: WirePacketKind,
    pub version: Option<Version>,
}

pub fn inspect_datagram<R: VersionRecognizer>(datagram: &[u8], recognizer: R) -> Vec<WirePacketInfo>
where
    R::Version: LongHeaderVersion,
{
    let short_len = ConnectionIdLength::new(8).unwrap();
    into_packets_with(datagram, short_len, recognizer)
        .map(|pkt| match pkt.expect("valid wire packet") {
            Packet::Protected(ProtectedPacket::Initial(long, _)) => WirePacketInfo {
                kind: WirePacketKind::Initial,
                version: Some(long.version_tag().version()),
            },
            Packet::Protected(ProtectedPacket::ZeroRtt(long, _)) => WirePacketInfo {
                kind: WirePacketKind::ZeroRtt,
                version: Some(long.version_tag().version()),
            },
            Packet::Protected(ProtectedPacket::Handshake(long, _)) => WirePacketInfo {
                kind: WirePacketKind::Handshake,
                version: Some(long.version_tag().version()),
            },
            Packet::Protected(ProtectedPacket::OneRtt(..)) => WirePacketInfo {
                kind: WirePacketKind::OneRtt,
                version: None,
            },
            Packet::Retry(long, _) => WirePacketInfo {
                kind: WirePacketKind::Retry,
                version: Some(long.version_tag().version()),
            },
            Packet::VersionNegotiation(..) => WirePacketInfo {
                kind: WirePacketKind::VersionNegotiation,
                version: Some(Version::NEGOTIATION),
            },
        })
        .collect()
}

pub fn build_retry_packet<HV: LongHeaderVersion, TV: VersionCryptoLabels>(
    header_version: HV,
    tag_version: TV,
    dcid: ConnectionId,
    scid: ConnectionId,
    odcid: ConnectionId,
    token: &[u8],
) -> Bytes {
    let mut wire = Vec::new();
    write_retry_packet_without_tag_for(&mut wire, header_version, 0x05, dcid, scid, token);
    let tag = compute_retry_integrity_tag_for(tag_version, &AwsLcBackend, &odcid, &wire).unwrap();
    wire.extend_from_slice(&tag);
    Bytes::from(wire)
}

pub fn build_version_negotiation(
    client_scid: ConnectionId,
    client_dcid: ConnectionId,
    versions: &[Version],
) -> Bytes {
    let mut wire = Vec::new();
    let dcid = RawConnectionId::from(client_scid);
    let scid = RawConnectionId::from(client_dcid);
    write_version_negotiation(&mut wire, 0x40, &dcid, &scid, versions);
    Bytes::from(wire)
}

pub fn build_dummy_handshake_packet<V: LongHeaderVersion>(
    version: V,
    dcid: ConnectionId,
    scid: ConnectionId,
) -> Bytes {
    let payload_len = VarIntField::new(VarInt::from(24u8), VarIntWidth::One).unwrap();
    let header =
        LongPacketHeader::handshake_for(version, dcid, scid, PacketNumberLength::One, payload_len);
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    wire.extend_from_slice(&[0xaa; 24]);
    Bytes::from(wire)
}

pub fn build_sealed_initial_packet<V: VersionProtection<AwsLcBackend>>(
    version: V,
    dcid: ConnectionId,
    scid: ConnectionId,
    pn: u64,
    role: Role,
) -> Bytes {
    let min_frames = if role == Role::Client { 1200 } else { 16 };
    build_sealed_initial_with_frames(version, dcid, scid, pn, role, &vec![0x00; min_frames])
}

pub fn build_sealed_initial_with_frames<V: VersionProtection<AwsLcBackend>>(
    version: V,
    dcid: ConnectionId,
    scid: ConnectionId,
    pn: u64,
    role: Role,
    frames: &[u8],
) -> Bytes {
    seal_initial(version, dcid, dcid, scid, pn, role, frames)
}

/// A response to the client's first flight. Its header addresses the
/// client's source CID, while both ends derive Initial keys from the
/// destination CID of the client's first packet.
pub fn server_initial_response<V: VersionProtection<AwsLcBackend>>(
    version: V,
    pn: u64,
    frames: &[u8],
) -> Bytes {
    use super::{CLIENT_CID, CLIENT_DCID, SERVER_CID, cid};

    seal_initial(
        version,
        cid(&CLIENT_DCID),
        cid(&CLIENT_CID),
        cid(&SERVER_CID),
        pn,
        Role::Server,
        frames,
    )
}

fn seal_initial<V: VersionProtection<AwsLcBackend>>(
    version: V,
    client_dcid: ConnectionId,
    dcid: ConnectionId,
    scid: ConnectionId,
    pn: u64,
    role: Role,
    frames: &[u8],
) -> Bytes {
    let secrets = version
        .initial_secrets(&AwsLcBackend, &client_dcid)
        .unwrap();
    let secret = match role {
        Role::Client => secrets.client,
        Role::Server => secrets.server,
    };
    let keys = DirectionKeys::derive_for(version, &AwsLcBackend, INITIAL_AEAD, &secret);
    let mut frame_buf = frames.to_vec();
    if frame_buf.len() < 4 {
        frame_buf.resize(4, 0x00);
    }
    let payload_len_val = 1 + frame_buf.len() + 16;
    let payload_len =
        VarIntField::new(VarInt::from_u32(payload_len_val as u32), VarIntWidth::Two).unwrap();
    let header = LongPacketHeader::initial_for(
        version,
        dcid,
        scid,
        VarIntWidth::One,
        Bytes::new(),
        PacketNumberLength::One,
        payload_len,
    )
    .unwrap();
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    let pn_offset = wire.len();
    wire.push(pn as u8);
    wire.extend_from_slice(&frame_buf);
    wire.extend_from_slice(&[0x00; 16]);
    let pn = PacketNumber::new(pn).unwrap();
    keys.packet().seal(pn, &mut wire, pn_offset + 1).unwrap();
    keys.header().apply(&mut wire, pn_offset).unwrap();
    Bytes::from(wire)
}
