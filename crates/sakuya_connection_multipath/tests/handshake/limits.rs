//! Frames naming a path ID above the client's advertised limit are a
//! connection error of type PROTOCOL_VIOLATION (RFC 10069 §4): PATH_ACK and
//! the PATH_STATUS frames, as the other path frames.

use super::*;
use sakuya_wire_multipath::frame::{
    path_ack::{PathAckFrame, codec::write_path_ack_frame},
    path_status::{
        PathStatusAvailableFrame, PathStatusBackupFrame,
        codec::{write_path_status_available_frame, write_path_status_backup_frame},
    },
};

const ABOVE: PathId = PathId::new(2);

fn path_ack(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let ack = PathAckFrame::from_packet_ranges(
        VarIntField::shortest(path),
        [PacketNumber::ZERO..=PacketNumber::ZERO],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    let frame_type = ack.type_value();
    write_path_ack_frame(payload, ack);
    frame_type
}

fn available(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let frame = PathStatusAvailableFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(VarInt::ZERO),
    );
    write_path_status_available_frame(payload, frame);
    frame.type_value()
}

fn backup(payload: &mut Vec<u8>, path: PathId) -> VarInt {
    let frame = PathStatusBackupFrame::new(
        VarIntField::shortest(path),
        VarIntField::shortest(VarInt::ZERO),
    );
    write_path_status_backup_frame(payload, frame);
    frame.type_value()
}

#[test]
fn path_ack_and_path_status_above_the_local_limit_are_protocol_violations() {
    let writers: [fn(&mut Vec<u8>, PathId) -> VarInt; 3] = [path_ack, available, backup];
    for write in writers {
        let mut pair = pair();
        let mut payload = Vec::new();
        let frame_type = write(&mut payload, ABOVE);
        deliver(&mut pair, 1000, &payload);
        assert_frame_error(
            &mut pair,
            TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type,
        );
    }
    // At the limit, a status of a path not used yet is no error.
    for write in [available, backup] {
        let mut pair = pair();
        let mut payload = Vec::new();
        write(&mut payload, ADDITIONAL_PATH);
        deliver(&mut pair, 1000, &payload);
        assert_open(&mut pair);
    }
}

// The frame type the close names is the one RFC 10069 §4.3 gives the frame:
// 0x3e76 for PATH_STATUS_BACKUP and 0x3e77 for PATH_STATUS_AVAILABLE, not
// whatever the crate's own frame types say, for a path ID just above the
// limit and for one far above it.
#[test]
fn a_path_status_above_the_local_limit_closes_with_the_frame_type_of_the_rfc() {
    type Write = fn(&mut Vec<u8>, PathId) -> VarInt;
    let writers: [(Write, u32); 2] = [(backup, 0x3e76), (available, 0x3e77)];
    for (write, rfc_type) in writers {
        for path in [ABOVE, PathId::new(1_000_000)] {
            let mut pair = pair();
            let mut payload = Vec::new();
            let frame_type = write(&mut payload, path);
            assert_eq!(frame_type, VarInt::from_u32(rfc_type));
            deliver(&mut pair, 1000, &payload);
            assert_frame_error(
                &mut pair,
                TransportErrorCode::PROTOCOL_VIOLATION,
                VarInt::from_u32(rfc_type),
            );
        }
    }
}
