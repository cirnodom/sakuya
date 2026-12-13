use core::marker::PhantomData;

use sakuya_qlog_v1::{QlogParameterSlots, QlogParts, json::object};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::List;
use sakuya_wire_multipath::{
    frame::{
        codec::write_frame,
        path_abandon::PathAbandonFrame,
        path_ack::PathAckFrame,
        path_connection_id::{PathNewConnectionIdFrame, PathRetireConnectionIdFrame},
        path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame},
        path_status::{PathStatusAvailableFrame, PathStatusBackupFrame},
    },
    path_id::PathId,
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::{ack::EcnCounts, set::Frames},
    packet_number::PacketNumber,
    transport_parameters::TransportParameters,
};

use super::*;

type Parts = List![crate::Part];
type Qlog = List![Part];

fn frame_json(frame: impl Into<Frame>) -> String {
    let mut encoded = Vec::new();
    write_frame(&mut encoded, frame.into());
    let mut output = Vec::new();
    object(&mut output, |data| {
        data.array("frames", |frames| {
            for run in Frames::new(encoded.as_slice(), PhantomData::<Parts>) {
                Qlog::write_run(&run.unwrap(), frames);
            }
        });
    });
    String::from_utf8(output).unwrap()
}

fn number(value: u32) -> VarIntField<VarInt> {
    VarIntField::shortest(VarInt::from_u32(value))
}

fn assert_frame(frame: impl Into<Frame>, expected: &str) {
    assert_eq!(frame_json(frame), format!(r#"{{"frames":[{expected}]}}"#));
}

#[test]
fn path_ack_writes_inclusive_ranges_and_only_present_ecn_counts() {
    let path = VarIntField::shortest(PathId::new(3));
    let packet = |number| PacketNumber::new(number).unwrap();
    let ranges = || [packet(48)..=packet(48), packet(40)..=packet(42)];
    assert_frame(
        PathAckFrame::from_packet_ranges(path, ranges(), number(15), None).unwrap(),
        r#"{"frame_type":"path_ack","path_id":3,"acked_ranges":[[48],[40,42]]}"#,
    );
    let ecn = EcnCounts {
        ect0: number(4),
        ect1: number(0),
        ce: number(1),
    };
    assert_frame(
        PathAckFrame::from_packet_ranges(path, ranges(), number(15), Some(ecn)).unwrap(),
        r#"{"frame_type":"path_ack","path_id":3,"acked_ranges":[[48],[40,42]],"ect0":4,"ect1":0,"ce":1}"#,
    );
}

#[test]
fn path_abandon_writes_named_and_unknown_errors() {
    let path = VarIntField::shortest(PathId::new(3));
    for (code, name) in [
        (TransportErrorCode::NO_ERROR, "no_error"),
        (APPLICATION_ABANDON_PATH, "application_abandon_path"),
        (PATH_RESOURCE_LIMIT_REACHED, "path_resource_limit_reached"),
        (PATH_UNSTABLE_OR_POOR, "path_unstable_or_poor"),
        (NO_CID_AVAILABLE_FOR_PATH, "no_cid_available_for_path"),
    ] {
        assert_frame(
            PathAbandonFrame::new(path, VarIntField::shortest(code)),
            &format!(r#"{{"frame_type":"path_abandon","path_id":3,"error":"{name}"}}"#),
        );
    }
    let unknown = TransportErrorCode::new(VarInt::from_u32(0x1234));
    assert_frame(
        PathAbandonFrame::new(path, VarIntField::shortest(unknown)),
        r#"{"frame_type":"path_abandon","path_id":3,"error":"unknown","error_code":4660}"#,
    );
}

#[test]
fn status_connection_id_and_limit_frames_preserve_their_fields() {
    let path = VarIntField::shortest(PathId::new(3));
    let cid = NonEmptyCid::new(ConnectionId::new(&[0xaa, 0xbb]).unwrap()).unwrap();
    let token = StatelessResetToken::new([0xf1; 16]);
    for (frame, expected) in [
        (
            Frame::from(PathStatusAvailableFrame::new(path, number(9))),
            r#"{"frame_type":"path_status_available","path_id":3,"sequence_number":9}"#,
        ),
        (
            Frame::from(PathStatusBackupFrame::new(path, number(10))),
            r#"{"frame_type":"path_status_backup","path_id":3,"sequence_number":10}"#,
        ),
        (
            Frame::from(
                PathNewConnectionIdFrame::new(path, number(9), number(2), cid, token).unwrap(),
            ),
            concat!(
                r#"{"frame_type":"path_new_connection_id","path_id":3,"sequence_number":9,"retire_prior_to":2,"#,
                r#""connection_id_length":2,"connection_id":"aabb","stateless_reset_token":"f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1"}"#,
            ),
        ),
        (
            Frame::from(PathRetireConnectionIdFrame::new(path, number(9))),
            r#"{"frame_type":"path_retire_connection_id","path_id":3,"sequence_number":9}"#,
        ),
        (
            Frame::from(MaxPathIdFrame::new(VarIntField::shortest(PathId::MAX))),
            r#"{"frame_type":"max_path_id","maximum":4294967295}"#,
        ),
        (
            Frame::from(PathsBlockedFrame::new(path)),
            r#"{"frame_type":"paths_blocked","limit":3}"#,
        ),
        (
            Frame::from(PathCidsBlockedFrame::new(path, number(9))),
            r#"{"frame_type":"path_cids_blocked","path_id":3,"next_sequence_number":9}"#,
        ),
    ] {
        assert_frame(frame, expected);
    }
}

#[test]
fn parameters_include_initial_limit_only_when_advertised() {
    let mut parameters = TransportParameters::<&[u8], Parts>::new();
    let parameter_json = |parameters: &TransportParameters<&[u8], Parts>| {
        let mut output = Vec::new();
        object(&mut output, |data| {
            Qlog::write_parameters(&parameters.known, data)
        });
        String::from_utf8(output).unwrap()
    };
    assert_eq!(parameter_json(&parameters), "{}");
    parameters.set(InitialMaxPathId::new(PathId::ZERO));
    assert_eq!(parameter_json(&parameters), r#"{"initial_max_path_id":0}"#);
}
