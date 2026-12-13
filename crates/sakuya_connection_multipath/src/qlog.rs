//! qlog support for the multipath frames and transport parameter.
//!
//! The fields follow [qlog-multipath], Sections 7 and 8.
//!
//! [qlog-multipath]: https://datatracker.ietf.org/doc/html/draft-huitema-quic-qlog-multipath-00

use sakuya_qlog_v1::{
    QlogParameter, QlogPart,
    json::{ArrayWriter, ObjectWriter},
};
use sakuya_wire_multipath::{
    error::{
        APPLICATION_ABANDON_PATH, NO_CID_AVAILABLE_FOR_PATH, PATH_RESOURCE_LIMIT_REACHED,
        PATH_UNSTABLE_OR_POOR,
    },
    frame::Frame,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::transport_error::TransportErrorCode;

/// The qlog writer part for [`crate::Part`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Part;

impl QlogPart for Part {
    type Connection = crate::Part;

    fn write_run(run: &Frame, frames: &mut ArrayWriter<'_>) {
        frames.object(|fields| match run {
            Frame::PathAck(frame) => {
                let ack = frame.ack();
                fields
                    .str("frame_type", "path_ack")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .array("acked_ranges", |ranges| {
                        for range in ack.packet_ranges() {
                            let first = range.start().get();
                            let last = range.end().get();
                            ranges.array(|range| {
                                range.u64(first);
                                if first != last {
                                    range.u64(last);
                                }
                            });
                        }
                    });
                // The frame does not carry the ACK delay exponent.
                if let Some(ecn) = ack.ecn_counts() {
                    fields
                        .u64("ect0", ecn.ect0.get().get())
                        .u64("ect1", ecn.ect1.get().get())
                        .u64("ce", ecn.ce.get().get());
                }
            }
            Frame::PathAbandon(frame) => {
                fields
                    .str("frame_type", "path_abandon")
                    .u64("path_id", u64::from(frame.path_id().get().get()));
                write_abandon_error(frame.error_code().get(), fields);
            }
            Frame::PathStatusAvailable(frame) => {
                fields
                    .str("frame_type", "path_status_available")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .u64(
                        "sequence_number",
                        frame.path_status_sequence_number().get().get(),
                    );
            }
            Frame::PathStatusBackup(frame) => {
                fields
                    .str("frame_type", "path_status_backup")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .u64(
                        "sequence_number",
                        frame.path_status_sequence_number().get().get(),
                    );
            }
            Frame::PathNewConnectionId(frame) => {
                let id = frame.connection_id();
                let token = frame.stateless_reset_token();
                fields
                    .str("frame_type", "path_new_connection_id")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .u64("sequence_number", frame.sequence_number().get().get())
                    .u64("retire_prior_to", frame.retire_prior_to().get().get())
                    .u64("connection_id_length", id.as_bytes().len() as u64)
                    .hex("connection_id", id.as_bytes())
                    .hex("stateless_reset_token", token.as_bytes());
            }
            Frame::PathRetireConnectionId(frame) => {
                fields
                    .str("frame_type", "path_retire_connection_id")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .u64("sequence_number", frame.sequence_number().get().get());
            }
            Frame::MaxPathId(frame) => {
                fields
                    .str("frame_type", "max_path_id")
                    .u64("maximum", u64::from(frame.maximum_path_id().get().get()));
            }
            Frame::PathsBlocked(frame) => {
                fields
                    .str("frame_type", "paths_blocked")
                    .u64("limit", u64::from(frame.maximum_path_id().get().get()));
            }
            Frame::PathCidsBlocked(frame) => {
                fields
                    .str("frame_type", "path_cids_blocked")
                    .u64("path_id", u64::from(frame.path_id().get().get()))
                    .u64(
                        "next_sequence_number",
                        frame.next_sequence_number().get().get(),
                    );
            }
        });
    }

    fn shared_event_name(event: &!) -> &'static str {
        match *event {}
    }

    fn write_shared_event(event: &!, _: &mut ObjectWriter<'_>) {
        match *event {}
    }
}

impl QlogParameter<InitialMaxPathId> for Part {
    fn write(parameter: &InitialMaxPathId, fields: &mut ObjectWriter<'_>) {
        fields.u64("initial_max_path_id", u64::from(parameter.get().get()));
    }
}

fn write_abandon_error(code: TransportErrorCode, fields: &mut ObjectWriter<'_>) {
    let multipath_name = match code {
        APPLICATION_ABANDON_PATH => Some("application_abandon_path"),
        PATH_RESOURCE_LIMIT_REACHED => Some("path_resource_limit_reached"),
        PATH_UNSTABLE_OR_POOR => Some("path_unstable_or_poor"),
        NO_CID_AVAILABLE_FOR_PATH => Some("no_cid_available_for_path"),
        _ => None,
    };
    if let Some(name) = multipath_name {
        fields.str("error", name);
    } else if let Some(alert) = code.crypto_alert() {
        fields.str("error", &format!("crypto_error_0x1{alert:02x}"));
    } else if let Some(name) = code.name() {
        fields.str("error", &name.to_ascii_lowercase());
    } else {
        fields
            .str("error", "unknown")
            .u64("error_code", code.get().get());
    }
}

#[cfg(test)]
mod tests;
