//! Protect an incoming packet with the current keys of a native connection.

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    share::SoleLogicalPath,
    v1::keys::{OneRttKeys, OneRttProtection},
};
use sakuya_wire_v1::packet_number::PacketNumber;
use std::time::Duration;

pub(super) fn seal(
    keys: &OneRttKeys<AwsLcBackend, Duration>,
    destination: &[u8; 8],
    number: u32,
    payload: &[u8],
) -> Bytes {
    let keys = keys.receive().expect("the receiver has 1-RTT keys");
    let mut wire = vec![0x43]; // short header and four packet-number bytes
    wire.extend_from_slice(destination);
    let pn_offset = wire.len();
    wire.extend_from_slice(&number.to_be_bytes());
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + 16, 0);
    keys.current()
        .packet()
        .seal(
            &SoleLogicalPath,
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut wire, pn_offset).unwrap();
    Bytes::from(wire)
}
