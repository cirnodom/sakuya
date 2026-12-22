use core::{marker::PhantomData, net::IpAddr};

use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire::parts::{List, PartsError, Sum, Sum1};
use sakuya_wire_datagram as datagram;
use sakuya_wire_multipath as multipath;
use sakuya_wire_reset_stream_at as reset_stream_at;
use sakuya_wire_v1::{
    self as v1, assert_frame_types_disjoint,
    encryption_level::EncryptionLevel,
    frame::{
        set::{
            FrameFieldsError, FrameKind, FrameSetPart, Frames, OnlyPart as _, codec::ReadFrameError,
        },
        write::{DelimitedFrame, FlightClass, FlightClassType, FrameProperties},
    },
    role::Role,
    transport_error::TransportErrorCode,
};

use super::{
    FrameType, FrameTypeValue, ObservedAddressFrame,
    codec::{ReadObservedAddressFrameError, write_observed_address_frame},
};
use crate::Part;

type AllParts = List![
    v1::Part,
    datagram::Part,
    reset_stream_at::Part,
    multipath::Part,
    Part
];
assert_frame_types_disjoint!(AllParts);

type ReadError = ReadFrameError<Sum![ReadObservedAddressFrameError]>;

/// Sequence number 7, 192.0.2.1, port 443.
const IPV4: [u8; 11] = [0x80, 0x9f, 0x81, 0xa6, 0x07, 192, 0, 2, 1, 0x01, 0xbb];

/// Sequence number 7, 2001:db8::1, port 443.
const IPV6: [u8; 23] = [
    0x80, 0x9f, 0x81, 0xa7, 0x07, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01,
    0xbb,
];

fn frame(sequence_number: VarInt, ip: &str, port: u16) -> ObservedAddressFrame {
    ObservedAddressFrame::new(
        VarIntField::shortest(sequence_number),
        ip.parse().unwrap(),
        port,
    )
}

fn read(encoding: &[u8]) -> Result<ObservedAddressFrame, ReadError> {
    Frames::new(encoding, PhantomData::<List![Part]>)
        .next()
        .only_part()
        .expect("the encoding is not empty")
}

fn written(frame: ObservedAddressFrame) -> Vec<u8> {
    let mut written = Vec::new();
    write_observed_address_frame(&mut written, frame);
    assert_eq!(written.len(), frame.encoded_len());
    let mut delimited = bytes::BytesMut::new();
    frame.write_to(&mut delimited);
    assert_eq!(delimited, written);
    written
}

#[test]
fn the_encoding_is_the_draft_s() {
    for (encoding, ip, type_value) in [
        (&IPV4[..], "192.0.2.1", FrameTypeValue::Ipv4),
        (&IPV6[..], "2001:db8::1", FrameTypeValue::Ipv6),
    ] {
        let frame = frame(VarInt::from(7u8), ip, 443);
        assert_eq!(written(frame), encoding);
        assert_eq!(read(encoding).unwrap(), frame);
        assert_eq!(frame.type_value(), type_value);
        assert_eq!(frame.frame_type(), FrameType::ObservedAddress);
        assert_eq!(frame.sequence_number().get(), VarInt::from(7u8));
        assert_eq!(frame.address().ip(), ip.parse::<IpAddr>().unwrap());
        assert_eq!(frame.address().port(), 443);
    }
}

#[test]
fn the_edges_of_each_field_round_trip() {
    for ip in [
        "0.0.0.0",
        "255.255.255.255",
        "::",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        // stays an IPv6 address
        "::ffff:192.0.2.1",
    ] {
        for port in [0, 1, u16::MAX] {
            for sequence_number in [VarInt::ZERO, VarInt::from(64u8), VarInt::MAX] {
                let frame = frame(sequence_number, ip, port);
                assert_eq!(read(&written(frame)).unwrap(), frame);
            }
        }
    }
    let longest = frame(VarInt::MAX, "::", 0);
    assert_eq!(longest.encoded_len(), super::ENCODED_MAX);

    // a longer encoding of the sequence number is kept
    let wide = ObservedAddressFrame::new(
        VarIntField::new(VarInt::from(5u8), VarIntWidth::Eight).unwrap(),
        "192.0.2.1".parse().unwrap(),
        1,
    );
    assert_eq!(read(&written(wide)).unwrap(), wide);
}

#[test]
fn a_frame_cut_short_names_the_field_and_the_frame_type() {
    fn fields(encoding: &[u8]) -> ReadObservedAddressFrameError {
        match read(encoding) {
            Err(ReadFrameError::Fields {
                source: PartsError(Sum1::V0(source)),
            }) => source,
            other => panic!("{other:?}"),
        }
    }
    for (encoding, type_value, port_at) in [
        (&IPV4[..], FrameTypeValue::Ipv4, 9),
        (&IPV6[..], FrameTypeValue::Ipv6, 21),
    ] {
        for end in 4..encoding.len() {
            let error = fields(&encoding[..end]);
            assert!(error.is_incomplete());
            assert_eq!(error.frame_type(), type_value.get());
            assert_eq!(
                error.transport_error_code(),
                TransportErrorCode::FRAME_ENCODING_ERROR
            );
            let expected = match (end, type_value) {
                (4, _) => matches!(error, ReadObservedAddressFrameError::SequenceNumber { .. }),
                (end, _) if end >= port_at => {
                    matches!(error, ReadObservedAddressFrameError::Port { .. })
                }
                (_, FrameTypeValue::Ipv4) => {
                    matches!(error, ReadObservedAddressFrameError::Ipv4Address { .. })
                }
                (_, FrameTypeValue::Ipv6) => {
                    matches!(error, ReadObservedAddressFrameError::Ipv6Address { .. })
                }
            };
            assert!(expected, "{end}: {error:?}");
        }
    }
}

#[test]
fn a_frame_ends_with_its_port() {
    let payload = [&IPV4[..], &IPV6[..], &[0x01]].concat();
    let mut frames = Frames::new(&payload[..], PhantomData::<AllParts>);
    assert!(matches!(frames.next(), Some(Ok(_))));
    assert!(matches!(frames.next(), Some(Ok(_))));
    // the PING after them
    assert!(matches!(frames.next(), Some(Ok(_))));
    assert!(frames.next().is_none());
}

#[test]
fn the_part_claims_only_its_frame_types() {
    for (value, type_value) in [
        (0x9f_81a5, None),
        (0x9f_81a6, Some(FrameTypeValue::Ipv4)),
        (0x9f_81a7, Some(FrameTypeValue::Ipv6)),
        (0x9f_81a8, None),
        (0x01, None),
    ] {
        let value = VarInt::from_u32(value);
        assert_eq!(Part::type_value_of(value), type_value, "{value}");
        assert_eq!(
            Part::FRAME_TYPE_VALUES.contains(value),
            type_value.is_some(),
            "{value}"
        );
        assert_eq!(type_value.map(VarInt::from), type_value.map(|_| value));
    }
    assert!(matches!(
        read(&[0x01]),
        Err(ReadFrameError::UnknownType { frame_type }) if frame_type == VarInt::from(1u8)
    ));
}

#[test]
fn the_kind_is_a_probing_frame_of_the_application_data_space() {
    let kind = FrameType::ObservedAddress;
    assert!(kind.is_ack_eliciting());
    assert!(kind.counts_in_flight());
    assert!(kind.is_probing());
    assert!(kind.receivable_by(Role::Client) && kind.receivable_by(Role::Server));
    for (level, allowed) in [
        (EncryptionLevel::Initial, false),
        (EncryptionLevel::ZeroRtt, true),
        (EncryptionLevel::Handshake, false),
        (EncryptionLevel::OneRtt, true),
    ] {
        assert_eq!(kind.can_appear_in(level), allowed, "{level:?}");
    }
    assert_eq!(
        <ObservedAddressFrame as FrameProperties>::Class::FLIGHT_CLASS,
        FlightClass::InFlight
    );
    const {
        assert!(ObservedAddressFrame::ACK_ELICITING);
        assert!(!ObservedAddressFrame::EXPANDS_DATAGRAM);
    }
}
