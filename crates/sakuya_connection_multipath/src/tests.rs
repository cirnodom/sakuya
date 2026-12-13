use core::marker::PhantomData;

use sakuya_connection::{
    dispatch::FrameFieldsErrors, error::TransportParameterValueErrorsIn, share::LogicalPathSpec,
    v1::close::TransportClose,
};
use sakuya_var_int::{VarInt, codec::ReadVarIntFieldError};
use sakuya_wire::parts::List;
use sakuya_wire_multipath::{
    frame::codec::ReadFieldsError, path_id::PathId, transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, Frames, codec::ReadFrameError},
    parameters::{KeyedParameter, ReadValueError, codec::ReadParametersError},
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::codec::read_transport_parameters,
};

use crate::{LinkPathId, Part, error::ConnectionError};

type Parts = List![Part];

#[test]
fn initial_max_path_id_above_wire_limit_is_a_transport_parameter_error() {
    // initial_max_path_id with an eight-byte value of 2^32.
    let mut wire = &[0x3e, 0x08, 0xc0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00][..];
    let read_error =
        read_transport_parameters(&mut wire, Role::Client, PhantomData::<Parts>).unwrap_err();
    let ReadParametersError::InvalidValue { id, source } = read_error else {
        panic!("expected an invalid transport parameter value: {read_error:?}");
    };
    assert_eq!(id, InitialMaxPathId::ID);

    let error =
        <Parts as TransportParameterValueErrorsIn<Parts>>::value_error(id, source.0).extract();
    let ConnectionError::ParameterValue {
        source:
            ReadValueError::Content {
                source: ReadVarIntFieldError::Value { source, .. },
            },
    } = &error
    else {
        panic!("expected the path identifier range failure: {error:?}");
    };
    assert_eq!(source.value().get(), 1 << 32);
    let close = error.immediate_close();
    assert_eq!(close.code, TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    assert_eq!(close.frame_type, None);
}

#[test]
fn decoded_frame_field_errors_preserve_frame_type_and_transport_code() {
    for (wire, expected_code) in [
        // PATH_ACK with ECN, path 1, missing ACK fields.
        (&[0x3f, 0x01][..], TransportErrorCode::FRAME_ENCODING_ERROR),
        // PATH_ACK with ECN, path 2^32.
        (
            &[0x3f, 0xc0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00][..],
            TransportErrorCode::PROTOCOL_VIOLATION,
        ),
    ] {
        let read_error = Frames::new(wire, PhantomData::<Parts>)
            .next()
            .unwrap()
            .unwrap_err();
        let ReadFrameError::Fields { source } = read_error else {
            panic!("expected a frame field error: {read_error:?}");
        };
        let error = <Parts as FrameFieldsErrors<Parts>>::fields_error(source.0).extract();
        assert!(matches!(
            &error,
            ConnectionError::ReadFrameFields {
                source: ReadFieldsError::PathAckEcn { .. }
            },
        ));
        let close = error.immediate_close();
        assert_eq!(close.code, expected_code);
        assert_eq!(close.frame_type, Some(VarInt::from_u32(0x3f)));
    }
}

#[test]
fn multipath_frame_kinds_can_only_appear_in_one_rtt() {
    for code in (0x3e..=0x3f).chain(0x3e75..=0x3e7c) {
        let value = Part::type_value_of(VarInt::from_u32(code)).unwrap();
        let kind = Part::kind_of(value);
        assert!(kind.can_appear_in(EncryptionLevel::OneRtt), "{kind:?}");
        for level in [
            EncryptionLevel::Initial,
            EncryptionLevel::ZeroRtt,
            EncryptionLevel::Handshake,
        ] {
            assert!(!kind.can_appear_in(level), "{kind:?} in {level:?}");
        }
    }
}

#[test]
fn link_path_identity_preserves_both_path_and_link() {
    let initial = Part::initial_key();
    let other_path = PathId::new(1);
    let original = Part::link_path_identifier(&initial, &"original");
    let migrated = Part::link_path_identifier(&initial, &"migrated");
    let shared_link = Part::link_path_identifier(&other_path, &"original");

    assert_eq!(initial, PathId::ZERO);
    assert_eq!(
        original,
        LinkPathId {
            path: initial,
            link: "original"
        },
    );
    assert_eq!(
        migrated,
        LinkPathId {
            path: initial,
            link: "migrated"
        },
    );
    assert_eq!(
        shared_link,
        LinkPathId {
            path: other_path,
            link: "original"
        },
    );
    assert_ne!(original, migrated);
    assert_ne!(original, shared_link);
}
