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
fn the_open_node_alone_takes_the_path_limit_policy() {
    use crate::{MultipathConnectionArgs, paths::budget::PathBudget};
    use core::num::NonZeroU64;
    use sakuya_connection::start::{IntoDriverInputs, NodeStarts};

    struct Policy;
    let budget = PathBudget::new(NonZeroU64::MIN, None).unwrap();
    let args = MultipathConnectionArgs {
        budget: Some(budget),
        policy: Policy,
    };
    let (
        NodeStarts {
            root: (),
            open,
            initial_path: (),
            initial_send_side: (),
            initial_link: (),
        },
        config,
    ) = args.into_driver_inputs();
    assert!(matches!(open, Some(Policy)));
    assert_eq!(config, Some(budget));
}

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

// The peer's initial_max_path_id is not remembered for a later connection
// (RFC 10069 §2.1): no remembered value constrains the configured one when
// resuming, nor the one a server accepting 0-RTT sends.
#[test]
fn initial_max_path_id_is_never_remembered() {
    use crate::paths::budget::PathBudget;
    use sakuya_connection::v1::parameters::{
        AcceptedZeroRttParametersPart, LocalTransportParametersArgs, RememberedParameterLimits,
        UseConfiguredParameters,
    };
    use sakuya_wire::parts::{In, list};

    type Slots = List![Option<InitialMaxPathId>];
    let limit = |path: u32| Some(InitialMaxPathId::new(PathId::new(path)));
    let remembered = list![limit(5)];
    for now in [list![limit(5)], list![limit(0)], list![None]] {
        assert!(<Part as RememberedParameterLimits>::limits_kept(
            &remembered,
            &now
        ));
        assert!(
            <Part as AcceptedZeroRttParametersPart<Parts, Slots, (In<0>,)>>::check_accepted(
                &remembered,
                &now
            )
            .is_ok()
        );
    }
    let budget = PathBudget::new(core::num::NonZeroU64::new(2).unwrap(), limit(0)).unwrap();
    let args = Some(budget);
    assert_eq!(
        <Option<PathBudget> as LocalTransportParametersArgs<Part>>::configured(&args),
        list![limit(0)]
    );
    // A resuming server sends the configured value, never a remembered one.
    let UseConfiguredParameters =
        <Option<PathBudget> as LocalTransportParametersArgs<Part>>::resumed_parameters_policy(
            &args,
        );
}
