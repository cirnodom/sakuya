//! Any payload and any transport parameters, read with the address discovery
//! extension: a frame or a parameter that is read says what it was read from
//! when it is written, and a frame that is not read has the transport error
//! code of the draft. No other implementation is compared with.
#![no_main]
use core::marker::PhantomData;

use libfuzzer_sys::fuzz_target;
use sakuya_wire::parts::{List, uninject};
use sakuya_wire_address_discovery::{
    self as address_discovery, AddressDiscovery, ObservedAddressFrame,
    codec::write_observed_address_frame,
};
use sakuya_wire_v1::{
    self as v1,
    frame::set::Frames,
    role::Role,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameters,
        codec::{read_transport_parameters, write_transport_parameters},
    },
};

type FrameSet = List![address_discovery::Part];
type ParameterSet = List![v1::Part, address_discovery::Part];

fn frames(payload: &[u8]) {
    let mut offset = 0;
    for read in Frames::new(payload, PhantomData::<FrameSet>) {
        match read {
            Ok(run) => {
                let frame: ObservedAddressFrame = uninject(run).expect("the only frame");
                let mut written = Vec::new();
                write_observed_address_frame(&mut written, frame);
                assert_eq!(written.len(), frame.encoded_len());
                assert_eq!(payload[offset..][..written.len()], written);
                assert_eq!(frame.frame_type(), frame.type_value().kind());
                offset += written.len();
            }
            Err(error) => {
                let code = error.transport_error_code();
                assert!(
                    code == TransportErrorCode::FRAME_ENCODING_ERROR
                        || code == TransportErrorCode::PROTOCOL_VIOLATION,
                    "{error:?}"
                );
                return;
            }
        }
    }
    assert_eq!(offset, payload.len());
}

fn parameters(bytes: &[u8], sender: Role) {
    let mut source = bytes;
    let Ok(parameters) =
        read_transport_parameters(&mut source, sender, PhantomData::<ParameterSet>)
    else {
        return;
    };
    let read = parameters.get::<AddressDiscovery, _>().copied();
    let mut again = TransportParameters::<&[u8], ParameterSet>::new();
    if let Some(read) = read {
        again.set(read);
    }
    let mut written = Vec::new();
    write_transport_parameters(&mut written, again, sender).expect("either role may send it");
    let mut source = &written[..];
    let again = read_transport_parameters(&mut source, sender, PhantomData::<ParameterSet>)
        .expect("what is written is read");
    assert_eq!(again.get::<AddressDiscovery, _>().copied(), read);
}

fuzz_target!(|input: &[u8]| {
    frames(input);
    for sender in [Role::Client, Role::Server] {
        parameters(input, sender);
    }
});
