//! The `address_discovery` transport parameter
//! ([draft-ietf-quic-address-discovery-01 §3]).
//!
//! [draft-ietf-quic-address-discovery-01 §3]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html#section-3

use sakuya_var_int::VarInt;
use sakuya_wire_v1::transport_parameters::{
    RememberedForZeroRtt, SentBy, integer::integer_transport_parameter,
};
use snafu::Snafu;

/// `address_discovery`, `0x9f81a176`, as specified by the Internet-Draft
/// [draft-ietf-quic-address-discovery-01] §3: which way the endpoint that
/// sends the parameter takes part in address discovery.
///
/// Either role may send any value. An endpoint that does not take part sends
/// no parameter, so the type has no [`Default`]. A value other than the
/// three is a TRANSPORT_PARAMETER_ERROR.
///
/// Storing it for 0-RTT is mandatory: both endpoints remember the value, and
/// a server that accepts 0-RTT data neither leaves the parameter out nor
/// changes its value.
///
/// [draft-ietf-quic-address-discovery-01]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html#section-3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressDiscovery {
    /// `0`: the endpoint provides observations to its peer and wants none.
    Provides,
    /// `1`: the endpoint wants observations from its peer and provides none.
    Receives,
    /// `2`: the endpoint provides observations and wants them.
    ProvidesAndReceives,
}

impl AddressDiscovery {
    /// Whether the endpoint provides observations to its peer.
    pub const fn provides(self) -> bool {
        matches!(self, Self::Provides | Self::ProvidesAndReceives)
    }

    /// Whether the endpoint wants observations from its peer.
    pub const fn receives(self) -> bool {
        matches!(self, Self::Receives | Self::ProvidesAndReceives)
    }
}

impl From<AddressDiscovery> for VarInt {
    fn from(parameter: AddressDiscovery) -> Self {
        Self::from_u32(match parameter {
            AddressDiscovery::Provides => 0,
            AddressDiscovery::Receives => 1,
            AddressDiscovery::ProvidesAndReceives => 2,
        })
    }
}

impl TryFrom<VarInt> for AddressDiscovery {
    type Error = AddressDiscoveryValueError;

    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        match value.get() {
            0 => Ok(Self::Provides),
            1 => Ok(Self::Receives),
            2 => Ok(Self::ProvidesAndReceives),
            _ => Err(AddressDiscoveryValueError { value }),
        }
    }
}

/// An `address_discovery` value has no meaning.
///
/// Only the conversion of a [`VarInt`] to an [`AddressDiscovery`]
/// constructs it, when it fails, so its value is always above 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("address_discovery value {value} is not 0, 1 or 2"))]
pub struct AddressDiscoveryValueError {
    value: VarInt,
}

impl AddressDiscoveryValueError {
    /// The value, which is above 2.
    pub const fn value(self) -> VarInt {
        self.value
    }
}

integer_transport_parameter!(
    AddressDiscovery,
    0x9f81_a176,
    SentBy::Either,
    RememberedForZeroRtt::Mandatory
);

#[cfg(test)]
mod tests {
    use core::marker::PhantomData;

    use sakuya_var_int::{VarInt, codec::ReadVarIntFieldError};
    use sakuya_wire::parts::List;
    use sakuya_wire_datagram as datagram;
    use sakuya_wire_multipath as multipath;
    use sakuya_wire_reset_stream_at as reset_stream_at;
    use sakuya_wire_v1::{
        self as v1, assert_parameters_distinct,
        parameters::{
            KeyedParameter, ReadValueError, UnknownParameter, codec::ReadParametersError,
        },
        role::Role,
        transport_parameters::{
            RememberedForZeroRtt, SentBy, TransportParameterList, TransportParameterSpace,
            TransportParameters,
            codec::{
                ReadTransportParametersError, read_transport_parameters, write_transport_parameters,
            },
        },
    };

    use super::{AddressDiscovery, AddressDiscoveryValueError};
    use crate::Part;

    type AllParts = List![
        v1::Part,
        datagram::Part,
        reset_stream_at::Part,
        multipath::Part,
        Part
    ];
    type ExtensionFirst = List![Part, v1::Part];

    assert_parameters_distinct!(TransportParameterSpace, TransportParameterList<AllParts>);
    assert_parameters_distinct!(
        TransportParameterSpace,
        TransportParameterList<ExtensionFirst>
    );

    /// The ID in its shortest encoding, eight bytes.
    const ID: [u8; 8] = [0xc0, 0, 0, 0, 0x9f, 0x81, 0xa1, 0x76];

    fn encoded(value: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::from(ID);
        encoded.push(value.len().try_into().unwrap());
        encoded.extend_from_slice(value);
        encoded
    }

    fn read(
        mut input: &[u8],
        sender: Role,
    ) -> Result<TransportParameters<&[u8], AllParts>, ReadTransportParametersError<AllParts>> {
        read_transport_parameters(&mut input, sender, PhantomData::<AllParts>)
    }

    #[test]
    fn each_value_round_trips_from_either_role() {
        assert_eq!(AddressDiscovery::ATTRIBUTES.sent_by, SentBy::Either);
        assert_eq!(
            AddressDiscovery::ATTRIBUTES.remembered_for_zero_rtt,
            RememberedForZeroRtt::Mandatory
        );
        for (parameter, value, provides, receives) in [
            (AddressDiscovery::Provides, 0, true, false),
            (AddressDiscovery::Receives, 1, false, true),
            (AddressDiscovery::ProvidesAndReceives, 2, true, true),
        ] {
            assert_eq!(parameter.provides(), provides);
            assert_eq!(parameter.receives(), receives);
            for sender in [Role::Client, Role::Server] {
                let mut parameters = TransportParameters::<&[u8], AllParts>::new();
                parameters.set(parameter);
                let length = parameters.encoded_len();
                let mut written = Vec::new();
                write_transport_parameters(&mut written, parameters, sender).unwrap();
                assert_eq!(written, encoded(&[value]));
                assert_eq!(written.len(), length);

                let parameters = read(&written, sender).unwrap();
                assert_eq!(parameters.get::<AddressDiscovery, _>(), Some(&parameter));
                assert!(parameters.unknown.is_empty());
            }
        }
    }

    #[test]
    fn a_longer_integer_encoding_is_read() {
        let encoded = encoded(&[0x40, 0x02]);
        let parameters = read(&encoded, Role::Client).unwrap();
        assert_eq!(
            parameters.get::<AddressDiscovery, _>(),
            Some(&AddressDiscovery::ProvidesAndReceives)
        );
    }

    #[test]
    fn a_value_without_a_meaning_is_rejected() {
        for (bytes, value) in [
            (&[0x03][..], VarInt::from(3u8)),
            (&[0xff; 8][..], VarInt::MAX),
        ] {
            let error = read(&encoded(bytes), Role::Server).unwrap_err();
            assert!(!error.is_incomplete());
            assert_eq!(error.id(), Some(AddressDiscovery::ID));
            let Some(ReadValueError::Content {
                source: ReadVarIntFieldError::Value { source, .. },
            }) = error.value_error::<AddressDiscovery>()
            else {
                panic!("{error:?}")
            };
            assert_eq!(*source, AddressDiscoveryValueError { value });
            assert_eq!(source.value(), value);
        }
    }

    #[test]
    fn an_empty_long_or_repeated_value_is_rejected() {
        for bytes in [&[][..], &[0x00, 0x00][..], &[0x40][..]] {
            let error = read(&encoded(bytes), Role::Client).unwrap_err();
            assert!(!error.is_incomplete(), "{bytes:?}");
            assert_eq!(error.id(), Some(AddressDiscovery::ID), "{bytes:?}");
        }
        let error = read(&[encoded(&[0]), encoded(&[1])].concat(), Role::Client).unwrap_err();
        assert!(matches!(
            error,
            ReadParametersError::Duplicate { source } if source.id() == AddressDiscovery::ID
        ));
    }

    #[test]
    fn without_the_part_the_parameter_is_unknown() {
        let encoded = encoded(&[0x02]);
        let parameters = read_transport_parameters(
            &mut &encoded[..],
            Role::Client,
            PhantomData::<List![v1::Part]>,
        )
        .unwrap();
        assert_eq!(
            parameters.unknown,
            [UnknownParameter::new(AddressDiscovery::ID, &[0x02][..])]
        );
    }
}
