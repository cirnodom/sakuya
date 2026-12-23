//! The failures of the extension that close a connection.

use bytes::Bytes;
use sakuya_connection::{
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, TransportParameterValueErrorPart},
    v1::close::TransportClose,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{PartsError, Sum};
use sakuya_wire_address_discovery::{
    AddressDiscovery, FrameTypeValue, codec::ReadObservedAddressFrameError,
};
use sakuya_wire_v1::{
    frame::set::FrameFieldsError, parameters::KeyedParameter, transport_error::TransportErrorCode,
};
use snafu::Snafu;

use crate::Part;

type AddressDiscoveryError = <AddressDiscovery as KeyedParameter>::ValueError;

/// An error of the extension in a connection: one variant for each kind of
/// failure, each with the transport error code it closes with.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConnectionError {
    /// The peer's `address_discovery` has a value that is not one of the
    /// draft's (TRANSPORT_PARAMETER_ERROR, §3).
    #[snafu(display("address_discovery value rejected"))]
    ParameterValue {
        /// The broken rule.
        source: AddressDiscoveryError,
    },
    /// A server accepted this client's 0-RTT with another `address_discovery`
    /// than the one the ticket remembers, or without one, which it must keep
    /// (PROTOCOL_VIOLATION, §3).
    #[snafu(display("0-RTT accepted without the remembered address_discovery"))]
    ZeroRttParameterChanged {
        /// The value remembered.
        remembered: AddressDiscovery,
        /// The value of this handshake, if the server sent one.
        received: Option<AddressDiscovery>,
    },
    /// The fields of an OBSERVED_ADDRESS frame could not be read.
    #[snafu(display("OBSERVED_ADDRESS frame fields read failed"))]
    ReadFrameFields {
        /// The failure.
        source: ReadObservedAddressFrameError,
    },
    /// An OBSERVED_ADDRESS frame arrived, though this side did not ask for
    /// observations (PROTOCOL_VIOLATION, §4.1).
    #[snafu(display("OBSERVED_ADDRESS frame without a request for observations"))]
    NotRequested {
        /// The Frame Type value of the frame.
        frame_type: FrameTypeValue,
    },
}

/// The reason phrase is what this layer shows, without its sources.
impl TransportClose for ConnectionError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::ParameterValue { .. } => TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
            Self::ReadFrameFields { source } => source.transport_error_code(),
            Self::ZeroRttParameterChanged { .. } | Self::NotRequested { .. } => {
                TransportErrorCode::PROTOCOL_VIOLATION
            }
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        match self {
            Self::ParameterValue { .. } | Self::ZeroRttParameterChanged { .. } => None,
            Self::ReadFrameFields { source } => Some(source.frame_type()),
            Self::NotRequested { frame_type } => Some(frame_type.get()),
        }
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

impl<L> ConnectionErrorPart<L> for Part {
    type ConnectionError = ConnectionError;
}

impl<L> FrameFieldsErrorPart<L> for Part {
    fn fields_error(source: ReadObservedAddressFrameError) -> ConnectionError {
        ConnectionError::ReadFrameFields { source }
    }
}

impl<L> TransportParameterValueErrorPart<Sum![AddressDiscoveryError], L> for Part {
    fn value_error(id: VarInt, source: PartsError<Sum![AddressDiscoveryError]>) -> ConnectionError {
        debug_assert_eq!(id, AddressDiscovery::ID, "the extension has one parameter");
        ConnectionError::ParameterValue {
            source: source.0.extract(),
        }
    }
}
