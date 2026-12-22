//! The OBSERVED_ADDRESS frame ([draft-ietf-quic-address-discovery-01 §4.1]).
//!
//! [draft-ietf-quic-address-discovery-01 §4.1]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html#section-4.1

use core::net::{IpAddr, SocketAddr};

use bytes::BytesMut;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        Head,
        set::FrameKind,
        write::{DelimitedFrame, FrameProperties, InFlightClass, ack_eliciting, counts_in_flight},
    },
    role::Role,
};

/// Longest encoding: the Frame Type, the Sequence Number, an IPv6 address
/// and the Port.
const ENCODED_MAX: usize = 4 + 8 + 16 + 2;

/// The kind of a frame of this extension: OBSERVED_ADDRESS, its only frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// OBSERVED_ADDRESS, `0x9f81a6` and `0x9f81a7`.
    ObservedAddress,
}

impl FrameKind for FrameType {
    /// 0-RTT and 1-RTT: the draft allows the frame in the application data
    /// packet number space only, which both kinds of packet use.
    fn can_appear_in(self, level: EncryptionLevel) -> bool {
        matches!(level, EncryptionLevel::ZeroRtt | EncryptionLevel::OneRtt)
    }

    fn is_ack_eliciting(self) -> bool {
        match self {
            Self::ObservedAddress => ack_eliciting::<ObservedAddressFrame>(),
        }
    }

    fn counts_in_flight(self) -> bool {
        match self {
            Self::ObservedAddress => counts_in_flight::<ObservedAddressFrame>(),
        }
    }

    /// The draft makes OBSERVED_ADDRESS a probing frame, in the sense of
    /// [RFC 9000 §9.1].
    ///
    /// [RFC 9000 §9.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-9.1
    fn is_probing(self) -> bool {
        true
    }

    /// Either endpoint can provide observations.
    fn receivable_by(self, _role: Role) -> bool {
        true
    }
}

/// A Frame Type value of OBSERVED_ADDRESS, which tells the family of the
/// address the frame holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameTypeValue {
    /// `0x9f81a6`: the frame holds an IPv4 address.
    Ipv4,
    /// `0x9f81a7`: the frame holds an IPv6 address.
    Ipv6,
}

impl FrameTypeValue {
    /// The Frame Type value `value` is, if it is one of OBSERVED_ADDRESS.
    pub const fn of(value: VarInt) -> Option<Self> {
        match value.get() {
            0x9f_81a6 => Some(Self::Ipv4),
            0x9f_81a7 => Some(Self::Ipv6),
            _ => None,
        }
    }

    /// The Frame Type value.
    pub const fn get(self) -> VarInt {
        VarInt::from_u32(match self {
            Self::Ipv4 => 0x9f_81a6,
            Self::Ipv6 => 0x9f_81a7,
        })
    }

    /// The kind of the frame, [`FrameType::ObservedAddress`].
    pub const fn kind(self) -> FrameType {
        FrameType::ObservedAddress
    }
}

impl From<FrameTypeValue> for VarInt {
    fn from(value: FrameTypeValue) -> Self {
        value.get()
    }
}

/// An OBSERVED_ADDRESS frame, types `0x9f81a6` and `0x9f81a7`, as specified
/// by the Internet-Draft [draft-ietf-quic-address-discovery-01] §4.1: the
/// address the sender of the frame sees the receiver at, on the path the
/// frame arrives on.
///
/// The sequence number increases with each observation of a connection. On a
/// path, a receiver ignores a frame whose sequence number is not above the
/// highest it received there.
///
/// The frame's type follows from the family of the address. An IPv4 address
/// mapped into IPv6 is written as the IPv6 address it is.
///
/// [draft-ietf-quic-address-discovery-01]: https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-01.html#section-4.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObservedAddressFrame {
    sequence_number: VarIntField<VarInt>,
    ip: IpAddr,
    port: u16,
}

impl ObservedAddressFrame {
    /// The OBSERVED_ADDRESS frame with these fields.
    pub const fn new(sequence_number: VarIntField<VarInt>, ip: IpAddr, port: u16) -> Self {
        Self {
            sequence_number,
            ip,
            port,
        }
    }

    /// The sequence number of the observation.
    pub const fn sequence_number(&self) -> VarIntField<VarInt> {
        self.sequence_number
    }

    /// The observed address and port. An IPv6 address has no flow
    /// information and no scope ID, which the frame does not carry.
    pub const fn address(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    /// The kind of the frame, [`FrameType::ObservedAddress`].
    pub const fn frame_type(&self) -> FrameType {
        self.type_value().kind()
    }

    /// The Frame Type value, by the family of the address.
    pub const fn type_value(&self) -> FrameTypeValue {
        match self.ip {
            IpAddr::V4(_) => FrameTypeValue::Ipv4,
            IpAddr::V6(_) => FrameTypeValue::Ipv6,
        }
    }

    /// The number of bytes [`codec::write_observed_address_frame`] writes.
    pub fn encoded_len(&self) -> usize {
        self.head().len()
    }

    /// The encoded frame.
    fn head(&self) -> Head<ENCODED_MAX> {
        // invariant: `ENCODED_MAX` is the longest encoding of the fields.
        Head::new(self.type_value().get())
            .and_then(|head| head.field(self.sequence_number))
            .and_then(|head| match self.ip {
                IpAddr::V4(ip) => head.bytes(&ip.octets()),
                IpAddr::V6(ip) => head.bytes(&ip.octets()),
            })
            .and_then(|head| head.bytes(&self.port.to_be_bytes()))
            .expect("the head holds the fields")
    }
}

/// OBSERVED_ADDRESS elicits an acknowledgment (§4.1), and so counts in
/// flight.
impl FrameProperties for ObservedAddressFrame {
    type Class = InFlightClass;
    const ACK_ELICITING: bool = true;
}

impl DelimitedFrame for ObservedAddressFrame {
    fn encoded_len(&self) -> usize {
        ObservedAddressFrame::encoded_len(self)
    }

    fn write_to(self, buffer: &mut BytesMut) {
        codec::write_observed_address_frame(buffer, self);
    }
}

pub mod codec {
    //! Writing OBSERVED_ADDRESS frames; reading is part of
    //! [`Frames`](sakuya_wire_v1::frame::set::Frames) over a frame set that
    //! has [`Part`](crate::Part).

    use core::net::IpAddr;

    use bytes::{Buf, BufMut};
    use nitori_io::error::IncompleteError;
    use sakuya_var_int::VarInt;
    use sakuya_wire::source::read_array;
    use sakuya_wire_v1::{
        frame::{read_field, set::FrameFieldsError},
        transport_error::TransportErrorCode,
    };
    use snafu::{ResultExt, Snafu};

    use super::{FrameTypeValue, ObservedAddressFrame};

    /// Reads the fields that follow the Frame Type `type_value`.
    pub(crate) fn read_observed_address_frame(
        src: &mut impl Buf,
        type_value: FrameTypeValue,
    ) -> Result<ObservedAddressFrame, ReadObservedAddressFrameError> {
        use read_observed_address_error::*;
        let sequence_number = read_field(src).context(SequenceNumberSnafu { type_value })?;
        let ip = match type_value {
            FrameTypeValue::Ipv4 => IpAddr::from(read_array::<4>(src).context(Ipv4AddressSnafu)?),
            FrameTypeValue::Ipv6 => IpAddr::from(read_array::<16>(src).context(Ipv6AddressSnafu)?),
        };
        let port = read_array::<2>(src).context(PortSnafu { type_value })?;
        Ok(ObservedAddressFrame::new(
            sequence_number,
            ip,
            u16::from_be_bytes(port),
        ))
    }

    /// Failures of reading an OBSERVED_ADDRESS frame.
    #[derive(Debug, Snafu)]
    #[snafu(module(read_observed_address_error))]
    pub enum ReadObservedAddressFrameError {
        /// The Sequence Number field could not be read.
        #[snafu(display("OBSERVED_ADDRESS Sequence Number read failed"))]
        SequenceNumber {
            /// The Frame Type value of the frame.
            type_value: FrameTypeValue,
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The IPv4 field, the address of a frame of type `0x9f81a6`, could
        /// not be read.
        #[snafu(display("OBSERVED_ADDRESS IPv4 address read failed"))]
        Ipv4Address {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The IPv6 field, the address of a frame of type `0x9f81a7`, could
        /// not be read.
        #[snafu(display("OBSERVED_ADDRESS IPv6 address read failed"))]
        Ipv6Address {
            /// The failure of reading the field.
            source: IncompleteError,
        },
        /// The Port field could not be read.
        #[snafu(display("OBSERVED_ADDRESS Port read failed"))]
        Port {
            /// The Frame Type value of the frame.
            type_value: FrameTypeValue,
            /// The failure of reading the field.
            source: IncompleteError,
        },
    }

    impl FrameFieldsError for ReadObservedAddressFrameError {
        fn frame_type(&self) -> VarInt {
            match self {
                Self::SequenceNumber { type_value, .. } | Self::Port { type_value, .. } => {
                    type_value.get()
                }
                Self::Ipv4Address { .. } => FrameTypeValue::Ipv4.get(),
                Self::Ipv6Address { .. } => FrameTypeValue::Ipv6.get(),
            }
        }

        /// Always: a frame fails to be read only where its bytes end.
        fn is_incomplete(&self) -> bool {
            match self {
                Self::SequenceNumber { .. }
                | Self::Ipv4Address { .. }
                | Self::Ipv6Address { .. }
                | Self::Port { .. } => true,
            }
        }

        fn transport_error_code(&self) -> TransportErrorCode {
            TransportErrorCode::FRAME_ENCODING_ERROR
        }
    }

    /// Writes the frame.
    ///
    /// # Panics
    ///
    /// If `dst` has no room for the frame, as [`BufMut`] does.
    pub fn write_observed_address_frame(dst: &mut impl BufMut, frame: ObservedAddressFrame) {
        dst.put_slice(frame.head().as_slice());
    }
}

#[cfg(test)]
mod tests;
