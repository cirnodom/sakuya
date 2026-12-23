//! The extension as a part of a connection, and what it is made from.

use bytes::Buf;
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    driver::{Driver, ExternalAuthority},
    id::Numbered,
};
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    protocol::{Protocol, ProtocolStep},
    start::PartStart,
    v1::{
        events::SharedEventsPart,
        parameters::{
            AcceptedZeroRttParametersPart, LocalTransportParametersArgs, PartSlots,
            RememberedParameterLimits, UseConfiguredParameters,
        },
    },
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Lookup, list};
use sakuya_wire_address_discovery::{
    AddressDiscovery, FrameType, FrameTypeValue, ObservedAddressFrame, Part as WirePart,
    codec::ReadObservedAddressFrameError,
};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::{ParameterLocalIndexOf, ParameterOffset, ParameterOffsetOf, ParametersPart},
    transport_parameters::TransportParameterSpace,
};

use crate::{ConnectionError, error::ZeroRttParameterChangedSnafu};

/// The proof that this package borrows the extension's state in a
/// connection. No other package can make one:
///
/// ```compile_fail,E0423
/// use sakuya_connection_address_discovery::AddressDiscoveryAuth;
///
/// let _forged = AddressDiscoveryAuth(());
/// ```
#[derive(Clone, Copy, Debug)]
pub struct AddressDiscoveryAuth(());

/// Address discovery as a part of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct Part;

/// What address discovery takes when a connection is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressDiscoveryConnectionArgs {
    /// Which way the connection takes part, sent as its `address_discovery`
    /// transport parameter; `None` to take no part.
    pub participation: Option<AddressDiscovery>,
}

impl ExternalAuthority for Part {
    type Authority = AddressDiscoveryAuth;
}

/// The extension changes nothing of how a connection resets streams or keys
/// its paths.
impl<Prev: Protocol> ProtocolStep<Prev> for Part {
    type Output = Prev;
}

impl<T, P> PartStart<T, P> for Part {
    type Input = AddressDiscoveryConnectionArgs;
}

/// The extension keeps nothing outside the connection's tree.
impl<T, P> PartKeeps<T, P> for Part {
    type Remains = ();
}

impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
    fn retain(_: &mut Driver<Q>) -> Retained<()> {
        Retained::new()
    }
}

impl SharedEventsPart for Part {
    type SharedEvent = !;
}

// ---- the transport parameter ----

impl ParametersPart<TransportParameterSpace> for Part {
    type Parameters = <WirePart as ParametersPart<TransportParameterSpace>>::Parameters;
}

impl ParameterOffset<TransportParameterSpace, AddressDiscovery> for Part {
    type Offset = ParameterOffsetOf<WirePart, TransportParameterSpace, AddressDiscovery>;
    type LocalIndex = ParameterLocalIndexOf<WirePart, TransportParameterSpace, AddressDiscovery>;
}

impl LocalTransportParametersArgs<Part> for AddressDiscoveryConnectionArgs {
    type ResumedParametersPolicy = UseConfiguredParameters;

    fn configured(&self) -> PartSlots<Part> {
        list![self.participation]
    }

    fn resumed_parameters_policy(&self) -> UseConfiguredParameters {
        UseConfiguredParameters
    }
}

/// Whether `now` keeps the value `remembered`: a server that accepts 0-RTT
/// neither leaves it out nor changes it (§3). It may start to send one.
fn is_kept(remembered: Option<AddressDiscovery>, now: Option<AddressDiscovery>) -> bool {
    remembered.is_none() || remembered == now
}

impl RememberedParameterLimits for Part {
    fn limits_kept(remembered: &PartSlots<Self>, configured: &PartSlots<Self>) -> bool {
        is_kept(remembered.0, configured.0)
    }
}

/// A client whose 0-RTT the server accepted checks that the server kept the
/// value the ticket remembers.
impl<L, S: Lookup<Option<AddressDiscovery>, J>, J> AcceptedZeroRttParametersPart<L, S, (J,)>
    for Part
{
    fn check_accepted(remembered: &S, received: &S) -> Result<(), ConnectionError> {
        let (remembered, received) = (*remembered.get(), *received.get());
        match remembered {
            Some(remembered) if !is_kept(Some(remembered), received) => {
                ZeroRttParameterChangedSnafu {
                    remembered,
                    received,
                }
                .fail()
            }
            _ => Ok(()),
        }
    }
}

// ---- the frames received ----

/// The extension reads its frames as the wire format's part.
impl FrameSetPart for Part {
    type Run<D> = ObservedAddressFrame;
    type Kind = FrameType;
    type TypeValue = FrameTypeValue;
    type FieldsError = ReadObservedAddressFrameError;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = WirePart::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<FrameTypeValue> {
        WirePart::type_value_of(value)
    }

    fn kind_of(type_value: FrameTypeValue) -> FrameType {
        WirePart::kind_of(type_value)
    }

    fn run_kind<D>(run: &ObservedAddressFrame) -> FrameType {
        WirePart::run_kind::<D>(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: FrameTypeValue,
    ) -> Result<ObservedAddressFrame, ReadObservedAddressFrameError> {
        WirePart::read_run(source, type_value)
    }
}

#[cfg(test)]
mod tests {
    use sakuya_wire_v1::transport_error::TransportErrorCode;

    use sakuya_connection::v1::close::TransportClose as _;

    use super::*;

    const VALUES: [Option<AddressDiscovery>; 4] = [
        None,
        Some(AddressDiscovery::Provides),
        Some(AddressDiscovery::Receives),
        Some(AddressDiscovery::ProvidesAndReceives),
    ];

    #[test]
    fn zero_rtt_keeps_a_remembered_value_and_may_add_one() {
        for remembered in VALUES {
            for now in VALUES {
                let kept = remembered.is_none() || remembered == now;
                assert_eq!(
                    Part::limits_kept(&list![remembered], &list![now]),
                    kept,
                    "{remembered:?} then {now:?}",
                );
                let checked = <Part as AcceptedZeroRttParametersPart<(), _, _>>::check_accepted(
                    &list![remembered],
                    &list![now],
                );
                assert_eq!(checked.is_ok(), kept, "{remembered:?} then {now:?}");
                if let Err(error) = checked {
                    assert_eq!(error.code(), TransportErrorCode::PROTOCOL_VIOLATION);
                    assert_eq!(error.frame_type(), None);
                }
            }
        }
    }
}
