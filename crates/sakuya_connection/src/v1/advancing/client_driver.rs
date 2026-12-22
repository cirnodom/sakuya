//! Validate the server's transport parameters and retire early sending keys.

use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni,
        },
        preferred_address::PreferredAddress,
    },
};

use super::phases::HandshakeInputs;
use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::BaseTransportParameterPosition,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    v1::{
        BaseConnectionStart, Choices, EventsOf,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEvents, KeyChange},
        keys::ZeroRttSending,
        parameters::{check_initial_source, check_preferred_address, check_server_destination},
        receive::v1_error,
        state_choices::StateSide,
    },
};

/// Check, as a client, the server's connection ID transport parameters in
/// `slots` against `original`, `retry_source`, and `chosen`, and that a
/// server without a connection ID sent no `preferred_address`.
///
/// # Errors
///
/// Returns `P`'s `PeerTransportParameters` error if any required connection ID
/// parameter is missing or mismatched, or the `preferred_address` is not
/// allowed.
pub fn check_server_connection_ids<P, Ja, Jo, Jr, Jp, Ie>(
    slots: &TransportParameterSlots<P>,
    original: ConnectionId,
    retry_source: Option<ConnectionId>,
    chosen: Option<ConnectionId>,
) -> Result<(), ConnectionErrorOf<P>>
where
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<PreferredAddress>, Jp>,
{
    check_server_destination::<_, Jo, Jr>(slots, original, retry_source)
        .and_then(|()| check_initial_source::<_, Ja>(slots, chosen))
        .and_then(|()| check_preferred_address::<_, Ja, Jp>(slots))
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::PeerTransportParameters { source }))
}

/// Discard the client's 0-RTT sending keys and notify subscribers when they
/// were open.
pub fn discard_zero_rtt_send_keys<T, P>(phases: &mut impl HandshakeInputs<T, P>)
where
    T: Choices,
    T::Side: StateSide<
        OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
            T::Crypto,
            VersionOf<P>,
        >,
    >,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    EventsOf<T, P>: 'static,
{
    let closed = phases.with_early_keys(|fields| {
        let closed = fields.keys.close().is_some();
        if closed && let Some(events) = fields.events.active() {
            events.key_discarded(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
        closed
    });
    if closed {
        phases.notify_early_keys_discarded();
        phases.notify_send_keys();
    }
}

/// Version 1's witness for checking the peer's seven 0-RTT limits.
#[doc(hidden)]
pub type CheckV1ZeroRtt<P> = ((
    <P as BaseTransportParameterPosition<ActiveConnectionIdLimit>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxData>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxStreamDataBidiLocal>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxStreamDataBidiRemote>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxStreamDataUni>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxStreamsBidi>>::Index,
    <P as BaseTransportParameterPosition<InitialMaxStreamsUni>>::Index,
),);

/// Retain the client layout marker and the checks the host must apply on resumption.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_client_handshake {
    (
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        side [$($own:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        check [$check:ty]; $(op [$op:ty];)?
    ) => {
        $crate::__v1_client_handshake! {
            @gen [[] [] [] []];
            $name; for [$q, $choices, $parts];
            side [$($own)+]; writers [$writers]; resumers [$resumers];
            check [$check]; $(op [$op];)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        side [$($own:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        check [$check:ty]; $(op [$op:ty];)?
    ) => {
        $crate::__v1_client_handshake! { @marker [[$($g_decl_trail)*]] $name [$q] }
        #[doc(hidden)]
        pub type ClientZeroRttCheck = $check;

    };
    (@marker [[]] $name:ident [$q:ty]) => {
        #[doc(hidden)]
        pub struct $name;
    };
    (@marker [[$($g_decl_trail:tt)+]] $name:ident [$q:ty]) => {
        #[doc(hidden)]
        pub struct $name<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> $q>);
    };
}
