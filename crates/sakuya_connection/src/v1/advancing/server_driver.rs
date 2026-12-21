//! Validate client connection IDs and the transport parameters of a resumed session.

use bytes::Bytes;
use kasen_handshake::extension::alpn::ProtocolName;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, connection_id::InitialSourceConnectionId,
    },
};

use super::phases::ResumptionInputs;
use crate::{
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    v1::{
        error::{ConnectionError, V1ConnectionErrorOf},
        parameters::{ResumingParameters, check_initial_source},
        receive::v1_error,
    },
};

/// Check that the client's `initial_source_connection_id` in `slots` matches
/// `chosen`, mapping any mismatch to `P`'s connection error.
///
/// # Errors
///
/// Returns `P`'s `PeerTransportParameters` error if `initial_source_connection_id`
/// is missing or does not match `chosen`.
pub fn check_client_initial_source<P, Ja, Ie>(
    slots: &TransportParameterSlots<P>,
    chosen: Option<ConnectionId>,
) -> Result<(), ConnectionErrorOf<P>>
where
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>,
{
    check_initial_source::<_, Ja>(slots, chosen)
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::PeerTransportParameters { source }))
}

/// Settle resumed transport parameters for a server session ticket and return
/// whether every part kept its 0-RTT invariants.
pub fn check_resumed_early_data(
    resumer: &mut impl ResumptionInputs,
    ticket_parameters: &Bytes,
    application_protocol: Option<&ProtocolName<Bytes>>,
) -> bool {
    let mut resuming = ResumingParameters::new(ticket_parameters, application_protocol);
    resumer.resume_parameters(&mut resuming);
    resuming.accepted()
}

/// Declare the short borrow used by the external server handshake.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_server_handshake {
    ($name:ident; for [$q:ty, $choices:ident, $parts:ident];
        issuer [$($issuer:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        $(op [$op:ty];)?
    ) => {
        $crate::__v1_server_handshake! {
            @gen [[] [] [] []];
            $name; for [$q, $choices, $parts];
            issuer [$($issuer)+]; writers [$writers]; resumers [$resumers];
            $(op [$op];)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        issuer [$($issuer:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        $(op [$op:ty];)?
    ) => {
        $crate::__v1_server_handshake! { @batch_marker [[$($g_decl_trail)*]] [$q] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for DeclaredHandshakeBatch $($g_args)* {
            type Needs = Cap<HandshakeBatch<
                $choices,
                $parts,
                $q,
                HandshakeDoneSource,
                ZeroRttReceiving<
                    <$choices as StateMakerChoices>::Crypto,
                    InstantOf<$choices>,
                    $crate::protocol::VersionOf<$parts>,
                >,
                NewTokenSource<$($issuer)+>,
                $writers,
                $resumers,
            >>;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> =
                $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                view: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                view
            }
        }

        $crate::__v1_server_handshake! { @marker [[$($g_decl_trail)*]] $name }

    };
    (@batch_marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct DeclaredHandshakeBatch<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@batch_marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct DeclaredHandshakeBatch<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@marker [[]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name;
    };
    (@marker [[$($g_decl_trail:tt)+]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
}
