//! Thin server and client handshake calls for [`crate::Part<VS>`].

mod client;
mod crypto;
mod server;

use sakuya_connection::{
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    part::{BasePartIndex, TransportParameterPosition},
    v1::{Side, common_choices::V1Choices, error::V1ConnectionErrorOf},
};
use sakuya_wire::parts::{Alternative, In, PartsError};
use sakuya_wire_version_negotiation::VersionInformation;

use crate::{part::Part, suite::VersionSuite};

pub use client::{VnClientHandshake, VnClientHandshakeCall, vn_client_handshake};
pub use crypto::VnHandshakeCrypto;
pub use server::{VnServerHandshake, VnServerHandshakeCall, vn_server_handshake};

pub(super) type Tls<T> = <<T as V1Choices>::Side as Side>::Tls;
type VersionInformationIndex<P, VS> =
    <P as TransportParameterPosition<Part<VS>, VersionInformation>>::Index;

pub(super) fn v1_error<P: ConnectionErrorsOf>(error: V1ConnectionErrorOf<P>) -> ConnectionErrorOf<P>
where
    P::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>,
{
    PartsError(<P::ConnectionErrors as Alternative<
        V1ConnectionErrorOf<P>,
        BasePartIndex,
    >>::inject(error))
}

pub(super) fn vn_error<P: ConnectionErrorsOf, VS: VersionSuite>(
    error: VS::Error,
) -> ConnectionErrorOf<P>
where
    P::ConnectionErrors: Alternative<VS::Error, In<1>>,
{
    PartsError(<P::ConnectionErrors as Alternative<VS::Error, In<1>>>::inject(error))
}
