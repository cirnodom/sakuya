//! Install the application data keys as the handshake completes.

use kasen_handshake::schedule::{OneRttReceiveTrafficSecret, OneRttSendTrafficSecret};
use nitori_crypto::AeadAlgorithm;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, parameters::ParametersOf, role::Role,
    transport_parameters::TransportParameterSpace,
};

use crate::{
    error::ConnectionErrorsOf,
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf,
        events::{ConnectionEvents, KeyChange},
        keys::{InitialKeyStore, OneRttProtection},
    },
};

use super::phases::HandshakeInputs;

pub fn install_one_rtt_send<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    aead: AeadAlgorithm,
    secret: OneRttSendTrafficSecret,
) where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: 'static,
{
    let version = phases.with_initial_keys(|keys| {
        keys.current_send_version()
            .unwrap_or_else(|| keys.original_version())
    });
    phases.with_application_keys(|fields| {
        let _ = fields.keys.install_send_for::<PathKey<P>>(
            version,
            fields.backend.0.clone(),
            aead,
            secret.0,
        );
        if let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Server),
            );
        }
    });
    phases.notify_application_keys();
    phases.notify_send_keys();
}

pub fn install_one_rtt_receive<T, P>(
    phases: &mut impl HandshakeInputs<T, P>,
    secret: OneRttReceiveTrafficSecret,
) where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    EventsOf<T, P>: 'static,
{
    phases.with_application_keys(|fields| {
        let _ = fields.keys.install_receive_for::<PathKey<P>>(secret.0);
        if let Some(events) = fields.events.active() {
            events.key_updated(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::OneRtt, Role::Client),
            );
        }
    });
    phases.notify_application_keys();
}
