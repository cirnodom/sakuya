//! Finish the server's handshake in the connection driver.

use kasen_handshake::{
    schedule::{Exporter, OneRttReceiveTrafficSecret},
    server::engine::{ServerHandshakeCompleted, ServerHandshakeSteps},
};
use sakuya_wire_v1::{
    header::LongHeaderVersion as _, parameters::ParametersOf,
    transport_parameters::TransportParameterSpace,
};

use crate::{
    error::ConnectionErrorsOf,
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, EventsOf, Side,
        address_token::ConnectionNewTokenIssuer,
        application_handles::connection::{ExporterOf, ServerHandshakeFacts},
        common_choices::CommonSide,
        connection_ids::PeerOf,
        events::{ConnectionEvents, ConnectionState},
        handshake_done::HandshakeDoneSource,
        keys::OneRttProtection,
        new_token::NewTokenSource,
        state_choices::StateSide,
    },
};

use super::{one_rtt_driver::install_one_rtt_receive, phases::HandshakeInputs};

/// Install the server's 1-RTT receive keys and complete the server handshake.
pub fn complete_server<T, P, Ti, E>(
    phases: &mut impl HandshakeInputs<T, P>,
    completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
) where
    T: Choices<
        Side: CommonSide<
            Exporter = Exporter<E::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<E::Target>,
        > + Side<Own = HandshakeDoneSource>
                  + StateSide<NewTokens = NewTokenSource<Ti>>,
    >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    E: ServerHandshakeSteps<Crypto: 'static, Target: 'static>,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    EventsOf<T, P>: 'static,
{
    let ServerHandshakeCompleted {
        one_rtt_receive,
        exporter,
        selected,
        resumed,
    } = completed;
    finish_server_handshake::<T, P, Ti, E::Target>(
        phases,
        one_rtt_receive,
        exporter,
        ServerHandshakeFacts { selected, resumed },
    );
}

/// Installing the server's 1-RTT receive keys, confirming the handshake
/// and making its result visible must happen in the same connection loan.
fn finish_server_handshake<T, P, Ti, Target: 'static>(
    phases: &mut impl HandshakeInputs<T, P>,
    one_rtt_receive: OneRttReceiveTrafficSecret,
    exporter: ExporterOf<T>,
    facts: ServerHandshakeFacts<Target>,
) where
    T: Choices<
        Side: CommonSide<HandshakeFacts = ServerHandshakeFacts<Target>>
                  + Side<Own = HandshakeDoneSource>
                  + StateSide<NewTokens = NewTokenSource<Ti>>,
    >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    EventsOf<T, P>: 'static,
{
    install_one_rtt_receive::<T, P>(phases, one_rtt_receive);
    phases.with_events(|fields| {
        if let Some(events) = fields.events.active() {
            let now = fields.clock.now();
            let chosen = facts.selected.application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
        }
    });
    phases.confirm_handshake();
    if phases.with_side_state(|state| state.due().is_some()) {
        phases.notify_handshake_done();
    }
    let version = phases.with_initial_keys(|keys| keys.active_version().version());
    let peer = phases.active_peer();
    if peer
        .as_ref()
        .is_some_and(|peer| phases.with_new_tokens(|tokens| tokens.issue(peer, version).is_some()))
    {
        phases.notify_new_token();
    }
    phases.with_completion(|fields| {
        fields.exporter.hold(exporter);
        fields
            .handle
            .handshake_completed(facts, fields.exporter.exporter().cloned());
    });
}
