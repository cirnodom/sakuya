//! Client handshake call and [`ClientTransport`] implementation for
//! [`crate::Part<VS>`].

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    client::engine::{
        ClientHandshakeSteps, ClientTransport, EarlyDataOutcome, ServerHelloReadOutcome,
    },
    engine::{HandshakeError, ResumptionScope},
    extension::{OpaqueData, alpn::ProtocolName},
    schedule::Exporter,
};
use nitori_call::LentAccess;
use nitori_driver::call::{CallFamily, Composition, LoanHost, LoanNeeds};
use nitori_hetero::list::NonEmpty;
use sakuya_connection::{
    clock::InstantOf,
    error::{
        ConnectionErrorOf, ConnectionErrorsIn, ConnectionErrorsOf, SecondConnectionErrorIndex,
        SumErrorSlotShift, TransportParameterValueErrorsOf,
    },
    kind,
    part::BasePartIndex,
    protocol::{Empty, OneRttKeyOf, Protocol, ProtocolFold, ProtocolList, VersionOf},
    share::{LogicalPathKeys, PathKey},
    start::{FindPartStart, OpenStartOf},
    v1::{
        BaseConnectionStart, Choices, EventsOf,
        advancing::{
            HandshakeCallView, HandshakeInputs, ParameterInputs, accept_peer_parameters,
            check_server_connection_ids,
            client_driver::discard_zero_rtt_send_keys,
            client_early_driver::start_client_early,
            client_finish_driver::complete_client,
            client_parameters, encode_transport_parameters,
            keys_driver::install_handshake,
            parameters::{
                InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex,
                OriginalDestinationConnectionIdIndex, RetrySourceConnectionIdIndex,
            },
            read_peer_transport_parameters, send_local_parameters, version_resumption_scope,
        },
        application_handles::connection::ClientHandshakeFacts,
        close::LocalCloseCause,
        common_choices::CommonSide,
        error::V1ConnectionErrorOf,
        events::{EventInitiator, PacketEvents},
        keys::{InitialKeyStore, OneRttProtection, ZeroRttSending},
        parameters::AcceptedZeroRttParameters,
        state_choices::StateSide,
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    header::LongHeaderVersion as _,
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};
use sakuya_wire_version_negotiation::VersionInformation;

use super::{Tls, VersionInformationIndex, crypto::VnHandshakeCrypto, vn_error};
use crate::{
    part::{Part, VnNegotiationArgs, VnVersionSpec},
    suite::VersionSuite,
};

impl<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv> ClientTransport
    for VnHandshakeCrypto<W, T, P, VS, (Ja, Jo, Jr, Iu, Ia, Iv), VS::ClientArgs>
where
    W: CallFamily<K = kind::Open<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P>,
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    P: ProtocolList
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + TransportParameterValueErrorsOf
        + 'static,
    P: ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>
        + Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Error = ConnectionErrorOf<P>;

    fn local<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        let this = view.get_mut();
        let local_vi = VS::local_client(this.args);
        this.driver.with(|mut driver| {
            let phases = driver.needs();
            let sent_v1 = phases
                .with_local_parameters(|fields| {
                    send_local_parameters(fields.parameters, |settled| {
                        client_parameters(settled, *fields.first)
                    })
                    .is_some()
                })
                .expect("transport parameters are exchanged before handshake confirmation");
            let mut written = phases.write_parameters();
            *Lookup::<Option<VersionInformation>, Iv>::get_mut(&mut written.slots) = local_vi;
            if sent_v1 || written.published {
                phases.notify_local_parameters();
            }
            if sent_v1 {
                phases.with_events(|fields| {
                    if let Some(events) = fields.events.active() {
                        events.parameters_set(
                            fields.clock.now(),
                            EventInitiator::Local,
                            &written.slots,
                        );
                    }
                });
            }
            encode_transport_parameters::<P>(written.slots, Role::Client)
        })
    }

    fn resumption_scope<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_mut().driver.with(|mut driver| {
            driver.needs().with_initial_keys(|keys| {
                let version = keys.original_version().version();
                version_resumption_scope(version)
            })
        })
    }

    fn peer<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
    ) -> Result<ResumptionScope, Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer_transport_parameters::<P, BasePartIndex>(peer, Role::Server)?;
        let server_vi = Lookup::<Option<VersionInformation>, Iv>::get(&slots).clone();
        let this = view.get_mut();
        let client_args = this.args;
        this.driver.with(|mut driver| {
            let phases = driver.needs();
            phases
                .with_peer_ids(|fields| {
                    check_server_connection_ids::<P, Ja, Jo, Jr, BasePartIndex>(
                        &slots,
                        fields.initial.original(),
                        fields.initial.retry_source(),
                        fields.chosen.get(),
                    )
                })
                .expect("transport parameters are exchanged before handshake confirmation")?;
            let (original, negotiated) = phases
                .with_initial_keys_mut(|fields| {
                    (
                        fields.keys().original_version(),
                        fields.keys().negotiated_version(),
                    )
                })
                .expect("transport parameters are exchanged before handshake confirmation");
            VS::validate_client(client_args, original, negotiated, server_vi.as_ref())
                .map_err(vn_error::<P, VS>)?;
            phases
                .with_initial_keys_mut(|mut fields| {
                    fields.keys_mut().lock_negotiated(negotiated);
                })
                .expect("transport parameters are exchanged before handshake confirmation");
            accept_peer_parameters::<T, P, Iu, Ia>(phases, slots);
            let version = phases.with_initial_keys(|keys| keys.active_version().version());
            Ok(version_resumption_scope(version))
        })
    }
}

/// Advance the client's handshake with Compatible Version Negotiation.
#[nitori_call::call]
#[allow(clippy::type_complexity)]
pub async fn vn_client_handshake<W, T, P, VS, Check, Iu, Ia, Ja, Jo, Jr, Iv>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
    cancellation: AbortRegistration,
    args: Arc<VS::ClientArgs>,
) where
    W: CallFamily<K = kind::Open<T, P>, Q: Composition<Priority = kind::ConnectionPriority>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P>,
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        > + StateSide<
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
                T::Crypto,
                VersionOf<P>,
            >,
        >,
    P: ProtocolList
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + TransportParameterValueErrorsOf
        + 'static,
    P: AcceptedZeroRttParameters<Check>,
    P: ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Check: 'static,
    Iu: 'static,
    Ia: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iv: 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>
        + Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv> =
        VnHandshakeCrypto<W, T, P, VS, (Ja, Jo, Jr, Iu, Ia, Iv), <VS as VersionSuite>::ClientArgs>;

    let advancing = async {
        let (offered, state) =
            Box::pin(tls.write_client_hello(
                &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
            ))
            .await?;
        let established = host.with(|mut driver| {
            start_client_early::<T, P>(driver.needs(), offered)
                .then(|| driver.settle(kind::ConnectionPriority::Normal))
        });
        if let Some(established) = established {
            established.await;
        }

        let outcome = Box::pin(Tls::<T>::read_server_hello(
            state,
            &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
        ))
        .await?;
        let (read, state) = match outcome {
            ServerHelloReadOutcome::ServerHello(read, state) => (read, state),
            ServerHelloReadOutcome::HelloRetryRequest(_, state) => {
                host.with(|mut driver| discard_zero_rtt_send_keys::<T, P>(driver.needs()));
                let state = Box::pin(Tls::<T>::write_retry_client_hello(
                    state,
                    &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
                ))
                .await?;
                Box::pin(Tls::<T>::read_retried_server_hello(
                    state,
                    &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
                ))
                .await?
            }
        };
        let aead = read.aead;
        host.with(|mut driver| {
            let phases = driver.needs();
            phases
                .with_initial_keys_mut(|mut fields| {
                    let negotiated = fields.keys.active_version();
                    fields.keys_mut().lock_negotiated(negotiated);
                })
                .expect("transport parameters are exchanged before handshake confirmation");
            install_handshake::<T, P>(phases, aead, &read.secrets);
        });

        let (ee, state) = Box::pin(Tls::<T>::read_encrypted_extensions(
            state,
            &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
        ))
        .await?;
        if ee.early_data == EarlyDataOutcome::Rejected {
            host.with(|mut driver| discard_zero_rtt_send_keys::<T, P>(driver.needs()));
        }

        let (finished, state) = Box::pin(Tls::<T>::read_server_finished(
            state,
            &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
        ))
        .await?;
        let state = Box::pin(Tls::<T>::write_client_finished(
            state,
            &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
        ))
        .await?;
        let established = host
            .with(|mut driver| {
                complete_client::<T, P, Tls<T>, Check, Iu, Ia>(driver.needs(), aead, ee, finished)
                    .map(|changed| changed.then(|| driver.settle(kind::ConnectionPriority::Normal)))
            })
            .map_err(|source| HandshakeError::Transport { source })?;
        if let Some(established) = established {
            established.await;
        }
        Tls::<T>::read_tickets(
            state,
            &mut Engine::<W, T, P, VS, Ja, Jo, Jr, Iu, Ia, Iv>::access(host, &args),
        )
        .await
    };

    let Ok(result) = Abortable::new(advancing, cancellation).await else {
        return;
    };
    let error = match result {
        Result::Err(error) => error,
        Result::Ok(never) => match never {},
    };
    host.with(|mut driver| {
        let phases = driver.needs();
        let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
        phases.close(reason);
    });
}

impl<T, P, VS, Check, Iu, Ia, Ja, Jo, Jr, Iv>
    VnClientHandshake<T, P, VS, Check, Iu, Ia, Ja, Jo, Jr, Iv>
where
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        > + StateSide<
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttSending<
                T::Crypto,
                VersionOf<P>,
            >,
        >,
    P: ProtocolList
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + FindPartStart<Part<VS>, T, P>
        + TransportParameterValueErrorsOf
        + 'static,
    P: AcceptedZeroRttParameters<Check>,
    P: ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Check: 'static,
    Iu: 'static,
    Ia: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iv: 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>
        + Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    /// Starts the client handshake call from `start`.
    #[doc(hidden)]
    pub fn from_start(start: &mut OpenStartOf<T, P>) -> Self {
        let vn_start = <P as FindPartStart<Part<VS>, T, P>>::open_start(start);
        let args = match vn_start.negotiation.take() {
            Some(VnNegotiationArgs::Client(args)) => Arc::new(args),
            Some(VnNegotiationArgs::Server { .. }) => {
                unreachable!("client handshake started with server args")
            }
            None => unreachable!("the handshake call starts once"),
        };
        let cancellation = vn_start
            .cancel_registration
            .take()
            .expect("the handshake call starts once");
        let base = P::open_start_mut(start);
        let (tls, _) = base.handshake.take().expect("the call starts once");
        Self::new(tls, cancellation, args)
    }
}

/// Client handshake call operation with indices resolved from `P` and `VS`.
#[doc(hidden)]
pub type VnClientHandshakeCall<T, P, VS, Check> = VnClientHandshake<
    T,
    P,
    VS,
    Check,
    MaxUdpPayloadSizeIndex<P>,
    MaxAckDelayIndex<P>,
    InitialSourceConnectionIdIndex<P>,
    OriginalDestinationConnectionIdIndex<P>,
    RetrySourceConnectionIdIndex<P>,
    VersionInformationIndex<P, VS>,
>;
