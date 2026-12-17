//! Server handshake call and [`ServerTransport`] implementation for
//! [`crate::Part<VS>`].

use core::pin::Pin;
use std::sync::Arc;

use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    engine::ResumptionScope,
    message::MessageLimits,
    schedule::Exporter,
    server::{
        engine::{
            FirstClientHello, Negotiated, ReadFirstClientHelloError, ServerHandshakeSteps,
            ServerHelloWriteOutcome, ServerTransport, TicketWriteOutcome, read_first_client_hello,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_call::LentAccess;
use nitori_driver::{
    call::{CallFamily, Composition, LoanHost, LoanNeeds},
    request::NodeRequest,
    structure::KeyAddress,
};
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
        BaseConnectionStart, Choices, EventsOf, Side,
        address_token::ConnectionNewTokenIssuer,
        advancing::{
            HandshakeCallView, HandshakeInputs, InitialKeyFields, ParameterInputs,
            ResumptionInputs, accept_peer_parameters, check_client_initial_source,
            check_resumed_early_data, encode_transport_parameters,
            keys_driver::{install_handshake, install_zero_rtt_receive},
            one_rtt_driver::install_one_rtt_send,
            parameters::{
                InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex,
            },
            read_peer_transport_parameters, send_local_parameters,
            server_finish_driver::complete_server,
            server_parameters, version_resumption_scope,
        },
        application_handles::connection::ServerHandshakeFacts,
        close::LocalCloseCause,
        common_choices::{CommonSide, ServerSideTypes, V1Choices},
        connection_ids::PeerOf,
        error::V1ConnectionErrorOf,
        events::{ConnectionEvents, EventInitiator, PacketEvents},
        handshake_done::HandshakeDoneSource,
        keys::{InitialKeyStore, OneRttProtection, ZeroRttReceiving},
        new_token::NewTokenSource,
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
        connection_id::InitialSourceConnectionId,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};
use sakuya_wire_version_negotiation::VersionInformation;

use super::{Tls, VersionInformationIndex, crypto::VnHandshakeCrypto, vn_error};
use crate::{
    part::{Part, VnNegotiationArgs, VnVersionSpec},
    suite::{ServerNegotiation, VersionNegotiationError, VersionSuite},
};

impl<W, T, P, VS, Ja, Iu, Ia, Iv, Target> ServerTransport<Target>
    for VnHandshakeCrypto<W, T, P, VS, (Ja, Iu, Ia, Iv), VS::ServerArgs>
where
    W: CallFamily<K = kind::Open<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P> + ResumptionInputs,
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    Iu: 'static,
    Ia: 'static,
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
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Error = ConnectionErrorOf<P>;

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

    fn negotiate<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
        selected: &SelectedTarget<Target>,
        resumed: Option<&TicketState<Target>>,
    ) -> Result<Negotiated, Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer_transport_parameters::<P, BasePartIndex>(peer, Role::Client)?;
        let peer_vi = Lookup::<Option<VersionInformation>, Iv>::get(&slots).clone();
        if let Some(vi) = peer_vi.as_ref() {
            vi.validate_for_sender(Role::Client)
                .map_err(|err| vn_error::<P, VS>(VersionNegotiationError::from(err).into()))?;
        }
        let this = view.get_mut();
        let server_args = this.args;
        this.driver.with(|mut driver| {
            let phases = driver.needs();
            let original = phases.with_initial_keys(|keys| keys.original_version());
            let ServerNegotiation {
                negotiated,
                local_info,
            } = VS::negotiate_server(server_args, original, peer_vi.as_ref())
                .map_err(vn_error::<P, VS>)?;
            let send_keys_changed = phases
                .with_initial_keys_mut(
                    |InitialKeyFields {
                         backend,
                         keys,
                         initial_dcid,
                     }| {
                        keys.0
                            .on_server_negotiated(&backend.0, initial_dcid, negotiated)
                    },
                )
                .expect("transport parameters are exchanged before handshake confirmation");
            if send_keys_changed {
                phases.notify_send_keys();
            }
            phases
                .with_peer_ids(|fields| {
                    check_client_initial_source::<P, Ja, BasePartIndex>(&slots, fields.chosen.get())
                })
                .expect("transport parameters are exchanged before handshake confirmation")?;
            accept_peer_parameters::<T, P, Iu, Ia>(phases, slots);
            let early_data = resumed.is_some_and(|resumed| {
                check_resumed_early_data(
                    phases,
                    &resumed.resumable.transport_parameters,
                    selected.application_protocol.as_ref(),
                )
            });
            let sent_v1 = phases
                .with_local_parameters(|fields| {
                    send_local_parameters(fields.parameters, |settled| {
                        server_parameters(settled, *fields.first, *fields.destination)
                    })
                    .is_some()
                })
                .expect("transport parameters are exchanged before handshake confirmation");
            let mut written = phases.write_parameters();
            *Lookup::<Option<VersionInformation>, Iv>::get_mut(&mut written.slots) = local_info;
            if sent_v1 || written.published {
                phases.notify_local_parameters();
            }
            phases.with_events(|fields| {
                if let Some(events) = fields.events.active() {
                    events.parameters_set(
                        fields.clock.now(),
                        EventInitiator::Local,
                        &written.slots,
                    );
                }
            });
            let version = phases.with_initial_keys(|keys| keys.active_version().version());
            let resumption_scope = version_resumption_scope(version);
            Ok(Negotiated {
                local: encode_transport_parameters::<P>(written.slots, Role::Server),
                early_data,
                resumption_scope,
            })
        })
    }
}

/// Advance the server's handshake with Compatible Version Negotiation.
#[nitori_call::call]
#[allow(clippy::type_complexity)]
pub async fn vn_server_handshake<W, T, P, VS, Ti, Iu, Ia, Ja, Iv>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
    first: Option<FirstClientHello>,
    limits: MessageLimits,
    cancellation: AbortRegistration,
    args: Arc<VS::ServerArgs>,
) where
    W: CallFamily<K = kind::Open<T, P>, Q: Composition<Priority = kind::ConnectionPriority>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P> + ResumptionInputs,
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            TicketIssueError: core::error::Error + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttReceiving<
                T::Crypto,
                InstantOf<T>,
                VersionOf<P>,
            >,
        >,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: ProtocolList
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + TransportParameterValueErrorsOf
        + 'static,
    P: ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Iu: 'static,
    Ia: 'static,
    Ja: 'static,
    Iv: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>
        + Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, VS, Ja, Iu, Ia, Iv> =
        VnHandshakeCrypto<W, T, P, VS, (Ja, Iu, Ia, Iv), <VS as VersionSuite>::ServerArgs>;
    let advancing = async {
        let outcome = {
            let mut engine = Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args);
            let first = match first {
                Some(first) => first,
                None => read_first_client_hello(&mut engine, limits)
                    .await
                    .map_err(|error| error.map(Into::into, core::convert::identity))?,
            };
            tls.write_server_hello(first, &mut engine).await?
        };
        let (written, state) = match outcome {
            ServerHelloWriteOutcome::ServerHello(written, state) => (written, state),
            ServerHelloWriteOutcome::HelloRetryRequest(_, state) => {
                let state = Tls::<T>::read_retried_client_hello(
                    state,
                    &mut Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args),
                )
                .await?;
                Tls::<T>::write_retried_server_hello(
                    state,
                    &mut Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args),
                )
                .await?
            }
        };
        let aead = written.aead;
        let established = host.with(|mut driver| {
            let phases = driver.needs();
            phases.with_handle(|handle| handle.keep_selection(written.selected));
            install_handshake::<T, P>(phases, aead, &written.secrets);
            install_zero_rtt_receive::<T, P>(phases, aead, written.zero_rtt);
            phases.with_requests(|requests| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    sakuya_connection::v1::advancing::add_established_request::<T, P>(),
                ));
            });
            driver.settle(kind::ConnectionPriority::Normal)
        });
        established.await;

        let (send, state) = Tls::<T>::write_server_finished(
            state,
            &mut Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args),
        )
        .await?;
        host.with(|mut driver| {
            install_one_rtt_send::<T, P>(driver.needs(), aead, send);
        });
        let (completed, state) = Tls::<T>::read_client_finished(
            state,
            &mut Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args),
        )
        .await?;
        host.with(|mut driver| {
            complete_server::<T, P, Ti, Tls<T>>(driver.needs(), completed);
        });
        let mut state = state;
        loop {
            let next_ticket = Tls::<T>::write_next_ticket(
                state,
                &mut Engine::<W, T, P, VS, Ja, Iu, Ia, Iv>::access(host, &args),
            )
            .await?;
            let Some((outcome, next)) = next_ticket else {
                break;
            };
            if let TicketWriteOutcome::Failed(error) = outcome
                && <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            {
                host.with(|mut driver| {
                    let phases = driver.needs();
                    phases.with_events(|fields| {
                        if let Some(events) = fields.events.active() {
                            events.session_ticket_issue_failed(fields.clock.now(), &error);
                        }
                    });
                });
            }
            state = next;
        }
        Ok(())
    };

    let Ok(result) = Abortable::new(advancing, cancellation).await else {
        return;
    };
    if let Err(error) = result {
        host.with(|mut driver| {
            let phases = driver.needs();
            let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
            phases.close(reason);
        });
    }
}

impl<T, P, VS, Ti, Iu, Ia, Ja, Iv> VnServerHandshake<T, P, VS, Ti, Iu, Ia, Ja, Iv>
where
    T: Choices,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            TicketIssueError: core::error::Error + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>, VersionOf<P>> = ZeroRttReceiving<
                T::Crypto,
                InstantOf<T>,
                VersionOf<P>,
            >,
        >,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: ProtocolList
        + NonEmpty<Tail: ConnectionErrorsIn<P, ConnectionErrors: SumErrorSlotShift>>
        + LogicalPathKeys
        + ConnectionErrorsOf
        + BaseConnectionStart<T, P>
        + FindPartStart<Part<VS>, T, P>
        + TransportParameterValueErrorsOf
        + 'static,
    P: ProtocolFold<Empty, Output: Protocol<Version = VnVersionSpec<VS>>>,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    Iu: 'static,
    Ia: 'static,
    Ja: 'static,
    Iv: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>
        + Alternative<VS::Error, SecondConnectionErrorIndex<P>>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + Lookup<Option<VersionInformation>, Iv>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    /// Starts the server handshake call from `start`.
    #[doc(hidden)]
    pub fn from_start(start: &mut OpenStartOf<T, P>) -> Self {
        let vn_start = <P as FindPartStart<Part<VS>, T, P>>::open_start(start);
        let args = match vn_start.negotiation.take() {
            Some(VnNegotiationArgs::Server { args, .. }) => Arc::new(args),
            Some(VnNegotiationArgs::Client(_)) => {
                unreachable!("server handshake started with client args")
            }
            None => unreachable!("the handshake call starts once"),
        };
        let cancellation = vn_start
            .cancel_registration
            .take()
            .expect("the handshake call starts once");
        let base = P::open_start_mut(start);
        let (tls, limits) = base.handshake.take().expect("the call starts once");
        Self::new(
            tls,
            base.first_client_hello.take(),
            limits,
            cancellation,
            args,
        )
    }
}

/// Server handshake call operation with indices resolved from `P` and `VS`.
#[doc(hidden)]
pub type VnServerHandshakeCall<T, P, VS> = VnServerHandshake<
    T,
    P,
    VS,
    <<T as V1Choices>::Side as ServerSideTypes>::Issuer,
    MaxUdpPayloadSizeIndex<P>,
    MaxAckDelayIndex<P>,
    InitialSourceConnectionIdIndex<P>,
    VersionInformationIndex<P, VS>,
>;
