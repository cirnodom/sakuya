//! Shared generic `[v1::Part]` server driver composition for tests.

#![cfg_attr(all(feature = "active", not(test)), feature(impl_trait_in_assoc_type))]
#![cfg_attr(all(feature = "active", not(test)), recursion_limit = "512")]

#[cfg(all(feature = "active", not(test)))]
mod active {
    #![allow(
        clippy::type_complexity,
        clippy::too_many_arguments,
        unused_imports,
        unreachable_pub,
        missing_docs,
        reason = "the composition generates its loans, calls and imports"
    )]

    use core::marker::PhantomData;

    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Members as _, Wakes},
        nitori_hetero::{
            list::{Append as _, HeadTail, List0, NonEmpty as _},
            list_pat,
        },
        structure::KeyAddress,
    };
    use sakuya_connection::{
        clock::{ConnectionChoices, LinkIdOf},
        connection_driver::ConnectionDriver,
        kind,
        start::{ConnectionArgsOf, PartStarts},
        v1::{
            common_choices::{ServerSideTypes, V1Choices},
            component_events::CryptoOutputChanged,
            driver_declarations::*,
            keys::OneRttKeys,
            new_token::NewTokenSource,
            send_planning::SendKeysChanged,
        },
    };
    pub use sakuya_v1_test_compositions::{Protocol, ServerFamily};

    /// The shared generic composition marker for ordinary `[v1::Part]` servers.
    pub struct Composition<Choices: ServerFamily>(PhantomData<fn() -> Choices>);

    sakuya_connection::__v1_native_calls! {
        @gen [[Choices: ServerFamily,] [, Choices: ServerFamily] [<Choices>] [, Choices]];
        for [
            Composition<Choices>,
            Choices,
            Protocol,
            <Choices as ConnectionChoices>::Clock,
            LinkIdOf<Choices>
        ];
        side server [NewTokenSource<
            <<Choices as V1Choices>::Side as ServerSideTypes>::Issuer
        >];
        extensions before [];
        after [];
        retained [NoAdditionalFeedback];
        contributions [];
        extra_parts [];
        scoped {
            install_handshake_keys [InstallHandshakeKeys] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<HandshakeKeys<<Choices as StateMakerChoices>::Crypto, VersionOf<Protocol>>>,
                    Fire<SendKeysChanged>,
                ]>
            ];
            install_application_keys [InstallApplicationKeys] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<
                        OneRttKeys<
                            <Choices as StateMakerChoices>::Crypto,
                            InstantOf<Choices>,
                            VersionOf<Protocol>,
                            OneRttKeyOf<<Choices as StateMakerChoices>::Crypto, Protocol>,
                        >
                    >,
                    Fire<SendKeysChanged>,
                ]>
            ];
            report_confirmation [ReportConfirmation] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Cap<HandshakeConfirmation>,
                    Fire<HandshakeConfirmed>,
                    Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
                ]>
            ];
            write_crypto [WriteCrypto] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
                    Fire<CryptoOutputChanged>,
                ]>
            ];
            refresh_probe [RefreshProbe] on [kind::Recovery<Choices, Protocol>] needs [
                Defer<ProbeTimeoutInputsChanged>
            ];
            discard_initial [DiscardInitial] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    List![
                        Mut<InitialKeySlot<InitialKeysOf<<Choices as StateMakerChoices>::Crypto, Protocol>>>,
                        Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
                        Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                    ],
                    Fire<KeysDiscarded<Initial>>,
                    Fire<CryptoOutputChanged>,
                ]>
            ];

            [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                needs [Cap<ReceiveCapability<Choices>>];
            [RunLinkPathSend] on [kind::LinkPath<Choices, Protocol>]
                needs [Cap<SendPathCapability<Choices>>];
            [SealTestInitial] on [kind::LogicalPath<Choices, Protocol>] needs [List![
                Mut<PathSendJournalsOf<Choices, Protocol>>,
                Ref<InitialKeySlot<InitialKeysOf<<Choices as StateMakerChoices>::Crypto, Protocol>>>,
                Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
            ]];
            path_requests [PathRequests] on [kind::Connection<Choices, Protocol>] needs [List![
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
            ]];
            set_link_role [SetLinkRole] on [kind::LinkPath<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<LinkPathRole<InstantOf<Choices>>>,
                Fire<LinkPathRoleChanged>,
            ]>];
            discard_initial_keys [DiscardInitialKeys] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<InitialKeySlot<InitialKeysOf<<Choices as StateMakerChoices>::Crypto, Protocol>>>,
                Fire<KeysDiscarded<Initial>>,
            ]>];
            peer_parameters_known [PeerParametersKnown] on [kind::Connection<Choices, Protocol>] needs [Fire<PeerTransportParametersKnown>];
            receive_ack [ReceiveAck] on [kind::LogicalPath<Choices, Protocol>] needs [Cap<AckCapability<Choices>>];
            receive_path_validation [ReceivePathValidation] on [kind::LogicalPath<Choices, Protocol>] needs [
                Cap<ReceiveValidationFrame<Choices, Protocol>>
            ];
            seed_early_data [SeedEarlyData] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
                Mut<ZeroRttReceiving<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>, VersionOf<Protocol>>>,
                Fire<KeysInstalled<ZeroRtt>>,
                Under<DatagramAcceptance, Mut<IdleTimeout<InstantOf<Choices>>>>,
            ]>];
            [RetireTestEarlyKeys] on [kind::Connection<Choices, Protocol>] needs [
                Cap<ReceiveEarlyRetirement<
                    Choices, Protocol,
                    ZeroRttReceiving<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>, VersionOf<Protocol>>,
                >>
            ];
            refresh_id_timer [RefreshIdTimer] on [kind::SendSide<Choices, Protocol>] needs [
                Defer<ConnectionIdDeadlinesChanged>
            ];
            queue_id_timer [QueueIdTimer] on [kind::SendSide<Choices, Protocol>] needs [List![
                Mut<TimerTable<<Choices as ConnectionChoices>::Clock, ConnectionPriority>>,
                Wakes<ConnectionPriority>,
                WakerOf<ConnectionIdTimer<InstantOf<Choices>>>,
            ]];
            begin_closing [BeginClosing] on [kind::Connection<Choices, Protocol>] needs [Cap<CloseFromAnyNode<Choices, Protocol>>];
        }
        @host [host]
    }

    /// Constructs a new server connection driver from concrete `Choices`.
    pub fn connection<Choices: ServerFamily>(
        clock: <Choices as ConnectionChoices>::Clock,
        connection: ConnectionArgsOf<Choices, Protocol>,
        path: PathKey<Protocol>,
        link: <Choices as ConnectionChoices>::Link,
    ) -> ConnectionDriver<Composition<Choices>> {
        let (starts, args) = <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
        let args = args.append(());
        ConnectionDriver::<Composition<Choices>>::new(clock, starts, args, path, link)
    }
}

#[cfg(all(feature = "active", not(test)))]
pub use active::{
    Composition, DiscardInitial, InstallApplicationKeys, InstallHandshakeKeys, LinkEntryView,
    LinkPathView, LogicalPathView, OpenView, Protocol, ReceiveBatch, RecoveryView, RefreshProbe,
    ReportConfirmation, RetireTestEarlyKeys, RootView, RunLinkPathSend, SealTestInitial,
    SendSideView, ServerFamily, WriteCrypto, connection,
};
