//! Shared trait bounds for reusable generic `[v1::Part]` test compositions.

use core::fmt::{Debug, Display};

use bytes::Bytes;
use kasen_handshake::{
    extension::alpn::ProtocolName, schedule::Exporter, server::targets::SelectedTarget,
};
use nitori_crypto::Random;
use nitori_hetero::{List, sum::Sum};
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    protocol::StreamResetsOfParts,
    send_strategy::{
        AnyActiveLinkPath, DatagramLimits, Observe, PacketOverheads, SendStrategy,
        SendStrategyTypes, congestion_window::AnswerCongestionWindow,
    },
    share::{LinkPathIdentifierOf, SoleLogicalPath},
    v1::{
        self, CloseCauseOf, Side,
        address_token::{AddressTokenSink, ConnectionNewTokenIssuer},
        application_handles::connection::{ClientHandshakeFacts, ServerHandshakeFacts},
        close::ImmediateClosePolicy,
        common_choices::{
            Client, ClientHandshakeTypes, CommonHostChoices, CommonSide, Server,
            ServerHandshakeTypes, SharedEventsOf, V1Choices,
        },
        events::PacketEvents,
        handshake_done::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource},
        keys::{ZeroRttReceiving, ZeroRttSending},
        migration::MigrationPolicy,
        new_token::{NewTokenSource, NoNewTokens, ServerOnlyStart},
        recovery::{CongestionPartOf, OtherCongestionParts},
        retry::ClientRetryPolicy,
        send::SendTypes,
        send_planning::{ComponentIntake, ComponentPublishing, StrategyPublisherFor},
        state_choices::{StateHostChoices, StateMakerChoices, StateSide},
        streams::{StreamSet, StreamSetFamily, native_set::StreamSetPositions, send::StreamIntent},
    },
};

/// Names a scoped loan of what a call of the composition borrows.
///
/// The loan goes through the binding that the composition has for the call. A
/// `scoped` plan with the same needs would generate that binding again, and for
/// the two packet calls it is the largest part of the composition to compile.
#[doc(hidden)]
#[macro_export]
macro_rules! call_loan {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident;
        impl [$($gen:tt)*] for $composition:ty, $kind:ty, $call:ty;
    ) => {
        $(#[$meta])*
        $vis struct $name;

        impl<$($gen)*> ::nitori_driver::driver::ScopedOperation<$composition, $kind> for $name {
            type View<'a> = ::nitori_driver::need::View<
                'a,
                <$call as ::nitori_driver::call::CallKind<$composition, $kind>>::Needs,
                <$call as ::nitori_driver::call::BindLoan<
                    $composition,
                    $kind,
                    <$call as ::nitori_driver::call::CallKind<$composition, $kind>>::Needs,
                >>::Position,
            >;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $composition>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$composition>,
                    $kind,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$composition>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <$call as ::nitori_driver::call::BindLoan<
                    $composition,
                    $kind,
                    <$call as ::nitori_driver::call::CallKind<$composition, $kind>>::Needs,
                >>::bind(root, at, context, f)
            }
        }
    };
}
use sakuya_link::Link;
use sakuya_recovery_v1::factory::{LendCongestion, RecoveryFactory};

/// The protocol part list shared by ordinary QUIC version 1 test compositions.
pub type Protocol = List![v1::Part];

/// Bundles the `'static` and higher-ranked `LendCongestion` bounds on a plain trait
/// with explicit `Sent` and `Loss` state parameters so callers get full implied bounds.
pub trait FamilyRecovery<
    I,
    V: Clone + Eq + Debug + 'static,
    L: Link,
    Sent: 'static,
    Loss: Clone + 'static,
>:
    RecoveryFactory<L, Via = V, CongestionPart: 'static>
    + for<'a> LendCongestion<
        I,
        OtherCongestionParts<'a, SoleLogicalPath, V, Self::CongestionPart>,
        Part = Self::CongestionPart,
        SentState = Sent,
        LossState = Loss,
    > + 'static
{
}

impl<R, I, V, L, Sent, Loss> FamilyRecovery<I, V, L, Sent, Loss> for R
where
    V: Clone + Eq + Debug + 'static,
    L: Link,
    Sent: 'static,
    Loss: Clone + 'static,
    R: RecoveryFactory<L, Via = V, CongestionPart: 'static>
        + for<'a> LendCongestion<
            I,
            OtherCongestionParts<'a, SoleLogicalPath, V, R::CongestionPart>,
            Part = R::CongestionPart,
            SentState = Sent,
            LossState = Loss,
        > + 'static,
{
}

/// Bundles `SendStrategy`, its answer of the congestion window and its
/// `'static` associated type bounds on a plain trait.
pub trait FamilySendStrategy<I: SendStrategyTypes, P, IntentSlot>:
    AnswerCongestionWindow<I>
    + SendStrategy<
        I,
        Destination: From<AnyActiveLinkPath>,
        LinkPathSendPlanner: Observe<DatagramLimits> + Observe<PacketOverheads> + 'static,
        Publisher: StrategyPublisherFor<StreamIntent<P>, IntentSlot> + 'static,
    > + 'static
{
}

impl<S, I, P, IntentSlot> FamilySendStrategy<I, P, IntentSlot> for S
where
    I: SendStrategyTypes,
    S: AnswerCongestionWindow<I>
        + SendStrategy<
            I,
            Destination: From<AnyActiveLinkPath>,
            LinkPathSendPlanner: Observe<DatagramLimits> + Observe<PacketOverheads> + 'static,
            Publisher: StrategyPublisherFor<StreamIntent<P>, IntentSlot> + 'static,
        > + 'static,
{
}

/// Common bounds satisfied by both client and server ordinary `[v1::Part]` choices.
pub trait V1Family:
    v1::Choices<Clock: 'static, Crypto: Random, Host = Self::FamilyHost>
    + ConnectionChoices
    + Sized
    + 'static
{
    /// The host choices type for this family.
    type FamilyHost: CommonHostChoices<
            Self,
            Events<Protocol>: PacketEvents<InstantOf<Self>, Protocol> + 'static,
            ImmediateClosePolicy: ImmediateClosePolicy<CloseCauseOf<Self, Protocol>>,
            SendStrategy<SendTypes<Self, Protocol>>: FamilySendStrategy<
                SendTypes<Self, Protocol>,
                <Self::FamilyStreams as StreamSetFamily>::SendParameters,
                <Protocol as StreamSetPositions>::Intent,
            >,
            Streams = Self::FamilyStreams,
        > + StateHostChoices<
            Self,
            Recovery<LinkPathIdentifierOf<Self, Protocol>> = Self::RecoveryFactory,
            MigrationPolicy: MigrationPolicy<
                <Self::Link as Link>::Local,
                <Self::Link as Link>::Peer,
                InstantOf<Self>,
            >,
        >;
    /// The stream set family for this choices family.
    type FamilyStreams: StreamSetFamily<
            Placement=sakuya_connection::v1::streams::control::InTree,
            Set<
                CloseCauseOf<Self, Protocol>,
                SendTypes<Self, Protocol>,
                StreamResetsOfParts<Protocol>,
                SharedEventsOf<Self, Protocol>,
            > = Self::FamilyStreamSet,
        > + ComponentPublishing<
            SendTypes<Self, Protocol>,
            StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
        > + ComponentIntake<
            SendTypes<Self, Protocol>,
            StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
            <Protocol as StreamSetPositions>::Intent,
        >;
    /// The concrete stream set type for this choices family.
    type FamilyStreamSet: StreamSet<
            CloseCauseOf<Self, Protocol>,
            SendTypes<Self, Protocol>,
            StreamResetsOfParts<Protocol>,
            Config = <Self::FamilyStreams as StreamSetFamily>::Config,
            Events = SharedEventsOf<Self, Protocol>,
            Intake = <Self::FamilyStreams as ComponentPublishing<
                SendTypes<Self, Protocol>,
                StreamIntent<<Self::FamilyStreams as StreamSetFamily>::SendParameters>,
            >>::Intake,
            SendParameters = <Self::FamilyStreams as StreamSetFamily>::SendParameters,
        > + 'static;
    /// The recovery factory for ordinary v1 link paths.
    type RecoveryFactory: FamilyRecovery<
            InstantOf<Self>,
            LinkPathIdentifierOf<Self, Protocol>,
            Self::Link,
            Self::CongestionSentState,
            Self::CongestionLossState,
        >;
    /// Per-packet sent state kept by the congestion controller.
    type CongestionSentState: 'static;
    /// Per-batch loss state kept by the congestion controller.
    type CongestionLossState: Clone + 'static;
}

impl<T, H, St, Set, R, Sent, Loss> V1Family for T
where
    Sent: 'static,
    Loss: Clone + 'static,
    T: v1::Choices<
            Clock: 'static,
            Crypto: Random,
            Host = H,
        >
        + ConnectionChoices
        + Sized
        + 'static,
    St: StreamSetFamily<
            Placement=sakuya_connection::v1::streams::control::InTree,
            Set<
                CloseCauseOf<T, Protocol>,
                SendTypes<T, Protocol>,
                StreamResetsOfParts<Protocol>,
                SharedEventsOf<T, Protocol>,
            > = Set,
        > + ComponentPublishing<
            SendTypes<T, Protocol>,
            StreamIntent<<St as StreamSetFamily>::SendParameters>,
        > + ComponentIntake<
            SendTypes<T, Protocol>,
            StreamIntent<<St as StreamSetFamily>::SendParameters>,
            <Protocol as StreamSetPositions>::Intent,
        >,
    Set: StreamSet<
            CloseCauseOf<T, Protocol>,
            SendTypes<T, Protocol>,
            StreamResetsOfParts<Protocol>,
            Config = <St as StreamSetFamily>::Config,
            Events = SharedEventsOf<T, Protocol>,
            Intake = <St as ComponentPublishing<
                SendTypes<T, Protocol>,
                StreamIntent<<St as StreamSetFamily>::SendParameters>,
            >>::Intake,
            SendParameters = <St as StreamSetFamily>::SendParameters,
        > + 'static,
    H: CommonHostChoices<
            T,
            Events<Protocol>: PacketEvents<InstantOf<T>, Protocol> + 'static,
            ImmediateClosePolicy: ImmediateClosePolicy<CloseCauseOf<T, Protocol>>,
            SendStrategy<SendTypes<T, Protocol>>: FamilySendStrategy<
                SendTypes<T, Protocol>,
                <St as StreamSetFamily>::SendParameters,
                <Protocol as StreamSetPositions>::Intent,
            >,
            Streams = St,
        > + StateHostChoices<
            T,
            Recovery<LinkPathIdentifierOf<T, Protocol>> = R,
            MigrationPolicy: MigrationPolicy<
                <T::Link as Link>::Local,
                <T::Link as Link>::Peer,
                InstantOf<T>,
            >,
        >,
    R: FamilyRecovery<
            InstantOf<T>,
            LinkPathIdentifierOf<T, Protocol>,
            <T as ConnectionChoices>::Link,
            Sent,
            Loss,
        >,
    R: for<'a> LendCongestion<
            InstantOf<T>,
            sakuya_connection::v1::recovery::OthersOf<'a, T, Protocol>,
            Part = CongestionPartOf<T, Protocol>,
            SentState = Sent,
            LossState = Loss,
        >,
{
    type FamilyHost = H;
    type FamilyStreams = St;
    type FamilyStreamSet = Set;
    type RecoveryFactory = R;
    type CongestionSentState = Sent;
    type CongestionLossState = Loss;
}

/// Bounds for ordinary `[v1::Part]` client choices.
pub trait ClientFamily:
    V1Family
    + ConnectionChoices<Link: Link<Peer: Sum + 'static, ConnectBesideError: Display>>
    + V1Choices<Side = Client<Self::Handshake, Self::TokenSink, Self::RetryPolicy>>
    + V1Choices<
        Side: CommonSide<
            Exporter = Exporter<<Self::Handshake as ClientHandshakeTypes>::Crypto>,
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            AlertError = <Self::Handshake as ClientHandshakeTypes>::AlertError,
        > + Side<
            Own = ClientOnlyState<Self::TokenSink, Self::RetryPolicy>,
            Start = ClientOnlyStart<Self::TokenSink, Self::RetryPolicy>,
        > + StateSide<
            NewTokens = NoNewTokens,
            OwnZeroRttKeys<
                <Self as StateMakerChoices>::Crypto,
                InstantOf<Self>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            > = ZeroRttSending<
                <Self as StateMakerChoices>::Crypto,
                sakuya_connection::protocol::VersionOf<Protocol>,
            >,
        >,
    >
{
    /// The types of the client's handshake.
    type Handshake: ClientHandshakeTypes<AlertError: 'static, Crypto: 'static> + 'static;
    /// The client address token sink.
    type TokenSink: AddressTokenSink + 'static;
    /// The client retry policy.
    type RetryPolicy: ClientRetryPolicy + 'static;
}

impl<T, H, Tk, Rp> ClientFamily for T
where
    H: ClientHandshakeTypes<AlertError: 'static, Crypto: 'static> + 'static,
    Tk: AddressTokenSink + 'static,
    Rp: ClientRetryPolicy + 'static,
    T: V1Family + V1Choices<Side = Client<H, Tk, Rp>>,
    <T::Link as Link>::Peer: Sum + 'static,
    <T::Link as Link>::ConnectBesideError: Display,
    Client<H, Tk, Rp>: CommonSide<
            Exporter = Exporter<<H as ClientHandshakeTypes>::Crypto>,
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            AlertError = <H as ClientHandshakeTypes>::AlertError,
        > + Side<Own = ClientOnlyState<Tk, Rp>, Start = ClientOnlyStart<Tk, Rp>>
        + StateSide<
            NewTokens = NoNewTokens,
            OwnZeroRttKeys<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            > = ZeroRttSending<
                <T as StateMakerChoices>::Crypto,
                sakuya_connection::protocol::VersionOf<Protocol>,
            >,
        >,
{
    type Handshake = H;
    type TokenSink = Tk;
    type RetryPolicy = Rp;
}

/// Bounds for ordinary `[v1::Part]` server choices.
pub trait ServerFamily:
    V1Family
    + V1Choices<Side = Server<Self::Handshake, Self::Issuer>>
    + V1Choices<
        Side: CommonSide<
            Exporter = Exporter<<Self::Handshake as ServerHandshakeTypes>::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<<Self::Handshake as ServerHandshakeTypes>::Target>,
            LayerSelection = SelectedTarget<<Self::Handshake as ServerHandshakeTypes>::Target>,
            AlertError = <Self::Handshake as ServerHandshakeTypes>::AlertError,
        > + Side<
            Own = HandshakeDoneSource,
            Start = ServerOnlyStart<Self::Issuer>,
        > + StateSide<
            NewTokens = NewTokenSource<Self::Issuer>,
            OwnZeroRttKeys<
                <Self as StateMakerChoices>::Crypto,
                InstantOf<Self>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            > = ZeroRttReceiving<
                <Self as StateMakerChoices>::Crypto,
                InstantOf<Self>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            >,
        >,
    >
{
    /// The types of the server's handshake.
    type Handshake: ServerHandshakeTypes<
            AlertError: 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static;
    /// The server address token issuer.
    type Issuer: ConnectionNewTokenIssuer<<Self::Link as Link>::Peer> + 'static;
}

impl<T, H, Ti> ServerFamily for T
where
    H: ServerHandshakeTypes<
            AlertError: 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T: V1Family + V1Choices<Side = Server<H, Ti>>,
    Ti: ConnectionNewTokenIssuer<<T::Link as Link>::Peer> + 'static,
    Server<H, Ti>: CommonSide<
            Exporter = Exporter<<H as ServerHandshakeTypes>::Crypto>,
            HandshakeFacts = ServerHandshakeFacts<<H as ServerHandshakeTypes>::Target>,
            LayerSelection = SelectedTarget<<H as ServerHandshakeTypes>::Target>,
            AlertError = <H as ServerHandshakeTypes>::AlertError,
        > + Side<Own = HandshakeDoneSource, Start = ServerOnlyStart<Ti>>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            > = ZeroRttReceiving<
                <T as StateMakerChoices>::Crypto,
                InstantOf<T>,
                sakuya_connection::protocol::VersionOf<Protocol>,
            >,
        >,
{
    type Handshake = H;
    type Issuer = Ti;
}
