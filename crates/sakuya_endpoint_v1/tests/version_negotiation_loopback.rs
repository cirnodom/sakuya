//! End-to-end UDP loopback tests for QUIC v2 (RFC 9369) and Compatible
//! Version Negotiation (RFC 9368) on `sakuya_endpoint_v1`.

#![cfg(target_os = "linux")]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

use core::{
    fmt,
    future::Future,
    marker::PhantomData,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};
use std::{
    cell::RefCell,
    hash::RandomState,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshake, ClientHandshakeSettings, EarlyDataOutcome},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::SystemClock,
    engine::ResumptionScope,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, WebPkiVerifier,
        transparency::{EmbeddedSctPolicy, LogList, StaleLogListAction},
    },
};
use nitori_clock_tokio::TokioClock;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_hetero::{
    list::{List, list},
    sum::Sum,
};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    clock::InstantOf,
    part::TransportParameterPosition,
    prelude::*,
    v1::{
        self,
        advancing::version_resumption_scope,
        application_handles::connection::ConnectionHandle,
        common_choices::CommonHostChoices,
        crypto::InitialWindow,
        events::{
            ConnectionClosed, ConnectionEvents, ConnectionState, EventInitiator, EventsStart,
            KeyChange, LostPacket, NoPartEvents, PacketEvents, PlainPacket, RecoveryMetrics,
            SharedEvents, StreamDataMoved, StreamStateChange,
        },
        first_flight::DEFAULT_MAX_RETAINED_BYTES,
        receive::DropReason,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_connection_v2::{
    CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs, OnlyV2,
    OnlyV2ClientArgs, OnlyV2Part, OnlyV2ServerArgs, select_vn_version,
};
use sakuya_connection_version_negotiation::{
    self as vn, OnlyV1, OnlyV1ClientArgs, OnlyV1ServerArgs,
};
use sakuya_datagram_routing_v1::route::recognizer::{ConnectionIdGenerator, ConnectionIdLengths};
use sakuya_endpoint_v1::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        AeadNewTokenIssuer, NewTokenAddress,
    },
    choices::{EndpointChoices, PeerOf},
    client_token::{AddressTokenStore, BoundedAddressTokenStore},
    config::{
        BindingDeclarations, ClientConfig, ClientCryptoReceiveCapacities, EndpointConfig,
        ServerConnectionConfig, ServerCryptoReceiveCapacities,
    },
    endpoint::Endpoint,
    handshake::{ClientHandshakeConfig, ServerHandshakeConfig},
    incoming::InitialReceiveSettings,
    outgoing::ClientConfigOf,
    retry::{PresentedToken, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy},
    role::{
        AcceptingServer, AcceptingServerRole, ClientConnectionChoices, ConnectingClient,
        ConnectingClientRole, ServerConnectionChoices,
    },
    stateless_check::ReturnedToken,
    unmatched::{RoutingConfig, queue::QueuedReceiver},
    version_negotiation_part::{
        VersionNegotiationClientConfig, VersionNegotiationPart, VersionNegotiationServerConfig,
    },
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer, V2};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose, TransportImmediateClose};
use sakuya_test_support::{driving::HandshakeStart, pki as shared_pki};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use sakuya_var_int::VarInt;
use sakuya_wire::{parts::Lookup, version::Version};
use sakuya_wire_v1::{
    connection_id::{ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    header::{V1, VERSION as V1_VERSION},
    parameters::ParametersOf,
    stream_id::StreamId,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxIdleTimeout,
        },
    },
};
use sakuya_wire_v2::VERSION as V2_VERSION;
use sakuya_wire_version_negotiation::{VERSION_NEGOTIATION_ERROR, VersionInformation};

const DEADLINE: Duration = Duration::from_secs(5);

type Links = Sum![UdpLink<TokioClock>];
type UdpSynchronization = sakuya_sync_std::endpoint::LockingEndpointSynchronization;

// `ConnectionIdLengths` is the recognizer for CIDs, `$recognizer` is VersionRecognizer.
macro_rules! define_udp_endpoint {
    ($name:ident, $recognizer:ty) => {
        pub struct $name;

        impl EndpointChoices for $name {
            type Links = Links;
            type Clock = TokioClock;
            type Crypto = AwsLcBackend;
            type Random = AwsLcBackend;
            type WallClock = SystemClock;
            type ConnectionIds = TestConnectionIds;
            type Recognizer = ConnectionIdLengths;
            type Synchronization = UdpSynchronization;
            type VersionRecognizer = $recognizer;
        }
    };
}

define_udp_endpoint!(UdpV1, V1);
define_udp_endpoint!(UdpV2, V2);
define_udp_endpoint!(UdpV1V2, V1OrV2Recognizer);

#[derive(Clone)]
pub struct CountingConnectionIds(Arc<AtomicU64>);

type TestConnectionIds = sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator<
    CountingConnectionIds,
>;

impl ConnectionIdGenerator for CountingConnectionIds {
    type Config = Self;

    fn new(config: &Self) -> Self {
        config.clone()
    }

    fn generate(&mut self) -> (NonEmptyCid, StatelessResetToken) {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let cid = NonEmptyCid::try_from(&n.to_be_bytes()[..]).expect("eight bytes");
        let mut token = [0; 16];
        token[..8].copy_from_slice(&n.to_be_bytes());
        (cid, StatelessResetToken::new(token))
    }

    fn stateless_reset_token(_: &Self, _: &NonEmptyCid) -> Option<StatelessResetToken> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(u32);

impl fmt::Display for AppClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "application closed with {}", self.0)
    }
}

impl std::error::Error for AppClose {}

impl v1::close::ApplicationClose for AppClose {
    fn code(&self) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
        sakuya_wire_v1::application_error::ApplicationErrorCode::new(VarInt::from_u32(self.0))
    }
}

#[path = "version_negotiation_loopback/support.rs"]
mod support;
use support::*;

// ---- choices, compositions, and roles ----

type ServerChoicesV1 =
    ServerConnectionChoices<UdpV1, ObservedHost, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type ServerChoicesV2 =
    ServerConnectionChoices<UdpV2, ObservedHost, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type ServerChoicesCompat =
    ServerConnectionChoices<UdpV1V2, ObservedHost, ServerStarts, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoicesV1 = ClientConnectionChoices<
    UdpV1,
    ObservedHost,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;
type ClientChoicesV2 = ClientConnectionChoices<
    UdpV2,
    ObservedHost,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;
type ClientChoicesCompat = ClientConnectionChoices<
    UdpV1V2,
    ObservedHost,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;

struct ServerPureV1Comp;
struct ServerOnlyV1Comp;
struct ServerOnlyV2Comp;
struct ServerCompatComp;
struct ClientPureV1Comp;
struct ClientOnlyV1Comp;
struct ClientOnlyV2Comp;
struct ClientCompatComp;

sakuya_connection::composition!(impl Send for ServerPureV1Comp: ServerChoicesV1 => sakuya_v1_test_server);
sakuya_connection::composition!(
    impl Send for ServerOnlyV1Comp: server ServerChoicesV1,
    [vn::Part<OnlyV1>]
);
sakuya_connection::composition!(impl Send for ServerOnlyV2Comp: server ServerChoicesV2, [OnlyV2Part]);
sakuya_connection::composition!(
    impl Send for ServerCompatComp: server ServerChoicesCompat,
    [CompatibleV1V2Part]
);

sakuya_connection::composition!(impl Send for ClientPureV1Comp: ClientChoicesV1 => sakuya_v1_test_client);
sakuya_connection::composition!(
    impl Send for ClientOnlyV1Comp: client ClientChoicesV1,
    [vn::Part<OnlyV1>]
);
sakuya_connection::composition!(impl Send for ClientOnlyV2Comp: client ClientChoicesV2, [OnlyV2Part]);
sakuya_connection::composition!(
    impl Send for ClientCompatComp: client ClientChoicesCompat,
    [CompatibleV1V2Part]
);

type PartsPureV1 = List![v1::Part];
type PartsOnlyV1 = List![VersionNegotiationPart<OnlyV1>];
type PartsOnlyV2 = List![VersionNegotiationPart<OnlyV2>];
type PartsCompat = List![VersionNegotiationPart<CompatibleV1V2>];

type ServerPureV1 =
    AcceptingServer<ServerPureV1Comp, PartsPureV1, ServerStarts, AeadAddressTokens<AwsLcBackend>>;
type ServerOnlyV1 =
    AcceptingServer<ServerOnlyV1Comp, PartsOnlyV1, ServerStarts, AeadAddressTokens<AwsLcBackend>>;
type ServerOnlyV2 =
    AcceptingServer<ServerOnlyV2Comp, PartsOnlyV2, ServerStarts, AeadAddressTokens<AwsLcBackend>>;
type ServerCompat =
    AcceptingServer<ServerCompatComp, PartsCompat, ServerStarts, AeadAddressTokens<AwsLcBackend>>;

type ClientPureV1 = ConnectingClient<
    ClientPureV1Comp,
    PartsPureV1,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;
type ClientOnlyV1 = ConnectingClient<
    ClientOnlyV1Comp,
    PartsOnlyV1,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;
type ClientOnlyV2 = ConnectingClient<
    ClientOnlyV2Comp,
    PartsOnlyV2,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;
type ClientCompat = ConnectingClient<
    ClientCompatComp,
    PartsCompat,
    ClientStarts,
    WatchedAddressTokens,
    ContinueOnRetry,
>;

// ---- endpoint & config builders ----

fn thresholds() -> LossThresholds {
    LossThresholds::recommended(Duration::from_millis(1)).unwrap()
}

fn aead_tokens() -> AeadAddressTokens<AwsLcBackend> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::generate(&AwsLcBackend).unwrap(),
        AddressTokenLifetimes::default(),
        Default::default(),
    )
    .unwrap()
}

fn endpoint_config<E>() -> EndpointConfig<E>
where
    E: EndpointChoices<
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
        >,
{
    EndpointConfig {
        clock: TokioClock,
        crypto: AwsLcBackend,
        random: AwsLcBackend,
        wall_clock: SystemClock,
        connection_ids:
            sakuya_endpoint_v1::issuer::generator::DeduplicatingConnectionIdGenerator::new(
                CountingConnectionIds(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
                sakuya_endpoint_v1::issuer::generator::ConnectionIdLimits {
                    total: core::num::NonZeroUsize::new(1024).unwrap(),
                    attempts: core::num::NonZeroUsize::new(1).unwrap(),
                },
            ),
        recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
    }
}

fn server_conn_capacities() -> ServerCryptoReceiveCapacities {
    ServerCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 4096,
    }
}

fn client_conn_capacities() -> ClientCryptoReceiveCapacities {
    ClientCryptoReceiveCapacities {
        initial: 16 * 1024 + 4,
        handshake: 64 * 1024 + 4,
        one_rtt: 16 * 1024 + 4,
    }
}

macro_rules! base_v1_config {
    ($events:expr) => {{
        let mut parameters = TransportParameters::<Vec<u8>>::new();
        parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).unwrap());
        parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
        parameters.set(InitialMaxData::new(VarInt::from_u32(16 << 20)));
        parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(
            4 << 20,
        )));
        parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
            4 << 20,
        )));
        parameters.set(InitialMaxStreamDataUni::new(VarInt::from_u32(1 << 20)));
        parameters.set(InitialMaxStreamsBidi::new(
            sakuya_wire_v1::stream_count::StreamCount::new(100).unwrap(),
        ));
        parameters.set(InitialMaxStreamsUni::new(
            sakuya_wire_v1::stream_count::StreamCount::new(100).unwrap(),
        ));
        sakuya_endpoint_v1::v1::ConnectionConfig {
            transport_parameters: parameters.known,
            events: ObservedEventsConfig($events),
            ..Default::default()
        }
    }};
}

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} timed out after {DEADLINE:?}"))
}

fn bind() -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::default(),
        )
        .expect("loopback socket binds")
}

#[path = "version_negotiation_loopback/host.rs"]
mod host;

struct ServerPlan<C> {
    connection: C,
    routing: RoutingConfig,
    tokens: host::Tokens,
    policy: TestRetryPolicy,
}

macro_rules! server_plan {
    ($starts:expr, $capacities:expr, $loss:expr, $parts:expr, $tokens:expr, $policy:expr $(,)?) => {
        ServerPlan {
            connection: ServerConnectionConfig::new($starts, $capacities, $loss, $parts).unwrap(),
            routing: RoutingConfig::default(),
            tokens: $tokens,
            policy: $policy,
        }
    };
}

type ServerSettings<E, S> = ServerConnectionConfig<
    <S as AcceptingServerRole<E>>::Choices,
    <S as AcceptingServerRole<E>>::Parts,
    <S as AcceptingServerRole<E>>::Handshake,
>;

struct RunningServer<E: EndpointChoices, C>
where
    host::Tokens: AddressTokens<PeerOf<E>>,
{
    endpoint: Endpoint<E>,
    attempts: host::Attempts<E>,
    connection: C,
    address: SocketAddr,
    service: tokio::task::JoinHandle<()>,
    driver: tokio::task::JoinHandle<()>,
}

fn spawn_server<E, S>(
    plan: ServerPlan<ServerSettings<E, S>>,
    declarations: BindingDeclarations,
) -> RunningServer<E, ServerSettings<E, S>>
where
    E: EndpointChoices<
            Links = Links,
            Unmatched = QueuedReceiver<E>,
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
            Synchronization = UdpSynchronization,
        >,
    S: AcceptingServerRole<E, Tokens = host::Tokens>,
{
    let host::Listening {
        endpoint,
        attempts,
        service,
    } = host::listen(
        endpoint_config::<E>(),
        plan.routing,
        plan.tokens,
        plan.policy,
    );
    let service = tokio::task::spawn_local(service);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, declarations)
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    RunningServer {
        endpoint,
        address,
        attempts,
        connection: plan.connection,
        service,
        driver,
    }
}

type SpawnedClient<E, C> = (
    Endpoint<E>,
    sakuya_endpoint_v1::endpoint::BindingHandle<UdpBinding<TokioClock>, E>,
    ClientConfigOf<C, E>,
    tokio::task::JoinHandle<()>,
);

fn spawn_client<E, C>(config: ClientConfigOf<C, E>) -> SpawnedClient<E, C>
where
    E: EndpointChoices<
            Links = Links,
            Unmatched = QueuedReceiver<E>,
            Clock = TokioClock,
            Crypto = AwsLcBackend,
            Random = AwsLcBackend,
            WallClock = SystemClock,
            ConnectionIds = TestConnectionIds,
            Recognizer = ConnectionIdLengths,
            Synchronization = UdpSynchronization,
        >,
    C: ConnectingClientRole<E>,
{
    let endpoint = host::client(endpoint_config::<E>());
    let (handle, driver) = endpoint
        .add_connect_only_binding(bind(), BindingDeclarations::default())
        .unwrap();
    let driver = tokio::task::spawn_local(async move {
        let _ = driver.await;
    });
    (endpoint, handle, config, driver)
}

/// What a server connection made with `$config` runs its handshake with.
macro_rules! server_tls {
    ($config:expr) => {{
        let starts = $config.handshake();
        HandshakeStart::new(
            ServerHandshakeConfig::start(starts),
            ServerHandshakeConfig::limits(starts),
        )
    }};
}

/// What a connection to `example.com` made with `$config` runs its
/// handshake with.
macro_rules! client_tls {
    ($config:expr) => {{
        let starts = $config.handshake();
        HandshakeStart::new(
            ClientHandshakeConfig::start(
                starts,
                &ServerTarget::from_host_name("example.com").unwrap(),
            ),
            ClientHandshakeConfig::limits(starts),
        )
    }};
}

macro_rules! drive_connection {
    ($started:expr, $tls:expr) => {{
        let shared = sakuya_test_support::driving::share($started, $tls, |driver| {
            Rc::new(RefCell::new(driver))
        });
        let handle = ConnectionHandle::new(shared.connection);
        let driver = tokio::task::spawn_local(shared.driver);
        (handle, driver)
    }};
}

macro_rules! exchange_bidi_streams {
    ($client_conn:expr, $server_conn:expr) => {{
        use sakuya_connection::v1::application_handles::{
            established_layer::{AcceptStreams as _, OpenStreams as _},
            stream::StreamWrite as _,
        };
        let client_layer = within("client established", $client_conn.established())
            .await
            .expect("client established");
        let server_layer = within("server established", $server_conn.established())
            .await
            .expect("server established");

        let (mut cw, mut cr) = within("client open_bi", client_layer.open_bi())
            .await
            .expect("open_bi");

        within(
            "client writes request",
            cw.write_all_unpin(Bytes::from_static(b"hello-quic-v2"), ()),
        )
        .await
        .unwrap();
        cw.close().unwrap();

        let (mut sw, mut sr) = within("server accept_bi", server_layer.accept_bi())
            .await
            .expect("accept_bi");

        let mut received = Vec::new();
        while let Some(chunk) = within(
            "server reads",
            sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap()),
        )
        .await
        .unwrap()
        {
            received.extend_from_slice(chunk.chunk.as_ref());
        }
        assert_eq!(received, b"hello-quic-v2");

        within(
            "server writes response",
            sw.write_all_unpin(Bytes::from_static(b"ack-from-server"), ()),
        )
        .await
        .unwrap();
        sw.close().unwrap();

        let mut reply = Vec::new();
        while let Some(chunk) = within(
            "client reads",
            cr.read_chunk_unpin(NonZeroUsize::new(64).unwrap()),
        )
        .await
        .unwrap()
        {
            reply.extend_from_slice(chunk.chunk.as_ref());
        }
        assert_eq!(reply, b"ack-from-server");
    }};
}

/// What the tests read a first ClientHello with: the window the default
/// parser asks for, and otherwise what a connection has by default.
fn receive_settings() -> InitialReceiveSettings {
    let window = InitialWindow::server_message_requirement(&MessageLimits::default());
    InitialReceiveSettings {
        window: InitialWindow::check(window, window).unwrap(),
        max_ack_ranges: MaxAckRanges::DEFAULT,
        max_held_inputs: 16,
        max_held_input_bytes: 256 << 10,
        keep_first_flight_layout: false,
        max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
    }
}

#[path = "version_negotiation_loopback/admitted_version.rs"]
mod admitted_version;
#[path = "version_negotiation_loopback/basic_and_compatible.rs"]
mod basic_and_compatible;
#[path = "version_negotiation_loopback/incompatible_vn.rs"]
mod incompatible_vn;
#[path = "version_negotiation_loopback/security_regressions.rs"]
mod security_regressions;
#[path = "version_negotiation_loopback/stateless_v2.rs"]
mod stateless_v2;
#[path = "version_negotiation_loopback/tokens_and_resumption.rs"]
mod tokens_and_resumption;
