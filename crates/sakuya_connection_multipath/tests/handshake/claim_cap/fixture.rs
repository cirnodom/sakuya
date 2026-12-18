//! Test fixture with an external protocol part and per-path routed CID delivery.

use core::{fmt, marker::PhantomData};
use std::{cell::RefCell, rc::Rc, sync::Arc};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    call::Composition,
    driver::{Driver, ExternalAuthority, ViewField},
    id::Numbered,
    need::Cap,
    nitori_hetero::{List, list, sum::Sum0},
    part,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver, PartKeeps, RetainPart, Retained},
    connection_id::local::{ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId},
    dispatch::FrameFieldsErrorPart,
    error::{ConnectionErrorPart, ConnectionErrorsOf},
    frame_source::{FrameSourcePart, PacketKind},
    protocol::{Protocol, ProtocolStep},
    send_strategy::SendIntentPart,
    start::{PartStart, PartStarts},
    v1::{
        self, Choices,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::{CloseReasonRecord, TransportClose},
        confirmation::HandshakeConfirmation,
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer, delivery::PathDelivery},
        crypto::CryptoReceiveCapacities,
        events::SharedEventsPart,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as multipath, MultipathChoices, MultipathConnectionArgs};
use sakuya_datagram_routing_v1::{
    claim::{
        finish::ReleaseUnclaimed,
        queue::{
            DatagramDeliveryQueue as _, RefCellDatagramDeliveryPoster, RefCellDatagramDeliveryQueue,
        },
    },
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex as _},
    },
};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, List0};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    frame::set::{FrameKind, FrameSetPart, FrameTypeValues},
    header::VERSION,
    parameters::{KeyedParameter, ParameterOffset, ParametersPart},
    role::Role,
    stream_count::StreamCount,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameterSpace, TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

use super::super::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, TestClock, TestLink, TestLinkId, TestReceiver,
    advance_to, arrived, cid, common, first_local,
    fixtures::{
        ClientEngine, Datagram, Posting, RECEIVE_AREA_BYTES, ServerEngine, Target,
        client_capacities, client_engine, link, server_capacities, server_engine, tls_clock,
    },
    ms, native_link,
};

pub mod mock_ext {
    use super::*;
    use bytes::Buf;
    use nitori_bytes::SplitTo;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MockAuth;

    #[derive(Debug, Numbered)]
    pub struct Part;

    impl ExternalAuthority for Part {
        type Authority = MockAuth;
    }

    pub use crate::__mock_ext_part_entry as Part;

    #[derive(Debug)]
    pub struct MockExtError;

    impl fmt::Display for MockExtError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("mock extension error")
        }
    }

    impl core::error::Error for MockExtError {}

    impl TransportClose for MockExtError {
        fn code(&self) -> TransportErrorCode {
            TransportErrorCode::INTERNAL_ERROR
        }

        fn frame_type(&self) -> Option<VarInt> {
            None
        }
    }

    impl<T, P> PartKeeps<T, P> for Part {
        type Remains = ();
    }

    impl<T, P, Q: Composition> RetainPart<T, P, Q> for Part {
        fn retain(_: &mut Driver<Q>) -> Retained<()> {
            Retained::new()
        }
    }

    impl<L> ConnectionErrorPart<L> for Part {
        type ConnectionError = MockExtError;
    }

    pub struct WithMockExt<Prev>(PhantomData<fn() -> Prev>);

    impl<Prev: Protocol> Protocol for WithMockExt<Prev> {
        type Version = Prev::Version;
        type StreamResets = Prev::StreamResets;
        type LogicalPath = Prev::LogicalPath;
        type OneRttProtection = Prev::OneRttProtection;
        type ApplicationAck = Prev::ApplicationAck;
        type ConnectionIdFrames = Prev::ConnectionIdFrames;
    }

    impl<Prev: Protocol> ProtocolStep<Prev> for Part {
        type Output = WithMockExt<Prev>;
    }

    impl SharedEventsPart for Part {
        type SharedEvent = !;
    }

    impl ParametersPart<TransportParameterSpace> for Part {
        type Parameters = List0;
    }

    impl<P: KeyedParameter<Space = TransportParameterSpace>>
        ParameterOffset<TransportParameterSpace, P> for Part
    {
        type Offset = List0;
        type LocalIndex = In<0>;
    }

    impl SendIntentPart for Part {
        type SendIntents = Sum0;
        type FrameSources = List0;

        fn intent_item(intent: &Sum0) -> Sum0 {
            match *intent {}
        }
    }

    impl<K: PacketKind> FrameSourcePart<K> for Part {
        fn item(intent: &Sum0) -> Option<Sum0> {
            match *intent {}
        }
    }

    impl<T, P> PartStart<T, P> for Part {}

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum EmptyFrameKind {}

    impl FrameKind for EmptyFrameKind {
        fn can_appear_in(self, _: EncryptionLevel) -> bool {
            match self {}
        }

        fn is_ack_eliciting(self) -> bool {
            match self {}
        }

        fn counts_in_flight(self) -> bool {
            match self {}
        }

        fn is_probing(self) -> bool {
            match self {}
        }

        fn receivable_by(self, _: Role) -> bool {
            match self {}
        }
    }

    impl FrameSetPart for Part {
        type Run<D> = Sum0;
        type Kind = EmptyFrameKind;
        type TypeValue = Sum0;
        type FieldsError = MockExtError;

        const FRAME_TYPE_VALUES: &'static FrameTypeValues = &FrameTypeValues::new(&[]);

        fn type_value_of(_: VarInt) -> Option<Sum0> {
            None
        }

        fn kind_of(type_value: Sum0) -> EmptyFrameKind {
            match type_value {}
        }

        fn run_kind<D>(run: &Sum0) -> EmptyFrameKind {
            match *run {}
        }

        fn read_run<S: Buf + SplitTo>(_: &mut S, type_value: Sum0) -> Result<Sum0, MockExtError> {
            match type_value {}
        }
    }

    impl<L> FrameFieldsErrorPart<L> for Part {
        fn fields_error(error: MockExtError) -> MockExtError {
            error
        }
    }

    pub struct MockExtDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

    impl<T, P> Numbered for MockExtDriverPart<T, P> {
        type Number = <Part as Numbered>::Number;
    }

    part! {
        pub impl<T, P, L> nitori_driver::component::Part<L> for MockExtDriverPart<T, P>
        where
            T: Choices,
            P: sakuya_connection::share::LogicalPathKeys
                + PartStarts<T, P>
                + ConnectionErrorsOf
                + 'static,
        {
            type Args = ();
            type Contributions = List![];
            components [];
        }
    }

    #[allow(
        unused_imports,
        reason = "driver declarations are read by composition!"
    )]
    pub mod driver_declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::MockExtDriverPart;
    }
}

pub type RouteRegistration = HashMapRouteEntryRegistration<Target, (), std::hash::RandomState>;

pub struct RoutedIssuer {
    index: HashMapRouteIndex<Target, (), std::hash::RandomState>,
    initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
    regs: Vec<RouteRegistration>,
    prefix: u8,
    next: u8,
}

impl RoutedIssuer {
    fn new(
        routing: &Routing,
        initial_poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
        prefix: u8,
    ) -> LocalConnectionIdIssuer<Self> {
        LocalConnectionIdIssuer::new(
            Self {
                index: routing.router.index().clone(),
                initial_poster,
                regs: Vec::new(),
                prefix,
                next: 0,
            },
            Some(()),
        )
    }

    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the in-memory routing domain runs on the test thread"
    )]
    fn issue_to(
        &mut self,
        poster: RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
    ) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or(ConnectionIdGenerationError::Exhausted)?;
        let id = NonEmptyCid::new(cid(&[self.prefix, self.next, 0, 0, 0, 0, 0, 0]))
            .expect("non-empty 8-byte CID");
        let token = StatelessResetToken::new([self.prefix.wrapping_add(self.next); 16]);
        let reg = self.index.register(
            RouteMatcher::new(MatchAssociation::LocalCid(id), PacketForms::ALL, VERSION),
            Arc::new(Posting(poster)) as Arc<Target>,
        );
        self.regs.push(reg);
        Ok(IssuedConnectionId {
            id,
            token,
            registration: (),
        })
    }
}

impl ConnectionIdIssuer for RoutedIssuer {
    type Registration = ();

    fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        let poster = self.initial_poster.clone();
        self.issue_to(poster)
    }
}

pub struct RoutedDelivery(RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>);

impl PathDelivery<TestReceiver, RoutedIssuer> for RoutedDelivery {
    fn new_receiver(_: &RoutedIssuer) -> Option<TestReceiver> {
        Some(RefCellDatagramDeliveryQueue::new(RECEIVE_AREA_BYTES).expect("valid queue capacity"))
    }

    fn for_receiver(receiver: &TestReceiver) -> Self {
        Self(receiver.poster())
    }

    fn issue(
        &self,
        issuer: &mut RoutedIssuer,
    ) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        issuer.issue_to(self.0.clone())
    }
}

pub struct ExtChoices<S>(PhantomData<fn() -> S>);

impl<S: 'static> ConnectionChoices for ExtChoices<S> {
    type Clock = TestClock;
    type Link = TestLink;
}

impl<S: v1::Side + 'static> v1::common_choices::V1Choices for ExtChoices<S> {
    type Side = S;
    type Host = Self;
}

impl<S: 'static> v1::state_choices::StateMakerChoices for ExtChoices<S> {
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = RoutedIssuer;
}

impl<S: 'static> v1::MakerChoices for ExtChoices<S> {
    type SocketLinkConnector = ();
    type Receiver = TestReceiver;
    type PathDelivery = RoutedDelivery;
}

impl<S: 'static> v1::common_choices::CommonHostChoices<Self> for ExtChoices<S> {
    type ApplicationError = common::AppClose;
    type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
        sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<L> = common::events::RecordingEvents;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;
}

impl<S: 'static> v1::state_choices::StateHostChoices<Self> for ExtChoices<S> {
    type CryptoSendBuffer = sakuya_connection::v1::crypto::send::OffsetMapCryptoSendBuffer;
    type NoViablePathPolicy<K: sakuya_connection::layer::LogicalPathKey> =
        sakuya_connection::v1::path_availability::CloseWithoutPath;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

impl<S: 'static> MultipathChoices for ExtChoices<S> {}

pub type ExtClientChoices =
    ExtChoices<v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry>>;
pub type ExtServerChoices = ExtChoices<v1::Server<ServerEngine, common::TestNewTokenIssuer>>;

pub type ExtParts = sakuya_wire::parts::List![v1::Part, multipath::Part, mock_ext::Part];

pub struct ExtClientComp;
sakuya_connection::composition!(
    impl for ExtClientComp: client ExtClientChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

pub struct ExtServerComp;
sakuya_connection::composition!(
    impl for ExtServerComp: server ExtServerChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

pub struct ExtConnected {
    pub client: Rc<RefCell<ConnectionDriver<ExtClientComp>>>,
    pub server: Rc<RefCell<ConnectionDriver<ExtServerComp>>>,
    pub client_routing: Routing,
    pub server_routing: Routing,
    pub client_link: TestLinkId,
    pub server_link: TestLinkId,
    pub client_outer: common::Outer,
    pub server_outer: common::Outer,
}

#[allow(clippy::too_many_arguments)]
fn ext_args<T, P: sakuya_connection::share::LogicalPathKeys>(
    handshake: HandshakeStart<<T::Side as v1::Side>::Tls>,
    side: <T::Side as v1::Side>::Start,
    validation: AddressValidation,
    crypto_receive: CryptoReceiveCapacities,
    first_flight: FirstFlight<T>,
    receiver: TestReceiver,
    routing: &Routing,
    issuer: LocalConnectionIdIssuer<RoutedIssuer>,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P>
where
    T: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            SocketLinkConnector = (),
            ResetTokenRegistry = common::TestResetTokenRegistry,
            ConnectionIdIssuer = RoutedIssuer,
            Host: v1::HostChoices<
                T,
                ConnectionIdFactory = common::TestConnectionIdFactory,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("stream count"),
    ));
    parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"));
    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&CLIENT_DCID),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts { validation },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(ms(1)).expect("1ms thresholds"),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            connection_id_factory:
                sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: routing.reset_tokens.clone(),
            local_connection_id_issuer: issuer,
            first_local_connection_id,
        },
        handshake,
        side,
        socket_link_connector: (),
        first_flight,
        initial_receiver: InitialPathReceiver::new(receiver),
        max_datagrams_per_poll: core::num::NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: core::num::NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

pub fn connect_with_ext(
    client_mp: MultipathConnectionArgs,
    server_mp: MultipathConnectionArgs,
) -> ExtConnected {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_issuer = RoutedIssuer::new(&client_routing, client_receiver.poster(), 0xc0);
    let mut client = <ExtClientComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ExtClientChoices, ExtParts>(
                HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_receiver,
                &client_routing,
                client_issuer,
                first_local(&CLIENT_CID, 0xc1),
            ),
            client_mp,
            (),
        ],
        PathId::ZERO,
        TestLink(client_link.clone()),
    );
    let client_outer = common::Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_issuer = RoutedIssuer::new(&server_routing, server_receiver.poster(), 0x50);
    let server = <ExtServerComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ExtServerChoices, ExtParts>(
                HandshakeStart::new(server_engine(&clock), MessageLimits::default()),
                ServerOnlyStart::new(common::TestNewTokenIssuer),
                AddressValidation::NotValidated,
                server_capacities(),
                FirstFlight::Datagrams(first_flight),
                server_receiver,
                &server_routing,
                server_issuer,
                first_local(&SERVER_CID, 0x5e),
            ),
            server_mp,
            (),
        ],
        PathId::ZERO,
        TestLink(server_link.clone()),
    );
    let server_outer = common::Outer::new();

    let client = Rc::new(RefCell::new(client));
    let server = Rc::new(RefCell::new(server));

    for tick in 0..3000 {
        advance_to(ms(tick));
        {
            let mut s = server.borrow_mut();
            native_link::poll_and_deliver(&server_outer, &mut *s, &client_routing, &client_link);
        }
        {
            let mut c = client.borrow_mut();
            native_link::poll_and_deliver(&client_outer, &mut *c, &server_routing, &server_link);
        }
        let c_done = {
            let mut c = client.borrow_mut();
            c.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtClientChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            c.lend::<
                sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        let s_done = {
            let mut s = server.borrow_mut();
            s.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtServerChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            s.lend::<
                sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        if c_done && s_done {
            common::take_sent();
            common::take_sent_markings();
            return ExtConnected {
                client,
                server,
                client_routing,
                server_routing,
                client_link,
                server_link,
                client_outer,
                server_outer,
            };
        }
    }
    panic!("ext handshake did not confirm");
}
