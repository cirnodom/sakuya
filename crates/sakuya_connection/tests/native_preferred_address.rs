//! Preferred-address migration through the v1 driver's logical-path call.

#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

mod common;
#[allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "composition! generates the constructors and concrete loan types"
)]
#[path = "native_preferred_address/composition.rs"]
mod composition;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only the driver construction fixtures are needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::{list, list_pat};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_id::DestinationConnectionIdStrategy,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath,
        SendSide,
    },
    role::{LinkPathInitialRole, derive_link_path_role},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::LocalCloseCause,
        connection_ids::{FirstLocalConnectionId, ResetTokenRegistrarOf},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
        socket_link_connector::SocketLinkConnector,
    },
};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
        preferred_address::{PreferredAddress, PreferredAddressFamilies},
        stateless_reset_token::StatelessResetToken as ResetTokenParameter,
    },
};

handshake_args!();

const PREFERRED_ID: &[u8; 8] = b"prefer01";
const PREFERRED_TOKEN: [u8; 16] = [0x2b; 16];

choices!(
    pub MigrationClient,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry>,
    events::RecordingEvents,
    socket_link_connector = TestConnector
);

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<MigrationClient, Parts>;
type Path = LogicalPath<MigrationClient, Parts>;
type LinkNode = LinkPath<MigrationClient, Parts>;

// The migration tests fire both points. Keep the ordinary client's selection
// and make any accidental registration observable.
pub struct UnobservedMigration;
impl sakuya_v1_test_client::ClientFixture for UnobservedMigration {
    type Client = MigrationClient;
    type Observe = <MigrationClient as sakuya_v1_test_client::ClientFixture>::Observe;

    fn confirmed(_: &v1::confirmation::HandshakeConfirmation) {
        panic!("the migration client must not observe confirmation");
    }

    fn closed(_: &v1::close::CloseReasonRecord<v1::CloseCauseOf<MigrationClient, Parts>>) {
        panic!("the migration client must not observe closure");
    }
}
pub type MigrationChoices = sakuya_v1_test_client::Composition<UnobservedMigration>;

// An accepting socket need not support outbound connections.
#[derive(Default)]
struct AcceptOnlyConnector(Rc<()>);

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    events::RecordingEvents,
    socket_link_connector = AcceptOnlyConnector
);

#[test]
fn a_server_lends_the_supplied_connector_without_requiring_connect() {
    use nitori_driver::need::Ref;
    use v1::socket_link_connector::ConnectionSocketLinkConnector;

    type ServerRoot = Connection<ServerChoices, Parts>;
    type Connector = ConnectionSocketLinkConnector<AcceptOnlyConnector>;

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let args = server_driver_args!(Parts);
    let supplied = Rc::clone(&args.socket_link_connector.0);
    let mut server = sakuya_v1_test_server::connection::<ServerChoices>(
        TestClock,
        list![args],
        SoleLogicalPath,
        TestLink(link()),
    );
    let root = KeyAddress::<ServerRoot, ServerRoot>::here();
    assert_eq!(
        server.lend::<_, Ref<Connector>, _>(&root, |component| {
            Rc::ptr_eq(&component.connector().0, &supplied)
        }),
        Ok(Some(true)),
    );
}

#[test]
fn connection_socket_link_connector_connects_beside_link_clone() {
    use nitori_driver::need::{Mut, Ref};
    use nitori_hetero::List;
    use sakuya_connection::{
        kind::LinkEntry,
        v1::{link::LinkClone, socket_link_connector::ConnectionSocketLinkConnector},
    };

    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let peer: SocketAddr = "192.0.2.99:4433".parse().unwrap();
    let (mut driver, initial_link) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let entry_addr = KeyAddress::<Root, Root>::child::<LinkEntry<MigrationClient, Parts>, _>(
        initial_link.clone(),
    );
    let attempt = driver
        .lend::<_, List![
            Mut<ConnectionSocketLinkConnector<TestConnector>>,
            Ref<LinkClone<TestLink>>,
        ], _>(&entry_addr, |list_pat![conn_connector, beside]| {
            conn_connector.connect_beside(beside, peer)
        })
        .unwrap()
        .unwrap();
    drop(attempt);

    assert_eq!(connector.0.borrow().attempts, vec![(initial_link, peer)]);
}

#[derive(Default)]
struct ConnectControl {
    attempts: Vec<(TestLinkId, SocketAddr)>,
    results: VecDeque<Result<TestLink, &'static str>>,
    waker: Option<Waker>,
    polls: usize,
    drops: usize,
}

#[derive(Clone, Default)]
pub struct TestConnector(Rc<RefCell<ConnectControl>>);

pub struct ConnectAttempt(Rc<RefCell<ConnectControl>>);

impl SocketLinkConnector<TestLink> for TestConnector {
    type Error = &'static str;
    type Connect = ConnectAttempt;

    fn connect_beside(&self, beside: &TestLink, address: SocketAddr) -> Self::Connect {
        self.0
            .borrow_mut()
            .attempts
            .push((beside.0.clone(), address));
        ConnectAttempt(self.0.clone())
    }
}

impl Future for ConnectAttempt {
    type Output = Result<TestLink, &'static str>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut control = self.0.borrow_mut();
        control.polls += 1;
        match control.results.pop_front() {
            Some(result) => Poll::Ready(result),
            None => {
                control.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Drop for ConnectAttempt {
    fn drop(&mut self) {
        let mut control = self.0.borrow_mut();
        control.drops += 1;
        control.waker = None;
    }
}

fn client(
    connector: &TestConnector,
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let original = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let mut args = args::<MigrationClient, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    args.socket_link_connector = connector.clone();
    let (start, args) = args.into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<MigrationChoices, _, _>(
        TestClock,
        list![start],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    driver
        .run_scoped::<Root, composition::QueuePaths, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                initial.path.request(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                initial.link.request(
                    SoleLogicalPath,
                    original.clone(),
                    LinkPathStart {
                        link: TestLink(original.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                ),
            ));
        })
        .unwrap()
        .unwrap();
    let open = sakuya_connection::kind::Open::<MigrationClient, Parts>::at();
    driver
        .run_scoped::<_, composition::LearnPeerParameters, _>(&open, |phases| {
            let mut params = TransportParameters::<Vec<u8>>::new();
            params.set(PreferredAddress {
                addresses,
                connection_id: NonEmptyCid::new(cid(PREFERRED_ID)).unwrap(),
                stateless_reset_token: StatelessResetToken::new(PREFERRED_TOKEN),
            });
            if let Some(token) = handshake_token {
                params.set(ResetTokenParameter::new(token));
            }
            let ((), notify) = phases.next(|peer| {
                assert!(peer.receive(params.known).is_some());
            });
            let ((), _) = notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    (driver, original)
}

fn confirm(driver: &mut Driver<MigrationChoices>) {
    driver
        .run_scoped::<Root, composition::ConfirmHandshake, _>(&KeyAddress::here(), |phases| {
            let (state, steps) = phases.next(|state| state);
            assert_eq!(
                state,
                sakuya_connection::v1::confirmation::HandshakeConfirmation::NotConfirmed
            );
            let (_, steps) = steps.next(|mut fire| fire.fire(()));
            steps.next(|requests| {
                requests.push(nitori_driver::request::NodeRequest::new(
                    KeyAddress::here(),
                    sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                ))
            });
        })
        .unwrap()
        .unwrap();
}

fn close(driver: &mut Driver<MigrationChoices>) {
    driver
        .run_scoped::<Root, composition::RecordClose, _>(&KeyAddress::here(), |phases| {
            let reason =
                CloseReason::Local(Arc::new(LocalCloseCause::Application(common::AppClose(7))));
            let ((), notify) = phases.next(|record| assert!(record.record(reason).is_some()));
            let ((), _) = notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
}

fn link_path(
    driver: &mut Driver<MigrationChoices>,
    id: &TestLinkId,
) -> Option<(LinkPathRoleKind, bool, bool)> {
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(id.clone()),
    );
    driver
        .run_scoped::<LinkNode, composition::InspectLinkPath, _>(
            &path,
            |list_pat![
                link, sides, expiry, recovery, open, sending, validation, migration
            ]| {
                let role = derive_link_path_role(
                    &link,
                    sides.and_then(|active| active.link()),
                    sides.is_some(),
                    recovery.is_some(),
                    expiry.is_settling(),
                    open.is_some(),
                    sending.is_some(),
                );
                (
                    role,
                    validation.is_some_and(|v| v.is_due()),
                    migration.awaits_validation(),
                )
            },
        )
        .unwrap()
}

fn preferred_id_is_offered(driver: &mut Driver<MigrationChoices>, link: &TestLinkId) -> bool {
    let side = SendSide::<MigrationClient, Parts>::at(SoleLogicalPath);
    driver
        .run_scoped::<SendSide<MigrationClient, Parts>, composition::InspectConnectionIds, _>(
            &side,
            |ids| {
                DestinationConnectionIdStrategy::<
                    TestLinkId,
                    Duration,
                    ResetTokenRegistrarOf<MigrationClient>,
                >::offer(ids.destination(), link)
                .any(|offered| offered.sequence == 1 && offered.id == cid(PREFERRED_ID))
            },
        )
        .unwrap()
        .unwrap()
}

#[test]
fn confirmation_starts_connect_and_failure_retries_before_starting_a_candidate() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let v6 = "[2001:db8::1]:4433".parse().unwrap();
    let candidate = link();
    connector
        .0
        .borrow_mut()
        .results
        .push_back(Err("binding unavailable"));
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Both(v4, v6), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    assert!(connector.0.borrow().attempts.is_empty());
    assert!(preferred_id_is_offered(&mut driver, &original));
    let wakes = outer.wakes();
    confirm(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        connector.0.borrow().attempts,
        [(original.clone(), v4.into()), (original.clone(), v6.into())]
    );
    assert!(link_path(&mut driver, &candidate).is_none());
    let failures: Vec<_> = events::recorded(Role::Client)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::PreferredAddressConnectFailed { .. }
            )
        })
        .collect();
    assert_eq!(
        failures,
        [events::Recorded::PreferredAddressConnectFailed {
            address: v4.into(),
            reason: "binding unavailable".into(),
        }]
    );

    let waker = {
        let mut control = connector.0.borrow_mut();
        control.results.push_back(Ok(TestLink(candidate.clone())));
        control.waker.take().expect("the second connect is pending")
    };
    waker.wake();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        link_path(&mut driver, &candidate),
        Some((LinkPathRoleKind::Candidate, true, true))
    );
    assert_eq!(
        link_path(&mut driver, &original),
        Some((LinkPathRoleKind::Active, false, false))
    );
}

#[test]
fn a_preferred_address_id_with_the_handshake_reset_token_is_ignored() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(
        &connector,
        PreferredAddressFamilies::Ipv4(v4),
        Some(StatelessResetToken::new(PREFERRED_TOKEN)),
    );

    assert!(!preferred_id_is_offered(&mut driver, &original));
}

#[test]
fn close_cancels_the_wait_for_handshake_confirmation() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, _) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert!(connector.0.borrow().attempts.is_empty());
}

#[test]
fn close_drops_a_pending_connect_without_polling_it_again() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        connector.0.borrow().attempts,
        [(original.clone(), v4.into())]
    );
    let polls = connector.0.borrow().polls;
    assert!(polls > 0);
    assert_eq!(connector.0.borrow().drops, 0);

    let candidate = link();
    connector
        .0
        .borrow_mut()
        .results
        .push_back(Ok(TestLink(candidate.clone())));
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(connector.0.borrow().polls, polls);
    assert_eq!(connector.0.borrow().drops, 1);
    assert!(link_path(&mut driver, &candidate).is_none());
}

// Abandon the sole path as a peer's PATH_ABANDON does: its send side ends,
// its logical path is retained until `retained` (`None`: past what the
// clock represents), and its active link path over `link` settles until
// `until`.
fn abandon(
    driver: &mut Driver<MigrationChoices>,
    link: &TestLinkId,
    until: Duration,
    retained: Option<Duration>,
) {
    let root = KeyAddress::<Root, Root>::here();
    driver
        .run_scoped::<Root, composition::QueuePaths, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::EndSendSide(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddRetention {
                    path: SoleLogicalPath,
                    until: retained,
                    error: sakuya_wire_v1::transport_error::TransportErrorCode::NO_ERROR,
                },
            ));
        })
        .unwrap()
        .unwrap();
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .run_scoped::<LinkNode, composition::ChangeRole, _>(&path, |phases| {
            let (happened, notify) = phases.next(|list_pat![link, sides, expiry]| {
                if let Some(active) = sides {
                    active.clear_if(&link);
                }
                expiry.set_settling(until)
            });
            let ((), notify) = notify.next(|mut fire| fire.fire(()));
            notify.next(|mut fire| {
                if happened.is_some() {
                    fire.fire(());
                }
            });
        })
        .unwrap()
        .unwrap();
}

// Whether the sole logical path is still there.
fn has_path(driver: &mut Driver<MigrationChoices>) -> bool {
    matches!(
        driver.operate(&Path::at(SoleLogicalPath), |_| ()),
        Ok(Some(()))
    )
}

// The path is abandoned while the connect to the preferred address is
// pending. Once the connect completes, the abandoned path builds no
// candidate over the new link (RFC 10069 §3.4), so nothing keeps it past
// its retention and its settling link path.
#[test]
fn a_connect_completing_after_the_abandonment_builds_no_candidate() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        connector.0.borrow().attempts,
        [(original.clone(), v4.into())]
    );
    let until = common::now() + ms(50);
    abandon(&mut driver, &original, until, Some(until));
    assert!(outer.poll(&mut driver).is_pending());

    let candidate = link();
    let waker = {
        let mut control = connector.0.borrow_mut();
        control.results.push_back(Ok(TestLink(candidate.clone())));
        control.waker.take().expect("the connect is pending")
    };
    waker.wake();
    let _ = outer.poll(&mut driver);
    assert_eq!(connector.0.borrow().drops, 1, "the connect completed");
    assert!(link_path(&mut driver, &candidate).is_none());
    assert!(has_path(&mut driver));

    advance_to(until + ms(1));
    let _ = outer.poll(&mut driver);
    assert!(link_path(&mut driver, &original).is_none());
    assert!(!has_path(&mut driver), "the retained path ended");
}

// A retention whose end the clock cannot represent passes at once, as a
// link path settling past what the clock represents settles until now:
// the logical path ends with its last link path.
#[test]
fn a_retention_past_what_the_clock_represents_passes_at_once() {
    let connector = TestConnector::default();
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(&connector, PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    let until = common::now() + ms(50);
    abandon(&mut driver, &original, until, None);
    let _ = outer.poll(&mut driver);
    assert!(has_path(&mut driver));

    advance_to(until + ms(1));
    let _ = outer.poll(&mut driver);
    assert!(link_path(&mut driver, &original).is_none());
    assert!(!has_path(&mut driver), "the retained path ended");
}
