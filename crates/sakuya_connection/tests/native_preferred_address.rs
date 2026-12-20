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
    net::{SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    sync::Arc,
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
    events::RecordingEvents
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

// The address of the server the client connects to, before it migrates.
const SERVER_ADDRESS: &str = "192.0.2.100:4433";

// A successful request keeps the original binding and its local end.
// TestLink has a single local end per binding.
fn link_for_last_request() -> TestLinkId {
    let (active, peer) = common::beside::attempts()
        .pop()
        .expect("a link beside the active link was requested");
    TestLinkId::new::<()>((), peer, &active.binding)
}

// A client whose active link goes to the server's address, which gives a link
// beside it as the test answers.
fn client(
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    client_over(
        link_to(SERVER_ADDRESS.parse().unwrap()),
        addresses,
        handshake_token,
    )
}

fn client_over(
    original: TestLinkId,
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    common::beside::enable();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let args = args::<MigrationClient, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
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
fn a_component_can_get_a_link_beside_the_clone_it_borrows() {
    use nitori_driver::need::Ref;
    use sakuya_connection::{kind::LinkEntry, v1::link::LinkClone};

    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let entry =
        KeyAddress::<Root, Root>::child::<LinkEntry<MigrationClient, Parts>, _>(original.clone());
    let address = "192.0.2.99:4433".parse().unwrap();
    let mut connect = driver
        .lend::<_, Ref<LinkClone<TestLink>>, _>(&entry, |beside| {
            beside.connect_beside(common::address(address))
        })
        .unwrap()
        .unwrap()
        .expect("the link offers an attempt");

    // The connection is no longer borrowed while the component waits.
    assert_eq!(
        common::beside::attempts(),
        [(original, common::address(address))]
    );
    let candidate = link_for_last_request();
    common::beside::push_result(Ok(TestLink(candidate.clone())));
    assert!(matches!(
        Outer::new().poll(&mut connect),
        std::task::Poll::Ready(Ok(TestLink(id))) if id == candidate
    ));
    assert!(link_path(&mut driver, &candidate).is_none());
}

#[test]
fn confirmation_starts_connect_and_failure_retries_before_starting_a_candidate() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let v6: SocketAddrV6 = "[2001:db8::1]:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Both(v4, v6), None);
    common::beside::push_result(Err("binding unavailable"));
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::beside::attempts().is_empty());
    assert!(preferred_id_is_offered(&mut driver, &original));
    let wakes = outer.wakes();
    confirm(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        common::beside::attempts(),
        [
            (original.clone(), common::address(v4.into())),
            (original.clone(), common::address(v6.into()))
        ]
    );
    let candidate = link_for_last_request();
    assert!(link_path(&mut driver, &candidate).is_none());
    assert_eq!(
        connect_failures(),
        [events::Recorded::PreferredAddressConnectFailed {
            address: v4.into(),
            reason: "binding unavailable".into(),
        }]
    );

    common::beside::push_result(Ok(TestLink(candidate.clone())));
    let waker = common::beside::take_waker().expect("the second connect is pending");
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
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(
        PreferredAddressFamilies::Ipv4(v4),
        Some(StatelessResetToken::new(PREFERRED_TOKEN)),
    );

    assert!(!preferred_id_is_offered(&mut driver, &original));
}

#[test]
fn close_cancels_the_wait_for_handshake_confirmation() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, _) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::beside::attempts().is_empty());
}

#[test]
fn close_drops_a_pending_connect_without_polling_it_again() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        common::beside::attempts(),
        [(original.clone(), common::address(v4.into()))]
    );
    let polls = common::beside::polls();
    assert!(polls > 0);
    assert_eq!(common::beside::drops(), 0);

    let candidate = link_for_last_request();
    common::beside::push_result(Ok(TestLink(candidate.clone())));
    let wakes = outer.wakes();
    close(&mut driver);
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(common::beside::polls(), polls);
    assert_eq!(common::beside::drops(), 1);
    assert!(link_path(&mut driver, &candidate).is_none());
}

// The addresses that cannot be tried take no link, and have no reason to give
// the events: the policy is asked again among the addresses that failed.
fn connect_failures() -> Vec<events::Recorded> {
    events::recorded(Role::Client)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::PreferredAddressConnectFailed { .. }
            )
        })
        .collect()
}

#[test]
fn a_link_that_gives_none_beside_it_leaves_the_address_untried_and_asks_the_policy_again() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let v6: SocketAddrV6 = "[2001:db8::1]:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Both(v4, v6), None);
    common::beside::refuse_next();
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());

    // The first address got no attempt, the second got one.
    assert_eq!(
        common::beside::attempts(),
        [(original.clone(), common::address(v6.into()))]
    );
    assert!(connect_failures().is_empty());
    assert_eq!(
        link_path(&mut driver, &original),
        Some((LinkPathRoleKind::Active, false, false))
    );
}

#[test]
fn an_address_of_another_type_than_the_active_links_peer_is_not_tried() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let v6: SocketAddrV6 = "[2001:db8::1]:4433".parse().unwrap();
    // A peer in the member of the sum that holds no socket address.
    let (mut driver, original) = client_over(link(), PreferredAddressFamilies::Both(v4, v6), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());

    assert!(common::beside::attempts().is_empty());
    assert!(connect_failures().is_empty());
    assert_eq!(
        link_path(&mut driver, &original),
        Some((LinkPathRoleKind::Active, false, false))
    );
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
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        common::beside::attempts(),
        [(original.clone(), common::address(v4.into()))]
    );
    let until = common::now() + ms(50);
    abandon(&mut driver, &original, until, Some(until));
    assert!(outer.poll(&mut driver).is_pending());

    let candidate = link_for_last_request();
    common::beside::push_result(Ok(TestLink(candidate.clone())));
    let waker = common::beside::take_waker().expect("the connect is pending");
    waker.wake();
    let _ = outer.poll(&mut driver);
    assert_eq!(common::beside::drops(), 1, "the connect completed");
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
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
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
