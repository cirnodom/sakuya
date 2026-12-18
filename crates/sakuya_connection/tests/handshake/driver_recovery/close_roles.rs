//! Apply a local close to the native connection tree.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::sync::Arc;

use bytes::Bytes;
use nitori_driver::driver::OperateError;
use sakuya_connection::{
    connection_id::local::LocalConnectionIdStrategy,
    kind::{Established, SendSide},
    v1::{
        close::{LocalCloseCause, roles_driver::begin_closing},
        dispatch::core_driver::receive_peer_close,
        spaces::DEFAULT_MAX_ACK_DELAY,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::frame::connection_close::{CloseErrorCode, ConnectionCloseFrame};

use super::{timed_ids::Timer, *};

type Side = SendSide<RecordingChoices, ProtocolParts>;

fn id_timer(driver: &mut Driver<DriverChoices>) -> (Option<Duration>, Timer) {
    driver
        .operate(
            &Side::at(SoleLogicalPath),
            |view: views::SendSideView<'_>| {
                let waker = ViewField::<decl::ConnectionIdTimer<Duration>>::waker(&view);
                let table =
                    ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::field(&view);
                let ids =
                    ViewField::<decl::PathDestinationConnectionIdsOf<RecordingChoices>>::field(
                        &view,
                    );
                (table.get(&waker), ids.destination().timer)
            },
        )
        .unwrap()
        .unwrap()
}

fn refresh_id_timer(driver: &mut Driver<DriverChoices>) {
    driver
        .operate_named()
        .refresh_id_timer(&Side::at(SoleLogicalPath), |changed| changed.defer())
        .unwrap()
        .unwrap();
}

fn assert_retired_id_kept(driver: &mut Driver<DriverChoices>) {
    driver
        .operate(&Path::at(SoleLogicalPath), |view: LogicalPathView<'_>| {
            let ids = ViewField::<decl::PathLocalConnectionIdsOf<RecordingChoices>>::field(&view);
            // TestLocalConnectionIds forwards every deadline callback to the
            // sequence map, which would remove this registration immediately.
            assert!(ids.local_strategy().inner().is_registered(0));
        })
        .unwrap()
        .unwrap();
}

struct CloseFixture {
    driver: Driver<DriverChoices>,
    _routing: Routing,
    active: TestLinkId,
    active_at: KeyAddress<Root, LinkNode>,
    candidate: Option<TestLinkId>,
    initial_rtt: Duration,
}

fn close_fixture(with_candidate: bool) -> CloseFixture {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<DriverChoices, _, _>(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let active = link();
    let candidate = with_candidate.then(link);
    let address = |link: &TestLinkId| {
        Path::below(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    let active_at = address(&active);
    let initial_rtt = ms(10);
    driver
        .operate_named()
        .path_requests(
            &root,
            |nitori_hetero::list_pat![root_requests, link_requests]| {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::test_add_established(),
                ));
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    initial.path.request(SoleLogicalPath),
                ));
                let mut first_link = Some(initial.link);
                let candidates = candidate.as_ref().map(|link| {
                    (
                        link,
                        LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                    )
                });
                for (link, role) in
                    std::iter::once((&active, LinkPathInitialRole::Active)).chain(candidates)
                {
                    let start = LinkPathStart {
                        link: TestLink(link.clone()),
                        role,
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    };
                    let request = match first_link.take() {
                        Some(first) => first.request(SoleLogicalPath, link.clone(), start),
                        None => ConnectionRequest::AddLinkPath {
                            path: SoleLogicalPath,
                            link: link.clone(),
                            start,
                        },
                    };
                    root_requests.push(NodeRequest::new(root.clone(), request));
                }
                link_requests.push(NodeRequest::new(
                    active_at.clone(),
                    LinkPathRequest::AddRecovery(RecoveryStart {
                        initial_rtt: Some(initial_rtt),
                    }),
                ));
            },
        )
        .unwrap()
        .unwrap();

    CloseFixture {
        driver,
        _routing: routing,
        active,
        active_at,
        candidate,
        initial_rtt,
    }
}

fn close(driver: &mut Driver<DriverChoices>) {
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(&root, |view: RootView<'_>| {
            let close = ViewField::<
                decl::CloseReasonRecord<decl::CloseCauseOf<RecordingChoices, ProtocolParts>>,
            >::into_field(view);

            assert!(
                close
                    .record(CloseReason::Local(Arc::new(LocalCloseCause::Application(
                        common::AppClose(42)
                    ),)))
                    .is_some()
            );
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .begin_closing(&root, |loan| {
            begin_closing::<RecordingChoices, ProtocolParts>(loan);
        })
        .unwrap()
        .unwrap();
}

fn retire_first_id(driver: &mut Driver<DriverChoices>) -> Duration {
    let retired = ms(2);
    advance_to(retired);
    let local_pto = ms(1);
    let at = retired + local_pto * 3;
    driver
        .operate(&Path::at(SoleLogicalPath), |view: LogicalPathView<'_>| {
            let ids =
                ViewField::<decl::PathLocalConnectionIdsOf<RecordingChoices>>::into_field(view);
            assert!(
                LocalConnectionIdStrategy::<TestLinkId, Duration, ()>::on_retired_by_peer(
                    ids.local_strategy_mut(),
                    &mut common::TestConnectionIdIssuer::default(),
                    0,
                    &cid(&[0xc1; 8]),
                    retired,
                    local_pto,
                )
                .unwrap()
            );
        })
        .unwrap()
        .unwrap();
    at
}

#[test]
fn closing_disarms_the_pending_local_id_deadline() {
    let CloseFixture {
        mut driver,
        _routing,
        ..
    } = close_fixture(false);
    let at = retire_first_id(&mut driver);
    refresh_id_timer(&mut driver);
    assert_eq!(id_timer(&mut driver), (Some(at), Timer::Idle));
    close(&mut driver);
    assert_eq!(id_timer(&mut driver), (None, Timer::Idle));
    advance_to(at);
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_retired_id_kept(&mut driver);
    assert_eq!(id_timer(&mut driver), (None, Timer::Idle));
}

#[test]
fn a_queued_local_id_deadline_after_close_only_rearms_the_destination_timer() {
    // Ending a candidate would refresh the timer before the queued wake runs.
    let CloseFixture {
        mut driver,
        _routing,
        initial_rtt,
        ..
    } = close_fixture(false);
    let at = retire_first_id(&mut driver);
    let destination = ms(20);
    let side = Side::at(SoleLogicalPath);
    driver
        .operate(&side, |view: views::SendSideView<'_>| {
            let ids =
                ViewField::<decl::PathDestinationConnectionIdsOf<RecordingChoices>>::into_field(
                    view,
                );
            ids.destination_mut().timer = Timer::Armed(destination);
        })
        .unwrap()
        .unwrap();
    refresh_id_timer(&mut driver);
    assert_eq!(id_timer(&mut driver), (Some(at), Timer::Armed(destination)));

    // The local deadline fired. Close before the queued wake runs.
    advance_to(at);
    driver
        .operate_named()
        .queue_id_timer(&side, |nitori_hetero::list_pat![table, wakes, alarm]| {
            table.clear(&alarm);
            wakes.wake(&alarm, ConnectionPriority::Timer);
        })
        .unwrap()
        .unwrap();
    assert_eq!(id_timer(&mut driver), (None, Timer::Armed(destination)));
    close(&mut driver);
    assert_eq!(id_timer(&mut driver), (None, Timer::Armed(destination)));
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_retired_id_kept(&mut driver);
    assert_eq!(
        id_timer(&mut driver),
        (Some(destination), Timer::Armed(destination))
    );
    refresh_id_timer(&mut driver);
    assert_eq!(
        id_timer(&mut driver),
        (Some(destination), Timer::Armed(destination))
    );
    advance_to(destination);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(id_timer(&mut driver), (None, Timer::Expired(destination)));
    refresh_id_timer(&mut driver);
    assert_eq!(id_timer(&mut driver), (None, Timer::Expired(destination)));
    let deadline = at + (initial_rtt * 3 + DEFAULT_MAX_ACK_DELAY) * 3;
    advance_to(deadline - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    assert_retired_id_kept(&mut driver);
    advance_to(deadline);
    let _ = outer.poll(&mut driver);
    assert!(matches!(
        driver.operate(&Path::at(SoleLogicalPath), |_| ()),
        Ok(None) | Err(OperateError::Ended)
    ));
}

#[test]
fn a_local_close_ends_recovery_and_keeps_the_closing_path_for_three_ptos() {
    let CloseFixture {
        mut driver,
        _routing,
        active,
        active_at: _,
        candidate,
        initial_rtt,
    } = close_fixture(true);
    let candidate = candidate.unwrap();
    let root = KeyAddress::<Root, Root>::here();
    type Layer = Established<RecordingChoices, ProtocolParts>;
    let layer = Layer::at();
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            active.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ObservedRole {
        Active,
        Candidate,
        Settling(Duration),
        Closing(Duration),
        Draining(Duration),
    }
    let role_at = |driver: &mut Driver<DriverChoices>,
                   link: &TestLinkId|
     -> Result<Option<ObservedRole>, OperateError> {
        let path = Path::below(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        );
        let Some((end_time, is_settling)) = driver.operate(&path, |view: LinkPathView<'_>| {
            let expiry = ViewField::<decl::LinkPathExpiry<Duration>>::field(&view);
            (expiry.end_time(), expiry.is_settling())
        })?
        else {
            return Ok(None);
        };
        let recovery_at = Path::below(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
                link.clone(),
                KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
            ),
        );
        let has_recovery = driver.operate(&recovery_at, |_| ())?.is_some();
        let send_side = Side::at(SoleLogicalPath);
        let active_link = driver.operate(&send_side, |view: views::SendSideView<'_>| {
            ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                .link()
                .cloned()
        })?;
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = driver
            .operate(
                &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
                |_| (),
            )?
            .is_some();
        let before_draining = KeyAddress::<Root, Root>::child::<
            sakuya_connection::kind::BeforeDraining<RecordingChoices, ProtocolParts>,
            _,
        >(());
        let before_draining_alive = driver.operate(&before_draining, |_| ())?.is_some();
        let kind = derive_link_path_role(
            link,
            active_link.as_ref(),
            has_send_side,
            has_recovery,
            is_settling,
            open_alive,
            before_draining_alive,
        );
        Ok(Some(match kind {
            sakuya_connection::send_strategy::LinkPathRoleKind::Active => ObservedRole::Active,
            sakuya_connection::send_strategy::LinkPathRoleKind::Candidate => {
                ObservedRole::Candidate
            }
            sakuya_connection::send_strategy::LinkPathRoleKind::Settling => {
                ObservedRole::Settling(end_time.expect("settling has deadline"))
            }
            sakuya_connection::send_strategy::LinkPathRoleKind::Closing => {
                ObservedRole::Closing(end_time.expect("closing has deadline"))
            }
            sakuya_connection::send_strategy::LinkPathRoleKind::Draining => {
                ObservedRole::Draining(end_time.expect("draining has deadline"))
            }
        }))
    };
    assert_eq!(driver.operate(&layer, |_| ()), Ok(Some(())));
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
    assert_eq!(
        role_at(&mut driver, &candidate),
        Ok(Some(ObservedRole::Candidate))
    );
    assert_eq!(
        role_at(&mut driver, &active),
        Ok(Some(ObservedRole::Active))
    );

    // The close deadline and late receipts use the same negotiated limits.
    let limits = decl::RecoveryPeerLimits {
        max_ack_delay: Some(ms(75)),
        max_udp_payload: Some(1350),
    };
    let thresholds = driver
        .operate(&root, |mut view: RootView<'_>| {
            *ViewField::<decl::RecoveryPeerLimits>::field_mut(&mut view) = limits;
            ViewField::<decl::RecoveryThresholds>::field(&view).0
        })
        .unwrap()
        .unwrap();
    let check_inputs = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&root, |view: RootView<'_>| {
                assert_eq!(*ViewField::<decl::RecoveryPeerLimits>::field(&view), limits);
                assert_eq!(
                    ViewField::<decl::RecoveryThresholds>::field(&view).0,
                    thresholds
                );
            })
            .unwrap()
            .unwrap();
    };
    let at = ms(5);
    advance_to(at);
    close(&mut driver);
    check_inputs(&mut driver);
    assert_eq!(driver.operate(&layer, |_| ()), Ok(None));
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(None));
    assert_eq!(role_at(&mut driver, &candidate), Ok(None));
    // The initial RTT estimate has a variance of half the initial RTT.
    let pto = initial_rtt + initial_rtt / 2 * 4 + ms(75);
    let deadline = at + pto * 3;
    assert_eq!(
        role_at(&mut driver, &active),
        Ok(Some(ObservedRole::Closing(deadline)))
    );

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    advance_to(deadline - ms(1));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        role_at(&mut driver, &active),
        Ok(Some(ObservedRole::Closing(deadline)))
    );
    let peer_close = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::from(7_u8).into()),
        },
        VarIntWidth::One,
        &b""[..],
    )
    .unwrap();
    driver
        .operate_named()
        .begin_closing(&root, |mut loan| {
            receive_peer_close::<RecordingChoices, ProtocolParts>(&mut loan, peer_close);
        })
        .unwrap()
        .unwrap();
    check_inputs(&mut driver);
    assert_eq!(
        role_at(&mut driver, &active),
        Ok(Some(ObservedRole::Draining(deadline)))
    );
    assert_eq!(
        driver.operate(&root, |view: RootView<'_>| {
            let record = ViewField::<
                decl::CloseReasonRecord<decl::CloseCauseOf<RecordingChoices, ProtocolParts>>,
            >::into_field(view);
            matches!(
                record.reason(),
                Some(CloseReason::Local(cause))
                    if matches!(&**cause, LocalCloseCause::Application(common::AppClose(42)))
            )
        }),
        Ok(Some(true))
    );
    advance_to(deadline);
    let _ = outer.poll(&mut driver);
    assert!(matches!(
        driver.operate(&Path::at(SoleLogicalPath), |_| ()),
        Ok(None) | Err(OperateError::Ended)
    ));
    assert!(matches!(
        role_at(&mut driver, &active),
        Ok(None) | Err(OperateError::Ended)
    ));
}
