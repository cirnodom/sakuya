use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use sakuya_connection::v1::keys::{DirectionKeys, ZeroRttReceiveKeys, ZeroRttReceiving};

use super::*;

type Keys = ZeroRttReceiving<AwsLcBackend, Duration>;

fn server_with_early_keys() -> Driver<DriverChoices> {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = sakuya_connection::kind::driver_with_phases::<DriverChoices, _, _>(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let here = KeyAddress::here();

    driver
        .operate_named()
        .seed_early_data(&here, |phases| {
            let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let derived = DirectionKeys::derive(&AwsLcBackend, AeadAlgorithm::Aes128Gcm, &secret);
            let (_, installed) = phases.next(|keys| {
                assert!(keys.open(derived).is_some());
            });
            let (_, timeout) = installed.next(|mut firing| firing.fire(()));
            // With no recoveries, this is the PTO used to choose the
            // retirement delay.
            timeout.next(|mut timeouts| {
                let (_, idle) = nitori_driver::need::Members::iter_mut(&mut timeouts)
                    .next()
                    .expect("the connection is open");
                idle.set_probe_timeout(ms(40));
            });
        })
        .unwrap()
        .unwrap();

    driver
}

fn end_open(driver: &mut Driver<DriverChoices>) {
    let open = sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at();
    assert_eq!(driver.operate(&open, |_| ()), Ok(Some(())));
    driver
        .operate(&KeyAddress::here(), |view: RootView<'_>| {
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(driver.operate(&open, |_| ()), Ok(None));
}

// The receive operation invoked when a 1-RTT packet opens, even on a closing link.
fn begin(driver: &mut Driver<DriverChoices>) {
    let here = KeyAddress::here();
    driver
        .run_scoped::<Root, views::RetireTestEarlyKeys, _>(&here, |retire| retire())
        .unwrap()
        .unwrap();
}

fn observe(driver: &mut Driver<DriverChoices>) -> (bool, bool, Option<Duration>, Option<Duration>) {
    let here = KeyAddress::here();
    driver
        .operate(&here, |view: RootView<'_>| {
            let own_zero_rtt_keys_waker =
                ViewField::<v1::keys::ZeroRttReceiving<AwsLcBackend, Duration>>::waker(&view);
            let nitori_hetero::list_pat![keys, table] = view.into_fields::<nitori_hetero::List![
                v1::keys::ZeroRttReceiving<AwsLcBackend, Duration>,
                decl::TimerTable<TestClock, ConnectionPriority>,
            ]>();

            (
                matches!(keys, Keys::Retiring(..)),
                matches!(keys.receive_keys(), ZeroRttReceiveKeys::Ready(_)),
                keys.deadline(),
                table.get(&own_zero_rtt_keys_waker),
            )
        })
        .unwrap()
        .unwrap()
}

#[test]
fn a_first_one_rtt_packet_after_open_ends_does_not_start_retirement() {
    let mut driver = server_with_early_keys();
    assert_eq!(observe(&mut driver), (false, true, None, None));
    end_open(&mut driver);
    begin(&mut driver);
    assert_eq!(observe(&mut driver), (false, true, None, None));
}

#[test]
fn ending_open_preserves_the_existing_zero_rtt_retirement_deadline() {
    let mut driver = server_with_early_keys();
    begin(&mut driver);
    let deadline = Some(ms(120));
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    advance_to(ms(50));
    end_open(&mut driver);
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    assert_expiry(&mut driver, &outer);
}

#[test]
fn the_server_keeps_zero_rtt_receive_keys_for_three_ptos_once() {
    let mut driver = server_with_early_keys();
    assert_eq!(observe(&mut driver), (false, true, None, None));
    begin(&mut driver);
    let deadline = Some(ms(120));
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    advance_to(ms(50));
    begin(&mut driver);
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    assert_expiry(&mut driver, &outer);
}

fn assert_expiry(driver: &mut Driver<DriverChoices>, outer: &Outer) {
    let here = KeyAddress::here();
    let deadline = Some(ms(120));
    advance_to(ms(119));
    assert!(outer.poll(driver).is_pending());
    assert_eq!(observe(driver), (true, true, deadline, deadline));

    advance_to(ms(120));
    assert!(outer.poll(driver).is_pending());
    assert_eq!(observe(driver), (false, false, None, None));
    driver
        .operate(&here, |view: RootView<'_>| {
            let keys =
                ViewField::<v1::keys::ZeroRttReceiving<AwsLcBackend, Duration>>::into_field(view);

            assert!(matches!(keys, Keys::None));
        })
        .unwrap()
        .unwrap();
}
