//! Each phase is observed through its address, independently of the
//! established layer and of any paths the connection still needs.

use super::*;

type Sending = kind::BeforeDraining<Choices, Parts>;
type Open = kind::Open<Choices, Parts>;
type Handshake = kind::Handshake<Choices, Parts>;

fn assert_phases(driver: &mut Driver<Q>, sending: bool, open: bool, handshake: bool) {
    let before = KeyAddress::<Conn, Conn>::child::<Sending, _>(());
    let during =
        KeyAddress::<Conn, Conn>::below::<Sending, _, _>((), KeyAddress::child::<Open, _>(()));
    let initial = KeyAddress::<Conn, Conn>::below::<Sending, _, _>(
        (),
        KeyAddress::below::<Open, _, _>((), KeyAddress::child::<Handshake, _>(())),
    );
    assert_eq!(driver.operate(&before, |_| ()).unwrap().is_some(), sending);
    assert_eq!(driver.operate(&during, |_| ()).unwrap().is_some(), open);
    assert_eq!(
        driver.operate(&initial, |_| ()).unwrap().is_some(),
        handshake
    );
}

#[test]
fn confirmation_keeps_the_established_layer_and_closing_keeps_the_paths() {
    let mut d = driver();
    assert_phases(&mut d, true, true, true);
    assert!(!has_established(&mut d));
    ask(
        &mut d,
        [
            add_path(1),
            to_conn(ConnectionRequest::test_add_established()),
        ],
    );
    assert_phases(&mut d, true, true, true);
    assert!(has_established(&mut d));
    log();
    ask(&mut d, [to_conn(ConnectionRequest::test_end_handshake())]);
    assert_phases(&mut d, true, true, false);
    assert!(has_established(&mut d));
    assert!(log().is_empty());

    ask(&mut d, [to_conn(ConnectionRequest::test_end_open())]);
    assert_phases(&mut d, true, false, false);
    assert!(!has_established(&mut d));
    assert_eq!(log(), ["end Established above"]);
    assert_eq!(paths(&mut d), [1]);

    ask(
        &mut d,
        [to_conn(ConnectionRequest::test_end_before_draining())],
    );
    assert_phases(&mut d, false, false, false);
    assert_eq!(paths(&mut d), [1]);
}

#[test]
fn draining_during_the_handshake_supersedes_the_rest_of_the_batch() {
    let mut d = driver();
    ask(&mut d, [to_conn(ConnectionRequest::test_add_established())]);
    log();
    ask(
        &mut d,
        [
            to_conn(ConnectionRequest::test_end_before_draining()),
            to_conn(ConnectionRequest::test_end_handshake()),
            to_conn(ConnectionRequest::test_end_open()),
            to_conn(ConnectionRequest::test_end_before_draining()),
            to_conn(ConnectionRequest::test_add_established()),
        ],
    );
    assert_phases(&mut d, false, false, false);
    assert!(!has_established(&mut d));
    assert_eq!(log(), ["end Established above"]);
}

#[test]
fn a_queued_link_path_cannot_start_after_closing_or_draining() {
    for end in [
        ConnectionRequest::test_end_open(),
        ConnectionRequest::test_end_before_draining(),
    ] {
        let mut d = driver();
        ask(&mut d, [add_path(1)]);
        log();
        let link = link_id();
        let (late, guard) = start(&link, 1);
        ask(&mut d, [to_conn(end), add_link_path(1, &link, late)]);
        assert_eq!(paths(&mut d), [1]);
        assert!(link_paths(&mut d, 1).is_empty());
        assert!(entries(&mut d).is_empty());
        assert_eq!(Rc::strong_count(&guard), 1);
        assert!(log().is_empty());
    }
}

#[test]
fn closing_between_the_initial_path_and_its_link_drops_the_link_start() {
    let kind::BeforeInitialPath {
        mut driver,
        initial,
    } = kind::driver_before_initial_path::<Q, _, _>(
        Clock,
        list![()],
        list![(), ()],
        ConnectionPriority::Normal,
    );
    let link = link_id();
    let (first, guard) = start(&link, 1);
    ask(
        &mut driver,
        [
            to_conn(initial.path.request(key(1))),
            to_conn(ConnectionRequest::test_end_open()),
            to_conn(initial.link.request(key(1), link, first)),
        ],
    );
    assert_eq!(paths(&mut driver), [1]);
    assert!(link_paths(&mut driver, 1).is_empty());
    assert!(entries(&mut driver).is_empty());
    assert_eq!(Rc::strong_count(&guard), 1);
}

#[test]
fn closing_or_draining_cancels_a_queued_recovery_start_on_a_live_link_path() {
    for end in [
        ConnectionRequest::test_end_open(),
        ConnectionRequest::test_end_before_draining(),
    ] {
        let mut d = driver();
        let link = link_id();
        let (first, _) = start(&link, 1);
        ask(&mut d, [add_path(1), add_link_path(1, &link, first)]);
        assert_eq!(recoveries(&mut d, 1, &[&link]), [false]);
        log();
        ask(&mut d, [to_conn(end), add_recovery(1, &link)]);
        assert_eq!(recoveries(&mut d, 1, &[&link]), [false]);
        assert!(log().is_empty());
    }
}
