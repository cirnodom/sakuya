use super::*;
use nitori_driver::request::{HandleRequest, UndeliveredReason};

fn add_validation(k: u32, link: &Id) -> Sent {
    to_link(k, link, LinkPathRequest::AddPathValidation)
}

fn end_validation(k: u32, link: &Id) -> Sent {
    to_link(k, link, LinkPathRequest::EndPathValidation)
}

#[test]
fn a_link_path_adds_and_ends_its_path_validation() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    assert_eq!(validations(&mut d, 1, &[&a]), [false]);
    log();

    ask(&mut d, [add_validation(1, &a)]);
    assert_eq!(log(), ["build PathValidation"]);
    assert_eq!(validations(&mut d, 1, &[&a]), [true]);

    ask(&mut d, [end_validation(1, &a)]);
    assert_eq!(log(), ["end PathValidation ()"]);
    assert_eq!(validations(&mut d, 1, &[&a]), [false]);
    assert_eq!(
        link_paths(&mut d, 1).len(),
        1,
        "the link path stays after its path validation ends"
    );
}

#[test]
fn adding_path_validation_twice_builds_only_one_node() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();

    ask(&mut d, [add_validation(1, &a), add_validation(1, &a)]);
    assert_eq!(log(), ["build PathValidation"]);
    assert_eq!(validations(&mut d, 1, &[&a]), [true]);
}

#[test]
fn ending_path_validation_twice_ends_only_one_node() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(
        &mut d,
        [
            add_path(1),
            add_link_path(1, &a, first),
            add_validation(1, &a),
        ],
    );
    log();

    ask(&mut d, [end_validation(1, &a), end_validation(1, &a)]);
    assert_eq!(log(), ["end PathValidation ()"]);
    assert_eq!(validations(&mut d, 1, &[&a]), [false]);
}

#[test]
fn closing_or_draining_cancels_a_queued_path_validation_add() {
    for end in [
        ConnectionRequest::test_end_open(),
        ConnectionRequest::test_end_before_draining(),
    ] {
        let mut d = driver();
        let a = link_id();
        let (first, _) = start(&a, 1);
        ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
        assert_eq!(validations(&mut d, 1, &[&a]), [false]);
        log();

        ask(&mut d, [to_conn(end), add_validation(1, &a)]);
        assert_eq!(validations(&mut d, 1, &[&a]), [false]);
        assert!(log().is_empty());
    }
}

#[test]
fn ended_this_batch_and_driver_dropped_ignore_path_validation_requests() {
    let mut d = driver();
    let a = link_id();
    let (first, _) = start(&a, 1);
    ask(&mut d, [add_path(1), add_link_path(1, &a, first)]);
    log();

    ask(
        &mut d,
        [
            end_link_path(1, &a),
            add_validation(1, &a),
            end_validation(1, &a),
        ],
    );
    assert_eq!(log(), ["end LinkPath ()", "end LinkEntry ()"]);

    for request in [
        LinkPathRequest::AddPathValidation,
        LinkPathRequest::EndPathValidation,
    ] {
        <LinkPath as HandleRequest<LinkPath, ConnectionPriority>>::undelivered(
            NodeRequest::new(link_path_at(1, &a), request),
            UndeliveredReason::DriverDropped,
        );
    }
}

#[test]
#[should_panic(expected = "path validation add request targets a nonexistent link path")]
fn adding_path_validation_to_nonexistent_link_path_panics() {
    let mut d = driver();
    let a = link_id();
    ask(&mut d, [add_validation(1, &a)]);
}

#[test]
#[should_panic(expected = "path validation end request targets a nonexistent link path")]
fn ending_path_validation_on_nonexistent_link_path_panics() {
    let mut d = driver();
    let a = link_id();
    ask(&mut d, [end_validation(1, &a)]);
}
