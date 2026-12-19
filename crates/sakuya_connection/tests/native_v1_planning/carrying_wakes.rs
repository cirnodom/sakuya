//! What decides which link paths carry the content of any active link path
//! can change in the core alone, where the other link paths cannot be woken:
//! the driver wakes their sending calls.
use super::*;

/// A server with keys, and two candidates besides its first link path:
/// every sending call idle, with its waker kept, and no plan asked since.
fn three_idle_link_paths() -> (Server, TestLinkId, TestLinkId) {
    let mut server = Server::new(AddressValidation::Validated, MIN_DATAGRAM_SIZE, None);
    let (second, third) = (link(), link());
    server.add_candidate(second.clone());
    server.add_candidate(third.clone());
    server.install_application_keys();
    assert!(server.poll(ms(1)).is_pending());
    assert!(server.poll(ms(2)).is_pending());
    common::take_sent();
    for path in 0..3 {
        strategy::take_plans_asked(path);
    }
    (server, second, third)
}

#[test]
fn a_link_path_that_ends_wakes_the_sending_calls_of_the_others() {
    let (mut server, second, _) = three_idle_link_paths();
    common::end_link(&second);
    assert!(server.poll(ms(3)).is_pending());
    assert_eq!(server.role(&second), None);
    assert!(strategy::take_plans_asked(0) > 0);
    assert!(strategy::take_plans_asked(2) > 0);
}

#[test]
fn a_link_path_whose_role_changes_wakes_the_sending_calls_of_the_others() {
    let (mut server, second, _) = three_idle_link_paths();
    // the peer moves to the second link: it becomes the active link path
    server.receive_over(ms(3), one_rtt_from_client(0, PING), &second);
    assert_eq!(server.role(&second), Some(ObservedLinkPathRole::Active));
    assert_ne!(
        server.role(&server.link.clone()),
        Some(ObservedLinkPathRole::Active)
    );
    assert!(strategy::take_plans_asked(0) > 0);
    assert!(
        strategy::take_plans_asked(2) > 0,
        "the third, whose role is the same, plans again"
    );
}
