use super::*;

fn receive(
    path: &mut ConnectionMigration<Counting, (), SocketAddr>,
    arrival: &LinkPathState<'_, (), SocketAddr>,
    active: Option<&LinkPathState<'_, (), SocketAddr>>,
    moves: bool,
) -> MigrationStep<(), SocketAddr, Duration> {
    path.on_processed(
        arrival,
        false,
        active,
        moves,
        false,
        ms(1000),
        Duration::checked_add,
    )
}

#[test]
fn only_the_first_link_path_says_whether_the_client_follows_the_peer() {
    let mut path = migration(SwitchTiming::Now);
    assert!(!path.follows_peer());
    path.link_path_started(true);
    path.link_path_started(false);
    assert!(path.follows_peer());

    let mut path = migration(SwitchTiming::Now);
    path.link_path_started(false);
    path.link_path_started(true);
    assert!(!path.follows_peer());
}

#[test]
fn a_client_following_the_peer_validates_its_new_address_before_switching() {
    let a = link("198.51.100.7:50000");
    let c = link("203.0.113.9:40000");
    let active = state(&a, LinkPathRoleKind::Active, true);
    let arrival = state(&c, LinkPathRoleKind::Candidate, false);

    let mut path = migration(SwitchTiming::Now);
    path.link_path_started(true);
    let MigrationStep::Await(recovery) = receive(&mut path, &arrival, Some(&active), true) else {
        panic!("the new address is not validated yet")
    };
    assert_eq!(path.policy().asked, 1);
    assert!(matches!(
        path.on_validated(
            &arrival,
            Some(recovery),
            Some(&active),
            Some(ms(20)),
            ms(1020),
            Duration::checked_add,
        ),
        MigrationStep::Switch(Switch { to, .. }) if to == c
    ));
}

#[test]
fn a_client_not_following_the_peer_stays_and_a_server_switches_as_before() {
    let a = link("198.51.100.7:50000");
    let c = link("203.0.113.9:40000");
    let active = state(&a, LinkPathRoleKind::Active, true);
    let arrival = state(&c, LinkPathRoleKind::Candidate, false);

    // A client's packets move nothing on a path it does not follow the
    // peer on (`apply_processed_packet` passes `moves` as `false`).
    let mut path = migration(SwitchTiming::Now);
    path.link_path_started(false);
    assert_eq!(
        receive(&mut path, &arrival, Some(&active), false),
        MigrationStep::Stay
    );
    // A server never records following the peer: the policy's timing holds.
    assert!(matches!(
        receive(&mut path, &arrival, Some(&active), true),
        MigrationStep::Switch(_)
    ));
}

#[test]
fn a_client_following_the_peer_waits_even_without_an_active_link_path() {
    let c = link("203.0.113.9:40000");
    let mut path = migration(SwitchTiming::Now);
    path.link_path_started(true);
    assert_eq!(
        receive(
            &mut path,
            &state(&c, LinkPathRoleKind::Candidate, false),
            None,
            true
        ),
        MigrationStep::Await(SwitchRecovery::New)
    );
    // An address already validated needs no wait.
    assert!(matches!(
        receive(
            &mut path,
            &state(&c, LinkPathRoleKind::Candidate, true),
            None,
            true
        ),
        MigrationStep::Switch(_)
    ));
}
