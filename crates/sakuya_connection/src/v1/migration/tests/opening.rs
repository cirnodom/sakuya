use super::*;

#[test]
fn an_additional_path_waits_for_its_first_address_but_does_not_change_migration() {
    let a = link("198.51.100.7:50000");
    let b = link("198.51.100.7:50001");
    let mut path = ConnectionMigration::<Counting, (), SocketAddr>::for_additional_path();
    let candidate = state(&a, LinkPathRoleKind::Candidate, false);
    let receive = |path: &mut ConnectionMigration<Counting, (), SocketAddr>, awaits| {
        path.on_processed(
            &candidate,
            awaits,
            None,
            true,
            true,
            ms(1000),
            Duration::checked_add,
        )
    };
    assert!(matches!(
        receive(&mut ConnectionMigration::default(), false),
        MigrationStep::Switch(_)
    ));
    let MigrationStep::Await(recovery) = receive(&mut path, false) else {
        panic!("the first address has not been validated")
    };
    assert_eq!(recovery, SwitchRecovery::New);
    assert_eq!(receive(&mut path, true), MigrationStep::Stay);
    assert_eq!(
        path.on_validated(
            &candidate,
            Some(recovery),
            None,
            Some(ms(20)),
            ms(1020),
            Duration::checked_add
        ),
        MigrationStep::Switch(Switch {
            to: a.clone(),
            from: None,
            layer: SwitchLayer::New {
                initial_rtt: Some(ms(20))
            },
        })
    );
    assert_eq!(path.policy().asked, 0);
    let next = state(&b, LinkPathRoleKind::Candidate, false);
    assert!(matches!(
        path.on_processed(
            &next,
            false,
            Some(&state(&a, LinkPathRoleKind::Active, true)),
            true,
            true,
            ms(2000),
            Duration::checked_add
        ),
        MigrationStep::Switch(_)
    ));
    assert_eq!(path.policy().asked, 1);
    // Losing the active link does not make this a new path again.
    assert!(matches!(
        receive(&mut path, false),
        MigrationStep::Switch(_)
    ));
}

#[test]
fn an_already_validated_address_needs_no_additional_wait() {
    let a = link("198.51.100.7:50000");
    let mut path = ConnectionMigration::<Counting, (), SocketAddr>::for_additional_path();
    assert!(matches!(
        path.on_processed(
            &state(&a, LinkPathRoleKind::Candidate, true),
            false,
            None,
            true,
            true,
            ms(1000),
            Duration::checked_add
        ),
        MigrationStep::Switch(_)
    ));
}
