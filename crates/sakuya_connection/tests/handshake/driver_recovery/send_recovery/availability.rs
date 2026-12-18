//! Path availability fallback and replacement waits across logical paths.

use super::*;

#[test]
fn the_last_usable_link_ends_while_another_path_is_below_the_minimum() {
    let SendRecoveryFixture {
        mut driver,
        peers: [settling, small, ended],
        current_path,
        ..
    } = fixture();
    let primary = list![1];
    let settling_path = Path::below(
        primary,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(settling),
    );
    for path in [current_path, settling_path] {
        driver
            .operate(&path, |view: send_views::LinkPathView<'_>| {
                let _ = ViewField::<decl::LinkPathExpiry<Duration>>::into_field(view)
                    .set_settling(ms(100));
            })
            .unwrap()
            .unwrap();
    }
    let side = sakuya_connection::kind::SendSide::<RecordingChoices, ProtocolParts>::at(primary);
    driver
        .operate(&side, |view: send_views::SendSideView<'_>| {
            ViewField::<ActiveLinkPath<common::TestLinkId>>::into_field(view)
                .set(Some(small.clone()));
        })
        .unwrap()
        .unwrap();
    let deadline = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(
                &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
                |view: send_views::OpenView<'_>| {
                    ViewField::<decl::PathAvailabilityOf<RecordingChoices, ProtocolParts>>::field(
                        &view,
                    )
                    .deadline()
                },
            )
            .unwrap()
            .unwrap()
    };
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(deadline(&mut driver), None);
    advance_to(ms(10));
    // The surviving sender has not yet been notified of its new ceiling.
    // The connection must consult the live link while the lost path's
    // recovery measurements are still available.
    common::set_link_ceiling(&small, 1172);
    common::end_link(&ended);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(deadline(&mut driver), Some(ms(30)));
}

#[test]
fn a_shared_link_loses_its_candidate_before_the_last_active_recovery() {
    let SendRecoveryFixture {
        mut driver,
        peers: [a, b, shared],
        current_path,
        ..
    } = fixture();
    let primary = list![1];
    let link_at =
        |path, link| Path::below(path, KeyAddress::<Path, Path>::child::<LinkNode, _>(link));
    for path in [current_path, link_at(primary, a), link_at(primary, b)] {
        driver
            .operate(&path, |view: send_views::LinkPathView<'_>| {
                let _ = ViewField::<decl::LinkPathExpiry<Duration>>::into_field(view)
                    .set_settling(ms(100));
            })
            .unwrap()
            .unwrap();
    }
    let side = sakuya_connection::kind::SendSide::<RecordingChoices, ProtocolParts>::at(primary);
    driver
        .operate(&side, |view: send_views::SendSideView<'_>| {
            ViewField::<ActiveLinkPath<common::TestLinkId>>::into_field(view).set(None);
        })
        .unwrap()
        .unwrap();
    // The first logical path uses this link as a candidate with no RTT.
    // The second is active over it and has recovery. WaitForReplacement
    // requires the latter's measurements before that recovery goes away.
    driver
        .operate_named()
        .path_requests(&KeyAddress::here(), |nitori_hetero::list_pat![root, _]| {
            root.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLinkPath {
                    path: primary,
                    link: shared.clone(),
                    start: LinkPathStart {
                        link: TestLink(shared.clone()),
                        role: LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    advance_to(ms(10));
    common::end_link(&shared);
    assert!(outer.poll(&mut driver).is_pending());
    for path in [primary, list![2]] {
        assert!(
            driver
                .operate(&link_at(path, shared.clone()), |_| ())
                .unwrap()
                .is_none()
        );
    }
    advance_to(ms(30));
    assert!(outer.poll(&mut driver).is_ready());
}
