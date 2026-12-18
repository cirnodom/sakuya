//! A host can wait for a replacement after losing its last usable link.
use super::*;
use sakuya_connection::{
    send_strategy::LinkPathRoleKind,
    v1::path_availability::{
        NoViablePathContext, NoViablePathDecision, NoViablePathPolicy, PathLossReason,
        RemainingLinkPath,
    },
};

#[derive(Default)]
pub struct WaitForReplacement;

thread_local! {
    /// Whether the policy answers a silent close instead of waiting.
    static SILENTLY: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

impl<K> NoViablePathPolicy<K, TestLinkId, Duration> for WaitForReplacement {
    fn on_no_viable_path<'a>(
        &mut self,
        mut context: NoViablePathContext<
            'a,
            K,
            TestLinkId,
            Duration,
            impl Iterator<Item = RemainingLinkPath<'a, K, TestLinkId, Duration>>,
        >,
    ) -> NoViablePathDecision<Duration> {
        assert!(matches!(
            context.reason,
            PathLossReason::LinkEnded | PathLossReason::BelowMinimum
        ));
        assert!(context.link.is_some());
        assert!(context.rtt.is_some());
        assert!(context.pto.is_some());
        assert!(
            context
                .remaining_link_paths
                .all(|remaining| remaining.role != LinkPathRoleKind::Candidate)
        );
        if SILENTLY.get() {
            return NoViablePathDecision::CloseSilently;
        }
        NoViablePathDecision::WaitUntil(context.now + ms(20))
    }
}

fn deadline(driver: &mut Driver<DriverChoices>) -> Option<Duration> {
    driver
        .operate(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |view: views::OpenView<'_>| {
                ViewField::<decl::PathAvailabilityOf<RecordingChoices, ProtocolParts>>::field(&view)
                    .deadline()
            },
        )
        .unwrap()
        .unwrap()
}

fn lose_active_link() -> RecoveryFactoryFixture {
    let mut fixture = recovery_factory_fixture();
    add_recovery_layers(
        &mut fixture.driver,
        [(&fixture.first, None), (&fixture.second, Some(ms(4)))],
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut fixture.driver).is_pending());
    assert_eq!(deadline(&mut fixture.driver), None);
    advance_to(ms(10));
    // The remaining settling link cannot carry application data.
    common::end_link(&fixture.second);
    assert!(outer.poll(&mut fixture.driver).is_pending());
    assert_eq!(deadline(&mut fixture.driver), Some(ms(30)));
    fixture
}

#[test]
fn an_unreplaced_link_ends_the_connection_at_the_policy_deadline() {
    let mut fixture = lose_active_link();
    let outer = Outer::new();
    advance_to(ms(29));
    assert!(outer.poll(&mut fixture.driver).is_pending());
    advance_to(ms(30));
    assert!(outer.poll(&mut fixture.driver).is_ready());
}

fn activate_replacement(fixture: &mut RecoveryFactoryFixture, replacement: TestLinkId) {
    fixture
        .driver
        .operate(&KeyAddress::here(), |RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: replacement.clone(),
                    start: LinkPathStart {
                        link: TestLink(replacement.clone()),
                        role: sakuya_connection::role::LinkPathInitialRole::Active,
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
    add_recovery_layers(&mut fixture.driver, [(&replacement, None)]);
}

#[test]
fn a_replacement_below_the_minimum_keeps_the_original_deadline() {
    let mut fixture = lose_active_link();
    let replacement = link();
    advance_to(ms(20));
    common::set_link_ceiling(&replacement, 1172);
    activate_replacement(&mut fixture, replacement);
    assert_eq!(deadline(&mut fixture.driver), Some(ms(30)));
    assert!(Outer::new().poll(&mut fixture.driver).is_pending());
    assert_eq!(deadline(&mut fixture.driver), Some(ms(30)));
}

#[test]
fn an_active_replacement_cancels_the_pending_timeout() {
    let mut fixture = lose_active_link();
    let replacement = link();
    advance_to(ms(20));
    activate_replacement(&mut fixture, replacement);
    assert_eq!(deadline(&mut fixture.driver), None);
    advance_to(ms(31));
    assert!(Outer::new().poll(&mut fixture.driver).is_pending());
}

#[test]
fn a_recovered_datagram_ceiling_cancels_the_wait_on_the_same_link() {
    let RecoveryFactoryFixture {
        mut driver,
        first,
        second,
        ..
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&first, None), (&second, Some(ms(4)))]);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    advance_to(ms(1));
    common::set_link_ceiling(&second, 1172);
    common::report_link_ceiling_changed(&second);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(deadline(&mut driver), Some(ms(21)));
    advance_to(ms(5));
    common::set_link_ceiling(&second, 1400);
    common::report_link_ceiling_changed(&second);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(deadline(&mut driver), None);
    advance_to(ms(22));
    assert!(outer.poll(&mut driver).is_pending());
}

// A policy answering a silent close for a link below the minimum ends the
// connection at once, without NO_VIABLE_PATH.
#[test]
fn a_silent_close_below_the_minimum_ends_the_connection_without_a_close() {
    let RecoveryFactoryFixture {
        mut driver,
        first,
        second,
        ..
    } = recovery_factory_fixture();
    add_recovery_layers(&mut driver, [(&first, None), (&second, Some(ms(4)))]);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    SILENTLY.set(true);
    common::take_sent();
    advance_to(ms(1));
    common::set_link_ceiling(&second, 1172);
    common::report_link_ceiling_changed(&second);
    let ended = outer.poll(&mut driver).is_ready();
    SILENTLY.set(false);
    assert!(ended);
    assert!(common::take_sent().is_empty());
}
