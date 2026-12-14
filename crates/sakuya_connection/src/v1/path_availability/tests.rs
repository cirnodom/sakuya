use super::{NoViablePathDecision::*, *};
use crate::share::SoleLogicalPath;

fn loss(now: Duration) -> NoViablePathContext<'static, SoleLogicalPath, (), Duration> {
    NoViablePathContext {
        role: Role::Client,
        reason: PathLossReason::LinkEnded,
        now,
        path: &SoleLogicalPath,
        link: None,
        rtt: None,
        pto: None,
        has_candidate: false,
    }
}

#[test]
fn losing_the_last_path_closes_by_default() {
    let mut paths = PathAvailability::new(CloseWithoutPath);
    assert_eq!(paths.lost(loss(Duration::ZERO)), Close);
    assert_eq!(paths.deadline(), None);
}

struct WaitForProbe;

impl NoViablePathPolicy<SoleLogicalPath, (), Duration> for WaitForProbe {
    fn on_no_viable_path(
        &mut self,
        context: NoViablePathContext<'_, SoleLogicalPath, (), Duration>,
    ) -> NoViablePathDecision<Duration> {
        assert_eq!(context.role, Role::Client);
        assert_eq!(context.reason, PathLossReason::LinkEnded);
        assert_eq!(*context.path, SoleLogicalPath);
        assert!(context.link.is_none());
        assert!(context.rtt.is_none());
        let Some(pto) = context.pto else { return Close };
        context.now.checked_add(pto).map_or(Close, WaitUntil)
    }
}

#[test]
fn repeated_loss_does_not_extend_the_wait_and_expiration_is_consumed_once() {
    let mut paths = PathAvailability::new(WaitForProbe);
    let pto = Duration::from_millis(80);
    let mut context = loss(Duration::ZERO);
    context.pto = Some(pto);
    assert_eq!(paths.lost(context), WaitUntil(pto));
    assert!(!paths.expire(pto / 2));
    assert_eq!(paths.lost(loss(pto / 2)), WaitUntil(pto));
    assert_eq!(paths.deadline(), Some(pto));
    assert!(paths.expire(pto));
    assert!(!paths.expire(pto));
    assert_eq!(paths.deadline(), None);
}

#[test]
fn recovery_cancels_the_old_deadline_even_if_another_loss_follows() {
    let mut paths = PathAvailability::new(WaitForProbe);
    let pto = Duration::from_millis(40);
    let mut context = loss(Duration::ZERO);
    context.pto = Some(pto);
    assert_eq!(paths.lost(context), WaitUntil(pto));
    paths.restored();
    assert_eq!(paths.deadline(), None);
    let mut context = loss(pto / 2);
    context.pto = Some(pto);
    let later = pto + pto / 2;
    assert_eq!(paths.lost(context), WaitUntil(later));
    assert!(!paths.expire(pto));
    assert!(paths.expire(later));
}

#[test]
fn absent_expired_and_unrepresentable_waits_leave_no_timer() {
    let mut paths = PathAvailability::new(WaitForProbe);
    for (now, pto) in [
        (Duration::ZERO, None),
        (Duration::ZERO, Some(Duration::ZERO)),
        (Duration::MAX, Some(Duration::from_secs(1))),
    ] {
        let mut context = loss(now);
        context.pto = pto;
        assert_eq!(paths.lost(context), Close);
        assert_eq!(paths.deadline(), None);
    }
}

struct DiscardState;

impl NoViablePathPolicy<SoleLogicalPath, (), Duration> for DiscardState {
    fn on_no_viable_path(
        &mut self,
        _: NoViablePathContext<'_, SoleLogicalPath, (), Duration>,
    ) -> NoViablePathDecision<Duration> {
        CloseSilently
    }
}

#[test]
fn a_silent_close_passes_through_without_a_timer() {
    let mut paths = PathAvailability::new(DiscardState);
    assert_eq!(paths.lost(loss(Duration::ZERO)), CloseSilently);
    assert_eq!(paths.deadline(), None);
}
