use super::{NoViablePathDecision::*, *};
use crate::share::SoleLogicalPath;

type Remaining<'a> = RemainingLinkPath<'a, SoleLogicalPath, (), Duration>;

fn loss_with<'a, R: Iterator<Item = Remaining<'a>>>(
    now: Duration,
    remaining_link_paths: R,
) -> NoViablePathContext<'a, SoleLogicalPath, (), Duration, R> {
    NoViablePathContext {
        role: Role::Client,
        reason: PathLossReason::LinkEnded,
        now,
        path: &SoleLogicalPath,
        link: None,
        rtt: None,
        pto: None,
        remaining_link_paths,
    }
}

fn loss(
    now: Duration,
) -> NoViablePathContext<
    'static,
    SoleLogicalPath,
    (),
    Duration,
    core::iter::Empty<Remaining<'static>>,
> {
    loss_with(now, core::iter::empty())
}

fn remaining(
    role: LinkPathRoleKind,
    path_abandoned: bool,
    validation_gives_up_at: Option<Duration>,
) -> Remaining<'static> {
    RemainingLinkPath {
        path: &SoleLogicalPath,
        link: &(),
        role,
        path_abandoned,
        validation_gives_up_at,
    }
}

#[test]
fn losing_the_last_path_closes_by_default() {
    let mut paths = PathAvailability::new(CloseWithoutPath);
    assert_eq!(paths.lost(loss(Duration::ZERO)), Close);
    assert_eq!(paths.deadline(), None);
}

#[test]
fn by_default_the_latest_candidate_of_a_path_not_abandoned_is_waited_for() {
    let ms = Duration::from_millis;
    let mut paths = PathAvailability::new(CloseWithoutPath);
    let remaining = [
        remaining(LinkPathRoleKind::Candidate, false, Some(ms(300))),
        remaining(LinkPathRoleKind::Candidate, false, Some(ms(500))),
        // A candidate of an abandoned path cannot become usable.
        remaining(LinkPathRoleKind::Candidate, true, Some(ms(900))),
        // Only a candidate is waited for.
        remaining(LinkPathRoleKind::Settling, false, Some(ms(800))),
        remaining(LinkPathRoleKind::Candidate, false, None),
    ];
    assert_eq!(
        paths.lost(loss_with(ms(10), remaining.into_iter())),
        WaitUntil(ms(500))
    );
    assert_eq!(paths.deadline(), Some(ms(500)));
}

#[test]
fn by_default_no_candidate_being_validated_closes() {
    let ms = Duration::from_millis;
    for remaining in [
        [remaining(LinkPathRoleKind::Candidate, false, None)],
        [remaining(LinkPathRoleKind::Candidate, true, Some(ms(500)))],
        [remaining(LinkPathRoleKind::Active, false, Some(ms(500)))],
    ] {
        let mut paths = PathAvailability::new(CloseWithoutPath);
        assert_eq!(paths.lost(loss_with(ms(10), remaining.into_iter())), Close);
        assert_eq!(paths.deadline(), None);
    }
}

struct WaitForProbe;

impl NoViablePathPolicy<SoleLogicalPath, (), Duration> for WaitForProbe {
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            SoleLogicalPath,
            (),
            Duration,
            impl Iterator<Item = Remaining<'a>>,
        >,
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
    fn on_no_viable_path<'a>(
        &mut self,
        _: NoViablePathContext<
            'a,
            SoleLogicalPath,
            (),
            Duration,
            impl Iterator<Item = Remaining<'a>>,
        >,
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
