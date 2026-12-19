//! The answer to how many bytes of content may be in flight for any active
//! link path: the sum of the windows of the active link paths, none without
//! one.
use super::{
    carrying::{backed_off, max_data, on_standby, plans, publish, two_link_paths},
    *,
};
use crate::send_strategy::congestion_window::{AnswerCongestionWindow, LinkPathCongestionWindow};

fn window(
    link_path: u8,
    role: LinkPathRoleKind,
    congestion_window: usize,
) -> LinkPathCongestionWindow<u8> {
    LinkPathCongestionWindow {
        link_path,
        role,
        congestion_window,
    }
}

fn answer(
    core: &Core,
    link_paths: impl IntoIterator<Item = LinkPathCongestionWindow<u8>>,
) -> Option<usize> {
    core.congestion_window(&AnyActiveLinkPath, link_paths.into_iter())
}

#[test]
fn the_windows_of_two_active_link_paths_are_added() {
    let core = Core::new();
    let link_paths = [
        window(1, LinkPathRoleKind::Active, 12_000),
        window(2, LinkPathRoleKind::Active, 30_000),
    ];
    assert_eq!(answer(&core, link_paths), Some(42_000));
}

#[test]
fn the_window_of_one_active_link_path_is_the_answer() {
    let core = Core::new();
    assert_eq!(
        answer(&core, [window(1, LinkPathRoleKind::Active, 14_720)]),
        Some(14_720)
    );
}

#[test]
fn link_paths_that_are_not_active_do_not_count() {
    let core = Core::new();
    let link_paths = [
        window(1, LinkPathRoleKind::Candidate, 9_000),
        window(2, LinkPathRoleKind::Active, 12_000),
        window(3, LinkPathRoleKind::Settling, 9_000),
        window(4, LinkPathRoleKind::Closing, 9_000),
        window(5, LinkPathRoleKind::Draining, 9_000),
    ];
    assert_eq!(answer(&core, link_paths), Some(12_000));
}

#[test]
fn no_active_link_path_gives_no_answer() {
    let core = Core::new();
    assert_eq!(answer(&core, []), None);
    let others = [
        window(1, LinkPathRoleKind::Candidate, 9_000),
        window(2, LinkPathRoleKind::Settling, 9_000),
        window(3, LinkPathRoleKind::Closing, 9_000),
        window(4, LinkPathRoleKind::Draining, 9_000),
    ];
    assert_eq!(answer(&core, others), None);
}

#[test]
fn the_sum_saturates() {
    let core = Core::new();
    let link_paths = [
        window(1, LinkPathRoleKind::Active, usize::MAX - 5),
        window(2, LinkPathRoleKind::Active, 100),
    ];
    assert_eq!(answer(&core, link_paths), Some(usize::MAX));
}

#[test]
fn active_link_paths_on_standby_or_stalled_count_though_they_do_not_carry() {
    let (mut core, mut regular, mut standby, mut published) = two_link_paths(12_000);
    let (_, waker) = waker();
    let link_paths = [
        window(1, LinkPathRoleKind::Active, 12_000),
        window(2, LinkPathRoleKind::Active, 8_000),
    ];
    let _ticket = publish(&mut published, max_data());
    // the one on standby gives way to the regular one
    assert_eq!(
        plans(
            &mut standby,
            &mut core,
            &mut published,
            &on_standby([]),
            &waker
        ),
        None
    );
    let before = core.carrying_serials();
    assert_eq!(before.len(), 1);
    assert_eq!(answer(&core, link_paths.clone()), Some(20_000));
    // stalled, the regular one gives way as well, to the one on standby
    let _ = regular.observe(backed_off(12_000, 2));
    assert_eq!(
        plans(&mut regular, &mut core, &mut published, &driver([]), &waker),
        None
    );
    let after = core.carrying_serials();
    assert_eq!(after.len(), 1);
    assert_ne!(before, after);
    assert_eq!(answer(&core, link_paths), Some(20_000));
}
