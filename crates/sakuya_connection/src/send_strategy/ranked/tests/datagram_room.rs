//! The answer to how much a datagram's frames may take for any active link
//! path: the largest room of the active link paths, none without one.
use super::*;

fn room(link_path: u8, role: LinkPathRoleKind, frame_room: usize) -> LinkPathDatagramRoom<u8> {
    LinkPathDatagramRoom {
        link_path,
        role,
        frame_room,
    }
}

#[test]
fn no_active_link_path_has_no_room() {
    let core = Core::new();
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, core::iter::empty()),
        None
    );
    let others = [
        room(1, LinkPathRoleKind::Candidate, 1400),
        room(2, LinkPathRoleKind::Settling, 1400),
        room(3, LinkPathRoleKind::Closing, 1400),
        room(4, LinkPathRoleKind::Draining, 1400),
    ];
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, others.into_iter()),
        None
    );
}

#[test]
fn the_largest_active_link_path_answers() {
    let core = Core::new();
    let link_paths = [
        room(1, LinkPathRoleKind::Active, 1171),
        room(2, LinkPathRoleKind::Active, 1423),
        room(3, LinkPathRoleKind::Active, 1300),
    ];
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, link_paths.into_iter()),
        Some(1423)
    );
}

#[test]
fn candidate_and_settling_link_paths_do_not_count() {
    let core = Core::new();
    let link_paths = [
        room(1, LinkPathRoleKind::Candidate, 9000),
        room(2, LinkPathRoleKind::Active, 1171),
        room(3, LinkPathRoleKind::Settling, 1423),
    ];
    assert_eq!(
        core.frame_room(&AnyActiveLinkPath, link_paths.into_iter()),
        Some(1171)
    );
}
