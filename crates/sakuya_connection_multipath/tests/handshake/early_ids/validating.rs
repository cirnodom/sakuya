//! The host waits for a path's validation through its connection handle:
//! the address and the ability to carry 1200 bytes both validated, or the
//! one that gave up first.
//!
//! The test links cannot deliver packets on an additional path, so no
//! PATH_RESPONSE validates path one here: `conclude` fires the point a
//! validation's conclusion is told at, at path one's link path, as the
//! receiving of a response does. A validation that gives up runs as it
//! does in the connection, by its deadline.

use super::*;
use core::{pin::pin, task::Poll};
use nitori_driver::need::Fire;
use sakuya_connection::{
    kind::{ConnectionRequest, LinkPath, LinkPathStart},
    role::LinkPathRole,
    v1::path_validation::{PathValidationOf, PathValidationOutcome, ValidationOutcomeReached},
};
use sakuya_connection_multipath::application::{
    AwaitPathValidation, OpenPaths, PathHandle, PathValidationError,
};

type Handle =
    ConnectionHandle<ClientChoices, Parts, Rc<RefCell<ConnectionDriver<client::ClientDriver>>>>;

// Path one, opened over the extra link, and its link path built.
fn opened(links: &TwoLinks) -> PathHandle<Handle> {
    let handle = ConnectionHandle::new(Rc::clone(&links.client));
    let opened = handle
        .try_open_path(TestLink(links.extra.clone()))
        .expect("path one is prepared");
    links.poll();
    opened
}

fn link_path(links: &TwoLinks) -> KeyAddress<Root, LinkPath<ClientChoices, Parts>> {
    Path::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(links.extra.clone()),
    )
}

// A validation of path one's link path concluded with `outcome`.
fn conclude(links: &TwoLinks, outcome: PathValidationOutcome) {
    links
        .client
        .borrow_mut()
        .lend::<_, Fire<ValidationOutcomeReached>, _>(&link_path(links), |mut firing| {
            firing.fire(outcome);
        })
        .unwrap()
        .expect("path one has its link path");
}

#[test]
fn a_path_is_validated_once_its_address_and_its_minimum_are() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());

    // The address alone leaves the wait pending.
    conclude(&links, PathValidationOutcome::AddressValidated);
    assert_eq!(task.woken(), 0);
    assert!(task.poll(validated.as_mut()).is_pending());

    conclude(&links, PathValidationOutcome::Validated);
    assert!(task.woken() > 0);
    assert!(matches!(task.poll(validated.as_mut()), Poll::Ready(Ok(()))));

    // A later validation that gives up, as a migration's, changes nothing.
    conclude(&links, PathValidationOutcome::AddressFailed);
    let again = pin!(path.validated());
    assert!(matches!(task.poll(again), Poll::Ready(Ok(()))));
}

#[test]
fn a_path_whose_minimum_is_unsupported_is_not_validated() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(validated.as_mut()).is_pending());
    conclude(&links, PathValidationOutcome::AddressValidated);
    conclude(&links, PathValidationOutcome::MinimumUnsupported);
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::MinimumUnsupported))
    ));
}

// Path one only has a candidate link path, whose validation gives up by
// its deadline: the path's address is not validated, and the connection
// stays open.
#[test]
fn a_candidate_that_gives_up_leaves_its_path_unvalidated() {
    let links = TwoLinks::prepared();
    request!(
        links.client.borrow_mut(),
        ConnectionRequest::AddLinkPath {
            path: ADDITIONAL_PATH,
            link: links.extra.clone(),
            start: LinkPathStart {
                link: TestLink(links.extra.clone()),
                role: LinkPathRole::Candidate,
                peer_switched_local_id: false,
                amplification_prepayment: 0,
                validation: None,
                peer_address_may_change: false,
            },
        }
    );
    links.poll();
    let abandon_at = links
        .client
        .borrow_mut()
        .operate(&link_path(&links), |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).abandon_at()
        })
        .unwrap()
        .flatten()
        .expect("the candidate's first challenge was sent");

    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    let mut validated = pin!(handle.path_validated(ADDITIONAL_PATH));
    assert!(task.poll(validated.as_mut()).is_pending());
    advance_to(abandon_at);
    links.poll();
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::AddressNotValidated))
    ));
    let open = links
        .client
        .borrow_mut()
        .operate(&KeyAddress::<Root, _>::here(), |view| {
            ViewField::<CloseReasonRecord<v1::CloseCauseOf<ClientChoices, Parts>>>::field(&view)
                .reason()
                .is_none()
        })
        .unwrap()
        .unwrap();
    assert!(open);
}

// The handshake validated the initial path.
#[test]
fn the_initial_path_is_validated() {
    let links = TwoLinks::prepared();
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    assert!(matches!(
        task.poll(pin!(handle.path_validated(PathId::ZERO))),
        Poll::Ready(Ok(()))
    ));
}
