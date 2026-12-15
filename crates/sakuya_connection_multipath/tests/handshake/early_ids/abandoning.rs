//! The host abandons a path through its connection handle and waits until
//! this endpoint stopped sending on it; either side's abandonment, and the
//! connection's close, end the waits on the path.

use super::*;
use core::{pin::pin, task::Poll};
use sakuya_connection_multipath::application::{
    AbandonPaths, AwaitPathValidation, OpenPaths, PathHandle, PathValidationError,
};
use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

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

// Whether the client has its own PATH_ABANDON for `path` to send.
fn abandoning(links: &TwoLinks, path: PathId) -> bool {
    links
        .client
        .borrow_mut()
        .operate(&Answer::at(path), |_| ())
        .unwrap()
        .is_some()
}

#[test]
fn an_abandoned_path_stops_sending_once_its_path_abandon_is_written() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    let mut stopped = pin!(path.sending_stopped());
    assert!(task.poll(validated.as_mut()).is_pending());
    assert!(task.poll(stopped.as_mut()).is_pending());

    // The connection takes the request at once; the path sends until its
    // PATH_ABANDON is written.
    let from = sent_count();
    path.abandon(APPLICATION_ABANDON_PATH);
    assert!(abandoning(&links, ADDITIONAL_PATH));
    assert!(links.has_send_side());
    assert!(task.poll(stopped.as_mut()).is_pending());

    links.poll();
    let sent = sent_from(from);
    assert!(
        sent.iter()
            .any(|packet| packet.abandons == Some(APPLICATION_ABANDON_PATH)),
        "{sent:?}"
    );
    assert!(!links.has_send_side());
    assert!(task.woken() > 0);
    assert!(task.poll(stopped.as_mut()).is_ready());
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::PathAbandoned))
    ));
}

#[test]
fn a_peer_abandonment_ends_the_waits_on_the_path() {
    let mut links = TwoLinks::prepared();
    let path = opened(&links);
    let task = Task::new();
    let mut validated = pin!(path.validated());
    let mut stopped = pin!(path.sending_stopped());
    assert!(task.poll(validated.as_mut()).is_pending());
    assert!(task.poll(stopped.as_mut()).is_pending());

    let mut payload = Vec::new();
    abandon(&mut payload);
    links.deliver(1002, &payload);
    assert!(!links.has_send_side());
    assert!(task.woken() > 0);
    assert!(task.poll(stopped.as_mut()).is_ready());
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::PathAbandoned))
    ));
}

#[test]
fn the_waits_on_a_path_end_as_the_connection_closes() {
    use sakuya_connection::v1::application_handles::capabilities::CloseConnection;

    let links = TwoLinks::prepared();
    let path = opened(&links);
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    let mut validated = pin!(path.validated());
    let mut stopped = pin!(path.sending_stopped());
    assert!(task.poll(validated.as_mut()).is_pending());
    assert!(task.poll(stopped.as_mut()).is_pending());

    handle.close(common::AppClose(7));
    links.poll();
    assert!(task.woken() > 0);
    assert!(matches!(
        task.poll(validated.as_mut()),
        Poll::Ready(Err(PathValidationError::ConnectionClosed { .. }))
    ));
    assert!(task.poll(stopped.as_mut()).is_ready());

    // A closing connection takes no abandonment.
    path.abandon(APPLICATION_ABANDON_PATH);
    assert!(!abandoning(&links, ADDITIONAL_PATH));
}

#[test]
fn the_waits_on_a_path_the_connection_does_not_have_end_at_once() {
    let links = TwoLinks::prepared();
    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    let unknown = PathId::new(7);
    assert!(matches!(
        task.poll(pin!(handle.path_validated(unknown))),
        Poll::Ready(Err(PathValidationError::PathAbandoned))
    ));
    assert!(
        task.poll(pin!(handle.path_sending_stopped(unknown)))
            .is_ready()
    );
    handle.abandon_path(unknown, APPLICATION_ABANDON_PATH);
    assert!(!abandoning(&links, unknown));
    // The initial path still sends.
    assert!(
        task.poll(pin!(handle.path_sending_stopped(PathId::ZERO)))
            .is_pending()
    );
}

// The server abandons the path the client may open, which it prepared, through its own
// handle.
#[test]
fn a_server_abandons_a_path_through_its_handle() {
    let Connected {
        server,
        server_outer,
        ..
    } = connect(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let server = Rc::new(RefCell::new(server));
    let handle = ConnectionHandle::<ServerChoices, Parts, _>::new(Rc::clone(&server));
    let task = Task::new();
    let mut stopped = pin!(handle.path_sending_stopped(ADDITIONAL_PATH));
    assert!(
        task.poll(stopped.as_mut()).is_pending(),
        "the server sends on path one"
    );

    let from = common::events::sent_details(Role::Server).len();
    handle.abandon_path(ADDITIONAL_PATH, APPLICATION_ABANDON_PATH);
    assert!(server_outer.poll(&mut *server.borrow_mut()).is_pending());
    assert!(task.woken() > 0);
    assert!(task.poll(stopped.as_mut()).is_ready());
    assert!(common::events::sent_details(Role::Server).len() > from);
}

#[test]
fn cancelling_path_waits_does_not_cancel_validation_or_other_waits() {
    let links = TwoLinks::prepared();
    let path = opened(&links);
    let cancelled = Task::new();
    let retained = Task::new();
    let mut stopped = pin!(path.sending_stopped());
    let mut validated = pin!(path.validated());
    assert!(retained.poll(stopped.as_mut()).is_pending());
    assert!(retained.poll(validated.as_mut()).is_pending());
    {
        let other_stopped = pin!(path.sending_stopped());
        let other_validated = pin!(path.validated());
        assert!(cancelled.poll(other_stopped).is_pending());
        assert!(cancelled.poll(other_validated).is_pending());
    }
    path.abandon(APPLICATION_ABANDON_PATH);
    links.poll();
    assert_eq!(cancelled.woken(), 0);
    assert!(retained.woken() > 0);
    assert!(retained.poll(stopped).is_ready());
    assert!(matches!(
        retained.poll(validated),
        Poll::Ready(Err(PathValidationError::PathAbandoned))
    ));
}
