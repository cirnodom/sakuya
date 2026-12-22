//! RFC 10069 §2.2 forbids new paths to a peer's handshake address when it disables migration.

use super::*;
use crate::fixtures::link_to;
use sakuya_connection_multipath::application::{OpenPathWaitError, OpenPaths, TryOpenPathError};
use sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration;
use std::net::SocketAddr;

fn start_pair(disable_active_migration: bool) -> fixture::ExtConnected {
    fixture::start_configured(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
        Vec::new(),
        |_| {},
        link_to(handshake_address()),
        |parameters| {
            if disable_active_migration {
                parameters.set(DisableActiveMigration);
            }
        },
    )
}

fn prepared_pair(disable_active_migration: bool) -> fixture::ExtConnected {
    may_await::prepare_path_on(fixture::confirm(start_pair(disable_active_migration))).0
}

fn handshake_address() -> SocketAddr {
    ([192, 0, 2, 1], 443).into()
}

fn other_link() -> TestLink {
    TestLink(link_to(([192, 0, 2, 2], 443).into()))
}

#[test]
fn try_open_allows_the_handshake_address_when_migration_is_enabled() {
    let pair = prepared_pair(false);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let opened = handle
        .try_open_path(TestLink(link_to(handshake_address())))
        .unwrap();
    assert_eq!(opened.id(), ADDITIONAL_PATH);
}

#[test]
fn try_open_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    assert!(matches!(
        handle.try_open_path(TestLink(link_to(handshake_address()))),
        Err(TryOpenPathError::HandshakeAddressForbidden { .. })
    ));
    let other_port = TestLink(link_to(([192, 0, 2, 1], 8443).into()));
    assert_eq!(
        handle.try_open_path(other_port).unwrap().id(),
        ADDITIONAL_PATH
    );
}

#[test]
fn waiting_open_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let blocked = pin!(handle.open_path(TestLink(link_to(handshake_address()))));
    assert!(matches!(
        blocked.poll(&mut cx),
        Poll::Ready(Err(OpenPathWaitError::HandshakeAddressForbidden { .. }))
    ));
    let allowed = pin!(handle.open_path(other_link()));
    let Poll::Ready(Ok(path)) = allowed.poll(&mut cx) else {
        panic!("the prepared path should still be available")
    };
    assert_eq!(path.id(), ADDITIONAL_PATH);
}

#[test]
fn claim_next_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let claim = |link| {
        handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    link,
                    CandidateLinkOptions::auto_activate(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        })
    };
    assert!(matches!(
        claim(TestLink(link_to(handshake_address()))),
        Err(ClaimNextAndAddError::HandshakeAddressForbidden { .. })
    ));
    assert!(matches!(claim(other_link()), Ok(ADDITIONAL_PATH)));
}

#[test]
fn claim_by_id_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let claim = |link| {
        handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    link,
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        })
    };
    assert!(matches!(
        claim(TestLink(link_to(handshake_address()))),
        Err(ClaimAndAddError::HandshakeAddressForbidden { .. })
    ));
    assert!(claim(other_link()).is_ok());
}

#[test]
fn the_peers_restriction_wakes_an_open_before_handshake_confirmation() {
    use sakuya_connection::{kind::Connection, v1::confirmation::HandshakeConfirmation};

    let pair = start_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let task = common::Outer::new();
    let mut open = pin!(handle.open_path(TestLink(link_to(handshake_address()))));
    assert!(task.poll(&mut open).is_pending());
    let before = task.wakes();
    // Stop at negotiation, before the server can process the client's
    // Finished and send HANDSHAKE_DONE. A flight can take several polls.
    let negotiated = (0..3000).any(|tick| {
        advance_to(ms(tick));
        native_link::poll_and_deliver(
            &pair.server_outer,
            &mut *pair.server_driver.borrow_mut(),
            &pair.client_routing,
            &pair.client_link,
        );
        native_link::poll_and_deliver(
            &pair.client_outer,
            &mut *pair.client_driver.borrow_mut(),
            &pair.server_routing,
            &pair.server_link,
        );
        pair.client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ClientChoices, ExtParts>::at(),
                |view| {
                    ViewField::<multipath::paths::PathTableOf<ClientChoices>>::field(&view)
                        .is_negotiated()
                },
            )
            .unwrap()
            .unwrap()
    });
    assert!(negotiated, "no multipath negotiation within 3000 ms");
    let confirmed = pair
        .client
        .borrow_mut()
        .lend::<Connection<ClientChoices, ExtParts>, Cap<HandshakeConfirmation>, _>(
            &KeyAddress::here(),
            |confirmation| confirmation,
        )
        .unwrap();
    assert_eq!(confirmed, Some(HandshakeConfirmation::NotConfirmed));
    assert!(task.wakes() > before);
    assert!(matches!(
        task.poll(&mut open),
        Poll::Ready(Err(OpenPathWaitError::HandshakeAddressForbidden { .. }))
    ));
}
