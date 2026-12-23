//! Key retirement across a local close followed by a peer close.

use super::*;

#[test]
fn draining_after_a_local_close_reports_both_initial_key_directions_once() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1);

    let before = KeyAddress::<ServerRoot, ServerRoot>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    let batch_limit = |server: &Server| {
        server
            .connection
            .borrow_mut()
            .operate(&before, |view| {
                ViewField::<sakuya_connection::v1::sending::LinkPathSendingLimits>::field(&view)
                    .max_datagrams_per_send
            })
            .unwrap()
    };
    let configured = batch_limit(&server).unwrap();
    let discarded = || {
        events::recorded(Role::Server)
            .into_iter()
            .filter_map(|event| match event {
                events::Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::Initial => {
                    Some(key.sender)
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    advance_to(ms(10));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    assert_eq!(
        server.connection.borrow_mut().operate(&open, |_| ()),
        Ok(None)
    );
    let Some(ObservedLinkPathRole::Closing(deadline)) = server.role(&server.link) else {
        panic!("the server is closing");
    };
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(initial_directions(&server), (false, true));
    assert_eq!(discarded(), [Role::Server]);
    assert_eq!(batch_limit(&server), Some(configured));

    advance_to(ms(11));
    server
        .routing
        .deliver(client_initial(1, TRANSPORT_NO_ERROR), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(deadline))
    );
    assert!(common::take_sent().is_empty());
    assert_eq!(initial_directions(&server), (false, false));
    assert_eq!(discarded(), [Role::Server, Role::Client]);
    assert_eq!(batch_limit(&server), None);
}

#[test]
fn a_connection_closing_before_its_keys_went_keeps_its_first_registration() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    assert_eq!(initial_directions(&server), (false, true));
    assert!(server.keeps_initial_destination());

    advance_to(ms(6));
    server
        .routing
        .deliver(client_initial(1, TRANSPORT_NO_ERROR), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(initial_directions(&server), (false, false));
    assert!(
        server.keeps_initial_destination(),
        "a late packet of the client still finds the connection"
    );
}
