use super::*;

#[test]
fn atomic_path_capabilities_cover_all_precheck_errors_without_panicking() {
    let (server, outer, initial_link) = connected_kept_server();
    let handle = KeptHandle::new(Rc::clone(&server));

    let missing_path = list![99];
    let add_missing = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, missing_path, TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(add_missing, Err(AddLinkPathError::PathMissing));

    let abandon_missing = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, missing_path, TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(abandon_missing, Err(AbandonPathError::PathMissing));

    let occupied = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.add(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(initial_link.clone()),
                    None,
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(occupied, Err(AddLinkPathError::LinkPathOccupied));

    let active_exists = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(active_exists, Err(AddLinkPathError::ActiveLinkPathExists));

    // Close before polling: CloseReasonRecord is set while Open is still live -> Closing.
    handle.close(common::AppClose(7));
    let add_closing = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(add_closing, Err(AddLinkPathError::Closing));

    let abandon_closing = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, list![0], TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(abandon_closing, Err(AbandonPathError::Closing));

    // Poll once so Open ends while Connection remains live (closing) -> NotOpen.
    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let add_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
            },
        );
    assert_eq!(add_not_open, Err(AddLinkPathError::NotOpen));

    let abandon_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, list![0], TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
            },
        );
    assert_eq!(abandon_not_open, Err(AbandonPathError::NotOpen));
}

#[test]
fn probe_for_part_covers_errors_and_prepayment_with_not_validated() {
    use nitori_driver::driver::ViewField;
    use sakuya_connection::{
        kind::LinkEntry,
        v1::{
            amplification::AntiAmplification,
            application_handles::atomic_caps::{
                CandidateLinkOptions, ProbeLinkPathCap, ProbeLinkPathError,
            },
            confirmation::HandshakeConfirmation,
            link::LinkFacts,
        },
    };

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let limits = MessageLimits::default();

    let client_args = args::<ClientChoices, KeptParts>(
        HandshakeStart::new(client_engine(&clock, 1), limits),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let mut client = <KeptClientComp as ConnectionComposition>::connection(
        TestClock,
        list![client_args, ()],
        list![0],
        TestLink(client_link.clone()),
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let server_args = args::<ServerChoices, KeptParts>(
        HandshakeStart::new(server_engine(&clock), limits),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let server = Rc::new(RefCell::new(
        <KeptServerComp as ConnectionComposition>::connection(
            TestClock,
            list![server_args, ()],
            list![0],
            TestLink(server_link.clone()),
        ),
    ));
    let outer = Outer::new();
    let probe_target = link();
    let side = sakuya_connection::kind::SendSide::<ServerChoices, KeptParts>::at(list![0]);
    let mut confirmed = false;
    for tick in 0..=100 {
        advance_to(ms(tick));
        assert!(client_outer.poll(&mut client).is_pending());
        for (_, datagram) in common::take_sent() {
            server_routing.deliver(datagram, &server_link);
        }
        assert!(server.with(|d| outer.poll(d)).is_pending());
        for (_, datagram) in common::take_sent() {
            client_routing.deliver(datagram, &client_link);
        }
        let s_conf = server
            .borrow_mut()
            .lend::<Connection<ServerChoices, KeptParts>, nitori_driver::need::Cap<HandshakeConfirmation>, _>(
                &KeyAddress::here(),
                |c| c,
            )
            .unwrap()
            .unwrap();
        if s_conf != HandshakeConfirmation::Confirmed {
            continue;
        }
        let has_spare = server
            .borrow_mut()
            .operate(&side, |view| {
                let ids = ViewField::<
                    sakuya_connection::v1::connection_ids::PathDestinationConnectionIdsOf<
                        ServerChoices,
                    >,
                >::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    core::time::Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &probe_target)
                    .any(|id| id.sequence != 0)
            })
            .unwrap()
            .unwrap_or(false);
        if has_spare {
            confirmed = true;
            break;
        }
    }
    assert!(confirmed, "server handshake must confirm");
    common::take_sent();
    common::take_sent_markings();

    let handle = KeptHandle::new(Rc::clone(&server));

    // PathMissing
    let missing_path = list![99];
    let probe_missing = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    missing_path,
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_missing, Err(ProbeLinkPathError::PathMissing));

    // LinkPathOccupied
    let probe_occupied = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(server_link),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_occupied, Err(ProbeLinkPathError::LinkPathOccupied));

    // Success on server role with amplification_prepayment + NotValidated.
    let prepaid_link = link();
    let probe_ok = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(prepaid_link.clone()),
                    CandidateLinkOptions {
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: false,
                        peer_switched_local_id: false,
                        activate_on_validation: false,
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_ok, Ok(()));

    common::take_sent();
    common::take_sent_markings();
    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let sent_on_prepaid: usize = common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
        .filter_map(|((_, datagram), (tx_link, _))| {
            (tx_link == prepaid_link).then_some(datagram.len())
        })
        .sum();
    assert!(
        sent_on_prepaid > 0,
        "prepaid candidate link sent PATH_CHALLENGE without prior incoming datagram"
    );

    let entry_addr = KeyAddress::<Connection<ServerChoices, KeptParts>, _>::child::<
        LinkEntry<ServerChoices, KeptParts>,
        _,
    >(prepaid_link);
    let (validation, credit) = server
        .borrow_mut()
        .operate(&entry_addr, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            let credit = ViewField::<AntiAmplification>::field(&view).credit(validation);
            (validation, credit)
        })
        .unwrap()
        .expect("prepaid link entry exists");
    assert_eq!(validation, AddressValidation::NotValidated);
    assert_eq!(credit, Some(2400 - sent_on_prepaid as u64));

    // Closing -> Closing, after Open ends -> NotOpen.
    handle.close(common::AppClose(11));
    let probe_closing = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_closing, Err(ProbeLinkPathError::Closing));

    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let probe_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection root remains live during closing"),
            },
        );
    assert_eq!(probe_not_open, Err(ProbeLinkPathError::NotOpen));
}
