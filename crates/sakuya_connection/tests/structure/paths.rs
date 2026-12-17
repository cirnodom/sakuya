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
