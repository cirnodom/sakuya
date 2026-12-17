//! A peer may advertise an ID before its logical path is prepared.
use super::*;
use nitori_hetero::list_pat;
use sakuya_connection::{
    connection_id::NewConnectionId,
    kind::{PathEntry, SendSide},
    v1::connection_ids::receive_driver::PendingPeerIds,
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::new_connection_id::NewConnectionIdFrame,
};

type Entry = PathEntry<RecordingChoices, ProtocolParts>;
type Side = SendSide<RecordingChoices, ProtocolParts>;

fn issued(sequence: u8, retire_prior_to: u8, byte: u8) -> NewConnectionId {
    NewConnectionId::from(
        &NewConnectionIdFrame::new(
            VarIntField::shortest(VarInt::from(sequence)),
            VarIntField::shortest(VarInt::from(retire_prior_to)),
            NonEmptyCid::new(ConnectionId::new(&[byte; 8]).unwrap()).unwrap(),
            StatelessResetToken::new([byte; 16]),
        )
        .unwrap(),
    )
}

#[test]
fn early_peer_ids_are_installed_once_then_inherited_by_the_prepared_path() {
    let mut driver = fixture().driver;
    let target = list![42];
    let root = KeyAddress::<Root, Root>::here();
    let side = Side::at(target);
    driver
        .operate_named()
        .stage_ids(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |list_pat![factory, admissions, parameters, requests]| {
                let mut pending = PendingPeerIds::<RecordingChoices, ProtocolParts> {
                    factory,
                    admissions,
                };
                assert!(
                    pending
                        .receive(target, issued(0, 0, 3), parameters, &requests)
                        .unwrap()
                );
                assert!(
                    !pending
                        .receive(target, issued(0, 0, 3), parameters, &requests)
                        .unwrap()
                );
                assert!(
                    pending
                        .receive(target, issued(1, 1, 4), parameters, &requests)
                        .unwrap()
                );
            },
        )
        .unwrap()
        .unwrap();

    assert!(driver.operate(&Path::at(target), |_| ()).unwrap().is_none());
    driver
        .operate_named()
        .entry_ids(&side, |ids| {
            assert!(ids.destination_mut().mark_written(0));
            ids.destination_mut().on_lost(0);
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .entry_ids(&Side::at(list![1]), |ids| {
            assert!(ids.destination().peek_pending(0).is_none());
        })
        .unwrap()
        .unwrap();

    driver
        .operate_named()
        .path_requests(&root, |list_pat![requests, _]| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(target),
            ));
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .prepared_ids(&Path::at(target), |list_pat![parent, sides, _]| {
            assert_eq!(parent.0, target);
            let ids = sides
                .iter()
                .next()
                .expect("the prepared path has its send side");
            assert!(ids.destination().peek_pending(0).is_some());
        })
        .unwrap()
        .unwrap();
}

#[test]
fn abandoning_one_pending_target_preserves_the_other() {
    let mut driver = fixture().driver;
    driver
        .operate_named()
        .stage_ids(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |list_pat![factory, admissions, parameters, requests]| {
                let mut pending = PendingPeerIds::<RecordingChoices, ProtocolParts> {
                    factory,
                    admissions,
                };
                for target in [42u8, 43] {
                    assert!(
                        pending
                            .receive(
                                list![u32::from(target)],
                                issued(0, 0, target),
                                parameters,
                                &requests
                            )
                            .unwrap()
                    );
                }
                pending.cancel(&list![42]);
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        driver
            .operate(&KeyAddress::child::<Entry, _>(list![42]), |_| ())
            .unwrap()
            .is_none()
    );
    assert!(
        driver
            .operate(&KeyAddress::child::<Entry, _>(list![43]), |_| ())
            .unwrap()
            .is_some()
    );
    assert!(
        driver
            .operate(&Path::at(list![43]), |_| ())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_conflict_on_the_second_target_revokes_both_installations() {
    let mut driver = fixture().driver;
    driver
        .operate_named()
        .stage_ids(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |list_pat![factory, admissions, parameters, requests]| {
                let mut pending = PendingPeerIds::<RecordingChoices, ProtocolParts> {
                    factory,
                    admissions,
                };
                assert!(
                    pending
                        .receive(list![42], issued(0, 0, 3), parameters, &requests)
                        .unwrap()
                );
                assert!(
                    pending
                        .receive(list![43], issued(0, 0, 4), parameters, &requests)
                        .unwrap()
                );
                assert!(
                    pending
                        .receive(list![43], issued(0, 0, 5), parameters, &requests)
                        .is_err()
                );
            },
        )
        .unwrap()
        .unwrap();
    for target in [42, 43] {
        assert!(
            driver
                .operate(&KeyAddress::child::<Entry, _>(list![target]), |_| ())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_later_close_revokes_installation_and_preparation_before_the_driver_edits_the_tree() {
    use sakuya_stream_v1::connection::CloseReason;
    let mut driver = fixture().driver;
    driver
        .operate_named()
        .stage_then_close(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |steps| {
                let (_, notify) = steps.next(
                    |list_pat![factory, admissions, parameters, requests, record]| {
                        let mut pending = PendingPeerIds::<RecordingChoices, ProtocolParts> {
                            factory,
                            admissions,
                        };
                        assert!(
                            pending
                                .receive(list![42], issued(0, 0, 3), parameters, &requests)
                                .unwrap()
                        );
                        requests.push(NodeRequest::new(
                            KeyAddress::here(),
                            ConnectionRequest::AddLogicalPath(list![43]),
                        ));
                        assert!(record.record(CloseReason::IdleTimeout).is_some());
                    },
                );
                notify.next(|mut firing| firing.fire(()));
            },
        )
        .unwrap()
        .unwrap();
    for target in [42, 43] {
        assert!(
            driver
                .operate(&KeyAddress::child::<Entry, _>(list![target]), |_| ())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn an_earlier_preparation_request_installs_the_strategy_only_once() {
    let mut driver = fixture().driver;
    let target = list![42];
    driver
        .operate_named()
        .stage_ids(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |list_pat![factory, admissions, parameters, requests]| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(target),
                ));
                let mut pending = PendingPeerIds::<RecordingChoices, ProtocolParts> {
                    factory,
                    admissions,
                };
                assert!(
                    pending
                        .receive(target, issued(0, 0, 3), parameters, &requests)
                        .unwrap()
                );
                assert!(
                    pending
                        .receive(target, issued(1, 1, 4), parameters, &requests)
                        .unwrap()
                );
            },
        )
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .prepared_ids(&Path::at(target), |list_pat![parent, sides, _]| {
            assert_eq!(parent.0, target);
            let ids = sides
                .iter()
                .next()
                .expect("the prepared path has its send side");
            assert!(ids.destination().peek_pending(0).is_some());
        })
        .unwrap()
        .unwrap();
}

#[test]
fn disclosures_carried_on_another_path_target_the_persistent_entry() {
    use sakuya_connection::{
        connection_id::local::RetiredByPeerViolationError,
        dispatch::{DispatchFacts, ReceivedProtection},
        v1::connection_ids::receive_driver::{receive_at_entry, retire_at_entry},
    };
    let mut driver = fixture().driver;
    let target = list![42];
    let carrier = Path::at(list![1]);
    let deliver = |driver: &mut Driver<SendChoices>, id| {
        driver
            .operate_named()
            .deliver_to_entry(&carrier, |entries| {
                receive_at_entry::<RecordingChoices, ProtocolParts, _>(entries, &target, id)
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(deliver(&mut driver, issued(0, 0, 3)).unwrap(), None);
    driver
        .operate_named()
        .stage_ids(
            &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
            |list_pat![factory, admissions, parameters, requests]| {
                PendingPeerIds::<RecordingChoices, ProtocolParts> {
                    factory,
                    admissions,
                }
                .receive(target, issued(0, 0, 3), parameters, &requests)
                .unwrap();
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(deliver(&mut driver, issued(0, 0, 3)).unwrap(), Some(false));
    assert_eq!(deliver(&mut driver, issued(1, 1, 4)).unwrap(), Some(true));
    let packet = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(1),
        (list![1], link()),
    );
    let retire = |driver: &mut Driver<SendChoices>, key| {
        driver
            .operate_named()
            .retire_on_target(&carrier, |entries| {
                retire_at_entry::<RecordingChoices, ProtocolParts, _>(
                    entries,
                    &key,
                    0,
                    &packet,
                    ms(3),
                )
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(retire(&mut driver, list![43]).unwrap(), None);
    assert!(matches!(
        retire(&mut driver, target),
        Err(RetiredByPeerViolationError::NotIssued { sequence: 0 })
    ));
    driver
        .operate_named()
        .entry_ids(&Side::at(target), |ids| {
            assert!(ids.destination().peek_pending(0).is_some());
        })
        .unwrap()
        .unwrap();
    driver
        .operate_named()
        .entry_ids(&Side::at(list![1]), |ids| {
            assert!(ids.destination().peek_pending(0).is_none());
        })
        .unwrap()
        .unwrap();
}

#[test]
fn immediate_and_deferred_id_changes_wake_only_the_target_paths_planners() {
    use sakuya_connection::v1::{
        connection_ids::receive_driver::update_local_at_entry,
        sending::planned_batch::filling_ended,
    };
    use std::{future::poll_fn, task::Poll};

    let SendRecoveryFixture {
        mut driver,
        current_path,
        peers: [sibling, _, other],
        ..
    } = fixture();
    let target = list![1];
    let carrier = list![2];
    let address =
        |path, link| Path::below(path, KeyAddress::<Path, Path>::child::<LinkNode, _>(link));
    let wait = |driver: &mut Driver<SendChoices>, at: &KeyAddress<Root, LinkNode>| {
        let outer = Outer::new();
        let mut filling = poll_fn(|cx| {
            Poll::Ready(
                driver
                    .operate(at, |view| {
                        let planner = ViewField::<
                            decl::DriverLinkPathPlannerOf<RecordingChoices, ProtocolParts>,
                        >::into_field(view);
                        filling_ended::<RecordingChoices, ProtocolParts>(planner, false, true, cx)
                    })
                    .unwrap()
                    .unwrap(),
            )
        });
        assert_eq!(outer.poll(&mut filling), Poll::Ready(false));
        assert_eq!(outer.wakes(), 0);
        outer
    };

    let sibling = address(target, sibling);
    let other = address(carrier, other);
    let on_carrier = wait(&mut driver, &other);
    let first = wait(&mut driver, &current_path);
    let second = wait(&mut driver, &sibling);
    driver
        .operate_named()
        .retire_on_target(&Path::at(carrier), |entries| {
            let changed = update_local_at_entry::<RecordingChoices, ProtocolParts, _, ()>(
                entries,
                &target,
                |fields| {
                    assert!(fields.is_some());
                    Ok(true)
                },
            );
            assert_eq!(changed, Ok(Some(true)));
            assert_eq!(
                (first.wakes(), second.wakes(), on_carrier.wakes()),
                (1, 1, 0)
            );
        })
        .unwrap()
        .unwrap();

    let first = wait(&mut driver, &current_path);
    let second = wait(&mut driver, &sibling);
    driver
        .operate_named()
        .deliver_to_entry(&Path::at(carrier), |mut entries| {
            entries
                .with_key(&target, |list_pat![_, _, destination]| {
                    destination.defer();
                    destination.defer();
                })
                .unwrap();
            assert_eq!(
                (first.wakes(), second.wakes(), on_carrier.wakes()),
                (0, 0, 0)
            );
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        (first.wakes(), second.wakes(), on_carrier.wakes()),
        (1, 1, 0)
    );
}
