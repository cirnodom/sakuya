//! A peer ID can precede the receiver. Check the two levels with real
//! driver loans and a destination strategy, including cross-path feedback.

use super::{Choices, Clock, Id, Key, Parts, Path, key};
use core::time::Duration;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::{Driver, Edit, HandlerFor, child_key_step},
    export_needs,
    id::Numbered,
    need::{EachChild, Mut, OwnKey, OwnSplit, Pos, Ref, Requests, Under, View},
    part,
    react::{NodeStarted, Reaction},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{AtMostOne, KeyAddress, NodeKind, SlotVec},
};
use nitori_hetero::{List, list, list_pat};
#[nitori_driver::reexport_declarations(HandleRequest)]
use sakuya_connection::kind::LogicalPath;
use sakuya_connection::v1::driver_declarations::DatagramAcceptance;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_id::{
        NewConnectionId,
        factory::{
            ConnectionIdFactory, DestinationConnectionIdFactory, LocalConnectionIdFactory,
            LocalConnectionIdStart, PendingDestinationStrategies, SequenceMapConnectionIdFactory,
        },
        local::{
            ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
            LocalConnectionIdStrategy, SequenceMapLocalConnectionIdStrategy,
        },
        reset_token::ResetTokenRegistrar,
        sequence_map::SequenceMapDestinationConnectionIdStrategy,
        violation::NewConnectionIdViolationError,
    },
    kind::{self, ConnectionPriority, PathEntry},
};
#[nitori_driver::reexport_declarations(Build, Component)]
use sakuya_connection::{kind::LogicalPathAdmissions, v1::link::LinkClone};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::new_connection_id::NewConnectionIdFrame,
};

type Entry = PathEntry<Choices, Parts>;
#[derive(Numbered)]
struct Root;

impl NodeKind for Root {
    type Children = List![
        AtMostOne<kind::Open<Choices, Parts>>,
        SlotVec<Key, Entry>,
        SlotVec<Id, kind::LinkEntry<Choices, Parts>>,
    ];
    type Request = Change;
    type Handler = Root;
}

enum Change {
    Reserve(Key),
    Install(Key),
    Prepare(Key),
    Release(Key),
}

#[export_needs]
impl HandleRequest<Root, ConnectionPriority> for Root {
    type Needs = Ref<Anchor>;

    fn handle<P: HandlerFor<Root, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Root, P>,
        request: Change,
    ) {
        match request {
            Change::Install(key) => {
                if edit.lend(|root| root.pending.contains(&key)) {
                    edit.add::<Entry, _>(key, ()).unwrap();
                }
            }
            Change::Reserve(key) => edit.add::<Entry, _>(key, ()).unwrap(),
            Change::Prepare(key) => edit
                .child::<Entry, _>(&key)
                .unwrap()
                .add::<Path, _>((), None)
                .unwrap(),
            Change::Release(key) => {
                edit.end::<Entry, _>(&key, ());
            }
        }
    }

    fn undelivered<R: NodeKind>(_: NodeRequest<R, Root>, _: UndeliveredReason) {
        panic!("the test submits only to a live connection");
    }
}

#[derive(Numbered)]
struct Fields;
part! {
    impl<L> Part<L> for Fields {
        type Args = ();
        components [
            Root: [Anchor, DatagramAcceptance],
            kind::Open<Choices, Parts>: [LogicalPathAdmissions<Parts>],
            PathEntry<Choices, Parts>: [Destination],
            LogicalPath<Choices, Parts>: [Prepared],
            kind::LinkEntry<Choices, Parts>: [LinkClone<<Choices as ConnectionChoices>::Link>],
        ];
        reactions [
            LogicalPath<Choices, Parts>: [
                NodeStarted<LogicalPath<Choices, Parts>> => IssueOnStart,
            ]
        ];
    }
}

// The link path handler locates the open node from this root component.
#[export_needs]
impl<L: PartList<L>> Build<Fields, L, Root> for DatagramAcceptance {
    fn build<I: Pos>(_: &mut (), _: &(), _: &ArgsOf<L>, _: View<'_, Self::BuildNeeds, I>) -> Self {
        Self::NoneAccepted
    }
}

#[export_needs]
impl<L: PartList<L>> Component<Fields, L, Root> for DatagramAcceptance {}

#[derive(Default)]
struct Issuer(u8);

impl ConnectionIdIssuer for Issuer {
    type Registration = ();

    fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        self.0 += 1;
        Ok(IssuedConnectionId {
            id: NonEmptyCid::new(ConnectionId::new(&[self.0; 8]).unwrap()).unwrap(),
            token: StatelessResetToken::new([self.0; 16]),
            registration: (),
        })
    }
}

#[derive(Numbered)]
struct Anchor {
    issuer: Issuer,
    factory: SequenceMapConnectionIdFactory,
    pending: PendingDestinationStrategies<
        Key,
        SequenceMapDestinationConnectionIdStrategy<Id, Registrar>,
    >,
}
#[export_needs]
impl<L: PartList<L>> Build<Fields, L, Root> for Anchor {
    fn build<I: Pos>(_: &mut (), _: &(), _: &ArgsOf<L>, _: View<'_, Self::BuildNeeds, I>) -> Self {
        Self {
            issuer: Issuer::default(),
            factory: SequenceMapConnectionIdFactory::new(&Default::default()),
            pending: PendingDestinationStrategies::default(),
        }
    }
}
#[export_needs]
impl<L: PartList<L>> Component<Fields, L, Root> for Anchor {}

struct Registrar;
impl ResetTokenRegistrar for Registrar {
    type Registration = ();
    fn register(&mut self, _: StatelessResetToken) {
        panic!("reservation cannot register an unused peer reset token")
    }
}

#[derive(Numbered)]
struct Destination {
    key: Key,
    ids: SequenceMapDestinationConnectionIdStrategy<Id, Registrar>,
}

#[export_needs]
impl<L: PartList<L>> Build<Fields, L, Entry> for Destination {
    type BuildNeeds = List![OwnKey<Key>, Mut<Anchor>];
    fn build<I: Pos>(
        _: &mut (),
        _: &(),
        _: &ArgsOf<L>,
        list_pat![key, root]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let ids = root.pending.take(&key).unwrap_or_else(|| {
            DestinationConnectionIdFactory::<Id, Duration, Registrar>::create_destination(
                &mut root.factory,
                Default::default(),
            )
        });
        Self { key, ids }
    }
}
#[export_needs]
impl<L: PartList<L>> Component<Fields, L, Entry> for Destination {}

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

#[derive(Numbered)]
struct Prepared {
    key: Key,
    local: SequenceMapLocalConnectionIdStrategy<(), Duration>,
}
#[export_needs]
impl<L: PartList<L>> Build<Fields, L, Path> for Prepared {
    type BuildNeeds = List![Ref<Destination>, Mut<Anchor>];
    fn build<I: Pos>(
        _: &mut <Path as NodeKind>::Start,
        _: &(),
        _: &ArgsOf<L>,
        list_pat![parent, root]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let start = if parent.key == key(0) {
            LocalConnectionIdStart::Initial {
                first: root.issuer.issue().unwrap(),
                preferred: None,
            }
        } else {
            LocalConnectionIdStart::Additional
        };
        Self {
            key: parent.key,
            local: LocalConnectionIdFactory::<Id, Duration, ()>::create_local(
                &mut root.factory,
                start,
            ),
        }
    }
}
#[export_needs]
impl<L: PartList<L>> Component<Fields, L, Path> for Prepared {}

struct IssueOnStart;

#[export_needs]
impl Reaction<NodeStarted<Path>> for IssueOnStart {
    type Needs = List![Mut<Prepared>, Mut<Anchor>];

    fn run<I: Pos>(list_pat![child, root]: View<'_, Self::Needs, I>, _: ()) {
        LocalConnectionIdStrategy::<Id, Duration, ()>::on_issuable(
            &mut child.local,
            &mut root.issuer,
            2,
        );
        LocalConnectionIdStrategy::<Id, Duration, ()>::on_handshake_confirmed(
            &mut child.local,
            &mut root.issuer,
        );
    }
}

struct Tree;
composition! {
    impl for Tree: Root, Clock, ConnectionPriority;
    parts [Fields];
    views {
        RootView for Root;
        OpenView for kind::Open<Choices, Parts> under Root;
        HandshakeView for kind::Handshake<Choices, Parts> under kind::Open<Choices, Parts>;
        EstablishedView for kind::Established<Choices, Parts> under kind::Open<Choices, Parts>;
        EntryView for PathEntry<Choices, Parts> under Root key Key;
        PreparedView for LogicalPath<Choices, Parts> under PathEntry<Choices, Parts>;
        LinkPathView for kind::LinkPath<Choices, Parts> under LogicalPath<Choices, Parts> key Id;
        RecoveryView for kind::Recovery<Choices, Parts> under kind::LinkPath<Choices, Parts>;
        PathValidationView for kind::PathValidation<Choices, Parts> under kind::LinkPath<Choices, Parts>;
        RetentionView for kind::Retention<Choices, Parts> under LogicalPath<Choices, Parts>;
        SendSideView for kind::SendSide<Choices, Parts> under PathEntry<Choices, Parts>;
        LocalAbandonView for kind::LocalAbandon<Choices, Parts> under PathEntry<Choices, Parts>;
        LinkEntryView for kind::LinkEntry<Choices, Parts> under Root key Id;
    }
    handlers [
        Root: Root,
        LogicalPath<Choices, Parts>: LogicalPath<Choices, Parts>,
        kind::LinkPath<Choices, Parts>: kind::LinkPath<Choices, Parts>,
    ];
    locators {
        [LinkClone<<Choices as ConnectionChoices>::Link>] on [kind::LinkEntry<Choices, Parts>] => |_, from| {
            let entry = child_key_step::<Root, Entry, _>(from).unwrap();
            let path = child_key_step::<Entry, Path, _>(entry.below).unwrap();
            let link = child_key_step::<Path, kind::LinkPath<Choices, Parts>, _>(path.below).unwrap();
            KeyAddress::child::<kind::LinkEntry<Choices, Parts>, _>(link.key.clone())
        };
    }
    scoped {
        [Issued] on [Root] needs [Ref<Anchor>];
        [Stage] on [LogicalPath<Choices, Parts>] needs [List![Mut<Anchor>, Requests<NodeRequest<Root, Root>>]];
        [Target] on [LogicalPath<Choices, Parts>] needs [EachChild<Anchor, Destination, Mut<Destination>>];
        [IdSources] on [LogicalPath<Choices, Parts>] needs [List![
            Under<Anchor, Mut<Destination>>,
            Under<Anchor, Mut<Prepared>>,
        ]];
        [PreparedPaths] on [Root] needs [EachChild<Anchor, Destination, EachChild<Destination, Prepared, Ref<Prepared>>>];
        [Own] on [LogicalPath<Choices, Parts>] needs [List![Ref<Prepared>, Mut<Destination>]];
    }
}

fn change(d: &mut Driver<Tree>, change: Change) {
    d.operate(&KeyAddress::here(), |view| {
        view.requests
            .push(NodeRequest::new(KeyAddress::here(), change));
    })
    .unwrap()
    .unwrap();
}

fn path(n: u32) -> KeyAddress<Root, Path> {
    KeyAddress::below::<Entry, _, _>(key(n), KeyAddress::child::<Path, _>(()))
}

fn issued_count(d: &mut Driver<Tree>) -> u8 {
    d.run_scoped::<Root, Issued, _>(&KeyAddress::here(), |root| root.issuer.0)
        .unwrap()
        .unwrap()
}

fn prepared(d: &mut Driver<Tree>) -> Vec<Key> {
    d.run_scoped::<Root, PreparedPaths, _>(&KeyAddress::here(), |mut entries| {
        let mut keys = Vec::new();
        entries.for_each_mut(|key, mut paths| {
            paths.for_each_mut(|_, child| {
                assert_eq!(*key, child.key);
                keys.push(child.key);
            });
        });
        keys
    })
    .unwrap()
    .unwrap()
}

#[test]
fn a_reservation_can_end_without_ever_building_its_receiver() {
    let mut d = Driver::<Tree>::new(Clock, (), list![()], ConnectionPriority::Normal);
    change(&mut d, Change::Reserve(key(7)));
    assert!(prepared(&mut d).is_empty());
    change(&mut d, Change::Release(key(7)));
    assert!(prepared(&mut d).is_empty());
    assert!(
        d.operate(&KeyAddress::child::<Entry, _>(key(7)), |_| ())
            .unwrap()
            .is_none()
    );
}

fn carrier() -> Driver<Tree> {
    let mut d = Driver::<Tree>::new(Clock, (), list![()], ConnectionPriority::Normal);
    change(&mut d, Change::Reserve(key(0)));
    change(&mut d, Change::Prepare(key(0)));
    d
}

fn receive_before_install(
    d: &mut Driver<Tree>,
    run: impl FnOnce(&mut Anchor, &nitori_driver::need::RequestBox<'_, NodeRequest<Root, Root>>),
) {
    d.run_scoped::<Path, Stage, _>(&path(0), |list_pat![root, requests]| {
        run(root, &requests);
    })
    .unwrap()
    .unwrap();
}

fn stage(
    root: &mut Anchor,
    target: u32,
    id: NewConnectionId,
    request: impl FnOnce(Key),
) -> Result<bool, NewConnectionIdViolationError> {
    root.pending.receive::<Id, Duration, Registrar>(
        key(target),
        id,
        &mut root.factory,
        Default::default(),
        request,
    )
}

#[test]
fn conflicting_ids_stop_the_loan_before_later_frames_and_cancel_installation() {
    let mut d = carrier();
    receive_before_install(&mut d, |root, requests| {
        let install =
            |key| requests.push(NodeRequest::new(KeyAddress::here(), Change::Install(key)));
        let mut processed = 0;
        let result = [issued(0, 0, 1), issued(0, 0, 2), issued(1, 0, 3)]
            .into_iter()
            .try_for_each(|id| {
                stage(root, 1, id, install)?;
                processed += 1;
                Ok::<_, NewConnectionIdViolationError>(())
            });
        assert!(matches!(
            result,
            Err(NewConnectionIdViolationError::SequenceNumberReused { .. })
        ));
        assert_eq!(processed, 1);
        assert!(!root.pending.contains(&key(1)));
    });
    assert!(
        d.operate(&KeyAddress::child::<Entry, _>(key(1)), |_| ())
            .unwrap()
            .is_none()
    );
}

#[test]
fn closing_does_not_install_strategies_from_the_last_packet() {
    let mut d = carrier();
    receive_before_install(&mut d, |root, requests| {
        let install =
            |key| requests.push(NodeRequest::new(KeyAddress::here(), Change::Install(key)));
        stage(root, 1, issued(0, 0, 1), install).unwrap();
        stage(root, 2, issued(0, 0, 2), install).unwrap();
        root.pending.cancel_all();
    });
    d.run_scoped::<Path, Target, _>(&path(0), |entries| {
        assert_eq!(entries.keys().cloned().collect::<Vec<_>>(), [key(0)]);
    })
    .unwrap()
    .unwrap();
}

#[test]
fn abandonment_cancels_only_the_target_before_the_loan_ends() {
    let mut d = carrier();
    receive_before_install(&mut d, |root, requests| {
        let install =
            |key| requests.push(NodeRequest::new(KeyAddress::here(), Change::Install(key)));
        stage(root, 1, issued(0, 0, 1), install).unwrap();
        stage(root, 2, issued(0, 0, 2), install).unwrap();
        root.pending.cancel(&key(1));
    });
    d.run_scoped::<Path, Target, _>(&path(0), |entries| {
        assert_eq!(
            entries.keys().cloned().collect::<Vec<_>>(),
            [key(0), key(2)]
        );
    })
    .unwrap()
    .unwrap();
    assert_eq!(prepared(&mut d), [key(0)]);
}

#[test]
fn one_loan_distinguishes_disclosures_and_retirements_by_parent_key() {
    let mut d = carrier();
    receive_before_install(&mut d, |root, requests| {
        for (target, byte) in [(1, 10), (2, 20)] {
            let install =
                |key| requests.push(NodeRequest::new(KeyAddress::here(), Change::Install(key)));
            assert!(stage(root, target, issued(0, 0, byte), install).unwrap());
            assert!(stage(root, target, issued(1, 1, byte + 1), install).unwrap());
        }
    });
    change(&mut d, Change::Prepare(key(1)));
    let before = issued_count(&mut d);

    d.run_scoped::<Path, IdSources, _>(&path(0), |list_pat![mut peers, mut locals]| {
        for (key, parent) in peers.iter() {
            assert_eq!(*key, parent.key);
        }
        for (key, child) in locals.iter() {
            assert_eq!(*key, child.key);
        }

        // The carrier and the other prepared path both have a spare ID.
        assert!(locals.get_mut(&key(1)).unwrap().local.mark_written(1));
        assert!(locals.get_mut(&key(0)).unwrap().local.mark_written(1));
        locals.get_mut(&key(1)).unwrap().local.on_lost(1);
        assert!(locals.get(&key(0)).unwrap().local.peek_pending(1).is_none());
        assert!(locals.get(&key(1)).unwrap().local.peek_pending(1).is_some());

        // Even the reservation can request retirement without a receiver.
        assert!(locals.get(&key(2)).is_none());
        assert!(peers.get_mut(&key(2)).unwrap().ids.mark_written(0));
        assert!(peers.get_mut(&key(1)).unwrap().ids.mark_written(0));
        peers.get_mut(&key(2)).unwrap().ids.on_lost(0);
        assert!(peers.get(&key(1)).unwrap().ids.peek_pending(0).is_none());
        assert!(peers.get(&key(2)).unwrap().ids.peek_pending(0).is_some());
        assert!(peers.get(&key(0)).unwrap().ids.peek_pending(0).is_none());
    })
    .unwrap()
    .unwrap();

    assert_eq!(issued_count(&mut d), before);
    assert_eq!(prepared(&mut d), [key(0), key(1)]);
}

#[test]
fn a_shared_link_has_one_entry_but_separate_carrier_branches() {
    use super::{
        CarrierBranches, LinkPath, add_link_path, add_path, add_recovery, ask, driver, link_id,
        link_path_at, start,
    };
    use sakuya_link::EcnMarking;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;

    let mut d = driver();
    let link = link_id();
    for k in [0, 1] {
        let (initial, _) = start(&link, k);
        ask(&mut d, [add_path(k), add_link_path(k, &link, initial)]);
        ask(&mut d, [add_recovery(k, &link)]);
    }

    // Visit the second branch first so storage order cannot select the carrier.
    for (k, sibling, marked) in [(1, 0, 0), (0, 1, 1)] {
        d.run_scoped::<LinkPath, CarrierBranches, _>(&link_path_at(k, &link), |phases| {
            let (carrier, phases) = phases.next(|mut parents| {
                let OwnSplit { own, others: other } = parents.split_own();
                assert_eq!(own.len(), 1);
                assert_eq!(other.get(&key(sibling)).unwrap().0, key(sibling));
                own.get(&key(k)).unwrap().0
            });
            assert_eq!(carrier, key(k));
            let (id, phases) = phases.next(|list_pat![id, active]| {
                assert_eq!(id, link);
                assert!(active.is_some_and(|active| active.is_active(&id)));
                id
            });
            phases.next(|list_pat![mut paths, mut recovery, entries]| {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries.get(&id).unwrap().max_datagram_size(), Ok(1200));
                let OwnSplit { own: path, .. } = paths.split_own();
                assert_eq!(path.len(), 1);
                assert!(path.get(&carrier).is_some());

                let OwnSplit {
                    mut own,
                    others: other,
                } = recovery.split_own();
                let current = own.get_mut(&list![carrier, id.clone()]).unwrap();
                assert_eq!(current.marked_outstanding(), 0);
                current.on_accepted(PacketNumberSpaceKind::ApplicationData, EcnMarking::Ect0);
                let peer = other.get(&list![key(sibling), id]).unwrap();
                assert_eq!(peer.marked_outstanding(), marked);
            });
        })
        .unwrap()
        .unwrap();
    }
}

#[test]
fn retirement_feedback_follows_the_target_before_and_after_preparation() {
    let mut d = carrier();
    let before = issued_count(&mut d);
    receive_before_install(&mut d, |root, requests| {
        let install =
            |key| requests.push(NodeRequest::new(KeyAddress::here(), Change::Install(key)));
        assert!(stage(root, 1, issued(0, 0, 1), install).unwrap());
        let duplicate = |_| panic!("a loan queues a single install for each path");
        assert!(!stage(root, 1, issued(0, 0, 1), duplicate).unwrap());
        assert!(stage(root, 1, issued(1, 1, 2), duplicate).unwrap());
        assert!(root.pending.contains(&key(1)));
        assert_eq!(root.issuer.0, before);
    });
    assert_eq!(issued_count(&mut d), before);
    assert_eq!(prepared(&mut d), [key(0)]);
    assert!(d.operate(&path(1), |_| ()).unwrap().is_none());

    d.run_scoped::<Path, Target, _>(&path(0), |mut targets| {
        targets
            .with_key(&key(1), |target| {
                // Retirement was created before the entry existed.
                assert!(target.ids.mark_written(0));
            })
            .unwrap();
        targets
            .with_key(&key(0), |carrier| {
                assert!(carrier.ids.peek_pending(0).is_none());
            })
            .unwrap();
    })
    .unwrap()
    .unwrap();

    change(&mut d, Change::Prepare(key(1)));
    assert_eq!(issued_count(&mut d), before + 2);
    assert_eq!(prepared(&mut d), [key(0), key(1)]);
    d.run_scoped::<Path, Target, _>(&path(0), |mut targets| {
        targets
            .with_key(&key(1), |target| target.ids.on_lost(0))
            .unwrap();
    })
    .unwrap()
    .unwrap();
    d.run_scoped::<Path, Own, _>(&path(1), |list_pat![child, parent]| {
        assert_eq!(child.key, key(1));
        assert_eq!(child.key, parent.key);
        assert!(parent.ids.mark_written(0));
    })
    .unwrap()
    .unwrap();
    d.run_scoped::<Path, Target, _>(&path(0), |mut targets| {
        targets
            .with_key(&key(1), |target| {
                target.ids.on_delivered(0);
                target.ids.on_lost(0);
                assert!(target.ids.peek_pending(0).is_none());
            })
            .unwrap();
    })
    .unwrap()
    .unwrap();

    change(&mut d, Change::Release(key(1)));
    d.run_scoped::<Path, Target, _>(&path(0), |targets| {
        assert_eq!(targets.keys().cloned().collect::<Vec<_>>(), [key(0)]);
    })
    .unwrap()
    .unwrap();
}
