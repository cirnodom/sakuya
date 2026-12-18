//! Hand a sealed Initial batch over after a change to its path or keys.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::{cell::RefCell, num::NonZeroUsize};

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Declared},
    need::Cap,
};
use sakuya_connection::{
    frame_source::FrameSource,
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        dispatch::core_driver::receive_peer_close,
        recovery::{LinkPathCongestionState, SentStateOf},
        sending::{
            DatagramAcceptance, DatagramBatchOf,
            handover_driver::{HandoverBatchExt, WakePendingHandover},
        },
    },
};
use sakuya_link::{EcnMarking, OutgoingDatagram};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    frame::{
        connection_close::{CloseErrorCode, ConnectionCloseFrame},
        write::InFlightClass,
    },
    packet_number::PacketNumber,
    role::Role,
};

use super::*;

type Path = LogicalPath<ClientChoices, ProtocolParts>;
type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
type Sent = SentStateOf<ClientChoices, ProtocolParts>;
type Batch = DatagramBatchOf<ClientChoices, ProtocolParts, Sent>;

struct Sealed {
    batch: Batch,
    retried: bool,
}

thread_local! {
    static SEALED: RefCell<Option<Sealed>> = const { RefCell::new(None) };
    static REMAINING: RefCell<Option<Batch>> = const { RefCell::new(None) };
}

#[call]
pub async fn send_test_batch<W>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<Q = ClientHelloChoices, K = LinkNode, C = SendTestBatch>,
    for<'a> CallView<'a, ClientHelloChoices, LinkNode, SendTestBatch, <W as CallFamily>::KP>:
        v1::sending::send_path::SendPathPhases<ClientChoices, ProtocolParts, Sent>
            + WakePendingHandover,
{
    if let Some(Sealed { mut batch, retried }) = SEALED.with_borrow_mut(Option::take) {
        host.handover_batch::<Sent>(&mut batch, retried).await;
        REMAINING.with_borrow_mut(|slot| assert!(slot.replace(batch).is_none()));
    }
}

use views::SendPathCapability;

#[nitori_driver::export_needs]
impl CallKind<ClientHelloChoices, LinkNode> for SendTestBatch {
    type Needs = Cap<SendPathCapability>;
    type Plan = Declared<views::RunLinkPathSend>;
    type Op = Self;

    fn start(
        _: &mut sakuya_connection::kind::LinkPathBuildStartOf<ClientChoices, ProtocolParts>,
    ) -> Self {
        Self::new()
    }
}

struct Handover {
    driver: Driver<ClientHelloChoices>,
    over: common::TestLinkId,
}

impl Handover {
    fn new() -> Self {
        let sakuya_connection::kind::BeforeInitialPath {
            mut driver,
            initial,
        } = client_driver();
        let over = link();
        driver
            .run_scoped::<Root, views::EnqueueInitialPath, _>(&KeyAddress::here(), |needs| {
                start_initial_path::<ClientChoices, ProtocolParts, EmptyPos>(
                    needs,
                    initial,
                    SoleLogicalPath,
                    TestLink(over.clone()),
                );
            })
            .unwrap()
            .unwrap();
        Self { driver, over }
    }

    fn queue_initial(&mut self) -> Vec<(Bytes, EcnMarking)> {
        const MTU: usize = 1200;
        let count = NonZeroUsize::new(2).unwrap();
        let mut batch = Batch::new(count);
        let path = Path::at(SoleLogicalPath);
        let retried = self
            .driver
            .run_scoped::<Path, views::SealTestInitial, _>(
                &path,
                |nitori_hetero::list_pat![journals, keys, senders, ids]| {
                    let sender =
                        senders.expect("the connection is open while sealing Initial packets");

                    let ids = ids.expect("the handshake is live while sealing Initial packets");
                    let retried = journals.was_retried();
                    assert_eq!(ids.retry_source(), retried.then(|| cid(&SERVER_CID)));
                    let token = if retried {
                        Bytes::from_static(b"retry-token")
                    } else {
                        Bytes::new()
                    };
                    let mut controller = UnchargedCongestion::new();
                    let mut congestion = LinkPathCongestionState::new();
                    let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
                    amplification.received(MTU);
                    let initial = journals.journals_mut().get_mut(Initial).unwrap();
                    let scid = cid(&CLIENT_CID);
                    for _ in 0..count.get() {
                        let mut datagram = batch.start_uncharged_datagram(
                            common::now(),
                            ids.made_with(),
                            Role::Client,
                            scid.length(),
                            MTU,
                            &mut congestion,
                            &mut controller,
                            &mut amplification,
                            (),
                        );
                        {
                            let packet = datagram
                                .start_initial_packet(
                                    initial.start_attempt(self.over.clone()),
                                    keys.keys().send().unwrap(),
                                    None,
                                    scid,
                                    token.clone(),
                                )
                                .unwrap()
                                .open::<InFlightClass>();
                            let _ = sender.write(Bytes::from_static(b"x")).unwrap();
                            drop(sender.supply::<_, _, _>(CryptoLevel::Initial, packet));
                        }
                        assert!(datagram.finish().is_some());
                    }
                    retried
                },
            )
            .unwrap()
            .unwrap();
        let outgoing = owned(&batch.outgoing());
        SEALED.with_borrow_mut(|slot| assert!(slot.replace(Sealed { batch, retried }).is_none()));
        outgoing
    }

    fn receive_retry(&mut self) {
        advance_to(ms(10));
        let source = cid(&SERVER_CID);
        receive_retry(&mut self.driver, &self.over, source, true);
        assert_eq!(
            self.driver
                .operate(&handshake_address(), |view: views::HandshakeView<'_>| {
                    let ids = ViewField::<decl::InitialDestinationConnectionIds>::into_field(view);
                    ids.retry_source()
                }),
            Ok(Some(Some(source)))
        );
    }

    fn end_handshake(&mut self) {
        // Simulate the end of the handshake node alone. A full confirmation
        // would discard Initial keys and retire the very journal being checked.
        self.driver
            .operate(
                &KeyAddress::<Root, Root>::here(),
                |view: views::RootView<'_>| {
                    view.requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                    ));
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(self.driver.operate(&handshake_address(), |_| ()), Ok(None));
    }

    fn acceptance(&mut self) -> DatagramAcceptance {
        self.driver
            .operate(&KeyAddress::here(), |view: views::RootView<'_>| {
                let datagram_acceptance = ViewField::<decl::DatagramAcceptance>::into_field(view);
                *datagram_acceptance
            })
            .unwrap()
            .unwrap()
    }
}

fn take_remaining() -> Batch {
    REMAINING.with_borrow_mut(|slot| slot.take().expect("the handover returned"))
}

#[test]
fn handover_drops_a_batch_sealed_before_retry_without_sending() {
    let mut handover = Handover::new();
    assert_eq!(handover.queue_initial().len(), 2);
    handover.receive_retry();

    assert!(Outer::new().poll(&mut handover.driver).is_pending());

    assert!(take_remaining().is_empty());
    assert!(common::take_batch_sizes().is_empty());
    assert_eq!(handover.acceptance(), DatagramAcceptance::NoneAccepted);
}

#[test]
fn handover_discards_initial_datagrams_after_the_keys_are_discarded() {
    let mut handover = Handover::new();
    assert_eq!(handover.queue_initial().len(), 2);
    handover
        .driver
        .operate_named()
        .discard_initial_keys(&KeyAddress::here(), |steps| {
            let (discarded, notify) = steps.next(|keys| keys.discard().is_some());
            assert!(discarded);
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    let send_side =
        sakuya_connection::kind::SendSide::<ClientChoices, ProtocolParts>::at(SoleLogicalPath);
    assert_eq!(
        handover
            .driver
            .operate(&send_side, |view: views::SendSideView<'_>| {
                ViewField::<decl::ActiveLinkPath<common::TestLinkId>>::field(&view)
                    .is_active(&handover.over)
            }),
        Ok(Some(true)),
    );

    assert!(Outer::new().poll(&mut handover.driver).is_pending());

    assert!(take_remaining().is_empty());
    assert!(common::take_batch_sizes().is_empty());
    assert_eq!(handover.acceptance(), DatagramAcceptance::NoneAccepted);
}

#[test]
fn handover_leaves_the_sealed_batch_intact_on_a_draining_path() {
    let mut handover = Handover::new();
    let outgoing = handover.queue_initial();
    let peer_close = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::ZERO.into()),
        },
        VarIntWidth::One,
        &b""[..],
    )
    .unwrap();
    handover
        .driver
        .operate_named()
        .begin_closing(&KeyAddress::here(), |mut loan| {
            receive_peer_close::<ClientChoices, ProtocolParts>(&mut loan, peer_close);
        })
        .unwrap()
        .unwrap();
    let address = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(handover.over.clone()),
    );
    assert_eq!(
        handover
            .driver
            .operate(&address, |view: views::LinkPathView<'_>| {
                ViewField::<decl::LinkPathExpiry<Duration>>::field(&view).is_closing()
            }),
        Ok(Some(true))
    );
    assert_eq!(
        handover.driver.operate(
            &KeyAddress::<Root, Root>::child::<
                sakuya_connection::kind::BeforeDraining<ClientChoices, ProtocolParts>,
                _,
            >(()),
            |_| ()
        ),
        Ok(None)
    );

    assert!(Outer::new().poll(&mut handover.driver).is_pending());

    assert_eq!(owned(&take_remaining().outgoing()), outgoing);
    assert!(common::take_batch_sizes().is_empty());
    assert_eq!(handover.acceptance(), DatagramAcceptance::NoneAccepted);
}

#[test]
fn handover_after_retry_marks_acceptance_without_recording_stale_packets() {
    stale_receipt(false);
}

#[test]
fn a_pre_retry_receipt_stays_stale_after_the_handshake_ends() {
    stale_receipt(true);
}

fn stale_receipt(end_handshake: bool) {
    let mut handover = Handover::new();
    let outgoing = handover.queue_initial();
    common::plan_sends([common::SendOutcome::Hold(1)]);
    let outer = Outer::new();
    assert!(outer.poll(&mut handover.driver).is_pending());
    assert_eq!(common::take_batch_sizes(), [outgoing.len()]);
    assert!(common::take_sent().is_empty());
    REMAINING.with_borrow(|slot| assert!(slot.is_none()));

    handover.receive_retry();
    if end_handshake {
        handover.end_handshake();
    }
    assert_eq!(handover.acceptance(), DatagramAcceptance::NoneAccepted);
    let at = ms(11);
    advance_to(at);
    common::release_held_send();
    assert!(outer.poll(&mut handover.driver).is_pending());

    assert_eq!(common::take_sent(), [(at, outgoing[0].0.clone())]);
    assert!(take_remaining().is_empty());
    assert_eq!(handover.acceptance(), DatagramAcceptance::Accepted);
    assert!(
        handover
            .driver
            .operate(
                &Path::at(SoleLogicalPath),
                |view: views::LogicalPathView<'_>| {
                    let send_journals = ViewField::<
                        decl::PathSendJournalsOf<ClientChoices, ProtocolParts>,
                    >::into_field(view);
                    send_journals
                        .journals_mut()
                        .get_mut(Initial)
                        .unwrap()
                        .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()))
                        .next()
                        .is_none()
                },
            )
            .unwrap()
            .unwrap()
    );
}

#[test]
fn a_post_retry_receipt_records_the_accepted_prefix_after_the_handshake_ends() {
    let mut handover = Handover::new();
    // Feed a valid Retry directly, without simulating the first flight on
    // the wire. The first packet number in this fixture is therefore zero.
    handover.receive_retry();
    let outgoing = handover.queue_initial();
    assert_eq!(outgoing.len(), 2);
    common::plan_sends([common::SendOutcome::Hold(1)]);
    let outer = Outer::new();
    assert!(outer.poll(&mut handover.driver).is_pending());
    assert_eq!(common::take_batch_sizes(), [outgoing.len()]);
    assert!(common::take_sent().is_empty());
    REMAINING.with_borrow(|slot| assert!(slot.is_none()));

    handover.end_handshake();
    assert_eq!(handover.acceptance(), DatagramAcceptance::NoneAccepted);
    let at = ms(11);
    advance_to(at);
    common::release_held_send();
    assert!(outer.poll(&mut handover.driver).is_pending());

    assert_eq!(common::take_sent(), [(at, outgoing[0].0.clone())]);
    assert_eq!(owned(&take_remaining().outgoing()), outgoing[1..]);
    assert_eq!(handover.acceptance(), DatagramAcceptance::Accepted);
    let records = handover
        .driver
        .operate(
            &Path::at(SoleLogicalPath),
            |view: views::LogicalPathView<'_>| {
                let journals =
                    ViewField::<decl::PathSendJournalsOf<ClientChoices, ProtocolParts>>::into_field(
                        view,
                    );
                assert!(journals.was_retried());
                journals
                    .journals_mut()
                    .get_mut(Initial)
                    .unwrap()
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()))
                    .map(|record| (record.number, record.state))
                    .collect::<Vec<_>>()
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(records, [(PacketNumber::ZERO, SentPacketState::Sent(at))]);
}

/// The bytes and markings of datagrams lent to a link, copied.
fn owned(outgoing: &[OutgoingDatagram<'_>]) -> Vec<(Bytes, EcnMarking)> {
    outgoing
        .iter()
        .map(|datagram| (Bytes::copy_from_slice(datagram.payload), datagram.ecn))
        .collect()
}
