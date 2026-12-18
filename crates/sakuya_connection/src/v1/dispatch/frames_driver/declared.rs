//! Short loans for the frame contribution of a declared v1 part.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{At, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_recovery_v1::{factory::LendCongestion, pto::PtoPolicy};
use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::send::PendingProbePings,
    v1::{
        Choices, CryptoReceiveBufferOf, CryptoSendBufferOf,
        amplification::AntiAmplification,
        close_request::DatagramAcceptance,
        component_events::{
            AmplificationCreditChanged, CryptoOutputChanged, PathChallengePendingChanged,
            PathResponsePendingChanged, PathValidationConcluded,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        dispatch::{
            core_driver::ReceiveCryptoPhases,
            path_driver::{accept_path_echo, queue_path_echo, validate_path_response_link},
        },
        link::{LinkClone, LinkFacts},
        path_response::PendingPathResponse,
        path_validation::{PathValidationOf, ValidationOutcomeReached, ValidationTimingChanged},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionPeer, SelectedCongestion},
            driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
        },
        spaces::driver::PacketNumbers,
    },
};

use super::Facts;

/// Short loans to process CRYPTO data and to resupply duplicate Initial data.
#[doc(hidden)]
pub struct ReceiveCryptoFrame<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for ReceiveCryptoFrame<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            Under<DatagramAcceptance, Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>>,
            List![
                Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
                Under<DatagramAcceptance, List![
                    At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                    At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                ]>,
            ],
            Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
            At<DatagramAcceptance, Fire<CryptoOutputChanged>>,
        ],
    >;

    type Object<'a, I: Pos> = impl ReceiveCryptoPhases<T, P>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        CryptoFrameLoan::<T, P, I> { steps }
    }
}

struct CryptoFrameLoan<'a, T, P, I: Pos>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'b> LendCongestion<InstantOf<T>, OthersOf<'b, T, P>, Part = CongestionPartOf<T, P>>,
{
    steps: View<'a, <ReceiveCryptoFrame<T, P> as Capability>::Needs, I>,
}

impl<T, P, I: Pos> ReceiveCryptoPhases<T, P> for CryptoFrameLoan<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn with_input<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoReceiver<CryptoReceiveBufferOf<T>>) -> R,
    ) -> R {
        self.steps
            .reborrow()
            .next(|mut receivers| {
                // Only an open connection dispatches CRYPTO frames. A close
                // requested by an earlier frame takes effect after this loan.
                let (_, receiver) = receivers
                    .iter_mut()
                    .next()
                    .expect("CRYPTO dispatch has an open node");
                f(receiver)
            })
            .0
    }

    fn answer_duplicate_initial(&mut self, id: &LinkPathIdentifierOf<T, P>) -> bool {
        self.steps
            .reborrow()
            .skip()
            .next(|list_pat![mut factories, mut recoveries]| {
                let Some((_, factory)) = factories.iter_mut().next() else {
                    return false;
                };
                let mut current = None;
                let mut peers = Vec::new();
                for (_, list_pat![path, link, part, rtt]) in recoveries.iter_mut() {
                    if current.is_none() && &P::link_path_identifier(path, link) == id {
                        current = Some(&mut **part);
                    } else {
                        peers.push(CongestionPeer {
                            path: path.clone(),
                            link: link.clone(),
                            part,
                            rtt,
                        });
                    }
                }
                let Some(current) = current else { return false };
                SelectedCongestion::<T, P> {
                    factory,
                    current,
                    peers,
                }
                .lend(|mut access| access.on_duplicate_initial_crypto())
            })
            .0
    }

    fn with_output<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoSender<CryptoSendBufferOf<T>>) -> R,
    ) -> R {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .next(|mut senders| {
                let (_, sender) = senders
                    .iter_mut()
                    .next()
                    .expect("CRYPTO dispatch has an open node");
                f(sender)
            })
            .0
    }

    fn output_changed(&mut self) {
        self.steps
            .reborrow()
            .skip()
            .skip()
            .skip()
            .next(|mut firing| firing.fire(()));
    }
}

/// Select and process a validation frame on a logical path's links.
#[doc(hidden)]
pub struct ReceiveValidationFrame<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for ReceiveValidationFrame<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            EachChild<PacketNumbers, PendingProbePings, SequentialNeeds<List![
                OwnKey<LinkIdOf<T>>,
                Mut<PendingPathResponse>,
                Fire<PathResponsePendingChanged>,
                Under<PendingProbePings, Mut<PathValidationOf<T>>>,
                Fire<ValidationTimingChanged>,
                At<LinkClone<<T as ConnectionChoices>::Link>, SequentialNeeds<List![
                    List![Mut<AntiAmplification>, Mut<LinkFacts>],
                    Fire<AmplificationCreditChanged>,
                ]>>,
                Fire<PathValidationConcluded>,
                Fire<ValidationOutcomeReached>,
                Fire<PathChallengePendingChanged>,
            ]>>,
        ],
    >;

    type Object<'a, I: Pos> = ValidationFrameLoan<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        ValidationFrameLoan { steps }
    }
}

/// A logical path's independently lent validation branches.
#[doc(hidden)]
pub struct ValidationFrameLoan<'a, T: Choices, P: LogicalPathKeys + 'static, I: Pos> {
    steps: View<'a, <ReceiveValidationFrame<T, P> as Capability>::Needs, I>,
}

impl<T: Choices, P: LogicalPathKeys + 'static, I: Pos> ValidationFrameLoan<'_, T, P, I> {
    /// Queue the challenge's response on the link that carried it.
    pub fn challenge(self, data: [u8; PATH_DATA_LEN], packet: &Facts<T, P>) {
        let (path, steps) = self.steps.next(|path| path);
        steps.next(|mut links| {
            links.for_each_mut(|_, steps| {
                let (link, steps) = steps.next(|link| link);
                if &P::link_path_identifier(&path, &link) == packet.link_path() {
                    let (_, steps) = steps.next(|response| queue_path_echo(response, data));
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }

    /// Accept the matching challenge response and publish validation changes.
    pub fn response(self, data: [u8; PATH_DATA_LEN], packet: &Facts<T, P>) {
        let (path, steps) = self.steps.next(|path| path);
        let mut accepted = false;
        steps.next(|mut links| {
            links.for_each_mut(|_, steps| {
                if accepted {
                    return;
                }
                let (link, steps) = steps.next(|link| link);
                let here = &P::link_path_identifier(&path, &link) == packet.link_path();
                let (accepted_echo, steps) = steps.skip().skip().next(|mut validation| {
                    let (_, validation) = validation.iter_mut().next()?;
                    let due = accept_path_echo::<T>(validation, data, here, packet.at())?;
                    // An accepted echo concluded just now: its conclusion is the latest.
                    Some((due, validation.latest_outcome()?))
                });
                let Some((due, outcome)) = accepted_echo else {
                    return;
                };
                accepted = true;
                let (_, steps) = steps.next(|mut firing| firing.fire(None));
                let (_, steps) = steps.next(|entry| {
                    let (changed, steps) = entry.next(|list_pat![credit, facts]| {
                        validate_path_response_link(credit, facts)
                    });
                    if changed {
                        steps.next(|mut firing| firing.fire(()));
                    }
                });
                let (_, steps) = steps.next(|mut firing| firing.fire(()));
                let (_, steps) = steps.next(|mut firing| firing.fire(outcome));
                if due {
                    steps.next(|mut firing| firing.fire(()));
                }
            });
        });
    }
}
mod dispatch;
#[nitori_driver::reexport_declarations(Contribute)]
pub use dispatch::ReceiveFrames;
pub use dispatch::{ReceiveAck, receive_ack_on_path};
