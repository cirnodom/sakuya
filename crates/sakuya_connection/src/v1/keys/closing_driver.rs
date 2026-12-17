//! Retain only the keys still needed by closing or draining paths.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    need::{
        At, Clock, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View, WakerOf,
    },
    nitori_hetero::{List, list_pat},
    react::{NodeEnding, Point, Reaction},
};
use nitori_driver_timer::TimerTable;
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use super::{
    HandshakeKeys, InitialKeySlot, InitialKeyStore, OneRttKeys, ZeroRttReceiving, ZeroRttSending,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, ClosingKeys, CryptoSendBufferOf, EventsOf,
        close::CloseReasonRecord,
        close_packet::ClosePacket,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        component_events::{
            CryptoOutputChanged, KeysDiscarded,
            level::{Handshake, Initial, OneRtt, ZeroRtt},
        },
        crypto::send::CryptoSender,
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        send_planning::core_driver::SendKeysChanged,
        state_choices::StateMakerChoices,
    },
};

type ClosingKeyReactionTypes<T, P, E, Early> = fn() -> (T, P, E, Early);
type LinkEndKeyReactionTypes<T, P, Early> = fn() -> (T, P, Early);

/// Reconcile keys with the current status of the closing paths.
#[doc(hidden)]
pub struct ReconcileClosingKeys<T, P, E, Early>(
    PhantomData<ClosingKeyReactionTypes<T, P, E, Early>>,
);

/// Reconcile keys with the link paths that will remain after this one ends.
#[doc(hidden)]
pub struct ReconcileKeysOnLinkEnd<T, P, Early>(PhantomData<LinkEndKeyReactionTypes<T, P, Early>>);

type AfterPaths<I> = <<<I as Pos>::Inner as Pos>::Tail as Pos>::Head;

macro_rules! closing_key_needs {
    ($($update:tt)+) => {
        type Update<T, P, Early> = $($update)+;

        #[nitori_driver::export_needs(export)]
        impl<T, P, E, Early> Reaction<E> for ReconcileClosingKeys<T, P, E, Early>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + ProtocolList + ConnectionErrorsOf + 'static,
            VersionOf<P>: VersionProtection<T::Crypto>,
            E: for<'a> Point<Payload<'a> = ()>,
            Early: ClosingEarlyKeys + 'static,
            EventsOf<T, P>: 'static,
        {
            type Needs = SequentialNeeds<List![
                List![
                    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                    Under<DatagramAcceptance, List![Ref<LinkPathRole<InstantOf<T>>>, Ref<ClosePacket>]>,
                ],
                $($update)+,
            ]>;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let ((written, disposition), update) = steps.next(|list_pat![record, paths]| {
                    let written = record.is_written();
                    let disposition = closing_disposition(written, paths.iter().map(|(_, list_pat![role, packet])| (*role, *packet)));
                    (written, disposition)
                });
                update.next(|fields| reconcile::<T, P, Early, AfterPaths<I>>(fields, written, disposition));
            }
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, Early> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ReconcileKeysOnLinkEnd<T, P, Early>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + ProtocolList + PartStarts<T, P> + ConnectionErrorsOf + 'static,
            VersionOf<P>: VersionProtection<T::Crypto>,
            Early: ClosingEarlyKeys + 'static,
            EventsOf<T, P>: 'static,
        {
            type Needs = SequentialNeeds<List![
                List![
                    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                    At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                    OwnKey<LinkIdOf<T>>,
                    Under<DatagramAcceptance, List![
                        At<PathEntryKey<P>, OwnKey<PathKey<P>>>, OwnKey<LinkIdOf<T>>,
                        Ref<LinkPathRole<InstantOf<T>>>, Ref<ClosePacket>,
                    ]>,
                ],
                $($update)+,
            ]>;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let ((written, disposition), update) = steps.next(|list_pat![record, path, link, paths]| {
                    let written = record.is_written();
                    let remaining = paths.iter().filter_map(|(_, list_pat![over_path, over_link, role, packet])| {
                        (&path != over_path || &link != over_link).then_some((*role, *packet))
                    });
                    (written, closing_disposition(written, remaining))
                });
                update.next(|fields| reconcile::<T, P, Early, AfterPaths<I>>(fields, written, disposition));
            }
        }
    };
}

closing_key_needs! {
    SequentialNeeds<List![
        List![
            Mut<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
            Mut<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
            Mut<
                OneRttKeys<
                    <T as StateMakerChoices>::Crypto,
                    InstantOf<T>,
                    VersionOf<P>,
                    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                >,
            >,
            Mut<Early>,
            Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
            Mut<ConnectionEventSink<EventsOf<T, P>>>,
            Clock<<T as ConnectionChoices>::Clock>,
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            WakerOf<
                OneRttKeys<
                    <T as StateMakerChoices>::Crypto,
                    InstantOf<T>,
                    VersionOf<P>,
                    OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
                >,
            >,
            WakerOf<Early>,
        ],
        Fire<KeysDiscarded<Initial>>,
        Fire<KeysDiscarded<Handshake>>,
        Fire<KeysDiscarded<OneRtt>>,
        Fire<KeysDiscarded<ZeroRtt>>,
        Fire<CryptoOutputChanged>,
        Fire<SendKeysChanged>,
    ]>
}

fn closing_disposition<'a, I: Copy + 'a>(
    written: bool,
    paths: impl Iterator<Item = (&'a LinkPathRole<I>, &'a ClosePacket)>,
) -> ClosingKeys {
    let mut any = false;
    let mut draining = true;
    let mut sealed = true;
    for (role, packet) in paths {
        any = true;
        match role {
            LinkPathRole::Draining(_) => {}
            LinkPathRole::Closing(_) => {
                draining = false;
                sealed &= packet.is_sealed();
            }
            _ => return ClosingKeys::Kept,
        }
    }
    if draining && (any || written) {
        ClosingKeys::Discarded
    } else if written && sealed {
        ClosingKeys::ReceiveOnly
    } else {
        ClosingKeys::Kept
    }
}

trait ClosingEarlyKeys {
    fn apply_close(&mut self, written: bool, disposition: ClosingKeys) -> EarlyKeyChange;
}

struct EarlyKeyChange {
    changed: bool,
    client_key_gone: bool,
}

impl<B: CryptoBackend, V: VersionProtection<B>> ClosingEarlyKeys for ZeroRttSending<B, V> {
    fn apply_close(&mut self, _: bool, disposition: ClosingKeys) -> EarlyKeyChange {
        let changed = disposition != ClosingKeys::Kept && self.close().is_some();
        EarlyKeyChange {
            changed,
            client_key_gone: changed,
        }
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>, I: Copy + Ord> ClosingEarlyKeys
    for ZeroRttReceiving<B, I, V>
{
    fn apply_close(&mut self, written: bool, disposition: ClosingKeys) -> EarlyKeyChange {
        let had_keys = matches!(self, Self::Open(_) | Self::Retiring(..));
        let changed = if disposition == ClosingKeys::Discarded {
            self.discard().is_some()
        } else {
            written && self.refuse().is_some()
        };
        EarlyKeyChange {
            changed,
            client_key_gone: changed && had_keys,
        }
    }
}

struct DiscardedLevels {
    initial: bool,
    handshake: bool,
    application: bool,
    early: bool,
    output: bool,
}

fn reconcile<T, P, Early, I>(
    update: View<'_, Update<T, P, Early>, I>,
    written: bool,
    disposition: ClosingKeys,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Early: ClosingEarlyKeys + 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    if disposition == ClosingKeys::Kept && !written {
        return;
    }
    let (discarded, notify) = update.next(
        |list_pat![
            initial,
            handshake,
            application,
            early,
            mut senders,
            sink,
            clock,
            timers,
            application_waker,
            early_waker
        ]| {
            let now = clock.now();
            let local = <T::Side as CommonSide>::ROLE;
            let mut output = false;
            let mut crypto = senders.iter_mut().next().map(|(_, sender)| &mut **sender);
            macro_rules! discard {
                ($before:expr, $apply:expr, $after:expr, $kind:ident, $crypto:ident) => {{
                    let before = $before;
                    let changed = $apply;
                    if changed {
                        let after = $after;
                        if let Some(events) = sink.active() {
                            for ((had, has), sender) in
                                before.into_iter().zip(after).zip([local, local.peer()])
                            {
                                if had && !has {
                                    events.key_discarded(
                                        now,
                                        KeyChange::new(EncryptionLevel::$kind, sender),
                                    );
                                }
                            }
                        }
                        if !after[0]
                            && !after[1]
                            && let Some(crypto) = crypto.as_deref_mut()
                        {
                            output |= crypto.discard(CryptoLevel::$crypto).is_some();
                        }
                    }
                    changed
                }};
            }
            let initial = discard!(
                [initial.send_keys().is_some(), initial.has_receive_keys()],
                match disposition {
                    ClosingKeys::Kept => false,
                    ClosingKeys::ReceiveOnly => initial.keep_receive_only().is_some(),
                    ClosingKeys::Discarded => initial.discard().is_some(),
                },
                [initial.send_keys().is_some(), initial.has_receive_keys()],
                Initial,
                Initial
            );
            let handshake = discard!(
                [handshake.send().is_some(), handshake.receive().is_some()],
                match disposition {
                    ClosingKeys::Kept => false,
                    ClosingKeys::ReceiveOnly => handshake.keep_receive_only().is_some(),
                    ClosingKeys::Discarded => handshake.discard().is_some(),
                },
                [handshake.send().is_some(), handshake.receive().is_some()],
                Handshake,
                Handshake
            );
            let application_changed = discard!(
                [
                    application.send().is_some(),
                    application.receive().is_some()
                ],
                match disposition {
                    ClosingKeys::Kept => false,
                    ClosingKeys::ReceiveOnly => application.keep_receive_only().is_some(),
                    ClosingKeys::Discarded => application.discard().is_some(),
                },
                [
                    application.send().is_some(),
                    application.receive().is_some()
                ],
                OneRtt,
                OneRtt
            );
            if application_changed && application.receive().is_none() {
                timers.clear(&application_waker);
            }
            let early = early.apply_close(written, disposition);
            if early.changed {
                timers.clear(&early_waker);
                if early.client_key_gone
                    && let Some(events) = sink.active()
                {
                    events
                        .key_discarded(now, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
                }
            }
            DiscardedLevels {
                initial,
                handshake,
                application: application_changed,
                early: early.changed,
                output,
            }
        },
    );
    macro_rules! notify {
        ($steps:ident, $changed:expr) => {
            if $changed {
                $steps.next(|mut firing| firing.fire(())).1
            } else {
                $steps.skip()
            }
        };
    }
    let notify = notify!(notify, discarded.initial);
    let notify = notify!(notify, discarded.handshake);
    let notify = notify!(notify, discarded.application);
    let notify = notify!(notify, discarded.early);
    let notify = notify!(notify, discarded.output);
    if discarded.initial || discarded.handshake || discarded.application || discarded.early {
        notify.next(|mut firing| firing.fire(()));
    }
}
