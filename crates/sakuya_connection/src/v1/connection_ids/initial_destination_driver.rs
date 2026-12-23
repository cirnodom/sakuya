//! Revoke a server's registration under the client's first destination
//! connection ID.

use core::marker::PhantomData;

use nitori_driver::{
    need::{Mut, Pos, Ref, View},
    react::{NodeEnding, Point, Reaction},
};
use nitori_hetero::{List, list_pat};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};

use crate::{
    error::ConnectionErrorsOf,
    kind::{self, PathEntryKey},
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::CloseReasonRecord,
        keys::{InitialKeySlot, ZeroRttReceiveKeys, ZeroRttReceiving, ZeroRttSending},
        state_choices::StateMakerChoices,
    },
};

use super::{InitialDestinationRegistration, LocalConnectionIdRegistrationOf};

/// Whether 0-RTT packets are, or may still come to be, read.
trait ReadsZeroRtt {
    fn reads_zero_rtt(&self) -> bool;
}

impl<B: CryptoBackend, I: Copy + Ord, V: VersionProtection<B>> ReadsZeroRtt
    for ZeroRttReceiving<B, I, V>
{
    fn reads_zero_rtt(&self) -> bool {
        match self.receive_keys() {
            ZeroRttReceiveKeys::NotYet | ZeroRttReceiveKeys::Ready(_) => true,
            ZeroRttReceiveKeys::Gone => false,
        }
    }
}

impl<B: CryptoBackend, V: VersionProtection<B>> ReadsZeroRtt for ZeroRttSending<B, V> {
    fn reads_zero_rtt(&self) -> bool {
        false
    }
}

type RevokeMarker<T, P, E, Early> = fn() -> (T, P, E, Early);

/// Revokes the registration once the keys of the last packets that can
/// carry the client's first destination connection ID are gone: the Initial
/// and the 0-RTT ones. A connection that began to close before keeps it, so
/// that the client's packets still reach it and none starts another attempt.
#[doc(hidden)]
pub struct RevokeInitialDestination<T, P, E, Early>(PhantomData<RevokeMarker<T, P, E, Early>>);

#[nitori_driver::export_needs(export)]
impl<T, P, E, Early> Reaction<E> for RevokeInitialDestination<T, P, E, Early>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + ConnectionErrorsOf + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    E: for<'a> Point<Payload<'a> = ()>,
    Early: ReadsZeroRtt + 'static,
{
    type Needs = List![
        Mut<InitialDestinationRegistration<LocalConnectionIdRegistrationOf<T>>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<Early>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![registration, initial, early, close_reason]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        if !initial.has_receive_keys() && !early.reads_zero_rtt() && !close_reason.is_written() {
            registration.revoke();
        }
    }
}

/// Revokes the registration as the first logical path ends: its receiver,
/// which the registration leads to, goes with it.
#[doc(hidden)]
pub struct RevokeInitialDestinationWithPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LogicalPath<T, P>>> for RevokeInitialDestinationWithPath<T, P>
where
    T: Choices,
    P: InitialLogicalPathKey + ProtocolList + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Mut<InitialDestinationRegistration<LocalConnectionIdRegistrationOf<T>>>,
        Ref<PathEntryKey<P>>,
    ];

    fn run<I: Pos>(list_pat![registration, key]: View<'_, Self::Needs, I>, (): ()) {
        if key.0 == P::initial_key() {
            registration.revoke();
        }
    }
}
