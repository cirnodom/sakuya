use std::{cell::Cell, time::Duration};

use nitori_driver::{
    need::{Members, Mut, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::Reaction,
};
use sakuya_connection::{
    clock::InstantOf,
    v1::{
        Choices as V1Choices, CloseCauseOf, CryptoReceiveBufferOf,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        crypto::CryptoReceiver,
        events::{EventInitiator, StreamStateChange},
        idle::IdleTimeout,
    },
};
use sakuya_stream_v1::{connection::CloseReason, receive::ReceiveStreamState};
use sakuya_wire_v1::{role::Role, stream_id::StreamId};

type Choices = super::ClientChoices;
type Protocol = super::Parts;
use crate::common::events;

#[derive(Clone, Copy)]
enum ConfirmationObservation {
    Disabled,
    CheckState,
    Count(usize),
}

thread_local! {
    static CONFIRMATIONS: Cell<ConfirmationObservation> = const { Cell::new(ConfirmationObservation::Disabled) };
    static EXPECTED_IDLE: Cell<Option<IdleAtClose>> = const { Cell::new(None) };
    static EXPECTED_CRYPTO: Cell<Option<&'static [u8]>> = const { Cell::new(None) };
    static IDLE_CLOSES: Cell<Option<usize>> = const { Cell::new(None) };
    static STREAM_AFTER_CLOSE: Cell<Option<StreamId>> = const { Cell::new(None) };
}

/// Connects this fixture's thread-local observations to the shared client.
#[doc(hidden)]
pub struct ObservedClient;

impl sakuya_v1_test_client::ClientFixture for ObservedClient {
    type Client = Choices;
    type Observe = nitori_driver::id::True;

    fn confirmed(state: &HandshakeConfirmation) {
        let observation = CONFIRMATIONS.get();
        if matches!(observation, ConfirmationObservation::Disabled) {
            return;
        }
        assert_eq!(*state, HandshakeConfirmation::NotConfirmed);
        if let ConfirmationObservation::Count(count) = observation {
            CONFIRMATIONS.set(ConfirmationObservation::Count(count + 1));
        }
    }

    fn closed(reason: &CloseReasonRecord<CloseCauseOf<Choices, Protocol>>) {
        if let Some(count) = IDLE_CLOSES.get() {
            assert!(matches!(reason.reason(), Some(CloseReason::IdleTimeout)));
            IDLE_CLOSES.set(Some(count + 1));
        }
        if let Some(id) = STREAM_AFTER_CLOSE.take() {
            assert!(matches!(reason.reason(), Some(CloseReason::Peer(_))));
            assert!(!saw_complete_stream(id));
        }
    }
}

/// Check the state in every confirmation reaction on this thread.
pub fn check_confirmation_state() {
    CONFIRMATIONS.set(ConfirmationObservation::CheckState);
}

/// Also count confirmation reactions during the client's next polls.
pub fn count_confirmations() {
    CONFIRMATIONS.set(ConfirmationObservation::Count(0));
}

/// Read the count and continue checking the state in each reaction.
pub fn take_confirmation_count() -> Option<usize> {
    match CONFIRMATIONS.replace(ConfirmationObservation::CheckState) {
        ConfirmationObservation::Count(count) => Some(count),
        _ => None,
    }
}

/// Count the shared client's close reactions during its idle timeout test.
pub fn count_idle_closes() {
    IDLE_CLOSES.set(Some(0));
}

/// Read the idle close count and stop observing.
pub fn take_idle_close_count() -> Option<usize> {
    IDLE_CLOSES.take()
}

/// Expect the peer's close to run before this stream's completion.
pub fn watch_close_before_stream(stream: StreamId) {
    STREAM_AFTER_CLOSE.set(Some(stream));
}

/// Read and disarm the stream watch. A close reaction consumes the watch.
pub fn take_watched_stream() -> Option<StreamId> {
    STREAM_AFTER_CLOSE.take()
}

/// Whether the client recorded remote completion of this stream.
pub fn saw_complete_stream(id: StreamId) -> bool {
    events::shared_recorded(Role::Client).iter().any(|event| {
        matches!(event, events::SharedRecorded::StreamState {
            stream_id,
            change: StreamStateChange::Receiving { new: Some(ReceiveStreamState::DataRecvd), .. },
            trigger: EventInitiator::Remote,
        } if *stream_id == id)
    })
}

/// Check the CRYPTO bytes delivered before the server reports its close.
/// After the triggering operation the open node and its input are gone.
pub fn check_crypto_at_close<R>(expected: &'static [u8], operation: impl FnOnce() -> R) -> R {
    assert!(EXPECTED_CRYPTO.replace(Some(expected)).is_none());
    let result = operation();
    assert!(
        EXPECTED_CRYPTO.take().is_none(),
        "expected a close notification"
    );
    result
}

struct IdleAtClose(Option<Duration>);

/// Check the server's idle deadline before closing removes the open node.
pub fn check_idle_at_close<R>(expected: Option<Duration>, operation: impl FnOnce() -> R) -> R {
    assert!(EXPECTED_IDLE.replace(Some(IdleAtClose(expected))).is_none());
    let result = operation();
    assert!(
        EXPECTED_IDLE.take().is_none(),
        "expected a close notification"
    );
    result
}

/// Reads the server's CRYPTO receiver and idle timer before the open node ends.
pub struct ObserveServerCrypto<T>(std::marker::PhantomData<fn() -> T>);

#[nitori_driver::export_needs]
impl<T: V1Choices<Clock = crate::common::TestClock>> Reaction<CloseReasonWritten>
    for ObserveServerCrypto<T>
{
    type Needs = List![
        Under<DatagramAcceptance, Mut<CryptoReceiver<CryptoReceiveBufferOf<T>>>>,
        Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
    ];

    fn run<I: Pos>(list_pat![mut inputs, timeouts]: View<'_, Self::Needs, I>, _: ()) {
        if let Some(IdleAtClose(expected)) = EXPECTED_IDLE.take() {
            let (_, idle) = timeouts.iter().next().expect("the open node still exists");
            assert_eq!(idle.deadline(Duration::checked_add), expected);
        }
        if let Some(expected) = EXPECTED_CRYPTO.take() {
            let (_, receiver) = inputs
                .iter_mut()
                .next()
                .expect("the open node still exists");
            let mut bytes = Vec::new();
            receiver.read_into(&mut bytes);
            assert_eq!(bytes, expected);
        }
    }
}
