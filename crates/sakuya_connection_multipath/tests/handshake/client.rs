//! Client driver for the in-memory multipath handshake.

use std::{
    cell::{Cell, RefCell},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::path_availability::{
    NoViablePathContext, NoViablePathDecision, NoViablePathPolicy, PathLossReason,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    v1::{
        self, advancing::HandshakeStart, amplification::AddressValidation,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    self as multipath, MultipathChoices, MultipathConnectionArgs,
    paths::unanswered_abandon::{
        UnansweredPathAbandonContext, UnansweredPathAbandonDecision, UnansweredPathAbandonPolicy,
    },
};
use sakuya_wire::parts::list;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

use crate::{
    Parts,
    common::{self, TestClock, TestLink, TestLinkId, TestReceiver},
    fixtures::{
        CLIENT_CID, ClientEngine, Routing, TlsSynchronization, args, client_capacities,
        client_engine, first_local,
    },
};

choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    no_viable_path = ScriptedNoViablePath
);
impl MultipathChoices for ClientChoices {
    type UnansweredPathAbandonPolicy<
        I: Ord
            + Copy
            + core::ops::Add<Duration, Output = I>
            + core::ops::Sub<Output = Duration>
            + core::fmt::Debug
            + 'static,
    > = ScriptedUnansweredAbandon;
}

pub(super) struct Mine;
sakuya_connection::composition!(impl for Mine: client ClientChoices, [v1::Part, multipath::Part]);

pub(super) type ClientDriver = <Mine as NativeComposition<ClientChoices, Parts>>::Composition;

/// What the client's policy answers when it loses its last usable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathLossAnswer {
    Close,
    CloseSilently,
    /// Wait this long from the loss.
    Wait(Duration),
}

/// What the client's policy was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathLossAsked {
    pub(super) reason: PathLossReason,
    /// The path's key, as it shows in debug output.
    pub(super) path: String,
    pub(super) has_link: bool,
    pub(super) has_rtt: bool,
    pub(super) has_pto: bool,
    pub(super) has_candidate: bool,
}

thread_local! {
    static ANSWER: Cell<PathLossAnswer> = const { Cell::new(PathLossAnswer::Close) };
    static ASKED: RefCell<Vec<PathLossAsked>> = const { RefCell::new(Vec::new()) };
}

/// Answer `answer` from now on, forgetting what the policy was told.
pub(super) fn answer_path_loss(answer: PathLossAnswer) {
    ANSWER.set(answer);
    ASKED.take();
}

/// What the policy was told since the last call.
pub(super) fn take_path_loss_asked() -> Vec<PathLossAsked> {
    ASKED.take()
}

/// The client's policy for loss of its last usable path, as the test sets
/// it; by default it closes.
#[derive(Debug, Default)]
pub struct ScriptedNoViablePath;

impl<K: core::fmt::Debug> NoViablePathPolicy<K, TestLinkId, Duration> for ScriptedNoViablePath {
    fn on_no_viable_path(
        &mut self,
        context: NoViablePathContext<'_, K, TestLinkId, Duration>,
    ) -> NoViablePathDecision<Duration> {
        ASKED.with_borrow_mut(|asked| {
            asked.push(PathLossAsked {
                reason: context.reason,
                path: format!("{:?}", context.path),
                has_link: context.link.is_some(),
                has_rtt: context.rtt.is_some(),
                has_pto: context.pto.is_some(),
                has_candidate: context.has_candidate,
            });
        });
        match ANSWER.get() {
            PathLossAnswer::Close => NoViablePathDecision::Close,
            PathLossAnswer::CloseSilently => NoViablePathDecision::CloseSilently,
            PathLossAnswer::Wait(by) => NoViablePathDecision::WaitUntil(context.now + by),
        }
    }
}

/// What the client's policy answers when the server does not answer its
/// PATH_ABANDON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnansweredAnswer {
    Retain,
    /// Close at the instant of the question, before the earliest close.
    CloseNow,
    /// Close this long after the earliest close.
    CloseAfterEarliest(Duration),
}

/// What the client's policy for unanswered abandonments was told, with the
/// instants as times since the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnansweredAsked {
    pub(super) path: PathId,
    pub(super) error_code: TransportErrorCode,
    /// How long after the decision the earliest close is.
    pub(super) earliest_after: Duration,
}

thread_local! {
    static UNANSWERED: Cell<UnansweredAnswer> = const { Cell::new(UnansweredAnswer::Retain) };
    static UNANSWERED_ASKED: RefCell<Vec<UnansweredAsked>> = const { RefCell::new(Vec::new()) };
}

/// Answer `answer` from now on, forgetting what the policy was told.
pub(super) fn answer_unanswered_abandon(answer: UnansweredAnswer) {
    UNANSWERED.set(answer);
    UNANSWERED_ASKED.take();
}

/// What the policy was told since the last call.
pub(super) fn take_unanswered_asked() -> Vec<UnansweredAsked> {
    UNANSWERED_ASKED.take()
}

/// The client's policy for PATH_ABANDON frames the server does not answer,
/// as the test sets it; by default it keeps the path.
#[derive(Debug, Default)]
pub struct ScriptedUnansweredAbandon;

impl<I> UnansweredPathAbandonPolicy<I> for ScriptedUnansweredAbandon
where
    I: Ord + Copy + core::ops::Add<Duration, Output = I> + core::ops::Sub<Output = Duration>,
{
    fn on_unanswered_path_abandon(
        &mut self,
        context: UnansweredPathAbandonContext<I>,
    ) -> UnansweredPathAbandonDecision<I> {
        UNANSWERED_ASKED.with_borrow_mut(|asked| {
            asked.push(UnansweredAsked {
                path: context.path,
                error_code: context.error_code,
                earliest_after: context.earliest_close - context.now,
            });
        });
        match UNANSWERED.get() {
            UnansweredAnswer::Retain => UnansweredPathAbandonDecision::Retain,
            UnansweredAnswer::CloseNow => UnansweredPathAbandonDecision::CloseAt(context.now),
            UnansweredAnswer::CloseAfterEarliest(by) => {
                UnansweredPathAbandonDecision::CloseAt(context.earliest_close + by)
            }
        }
    }
}

pub(super) fn start(
    multipath: MultipathConnectionArgs,
    clock: &Arc<ManualClock<TlsSynchronization>>,
    link: TestLink,
    receiver: TestReceiver,
    routing: &Routing,
) -> ConnectionDriver<ClientDriver> {
    <Mine as NativeComposition<ClientChoices, Parts>>::connection(
        TestClock,
        list![
            args(
                HandshakeStart::new(client_engine(clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                routing,
                first_local(&CLIENT_CID, 0xc1),
            ),
            multipath,
        ],
        PathId::ZERO,
        link,
    )
}
