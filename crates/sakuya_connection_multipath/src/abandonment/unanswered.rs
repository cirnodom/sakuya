//! This endpoint's PATH_ABANDON that the peer has not answered: when its
//! packet is acknowledged, the connection's policy decides once for the
//! path (RFC 10069 §3.4). A close it chooses waits on the path entry's
//! timer and is cancelled by the peer's PATH_ABANDON, which starts the
//! retention of the path.

use alloc::sync::Arc;
use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, Part as DriverPart, PartList},
    id::Numbered,
    need::{Cap, Clock, Members as _, Mut, Pos, Ref, SequentialNeeds, Under, View, WakerOf},
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeEnding, NodeStarted, Reaction},
};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorPosition, ConnectionErrorsOf},
    kind::{self, ConnectionPriority, PathEntryKey},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, HostOf,
        close::{LocalCloseCause, roles_driver::CloseDisposition},
        driver_declarations::{CloseFromAnyNode, PacketNumbers},
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_multipath::path_id::PathId;

use super::LocalAbandonRecord;
use crate::{
    MultipathChoices, Part,
    error::ConnectionError,
    paths::unanswered_abandon::{
        UnansweredPathAbandonContext, UnansweredPathAbandonDecision, UnansweredPathAbandonPolicy,
    },
};

/// The policy a connection with the choices `T` asks.
pub type UnansweredPathAbandonPolicyOf<T> =
    <HostOf<T> as MultipathChoices>::UnansweredPathAbandonPolicy<InstantOf<T>>;

/// The connection's policy for PATH_ABANDON frames the peer does not
/// answer.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct ConnectionUnansweredPathAbandonPolicy<F>(F);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionUnansweredPathAbandonPolicy;

    #[derive(nitori_driver::id::Numbered)]
    pub struct PathAbandonAnswerState;
}

impl<F> Numbered for ConnectionUnansweredPathAbandonPolicy<F> {
    type Number = <number::ConnectionUnansweredPathAbandonPolicy as Numbered>::Number;
}

/// Where a path entry stands between this endpoint's own PATH_ABANDON
/// and the peer's answer.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathAbandonAnswerState<I> {
    /// This endpoint has not sent a PATH_ABANDON of its own while the path
    /// was sending, and the peer has not abandoned the path.
    Unsent,
    /// This endpoint's own PATH_ABANDON was last sent at `sent`, with `pto`
    /// the probe timeout the path settled for; the peer's has not arrived.
    Awaited {
        /// When the frame was last sent.
        sent: I,
        /// The probe timeout when the frame was first sent.
        pto: Duration,
    },
    /// The connection closes at the instant unless the peer answers first.
    /// The entry's timer is armed for it.
    ClosingAt(I),
    /// Nothing is left to decide: the peer abandoned the path, or the
    /// policy kept it, or the path had no receive state to keep.
    Settled,
}

impl<I> Numbered for PathAbandonAnswerState<I> {
    type Number = <number::PathAbandonAnswerState as Numbered>::Number;
}

impl<I: Copy + Ord> PathAbandonAnswerState<I> {
    /// The path's own PATH_ABANDON was first sent at `now`, while the path
    /// was sending.
    pub fn sent_first(&mut self, now: I, pto: Duration) {
        if *self == Self::Unsent {
            *self = Self::Awaited { sent: now, pto };
        }
    }

    /// The frame was sent again, after a loss.
    pub fn sent_again(&mut self, now: I) {
        if let Self::Awaited { sent, .. } = self {
            *sent = now;
        }
    }

    /// The peer abandoned the path. Return whether a close was pending,
    /// whose timer is now stale.
    pub fn answered(&mut self) -> bool {
        matches!(core::mem::replace(self, Self::Settled), Self::ClosingAt(_))
    }

    /// The frame was acknowledged. Ask the policy once if the peer has not
    /// answered and the path keeps a receive state, and return the instant
    /// to close at; `later` adds a duration to an instant, `None` past what
    /// the clock represents.
    pub fn acknowledged<F: UnansweredPathAbandonPolicy<I>>(
        &mut self,
        policy: &mut F,
        frame: &LocalAbandonRecord,
        receiving: bool,
        now: I,
        later: impl FnOnce(I, Duration) -> Option<I>,
    ) -> Option<I> {
        let Self::Awaited { sent, pto } = *self else {
            return None;
        };
        *self = Self::Settled;
        if !receiving {
            return None;
        }
        // A close the clock cannot schedule never takes effect: keep.
        let earliest_close = pto.checked_mul(3).and_then(|wait| later(sent, wait))?;
        let decision = policy.on_unanswered_path_abandon(UnansweredPathAbandonContext {
            path: frame.path(),
            error_code: frame.error(),
            now,
            earliest_close,
        });
        let UnansweredPathAbandonDecision::CloseAt(at) = decision else {
            return None;
        };
        let at = at.max(earliest_close);
        *self = Self::ClosingAt(at);
        Some(at)
    }

    /// The entry's timer fired: return whether the connection closes now.
    pub fn expired(&mut self) -> bool {
        if !matches!(self, Self::ClosingAt(_)) {
            return false;
        }
        *self = Self::Settled;
        true
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>>
    for ConnectionUnansweredPathAbandonPolicy<UnansweredPathAbandonPolicyOf<T>>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::default()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>>
    for ConnectionUnansweredPathAbandonPolicy<UnansweredPathAbandonPolicyOf<T>>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::PathEntry<T, P>> for PathAbandonAnswerState<InstantOf<T>>
where
    T: Choices<Host: MultipathChoices>,
    P: sakuya_connection::start::PartStarts<T, P> + LogicalPathKeys<Key = PathId> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(_: &mut (), _: &O::Args, _: &ArgsOf<L>, _: View<'_, List0, I>) -> Self {
        Self::Unsent
    }
}

// Close the connection for the path whose abandonment went unanswered.
fn close<T, P>(path: PathId, mut closing: impl CloseDisposition<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf + ConnectionErrorPosition<Part>,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
{
    let error = PartsError(P::ConnectionErrors::inject(
        ConnectionError::PathAbandonUnanswered { path },
    ));
    if closing.write_reason(CloseReason::Local(Arc::new(LocalCloseCause::Connection(
        error,
    )))) {
        closing.notify_close();
        closing.begin_closing();
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::PathEntry<T, P>> for PathAbandonAnswerState<InstantOf<T>>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ConnectionErrorPosition<Part>
        + 'static,
    P::ConnectionErrors: Alternative<ConnectionError, <P as ConnectionErrorPosition<Part>>::Index>,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<PathAbandonAnswerState<InstantOf<T>>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAbandonAnswerState<InstantOf<T>>>,
                Ref<PathEntryKey<P>>,
            ],
            Cap<CloseFromAnyNode<T, P>>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (path, closing) = steps.next(|list_pat![answer, timers, waker, key]| {
            // Only the timer, once it fired, closes.
            (timers.get(&waker).is_none() && answer.expired()).then_some(key.0)
        });
        if let Some(path) = path {
            closing.next(|closing| close::<T, P>(path, closing));
        }
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(|list_pat![_, timers, waker, _]| timers.clear(&waker));
    }
}

type AnswerTypes<T, P> = fn() -> (T, P);

/// Ask the connection's policy when the acknowledged PATH_ABANDON of this
/// endpoint has not been answered.
#[doc(hidden)]
pub struct AskUnansweredAbandon<T, P>(PhantomData<AnswerTypes<T, P>>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LocalAbandon<T, P>>> for AskUnansweredAbandon<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![
        Ref<LocalAbandonRecord>,
        Mut<PathAbandonAnswerState<InstantOf<T>>>,
        WakerOf<PathAbandonAnswerState<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Mut<ConnectionUnansweredPathAbandonPolicy<UnansweredPathAbandonPolicyOf<T>>>,
        // The path's logical path, holding its receive state.
        Under<PathEntryKey<P>, Ref<PacketNumbers>>,
    ];

    fn run<I: Pos>(
        list_pat![frame, answer, waker, timers, clock, policy, receivers]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        // The local abandonment also ends with its entry or the connection.
        if !frame.acknowledged() {
            return;
        }
        let now = clock.now();
        if let Some(at) = answer.acknowledged(
            &mut policy.0,
            frame,
            !receivers.is_empty(),
            now,
            |at, by| clock.checked_add(at, by),
        ) {
            timers.set(at, &waker, ConnectionPriority::Timer);
        }
    }
}

/// The peer's PATH_ABANDON started the path's retention: a close for the
/// unanswered abandonment is cancelled, and none is asked for later.
#[doc(hidden)]
pub struct SettleAnsweredAbandon<T, P>(PhantomData<AnswerTypes<T, P>>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Retention<T, P>>> for SettleAnsweredAbandon<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = List![
        Mut<PathAbandonAnswerState<InstantOf<T>>>,
        WakerOf<PathAbandonAnswerState<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    ];

    fn run<I: Pos>(list_pat![answer, waker, timers]: View<'_, Self::Needs, I>, (): ()) {
        if answer.answered() {
            timers.clear(&waker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    const PTO: Duration = Duration::from_millis(100);

    struct Answer(
        UnansweredPathAbandonDecision<Duration>,
        Vec<UnansweredPathAbandonContext<Duration>>,
    );

    impl UnansweredPathAbandonPolicy<Duration> for Answer {
        fn on_unanswered_path_abandon(
            &mut self,
            context: UnansweredPathAbandonContext<Duration>,
        ) -> UnansweredPathAbandonDecision<Duration> {
            self.1.push(context);
            self.0
        }
    }

    fn frame() -> LocalAbandonRecord {
        LocalAbandonRecord::new(PathId::new(1), APPLICATION_ABANDON_PATH)
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn ack(
        answer: &mut PathAbandonAnswerState<Duration>,
        policy: &mut Answer,
        receiving: bool,
        now: Duration,
    ) -> Option<Duration> {
        answer.acknowledged(policy, &frame(), receiving, now, |at, by| {
            at.checked_add(by)
        })
    }

    #[test]
    fn the_policy_is_asked_once_from_the_last_send_and_a_close_waits_three_ptos() {
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_first(ms(10), PTO);
        answer.sent_first(ms(20), ms(1));
        answer.sent_again(ms(50));
        let mut policy = Answer(UnansweredPathAbandonDecision::CloseAt(ms(0)), Vec::new());
        assert_eq!(ack(&mut answer, &mut policy, true, ms(60)), Some(ms(350)));
        assert_eq!(
            policy.1,
            [UnansweredPathAbandonContext {
                path: PathId::new(1),
                error_code: APPLICATION_ABANDON_PATH,
                now: ms(60),
                earliest_close: ms(350),
            }]
        );
        assert_eq!(answer, PathAbandonAnswerState::ClosingAt(ms(350)));
        assert_eq!(ack(&mut answer, &mut policy, true, ms(70)), None);
        assert_eq!(policy.1.len(), 1);
        assert!(answer.expired());
        assert!(!answer.expired());
    }

    #[test]
    fn a_kept_path_is_not_asked_again() {
        let mut policy = Answer(UnansweredPathAbandonDecision::Retain, Vec::new());
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_first(ms(10), PTO);
        assert_eq!(ack(&mut answer, &mut policy, true, ms(60)), None);
        assert_eq!(answer, PathAbandonAnswerState::Settled);
        answer.sent_again(ms(70));
        assert_eq!(ack(&mut answer, &mut policy, true, ms(80)), None);
        assert_eq!(policy.1.len(), 1);
        assert!(!answer.expired());
    }

    #[test]
    fn an_answer_or_a_path_without_receive_state_settles_without_asking() {
        let mut policy = Answer(UnansweredPathAbandonDecision::CloseAt(ms(900)), Vec::new());
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_first(ms(10), PTO);
        assert!(!answer.answered());
        assert_eq!(ack(&mut answer, &mut policy, true, ms(60)), None);
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_first(ms(10), PTO);
        assert_eq!(ack(&mut answer, &mut policy, false, ms(60)), None);
        assert!(policy.1.is_empty());
        // Never sent while the path was sending: an answer to the peer.
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_again(ms(10));
        assert_eq!(ack(&mut answer, &mut policy, true, ms(60)), None);
        assert!(policy.1.is_empty());
        let mut answer = PathAbandonAnswerState::Unsent;
        answer.sent_first(ms(10), PTO);
        assert_eq!(ack(&mut answer, &mut policy, true, ms(60)), Some(ms(900)));
        assert!(answer.answered());
        assert!(!answer.expired());
    }
}
