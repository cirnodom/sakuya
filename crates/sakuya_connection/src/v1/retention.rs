//! The retention interval of a logical path the peer abandoned.
//!
//! After the peer's PATH_ABANDON the logical path keeps receiving for the
//! retention interval (RFC 10069 §3.4), while its link paths settle on
//! their own deadlines. The logical path ends once the interval has passed
//! and its last link path has ended, whichever comes last: the retention
//! asks for the end when it passes with no link path left, and the last
//! link path when it ends after the interval. An interval whose end the
//! clock cannot represent passes at once, as a link path settling past
//! what the clock represents settles until now.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, Part, PartList},
    id::Numbered,
    need::{Members, Mut, Pos, Ref, Requests, Under, View, WakerOf},
    react::{NodeEnding, NodeStarted, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority, ConnectionRequest, PathEntryKey, RetentionStart},
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::spaces::driver::PacketNumbers,
};

/// Where the retention interval of an abandoned logical path stands, and
/// its timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionDeadline<I> {
    /// The interval runs until the instant. A retention is not built
    /// running with no instant: an end the clock cannot represent passes
    /// the interval at once, and the retention starts [`Passed`].
    ///
    /// [`Passed`]: Self::Passed
    Running(Option<I>),
    /// The interval has passed: the logical path ends with its last link
    /// path.
    Passed,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RetentionDeadline;
}

impl<I> Numbered for RetentionDeadline<I> {
    type Number = <number::RetentionDeadline as Numbered>::Number;
}

impl<I> RetentionDeadline<I> {
    /// Whether the interval has passed.
    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

/// The connection's requests, as a retention or a link path makes them.
type RootRequests<'a, T, P> = nitori_driver::need::RequestBox<
    'a,
    NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>,
>;

fn end_retained_path<T, P>(key: &PathEntryKey<P>, requests: &RootRequests<'_, T, P>)
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    requests.push(NodeRequest::new(
        KeyAddress::here(),
        ConnectionRequest::EndRetainedPath(key.0.clone()),
    ));
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Build<O, L, kind::Retention<T, P>> for RetentionDeadline<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
    fn build<I: Pos>(
        start: &mut RetentionStart<InstantOf<T>>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        match start.until {
            Some(until) => Self::Running(Some(until)),
            None => Self::Passed,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::Retention<T, P>> for RetentionDeadline<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<RetentionDeadline<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<RetentionDeadline<InstantOf<T>>>,
        // The link paths of the retained logical path.
        Under<PacketNumbers, Ref<LinkPathRole<InstantOf<T>>>>,
        Ref<PathEntryKey<P>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn wake<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![retention, timers, waker, links, key, requests]: View<
            '_,
            Self::Needs,
            I,
        >,
    ) {
        // Only the timer passes the interval; it is armed until then.
        if timers.get(&waker).is_some() || !matches!(retention, Self::Running(Some(_))) {
            return;
        }
        *retention = Self::Passed;
        if links.is_empty() {
            end_retained_path::<T, P>(key, &requests);
        }
    }

    fn end<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![_, timers, waker, _, _, _]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

type RetentionTypes<T, P, Q> = fn() -> (T, P, Q);

/// Arms the timer of a new retention. One that starts passed ends its
/// logical path at once if no link path is left.
pub struct StartRetention<T, P, Q>(PhantomData<RetentionTypes<T, P, Q>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<NodeStarted<kind::Retention<T, P>>> for StartRetention<T, P, Q>
where
    T: ConnectionChoices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Ref<RetentionDeadline<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<RetentionDeadline<InstantOf<T>>>,
        // The link paths of the retained logical path.
        Under<PacketNumbers, Ref<LinkPathRole<InstantOf<T>>>>,
        Ref<PathEntryKey<P>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![retention, timers, waker, links, key, requests]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        match *retention {
            RetentionDeadline::Running(Some(until)) => {
                timers.set(until, &waker, ConnectionPriority::Timer);
            }
            RetentionDeadline::Passed if links.is_empty() => {
                end_retained_path::<T, P>(key, &requests);
            }
            // The last link path ends the passed retention's path.
            RetentionDeadline::Passed | RetentionDeadline::Running(None) => {}
        }
    }
}

/// Ends a retained logical path with its last link path once the
/// retention interval has passed.
pub struct EndRetainedWithLastLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for EndRetainedWithLastLinkPath<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        // The ending link path is still among them.
        Under<PacketNumbers, Ref<LinkPathRole<InstantOf<T>>>>,
        Under<PacketNumbers, Ref<RetentionDeadline<InstantOf<T>>>>,
        Ref<PathEntryKey<P>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![links, retention, key, requests]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        if links.len() > 1 || !retention.iter().any(|(_, retention)| retention.passed()) {
            return;
        }
        end_retained_path::<T, P>(key, &requests);
    }
}
