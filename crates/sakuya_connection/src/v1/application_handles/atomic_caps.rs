//! Atomic [`AuthorizedCapability`] capabilities for external lending.
//!
//! External callers (including official extensions) borrow these capabilities
//! via [`Cap`](nitori_driver::need::Cap) in [`lend_connection`](super::entry) /
//! [`lend_layer`](super::entry) instead of mutating core components directly.

use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{
        At, BranchSource, ComponentWaker, Fire, Firing, Keyed, Members, Mut, Pos, Ref, Requests,
        SequentialNeeds, Under, View, WakeBox, Wakes,
    },
    nitori_hetero::{List, list, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_link::Link;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::Snafu;

use super::connection::{CloseRequestNeeds, ConnectionHandleStateOf, driver::note_close_reason};
use crate::{
    SAKUYA_AUTH,
    clock::{InstantOf, LinkIdOf},
    component_event::Happened,
    error::ConnectionErrorsOf,
    kind,
    role::LinkPathRole,
    send_strategy::{
        IntentTicketChanges, MinimumLengths, PlacedPublisher, PublishOutcome, PublishTo,
        SendIntent, SendIntentPublisher, datagram_room::WatchDatagramRoom,
    },
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        ApplicationErrorOf, Choices, CloseCauseOf,
        advancing::cancel_driver::HandshakeCancellation,
        close::CloseReasonRecord,
        close_request::{ApplicationCloseRequest, DatagramAcceptance, application_reason},
        component_events::SendIntentsChanged,
        connection_ids::PathDestinationConnectionIdsOf,
        send::SendTypes,
        send_planning::{
            HostSendStrategyTypes, PublisherOf, SendStrategyCore, SendStrategyOf,
            SendStrategyPublisher,
        },
        spaces::driver::PacketNumbers,
    },
};

/// Capability to record an application close error and schedule closing
/// atomically at the connection node.
///
/// Only accepts [`ApplicationErrorOf<T>`]; transport close errors and abort
/// causes cannot be injected from outside the core crate.
pub struct RecordCloseCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`RecordCloseCap`] to initiate an application close once.
pub struct RecordClose<'a, T: Choices, P: ConnectionErrorsOf> {
    record: &'a mut CloseReasonRecord<CloseCauseOf<T, P>>,
    state: &'a mut ConnectionHandleStateOf<T, P>,
    request: &'a mut ApplicationCloseRequest,
    wakes: WakeBox<'a, kind::ConnectionPriority>,
}

impl<T: Choices, P: ConnectionErrorsOf> RecordClose<'_, T, P> {
    /// Records `error` if no close reason has been recorded yet, notifies the
    /// handle state, and schedules closing at `StartOrClose` priority.
    pub fn close(&mut self, error: ApplicationErrorOf<T>) {
        if self
            .record
            .record(application_reason::<T, P>(error))
            .is_some()
        {
            if let Some(reason) = self.record.reason() {
                note_close_reason::<T, P>(self.state, reason);
            }
            if let Some(waker) = self.request.ask_begin() {
                self.wakes
                    .wake(&waker, kind::ConnectionPriority::StartOrClose);
            }
        }
    }
}

impl<T, P> Capability for RecordCloseCap<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Needs = CloseRequestNeeds<T, P>;
    type Object<'a, I: Pos> = RecordClose<'a, T, P>;

    fn assemble<'a, I: Pos>(
        list_pat![record, state, request, wakes]: View<'a, Self::Needs, I>,
    ) -> Self::Object<'a, I> {
        RecordClose {
            record,
            state,
            request,
            wakes,
        }
    }
}

impl<T, P> AuthorizedCapability for RecordCloseCap<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![SAKUYA_AUTH, SAKUYA_AUTH, SAKUYA_AUTH, SAKUYA_AUTH]
    }
}

/// Capability to borrow a scoped send-intent publisher gated by each intent
/// type's [`ExternalAuthority`] proof.
pub struct SendIntentPublisherCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`SendIntentPublisherCap`] that issues intent-scoped
/// publishers and takes the [`SendIntentsChanged`] token.
pub struct SendIntentPublisherGuard<'a, R> {
    publisher: &'a mut SendStrategyPublisher<R>,
}

impl<R: SendIntentPublisher> SendIntentPublisherGuard<'_, R> {
    /// Returns a publisher restricted to intent type `J`, requiring `J`'s
    /// [`ExternalAuthority`] proof so callers cannot forge another part's
    /// intents.
    pub fn scoped<J: ExternalAuthority>(
        &mut self,
        _proof: J::Authority,
    ) -> ScopedSendIntentPublisher<'_, R, J> {
        ScopedSendIntentPublisher {
            publisher: self.publisher.publisher_mut(),
            _intent: PhantomData,
        }
    }

    /// Returns whether published, resized, or withdrawn intents may change a
    /// waiting link path's plan, yielding the token to pass to
    /// [`NotifySendIntents::notify`].
    #[must_use = "what happened is to be published via `NotifySendIntentsCap`"]
    pub fn take_changed(&mut self) -> Option<Happened<SendIntentsChanged>> {
        self.publisher.take_changed()
    }
}

/// Restricted wrapper around a strategy publisher `R` that only forwards
/// publishing and ticket operations for the single intent type `J`.
pub struct ScopedSendIntentPublisher<'a, R, J> {
    publisher: &'a mut R,
    _intent: PhantomData<fn() -> J>,
}

impl<R, J> ScopedSendIntentPublisher<'_, R, J> {
    /// Returns a placed [`IntentPublisher`](crate::send_strategy::IntentPublisher)
    /// for intent type `J` at sum index `Idx`.
    pub fn placed<Idx>(&mut self) -> PlacedPublisher<'_, Self, J, Idx> {
        PlacedPublisher::new(self)
    }
}

impl<R, J: SendIntent, D> PublishOutcome<J, D> for ScopedSendIntentPublisher<'_, R, J>
where
    R: PublishOutcome<J, D>,
{
    type Outcome = <R as PublishOutcome<J, D>>::Outcome;
}

impl<R, J: SendIntent, D, Idx> PublishTo<J, D, Idx> for ScopedSendIntentPublisher<'_, R, J>
where
    R: PublishTo<J, D, Idx>,
{
    fn publish_to(&mut self, intent: J, destination: D) -> Self::Outcome {
        self.publisher.publish_to(intent, destination)
    }
}

impl<R, J, K> IntentTicketChanges<K> for ScopedSendIntentPublisher<'_, R, J>
where
    R: IntentTicketChanges<K>,
{
    fn resize(&mut self, ticket: &mut K, min: MinimumLengths) {
        self.publisher.resize(ticket, min);
    }

    fn set_ready_len(&mut self, ticket: &mut K, ready_len: usize) {
        self.publisher.set_ready_len(ticket, ready_len);
    }

    fn withdraw(&mut self, ticket: K) {
        self.publisher.withdraw(ticket);
    }

    fn release_written(&mut self, ticket: K) {
        self.publisher.release_written(ticket);
    }

    fn waits_too_large(&self, ticket: &K) -> bool {
        self.publisher.waits_too_large(ticket)
    }
}

impl<T, P> Capability for SendIntentPublisherCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    type Needs = Mut<SendStrategyPublisher<PublisherOf<T, P>>>;
    type Object<'a, I: Pos> = SendIntentPublisherGuard<'a, PublisherOf<T, P>>;

    fn assemble<'a, I: Pos>(publisher: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        SendIntentPublisherGuard { publisher }
    }
}

impl<T, P> AuthorizedCapability for SendIntentPublisherCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

/// Capability to fire [`SendIntentsChanged`] reactions after consuming the
/// change token from [`SendIntentPublisherGuard::take_changed`].
pub struct NotifySendIntentsCap;

/// Guard lent by [`NotifySendIntentsCap`] to fire [`SendIntentsChanged`].
pub struct NotifySendIntents<'a, B: BranchSource>(Firing<'a, SendIntentsChanged, B>);

impl<B: BranchSource> NotifySendIntents<'_, B> {
    /// Consumes `changed` and fires immediate [`SendIntentsChanged`] reactions.
    pub fn notify(&mut self, _changed: Happened<SendIntentsChanged>) {
        self.0.fire(());
    }
}

impl Capability for NotifySendIntentsCap {
    type Needs = At<DatagramAcceptance, Fire<SendIntentsChanged>>;
    type Object<'a, I: Pos> = NotifySendIntents<'a, <<I as Pos>::Inner as Pos>::Branches>;

    fn assemble<'a, I: Pos>(firing: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        NotifySendIntents(firing)
    }
}

impl AuthorizedCapability for NotifySendIntentsCap {
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

/// Capability to subscribe to and observe datagram-room changes on the send
/// strategy core without exposing mutable strategy access.
pub struct WatchDatagramRoomCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`WatchDatagramRoomCap`] exposing only datagram-room watch
/// operations on the strategy core.
pub struct WatchDatagramRoomGuard<'a, S> {
    core: &'a mut SendStrategyCore<S>,
}

impl<S> WatchDatagramRoomGuard<'_, S> {
    /// Subscribes the strategy to link-path room input changes and returns the
    /// current datagram-room generation.
    pub fn watch_datagram_room<I>(&mut self) -> u64
    where
        I: crate::send_strategy::SendStrategyTypes,
        S: WatchDatagramRoom<I>,
    {
        self.core.watch_datagram_room::<I>()
    }

    /// Returns the current datagram-room generation.
    pub fn datagram_room_generation<I>(&self) -> u64
    where
        I: crate::send_strategy::SendStrategyTypes,
        S: WatchDatagramRoom<I>,
    {
        self.core.strategy().datagram_room_generation()
    }

    /// Registers `waker` to be woken on the next datagram-room generation change.
    pub fn wake_on_datagram_room_change<I>(&mut self, waker: &Waker)
    where
        I: crate::send_strategy::SendStrategyTypes,
        S: WatchDatagramRoom<I>,
    {
        self.core.strategy_mut().wake_on_datagram_room_change(waker);
    }
}

impl<T, P> Capability for WatchDatagramRoomCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
{
    type Needs = Mut<SendStrategyCore<SendStrategyOf<T, P>>>;
    type Object<'a, I: Pos> = WatchDatagramRoomGuard<'a, SendStrategyOf<T, P>>;

    fn assemble<'a, I: Pos>(core: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        WatchDatagramRoomGuard { core }
    }
}

impl<T, P> AuthorizedCapability for WatchDatagramRoomCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

/// Errors returned by [`AbandonPath::abandon`] when pre-checks fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(abandon_path_error))]
pub enum AbandonPathError {
    /// The connection is already closing or draining (`Open` has ended).
    #[snafu(display("the connection is no longer open"))]
    NotOpen,
    /// The target logical path does not exist.
    #[snafu(display("the logical path does not exist"))]
    PathMissing,
}

/// Position bounds required by [`AbandonPath::abandon`].
#[doc(hidden)]
pub trait AbandonPathPosition<P: LogicalPathKeys + 'static>:
    Pos<Inner: Pos<Tail: Pos<Head: Pos<Shape = Keyed<PathKey<P>>>>>>
{
}

impl<I, P> AbandonPathPosition<P> for I
where
    P: LogicalPathKeys + 'static,
    I: Pos<Inner: Pos<Tail: Pos<Head: Pos<Shape = Keyed<PathKey<P>>>>>>,
{
}

/// Needs borrowed by [`AbandonPathCap`].
#[doc(hidden)]
pub type AbandonPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ],
>;

/// Capability to validate that `Open` and the target logical path exist before
/// queuing [`ConnectionRequest::AbandonPath`](kind::ConnectionRequest::AbandonPath).
pub struct AbandonPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`AbandonPathCap`] to request path abandonment.
pub struct AbandonPath<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static, I: Pos> {
    steps: View<'a, AbandonPathCapNeeds<T, P>, I>,
}

impl<T, P, I> AbandonPath<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    I: AbandonPathPosition<P>,
{
    /// Checks that `Open` and `path` exist, then queues
    /// `ConnectionRequest::AbandonPath { path, error }`.
    ///
    /// # Errors
    ///
    /// Returns [`AbandonPathError`] without panicking if `Open` has ended or
    /// `path` does not exist.
    pub fn abandon(
        self,
        path: PathKey<P>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError> {
        let (open, steps) = self.steps.next(|nodes| nodes.iter().next().is_some());
        if !open {
            return Err(AbandonPathError::NotOpen);
        }
        let (has_path, steps) = steps.next(|paths| paths.get(&path).is_some());
        if !has_path {
            return Err(AbandonPathError::PathMissing);
        }
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AbandonPath { path, error },
            ));
        });
        Ok(())
    }
}

impl<T, P> Capability for AbandonPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = AbandonPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = AbandonPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AbandonPath { steps }
    }
}

impl<T, P> AuthorizedCapability for AbandonPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![(), (), SAKUYA_AUTH]
    }
}

/// Capability to queue [`ConnectionRequest::PingPath`](kind::ConnectionRequest::PingPath).
pub struct PingPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`PingPathCap`] to request a path PING.
pub struct PingPath<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static> {
    requests: nitori_driver::need::RequestBox<
        'a,
        NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>,
    >,
}

impl<T, P> PingPath<'_, T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// Queues a PING request on the active link path of `path`.
    pub fn ping(&mut self, path: PathKey<P>) {
        self.requests.push(NodeRequest::new(
            KeyAddress::here(),
            kind::ConnectionRequest::PingPath { path },
        ));
    }
}

impl<T, P> Capability for PingPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>;
    type Object<'a, I: Pos> = PingPath<'a, T, P>;

    fn assemble<'a, I: Pos>(requests: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        PingPath { requests }
    }
}

impl<T, P> AuthorizedCapability for PingPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}

/// Errors returned by [`AddLinkPath::add`] when pre-checks fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(add_link_path_error))]
pub enum AddLinkPathError {
    /// The connection is already closing or draining (`Open` has ended).
    #[snafu(display("the connection is no longer open"))]
    NotOpen,
    /// The target logical path (or its path entry) does not exist.
    #[snafu(display("the logical path does not exist"))]
    PathMissing,
    /// The logical path's send side has already ended.
    #[snafu(display("the logical path's send side has ended"))]
    SendSideEnded,
    /// A link path for `(path, link)` already exists.
    #[snafu(display("a link path for this path and link already exists"))]
    LinkPathOccupied,
}

/// Position bounds required by [`AddLinkPath::add`].
#[doc(hidden)]
pub trait AddLinkPathPosition<T, P>:
    Pos<
    Inner: Pos<
        Tail: Pos<
            Head: Pos<Shape = Keyed<PathKey<P>>>,
            Tail: Pos<
                Head: Pos<Shape = Keyed<PathKey<P>>>,
                Tail: Pos<Head: Pos<Shape = Keyed<List![PathKey<P>, LinkIdOf<T>]>>>,
            >,
        >,
    >,
>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
}

impl<I, T, P> AddLinkPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos<
        Inner: Pos<
            Tail: Pos<
                Head: Pos<Shape = Keyed<PathKey<P>>>,
                Tail: Pos<
                    Head: Pos<Shape = Keyed<PathKey<P>>>,
                    Tail: Pos<Head: Pos<Shape = Keyed<List![PathKey<P>, LinkIdOf<T>]>>>,
                >,
            >,
        >,
    >,
{
}

/// Needs borrowed by [`AddLinkPathCap`].
#[doc(hidden)]
pub type AddLinkPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
        Under<DatagramAcceptance, Ref<PacketNumbers>>,
        Under<DatagramAcceptance, Ref<PathDestinationConnectionIdsOf<T>>>,
        Under<DatagramAcceptance, Ref<LinkPathRole<InstantOf<T>>>>,
        List![
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        ],
    ],
>;

/// Capability to validate preconditions and atomically queue an active link
/// path (and optional recovery layer) with safe initial parameters.
pub struct AddLinkPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`AddLinkPathCap`] to add a link path.
pub struct AddLinkPath<'a, T: Choices, P: LogicalPathKeys + PartStarts<T, P> + 'static, I: Pos> {
    steps: View<'a, AddLinkPathCapNeeds<T, P>, I>,
}

impl<T, P, I> AddLinkPath<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    I: AddLinkPathPosition<T, P>,
{
    /// Validates that `Open`, `path`, and its `SendSide` exist and that
    /// `(path, link.id())` is unoccupied, then atomically queues
    /// `ConnectionRequest::AddLinkPath` with safe initial parameters and, when
    /// `recovery` is `Some`, `LinkPathRequest::AddRecovery`.
    ///
    /// # Errors
    ///
    /// Returns [`AddLinkPathError`] without panicking if any precondition fails.
    pub fn add(
        self,
        path: PathKey<P>,
        link: T::Link,
        recovery: Option<kind::RecoveryStart>,
    ) -> Result<(), AddLinkPathError> {
        let link_id = link.id().clone();
        let (open, steps) = self.steps.next(|nodes| nodes.iter().next().is_some());
        if !open {
            return Err(AddLinkPathError::NotOpen);
        }
        let (has_path, steps) = steps.next(|paths| paths.get(&path).is_some());
        if !has_path {
            return Err(AddLinkPathError::PathMissing);
        }
        let (has_send_side, steps) = steps.next(|sides| sides.get(&path).is_some());
        if !has_send_side {
            return Err(AddLinkPathError::SendSideEnded);
        }
        let link_path_key = list![path.clone(), link_id.clone()];
        let (occupied, steps) = steps.next(|roles| roles.get(&link_path_key).is_some());
        if occupied {
            return Err(AddLinkPathError::LinkPathOccupied);
        }
        steps.next(|list_pat![requests, link_requests]| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AddLinkPath {
                    path: path.clone(),
                    link: link_id.clone(),
                    start: kind::LinkPathStart {
                        link,
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                },
            ));
            if let Some(recovery) = recovery {
                link_requests.push(NodeRequest::new(
                    kind::LogicalPath::<T, P>::below(
                        path,
                        KeyAddress::child::<kind::LinkPath<T, P>, _>(link_id),
                    ),
                    kind::LinkPathRequest::AddRecovery(recovery),
                ));
            }
        });
        Ok(())
    }
}

impl<T, P> Capability for AddLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = AddLinkPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = AddLinkPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AddLinkPath { steps }
    }
}

impl<T, P> AuthorizedCapability for AddLinkPathCap<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![(), (), (), (), list![SAKUYA_AUTH, SAKUYA_AUTH]]
    }
}

/// Capability to wake a [`ComponentWaker`] at [`kind::ConnectionPriority::Normal`].
pub struct WakeNormalCap;

/// Guard lent by [`WakeNormalCap`] to wake components at normal priority.
pub struct WakeNormal<'a>(WakeBox<'a, kind::ConnectionPriority>);

impl WakeNormal<'_> {
    /// Schedules `waker` at [`kind::ConnectionPriority::Normal`].
    pub fn wake(&mut self, waker: &ComponentWaker) {
        self.0.wake(waker, kind::ConnectionPriority::Normal);
    }
}

impl Capability for WakeNormalCap {
    type Needs = Wakes<kind::ConnectionPriority>;
    type Object<'a, I: Pos> = WakeNormal<'a>;

    fn assemble<'a, I: Pos>(wakes: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        WakeNormal(wakes)
    }
}

impl AuthorizedCapability for WakeNormalCap {
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        SAKUYA_AUTH
    }
}
