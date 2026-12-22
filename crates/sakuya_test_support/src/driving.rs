//! Run the transport and its external handshake in the same test task.
//!
//! Use [`Direct::new`] when a test borrows its driver between polls, or
//! [`share`] to keep the connection accessible through ordinary handles.
//! Both futures return the transport's close reason, including TLS failures.

use std::{
    cell::RefCell,
    error::Error,
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use kasen_handshake::{
    client::engine::ClientHandshakeSteps, message::MessageLimits, schedule::Exporter,
    server::engine::ServerHandshakeSteps,
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorOf,
    shared::{SharedConnection, SharedConnectionDriver},
    v1::{
        ServerSide, Side,
        application_handles::connection::ConnectionHandle,
        common_choices::{
            Client, ClientHandshakeTypes, CommonSide, Server, ServerHandshakeTypes, V1Choices,
        },
        handshake::{
            Handshake, HandshakeConnection, Started,
            transport::{ClientTransport, ServerTransport},
        },
    },
};
use sakuya_connection_handshake::quic::{ClientHandshake, HandshakeRunError, ServerHandshake};

mod configured;
pub use configured::{ClientHandshakeConfig, Configured, ServerHandshakeConfig};

type Role<C> = <<C as ConnectionComposition>::Choices as V1Choices>::Side;
type Local<C> = Rc<RefCell<ConnectionDriver<C>>>;
type Failure<C> = HandshakeRunError<ConnectionErrorOf<<C as ConnectionComposition>::Protocol>>;

/// What a test runs a connection's handshake with: the engine, and the
/// limits it reads messages within.
pub struct HandshakeStart<E> {
    engine: E,
    limits: MessageLimits,
}

impl<E> HandshakeStart<E> {
    /// `engine` within `limits`.
    pub fn new(engine: E, limits: MessageLimits) -> Self {
        Self { engine, limits }
    }
}

/// The engine within the default limits.
impl<E> From<E> for HandshakeStart<E> {
    fn from(engine: E) -> Self {
        Self::new(engine, MessageLimits::default())
    }
}

/// The type a side takes its handshake's types from. Most test
/// compositions name the engine itself there, so it is the engine a test
/// runs unless it says otherwise.
pub trait DeclaredHandshake {
    /// The type.
    type Handshake;
}

impl<H, Tk, Rp> DeclaredHandshake for Client<H, Tk, Rp> {
    type Handshake = H;
}

impl<H, Ti> DeclaredHandshake for Server<H, Ti> {
    type Handshake = H;
}

type Declared<C> = <Role<C> as DeclaredHandshake>::Handshake;

/// Select the real kasen flow, with the engine `E`, for a test
/// composition's side. The side's handshake types are those of the engine.
pub trait HandshakeRole<C: HandshakeConnection, E> {
    /// The movable handshake and its ticket work. The direct driver
    /// never constructs the shared wrapper.
    type Flow<S: SharedConnection<Composition = C> + 'static>;

    /// Take responsibility for this connection's handshake.
    fn start<S: SharedConnection<Composition = C> + 'static>(
        handshake: Handshake<C>,
        start: HandshakeStart<E>,
    ) -> Self::Flow<S>;

    /// Borrow the driver for the current poll only.
    fn poll(
        flow: &mut Self::Flow<Local<C>>,
        driver: &mut ConnectionDriver<C>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Failure<C>>>;

    /// Borrow the shared connection for each QUIC operation separately.
    fn poll_shared<S: SharedConnection<Composition = C> + 'static>(
        flow: &mut Self::Flow<S>,
        handle: &ConnectionHandle<S>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Failure<C>>>;
}

macro_rules! run {
    ($flow:ident) => {
        type Flow<S: SharedConnection<Composition = C> + 'static> = $flow<C, E, S>;

        fn start<S: SharedConnection<Composition = C> + 'static>(
            handshake: Handshake<C>,
            start: HandshakeStart<E>,
        ) -> Self::Flow<S> {
            $flow::new(handshake, start.engine, start.limits)
        }

        fn poll(
            flow: &mut Self::Flow<Local<C>>,
            driver: &mut ConnectionDriver<C>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            flow.poll(driver, cx)
        }

        fn poll_shared<S: SharedConnection<Composition = C> + 'static>(
            flow: &mut Self::Flow<S>,
            handle: &ConnectionHandle<S>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            flow.poll_shared(handle, cx)
        }
    };
}

impl<C, E, H, Tk, Rp> HandshakeRole<C, E> for Client<H, Tk, Rp>
where
    C: HandshakeConnection<Choices: V1Choices<Side = Self>>,
    Self: Side + CommonSide<AlertError = E::AlertError>,
    H: ClientHandshakeTypes,
    E: ClientHandshakeSteps + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientTransport<Exporter = Exporter<E::Crypto>>,
{
    run!(ClientHandshake);
}

impl<C, E, H, Ti> HandshakeRole<C, E> for Server<H, Ti>
where
    C: HandshakeConnection<Choices: V1Choices<Side = Self>>,
    Self: ServerSide + CommonSide<AlertError = E::AlertError>,
    H: ServerHandshakeTypes,
    E: ServerHandshakeSteps<TicketIssueError: Error + 'static> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerTransport<Target = E::Target, Exporter = Exporter<E::Crypto>>,
{
    run!(ServerHandshake);
}

// The first transport poll starts the path and delivers pending input.
// A handshake poll can now write CRYPTO, change keys or request closure.
// Give the transport one more turn to service those wakes (in particular,
// send the first ClientHello). Both polls use the caller's real waker.
// Never loop to consume another application message or wait for TLS.
fn advance<D, H, E>(
    driver: &mut D,
    work: &mut Option<H>,
    cx: &mut Context<'_>,
    poll: impl FnOnce(&mut H, &mut D, &mut Context<'_>) -> Poll<Result<(), HandshakeRunError<E>>>,
) -> Poll<D::Output>
where
    D: Future + Unpin,
    HandshakeRunError<E>: Error,
{
    let first = Pin::new(&mut *driver).poll(cx);
    if first.is_ready() {
        *work = None;
        return first;
    }
    let Some(flow) = work.as_mut() else {
        return Poll::Pending;
    };
    match poll(flow, driver, cx) {
        Poll::Pending => {}
        Poll::Ready(Ok(()) | Err(HandshakeRunError::Reported)) => *work = None,
        Poll::Ready(Err(error)) => {
            panic!(
                "cannot run the test handshake: {}",
                snafu::Report::from_error(error)
            );
        }
    }
    let result = Pin::new(driver).poll(cx);
    if result.is_ready() {
        *work = None;
    }
    result
}

/// A connection and its handshake driven together, with direct access
/// to the original transport between polls.
#[must_use = "poll this driver to run the connection and its handshake"]
pub struct Direct<C: HandshakeConnection, E = Declared<C>>
where
    Role<C>: HandshakeRole<C, E>,
{
    driver: ConnectionDriver<C>,
    work: Option<<Role<C> as HandshakeRole<C, E>>::Flow<Local<C>>>,
}

impl<C: HandshakeConnection, E> Direct<C, E>
where
    Role<C>: HandshakeRole<C, E>,
{
    /// Start both parts of a native connection in this test task, with an
    /// engine within the default limits.
    pub fn new(started: Started<C>, engine: E) -> Self {
        Self::with_limits(started, engine.into())
    }

    /// As [`new`](Self::new), with the limits the engine reads within.
    pub fn with_limits(started: Started<C>, start: HandshakeStart<E>) -> Self {
        Self {
            driver: started.driver,
            work: Some(<Role<C> as HandshakeRole<C, E>>::start::<Local<C>>(
                started.handshake,
                start,
            )),
        }
    }

    /// Switch a running direct test to local handles without restarting
    /// the handshake or losing pending ticket processing.
    pub fn into_shared(self) -> SharedStart<Rc<RefCell<ConnectionDriver<C>>>, E> {
        let connection = Rc::new(RefCell::new(self.driver));
        let driver = Shared {
            driver: SharedConnectionDriver::new(connection.clone()),
            work: self.work.map(|flow| SharedWork {
                handle: ConnectionHandle::new(connection.clone()),
                flow,
            }),
        };
        SharedStart { connection, driver }
    }
}

impl<C: HandshakeConnection, E> Deref for Direct<C, E>
where
    Role<C>: HandshakeRole<C, E>,
{
    type Target = ConnectionDriver<C>;

    fn deref(&self) -> &Self::Target {
        &self.driver
    }
}

impl<C: HandshakeConnection, E> DerefMut for Direct<C, E>
where
    Role<C>: HandshakeRole<C, E>,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.driver
    }
}

// The handshake owns the pins for its active calls.
impl<C: HandshakeConnection, E> Unpin for Direct<C, E> where Role<C>: HandshakeRole<C, E> {}

impl<C: HandshakeConnection, E> Future for Direct<C, E>
where
    Role<C>: HandshakeRole<C, E>,
    Failure<C>: Error,
{
    type Output = <ConnectionDriver<C> as Future>::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        advance(
            &mut this.driver,
            &mut this.work,
            cx,
            <Role<C> as HandshakeRole<C, E>>::poll,
        )
    }
}

type Composition<S> = <S as SharedConnection>::Composition;
type SharedRole<S> = Role<Composition<S>>;

struct SharedWork<S: SharedConnection<Composition: HandshakeConnection> + 'static, E>
where
    SharedRole<S>: HandshakeRole<Composition<S>, E>,
{
    handle: ConnectionHandle<S>,
    flow: <SharedRole<S> as HandshakeRole<Composition<S>, E>>::Flow<S>,
}

/// A shared transport driver and the external handshake that operates
/// through a matching handle. No borrow spans a call into the TLS engine.
#[must_use = "poll this driver to run the connection and its handshake"]
pub struct Shared<
    S: SharedConnection<Composition: HandshakeConnection> + 'static,
    E = Declared<Composition<S>>,
> where
    SharedRole<S>: HandshakeRole<Composition<S>, E>,
{
    driver: SharedConnectionDriver<S>,
    work: Option<SharedWork<S, E>>,
}

// As in Direct, no field is pinned structurally.
impl<S: SharedConnection<Composition: HandshakeConnection> + 'static, E> Unpin for Shared<S, E> where
    SharedRole<S>: HandshakeRole<Composition<S>, E>
{
}

impl<S: SharedConnection<Composition: HandshakeConnection> + 'static, E> Future for Shared<S, E>
where
    SharedRole<S>: HandshakeRole<Composition<S>, E>,
    Failure<Composition<S>>: Error,
{
    type Output = <SharedConnectionDriver<S> as Future>::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        advance(&mut this.driver, &mut this.work, cx, |work, _, cx| {
            <SharedRole<S> as HandshakeRole<Composition<S>, E>>::poll_shared(
                &mut work.flow,
                &work.handle,
                cx,
            )
        })
    }
}

/// The wrapper for creating application handles and the future to run.
#[must_use = "run the driver alongside the application"]
pub struct SharedStart<
    S: SharedConnection<Composition: HandshakeConnection> + 'static,
    E = Declared<Composition<S>>,
> where
    SharedRole<S>: HandshakeRole<Composition<S>, E>,
{
    /// The original wrapper, also used by the driver and the handshake.
    pub connection: S,
    /// The task to spawn or poll.
    pub driver: Shared<S, E>,
}

/// Wrap the transport once, for example with `Rc<RefCell<_>>` or
/// `Arc<Mutex<_>>`. The handshake runs outside that wrapper, with an engine
/// within the default limits.
pub fn share<C, S, E>(
    started: Started<C>,
    engine: E,
    wrap: impl FnOnce(ConnectionDriver<C>) -> S,
) -> SharedStart<S, E>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Role<C>: HandshakeRole<C, E>,
{
    share_with_limits(started, engine.into(), wrap)
}

/// As [`share`], with the limits the engine reads within.
pub fn share_with_limits<C, S, E>(
    started: Started<C>,
    start: HandshakeStart<E>,
    wrap: impl FnOnce(ConnectionDriver<C>) -> S,
) -> SharedStart<S, E>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    Role<C>: HandshakeRole<C, E>,
{
    let connection = wrap(started.driver);
    let driver = Shared {
        driver: SharedConnectionDriver::new(connection.clone()),
        work: Some(SharedWork {
            handle: ConnectionHandle::new(connection.clone()),
            flow: <Role<C> as HandshakeRole<C, E>>::start::<S>(started.handshake, start),
        }),
    };
    SharedStart { connection, driver }
}
