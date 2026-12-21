//! Run kasen with the transport of a single QUIC connection.
//!
//! Keep polling the connection separately. The handshake can move to
//! another task, including after the client has begun reading tickets.
//! It holds no copy of the shared connection. Each transport operation
//! releases the connection before kasen continues.

use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::RefCell,
    future::poll_fn,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use kasen_handshake::{
    engine::{CryptoLevel, HandshakeError, ResumptionScope},
    schedule::Exporter,
};
use nitori_call::LentCall;
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorOf,
    shared::SharedConnection,
    v1::{
        Side,
        application_handles::connection::ConnectionHandle,
        common_choices::{CommonSide, V1Choices},
        crypto::{
            CryptoCapacityError, CryptoWindowError, CryptoWindowState, HandshakeWindow,
            InitialWindow, OneRttWindow,
        },
        handshake::{
            Handshake, HandshakeAccessError, HandshakeConnection, HandshakeInput,
            transport::{HandshakeOperationError, ReceiveQueueGrowthError, Transport},
            version::VersionExchangeError,
        },
    },
};
use snafu::{ResultExt as _, Snafu};

use self::io::{Host, View};

type SideOf<C> = <<C as ConnectionComposition>::Choices as V1Choices>::Side;
type Engine<C> = <SideOf<C> as Side>::Tls;
type Alert<C> = <SideOf<C> as CommonSide>::AlertError;
type ProtocolError<C> = ConnectionErrorOf<<C as ConnectionComposition>::Protocol>;
type Failure<C> = HandshakeRunError<ProtocolError<C>>;
type Call<C, S, D, O> = Pin<Box<LentCall<Host<C, S, D>, O>>>;

/// Why the handshake could not enlarge its connection's datagram queue.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ResizeError {
    /// The connection could not be borrowed.
    #[snafu(display("cannot reach the handshake's connection"))]
    Access {
        /// The instance or lifetime check that prevented the loan.
        source: HandshakeAccessError,
    },
    /// The active connection cannot accommodate the requested change.
    #[snafu(display("cannot enlarge the initial path's receive area"))]
    Growth {
        /// The failed check on this connection.
        source: ReceiveQueueGrowthError,
    },
}

/// The flow no longer holds an unused handshake input.
#[derive(Debug, Snafu)]
#[snafu(display("the handshake has already started or its input is unavailable"))]
pub struct HandshakeAlreadyStartedError;

/// Why the host could not continue the handshake.
#[derive(Debug, Snafu)]
#[snafu(module(run_error))]
pub enum HandshakeRunError<E> {
    /// The original engine was already taken by another flow.
    #[snafu(display("the handshake input was already taken"))]
    InputTaken,
    /// The supplied driver or handle could not be used.
    #[snafu(display("cannot access the handshake connection"))]
    Access {
        /// The failed access.
        source: HandshakeAccessError,
    },
    /// A required window was not supplied to the flow or to the receiver.
    #[snafu(display("missing an open {level:?} CRYPTO window ({state:?})"))]
    MissingWindow {
        /// The level the engine needs.
        level: CryptoLevel,
        /// The current receive state.
        state: CryptoWindowState,
    },
    /// A previously configured budget cannot be used as a window.
    #[snafu(display("invalid CRYPTO receive capacity"))]
    Capacity {
        /// The size check.
        source: CryptoCapacityError,
    },
    /// The operation does not apply to the current transport state.
    #[snafu(display("cannot apply a handshake operation"))]
    Operation {
        /// The rejected operation's failure.
        source: HandshakeOperationError<E>,
    },
    /// QUIC received the original engine or peer protocol error. Inspect
    /// the connection's close reason for the original source.
    #[snafu(display("handshake failure reported to the connection"))]
    Reported,
}

fn capacity<E>(
    transport: &mut impl Transport,
    level: CryptoLevel,
) -> Result<usize, HandshakeRunError<E>> {
    match transport.window_state(level) {
        CryptoWindowState::Open { capacity } => Ok(capacity),
        state => Err(HandshakeRunError::MissingWindow { level, state }),
    }
}

fn window_error<E>(source: CryptoWindowError) -> HandshakeRunError<E> {
    HandshakeRunError::Operation {
        source: HandshakeOperationError::Window { source },
    }
}

fn initial<E>(
    transport: &mut impl Transport,
    grant: Option<InitialWindow>,
) -> Result<(), HandshakeRunError<E>> {
    if let Some(window) = grant {
        transport
            .ensure_initial_window(window)
            .map_err(window_error)?;
    } else {
        capacity::<E>(transport, CryptoLevel::Initial)?;
    }
    Ok(())
}

enum Target<'a, C: HandshakeConnection, S> {
    Direct(&'a mut ConnectionDriver<C>),
    Shared(&'a ConnectionHandle<S>),
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>> Target<'_, C, S> {
    fn borrow(&mut self) -> Target<'_, C, S> {
        match self {
            Self::Direct(driver) => Target::Direct(driver),
            Self::Shared(handle) => Target::Shared(handle),
        }
    }

    fn interact<R>(
        &mut self,
        handshake: &mut Handshake<C>,
        op: impl for<'a, 'v> FnOnce(&mut C::Interaction<'a, 'v>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        match self {
            Self::Direct(driver) => C::interact(handshake, driver, op),
            Self::Shared(handle) => C::interact_shared(handshake, handle, op),
        }
    }

    fn resize(&mut self, handshake: &mut Handshake<C>, bytes: usize) -> Result<bool, ResizeError> {
        self.interact(handshake, |transport| {
            transport.ensure_receive_queue_byte_capacity(bytes)
        })
        .context(resize_error::AccessSnafu)?
        .context(resize_error::GrowthSnafu)
    }

    fn report(
        &mut self,
        handshake: &mut Handshake<C>,
        error: HandshakeError<Alert<C>, Failure<C>>,
    ) -> Result<(), Failure<C>> {
        let cause = match error {
            HandshakeError::Alert { source } => HandshakeError::Alert { source },
            HandshakeError::ProtocolViolation { source } => {
                HandshakeError::ProtocolViolation { source }
            }
            HandshakeError::Transport { source } => match source {
                HandshakeRunError::Operation {
                    source:
                        HandshakeOperationError::Protocol { source }
                        | HandshakeOperationError::Version {
                            source: VersionExchangeError::Transport { source },
                        },
                } => HandshakeError::Transport { source },
                HandshakeRunError::Access {
                    source: HandshakeAccessError::Closed,
                } => return Ok(()),
                other => return Err(other),
            },
        };
        match self.interact(handshake, |transport| transport.fail(cause)) {
            Ok(()) => Err(HandshakeRunError::Reported),
            Err(HandshakeAccessError::Closed) => Ok(()),
            Err(source) => Err(HandshakeRunError::Access { source }),
        }
    }
}

enum Phase<E, W, D, H, T> {
    Start {
        settings: W,
        input: Option<HandshakeInput<E>>,
    },
    Running {
        data: D,
        work: Work<H, T>,
    },
    Ended,
}

enum Work<H, T> {
    Handshake(H),
    Tickets(T),
}

// Both roles lend the same view for one poll. The two operations have
// different concrete future types and different ticket completion types.
macro_rules! drive {
    ($side:ident) => {
        /// Whether the connection has published the authenticated result.
        /// The client must continue reading tickets afterwards.
        pub fn is_complete(&self) -> bool {
            self.handshake.is_complete()
        }

        /// Enlarge the initial path's receive area during this handshake.
        /// Returns whether the capacity increased. Subsequent paths inherit
        /// at least the new limit. Other existing paths retain their limits.
        ///
        /// # Errors
        ///
        /// Returns [`ResizeError`] for another connection, a closed or ended
        /// handshake, an absent receiver or an excessive byte count.
        pub fn ensure_receive_queue_byte_capacity(
            &mut self,
            driver: &mut ConnectionDriver<C>,
            bytes: usize,
        ) -> Result<bool, ResizeError> {
            Target::<C, S>::Direct(driver).resize(&mut self.handshake, bytes)
        }

        /// Grow the same queue via a short loan of a shared driver.
        ///
        /// # Errors
        ///
        /// As for [`Self::ensure_receive_queue_byte_capacity`].
        pub fn ensure_receive_queue_byte_capacity_shared(
            &mut self,
            handle: &ConnectionHandle<S>,
            bytes: usize,
        ) -> Result<bool, ResizeError> {
            Target::Shared(handle).resize(&mut self.handshake, bytes)
        }

        /// Advance alongside a directly held driver until stopped, or until
        /// the server has issued its tickets. After a window preparation
        /// error, call [`Self::set_windows`] before retrying this flow.
        /// Otherwise stop polling on readiness.
        ///
        /// # Errors
        ///
        /// Returns a host error or reports that QUIC received a failure.
        pub fn poll(
            &mut self,
            driver: &mut ConnectionDriver<C>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            self.advance(Target::Direct(driver), cx)
        }

        /// Use a shared handle for this poll only. The same retry rules
        /// apply as for [`Self::poll`].
        ///
        /// # Errors
        ///
        /// As for [`Self::poll`], including passing a different connection.
        pub fn poll_shared(
            &mut self,
            handle: &ConnectionHandle<S>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            self.advance(Target::Shared(handle), cx)
        }

        /// Run alongside the shared connection driver. Cancelling this
        /// borrow leaves all progress in the movable handshake.
        ///
        /// # Errors
        ///
        /// Returns the failure from [`Self::poll_shared`].
        pub async fn run_shared(&mut self, handle: &ConnectionHandle<S>) -> Result<(), Failure<C>> {
            poll_fn(|cx| self.poll_shared(handle, cx)).await
        }

        fn advance(
            &mut self,
            mut target: Target<'_, C, S>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            loop {
                if matches!(self.phase, Phase::Ended) || self.handshake.poll_stopped(cx).is_ready()
                {
                    self.phase = Phase::Ended;
                    return Poll::Ready(Ok(()));
                }
                // Validate the handle even while kasen is waiting on an
                // external service and might perform no transport operation.
                let setup = target.interact(&mut self.handshake, |transport| match &self.phase {
                    Phase::Start { input: None, .. } => Err(HandshakeRunError::InputTaken),
                    Phase::Start { settings, .. } => Self::prepare(transport, settings).map(Some),
                    _ => Ok(None),
                });
                match setup {
                    Err(HandshakeAccessError::Closed) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(Ok(()));
                    }
                    Err(source) => return Poll::Ready(Err(HandshakeRunError::Access { source })),
                    // Window preparation precedes parameter publication and
                    // engine work. Keep the same input for a corrected grant.
                    Ok(Err(
                        source @ (HandshakeRunError::MissingWindow { .. }
                        | HandshakeRunError::Capacity { .. }
                        | HandshakeRunError::Operation {
                            source: HandshakeOperationError::Window { .. },
                        }),
                    )) => return Poll::Ready(Err(source)),
                    Ok(Err(source)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(
                            target
                                .report(&mut self.handshake, HandshakeError::Transport { source }),
                        );
                    }
                    Ok(Ok(Some(data))) => {
                        if let Phase::Start { input, .. } = &mut self.phase {
                            let input = input.take().ok_or(HandshakeRunError::InputTaken)?;
                            self.phase = Phase::Running {
                                data,
                                work: Work::Handshake(Self::begin(input)),
                            };
                        }
                    }
                    Ok(Ok(None)) => {}
                }
                let Phase::Running { data, work } = &mut self.phase else {
                    return Poll::Ready(Err(HandshakeRunError::InputTaken));
                };
                let mut deferred = None;
                let view = View {
                    handshake: &mut self.handshake,
                    target: target.borrow(),
                    data,
                    deferred: &mut deferred,
                };
                let result = match work {
                    Work::Handshake(call) => call
                        .as_mut()
                        .poll_return_with_views(pin!(view), cx)
                        .map(|r| r.map(Some)),
                    Work::Tickets(call) => call
                        .as_mut()
                        .poll_return_with_views(pin!(view), cx)
                        .map(|r| r.map(|_| None)),
                };
                if let Some(source) = deferred {
                    self.phase = Phase::Ended;
                    return Poll::Ready(match source {
                        HandshakeAccessError::Closed => Ok(()),
                        source => Err(HandshakeRunError::Access { source }),
                    });
                }
                match result {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(target.report(&mut self.handshake, error));
                    }
                    Poll::Ready(Ok(None)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(Some(state))) => {
                        *work = Work::Tickets(Box::pin(LentCall::new(
                            $side::Tickets::<Engine<C>>::new(state),
                        )));
                    }
                }
            }
        }
    };
}

mod client_flow;
mod io;
mod server_flow;

pub use client_flow::ClientHandshake;
pub use server_flow::ServerHandshake;
