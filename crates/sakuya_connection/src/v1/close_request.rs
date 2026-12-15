//! The application's request to close a connection: how it is put into
//! the connection, and how the connection takes it into the record of why
//! it closed.
//!
//! The application asks from outside the connection's tree, through the
//! connection handle's entry ([`ConnectionHandle::lend_connection`]), where
//! the record of why the connection closed is kept. Asking writes the
//! reason into the record when it has none, so the first reason is the
//! first request that finds the record empty, gives the handle's state the
//! reason at once, and wakes the connection's [`ApplicationCloseRequest`].
//! The wake is the connection's next poll's first call, so that no later
//! call of that poll goes on as if the connection were not closing. It
//! tells the reactions of the reason, and the connection closes as it does
//! for any reason of this endpoint:
//!
//! - when this side is the client and the link has accepted no datagram of
//!   the connection yet ([`DatagramAcceptance`]), the peer cannot know of
//!   the connection: the connection ends at once, with nothing sent;
//! - otherwise each link path enters `Closing` and seals its close packet
//!   once the peer's connection ID is known. A server always closes so:
//!   what the client sent before the server accepted it shows the client
//!   knows of the connection.
//!
//! [`ConnectionHandle::lend_connection`]: super::application_handles::connection::ConnectionHandle::lend_connection

pub(in crate::v1) mod driver;

use alloc::sync::Arc;
use core::{
    fmt,
    task::{Context, Poll},
};
use std::sync::{Mutex, MutexGuard};

use futures_util::task::AtomicWaker;
use nitori_driver::need::ComponentWaker;
use sakuya_stream_v1::connection::CloseReason;

use super::{
    Choices, CloseCauseOf,
    close::{LocalCloseCause, roles_driver::CloseDisposition},
};
use crate::error::ConnectionErrorsOf;
use crate::v1::ApplicationErrorOf;

/// The cell an application's request to close a connection is put in,
/// shared by its clones: the application's side puts the request in, the
/// connection takes it out. The connection driver no longer takes it: the
/// connection handle asks through the connection's entry
/// ([`ApplicationCloseRequest`]); the cell stays until its removal.
///
/// `A` is the application's own error type for closing. The cell holds the
/// first request; a later one is dropped, also once the first was taken.
/// One task at a time waits on it ([`poll_take`](Self::poll_take)), and
/// the cell keeps its waker until the request is taken.
pub struct CloseRequestCell<A> {
    shared: Arc<CloseRequestShared<A>>,
}

struct CloseRequestShared<A> {
    state: Mutex<CloseRequestState<A>>,
    /// The waker of whoever waits to take the request.
    taker: AtomicWaker,
}

enum CloseRequestState<A> {
    /// No request was made.
    Empty,
    /// The first request, not taken yet.
    Requested(A),
    /// The first request was taken.
    Taken,
}

impl<A> CloseRequestCell<A> {
    /// A cell without a request.
    pub fn new() -> Self {
        Self {
            shared: Arc::new(CloseRequestShared {
                state: Mutex::new(CloseRequestState::Empty),
                taker: AtomicWaker::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, CloseRequestState<A>> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Ask to close the connection with `error`, and wake whoever waits to
    /// take the request. Only the first request counts: a later `error` is
    /// dropped.
    pub fn request(&self, error: A) {
        // a later request is dropped after the lock is released
        let later = {
            let mut state = self.state();
            match *state {
                CloseRequestState::Empty => {
                    *state = CloseRequestState::Requested(error);
                    None
                }
                CloseRequestState::Requested(_) | CloseRequestState::Taken => Some(error),
            }
        };
        if later.is_none() {
            self.shared.taker.wake();
        }
    }

    /// Take the request out, or `Pending` until one is made; the waker of
    /// `cx` is woken when it is. After the request was taken it stays
    /// `Pending`, and the cell keeps no waker.
    pub fn poll_take(&self, cx: &mut Context<'_>) -> Poll<A> {
        // registered before looking, so that a request made in between
        // wakes
        self.shared.taker.register(cx.waker());
        let request = {
            let mut state = self.state();
            match core::mem::replace(&mut *state, CloseRequestState::Taken) {
                CloseRequestState::Requested(error) => Some(error),
                CloseRequestState::Empty => {
                    *state = CloseRequestState::Empty;
                    return Poll::Pending;
                }
                CloseRequestState::Taken => None,
            }
        };
        // the request is out: nothing is left to wake for
        drop(self.shared.taker.take());
        request.map_or(Poll::Pending, Poll::Ready)
    }
}

/// A clone is the same cell.
impl<A> Clone for CloseRequestCell<A> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<A> Default for CloseRequestCell<A> {
    fn default() -> Self {
        Self::new()
    }
}

/// It shows whether a request is in it, not the request.
impl<A> fmt::Debug for CloseRequestCell<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match *self.state() {
            CloseRequestState::Empty => "Empty",
            CloseRequestState::Requested(_) => "Requested",
            CloseRequestState::Taken => "Taken",
        };
        f.debug_tuple("CloseRequestCell").field(&state).finish()
    }
}

/// The application's request to close, waiting to be applied
/// (`ApplicationCloseRequest`): a component of the connection node. The
/// connection handle marks it through a lend of the connection together
/// with the reason it wrote into the record, and wakes it; its wake tells
/// the reactions of the reason and begins closing, in the connection's
/// next poll.
///
/// It keeps its own waker, since a lend from outside the tree cannot take
/// the waker of a component.
pub struct ApplicationCloseRequest {
    begin: bool,
    waker: Option<ComponentWaker>,
}

impl ApplicationCloseRequest {
    /// A request with nothing to apply and no waker yet.
    pub(crate) fn new() -> Self {
        Self {
            begin: false,
            waker: None,
        }
    }

    /// Keep the waker of this component.
    pub(crate) fn keep_waker(&mut self, waker: ComponentWaker) {
        self.waker = Some(waker);
    }

    /// Mark that closing is to begin, and give the waker to wake it with;
    /// `None` before the connection node started.
    pub(crate) fn ask_begin(&mut self) -> Option<ComponentWaker> {
        self.begin = true;
        self.waker
    }

    /// Whether closing is to begin; clears it.
    pub(crate) fn take_begin(&mut self) -> bool {
        core::mem::take(&mut self.begin)
    }
}

impl Default for ApplicationCloseRequest {
    fn default() -> Self {
        Self::new()
    }
}

/// The reason an application's close writes into the record of why the
/// connection closed.
#[doc(hidden)]
pub fn application_reason<T, P>(error: ApplicationErrorOf<T>) -> CloseReason<CloseCauseOf<T, P>>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    CloseReason::Local(Arc::new(LocalCloseCause::Application(error)))
}

/// Tell the reactions of the reason the application's close wrote, and
/// begin closing as its disposition says.
#[doc(hidden)]
pub fn begin_closing_in_driver<T, P>(mut closing: impl CloseDisposition<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    closing.notify_close();
    closing.begin_closing();
}

/// Whether a link has accepted a datagram of the connection: whether the
/// peer can know of the connection.
///
/// The sending calls note the first datagram a link accepts; it is the last
/// boundary this side sees, not that the datagram went out. A client that
/// closes before any was accepted ends with nothing sent
/// ([`close_request`](super::close_request)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramAcceptance {
    /// No link has accepted a datagram of the connection yet.
    NoneAccepted,
    /// A link has accepted a datagram of the connection.
    Accepted,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Wake, Waker},
    };

    #[derive(Default)]
    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn the_first_request_is_taken_once() {
        let mut cx = Context::from_waker(Waker::noop());
        let cell = CloseRequestCell::new();
        assert!(cell.poll_take(&mut cx).is_pending());
        cell.request(1);
        cell.request(2);
        assert_eq!(
            cell.clone().poll_take(&mut cx),
            Poll::Ready(1),
            "a clone is the same cell"
        );
        assert!(cell.poll_take(&mut cx).is_pending());
        cell.request(3);
        assert!(
            cell.poll_take(&mut cx).is_pending(),
            "a request after the first is dropped"
        );
    }

    #[test]
    fn the_waker_is_let_go_once_the_request_is_taken() {
        let cell = CloseRequestCell::new();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(cell.poll_take(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&wakes), 3, "the cell holds the waker");
        cell.request(1);
        assert_eq!(cell.poll_take(&mut cx), Poll::Ready(1));
        assert_eq!(Arc::strong_count(&wakes), 2, "only the test's two are left");
        assert!(cell.poll_take(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&wakes), 2);
    }

    #[test]
    fn a_request_wakes_whoever_waits_to_take_it() {
        let cell = CloseRequestCell::new();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(cell.poll_take(&mut cx).is_pending());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        // from another thread, as the application asks
        let asking = cell.clone();
        std::thread::spawn(move || asking.request(7))
            .join()
            .expect("the asking thread");
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(cell.poll_take(&mut cx), Poll::Ready(7));
        cell.request(8);
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            1,
            "a later request wakes nobody"
        );
        assert!(cell.poll_take(&mut cx).is_pending());
    }

    #[test]
    fn the_cell_shows_its_state_without_the_request() {
        struct Opaque;
        let cell = CloseRequestCell::new();
        assert_eq!(format!("{cell:?}"), "CloseRequestCell(\"Empty\")");
        cell.request(Opaque);
        assert_eq!(format!("{cell:?}"), "CloseRequestCell(\"Requested\")");
    }
}
