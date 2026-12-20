//! What the tests' links do when asked for a link beside them
//! ([`Link::connect_beside`](sakuya_link::Link::connect_beside)): none, or an
//! attempt the test answers by hand, all on the test's thread.
#![allow(dead_code)]
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use super::{TestLink, TestLinkId, TestPeer};

#[derive(Default)]
struct Control {
    gives_attempts: bool,
    refusals: usize,
    attempts: Vec<(TestLinkId, TestPeer)>,
    results: VecDeque<Result<TestLink, &'static str>>,
    waker: Option<Waker>,
    polls: usize,
    drops: usize,
}

thread_local! {
    static CONTROL: RefCell<Control> = RefCell::new(Control::default());
}

/// Forget what the test told the links and what they did; a link gives no
/// link beside it until [`enable`].
pub fn reset() {
    CONTROL.with(|control| *control.borrow_mut() = Control::default());
}

/// From now on, a test link asked for a link beside it gives an attempt that
/// the test answers with [`push_result`].
pub fn enable() {
    CONTROL.with(|control| control.borrow_mut().gives_attempts = true);
}

/// Make the link asked next for a link beside it give none, as a link that
/// has no way to does; the ones after it give attempts again.
pub fn refuse_next() {
    CONTROL.with(|control| control.borrow_mut().refusals += 1);
}

/// Answer the attempts, the next one that is polled first, with `result`.
pub fn push_result(result: Result<TestLink, &'static str>) {
    CONTROL.with(|control| control.borrow_mut().results.push_back(result));
}

/// The links asked for a link beside them, and the peers they were asked for,
/// in the order they were asked.
pub fn attempts() -> Vec<(TestLinkId, TestPeer)> {
    CONTROL.with(|control| control.borrow().attempts.clone())
}

/// How many times the attempts have been polled.
pub fn polls() -> usize {
    CONTROL.with(|control| control.borrow().polls)
}

/// How many attempts have been dropped.
pub fn drops() -> usize {
    CONTROL.with(|control| control.borrow().drops)
}

/// The waker of the attempt that is pending, if one is.
pub fn take_waker() -> Option<Waker> {
    CONTROL.with(|control| control.borrow_mut().waker.take())
}

pub(super) fn connect(link: &TestLinkId, peer: TestPeer) -> Option<ConnectAttempt> {
    CONTROL.with(|control| {
        let mut control = control.borrow_mut();
        if !control.gives_attempts {
            return None;
        }
        if control.refusals > 0 {
            control.refusals -= 1;
            return None;
        }
        control.attempts.push((link.clone(), peer));
        Some(ConnectAttempt)
    })
}

/// A test link's taking of a link beside it, under way.
pub struct ConnectAttempt;

impl Future for ConnectAttempt {
    type Output = Result<TestLink, &'static str>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        CONTROL.with(|control| {
            let mut control = control.borrow_mut();
            control.polls += 1;
            match control.results.pop_front() {
                Some(result) => Poll::Ready(result),
                None => {
                    control.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
    }
}

impl Drop for ConnectAttempt {
    fn drop(&mut self) {
        CONTROL.with(|control| {
            let mut control = control.borrow_mut();
            control.drops += 1;
            control.waker = None;
        });
    }
}
