//! A registration belongs to one future, even when several futures share
//! a task. A wake takes its waker, leaving its slot until that future is
//! dropped, finishes, or polls again.

use alloc::vec::Vec;
use core::{
    future::poll_fn,
    task::{Poll, Waker},
};

use nitori_driver::nitori_hetero::list;

use super::{
    Choices, ConnectionErrorsOf, ConnectionHandle, ConnectionLoan, LogicalPathKeys, MULTIPATH_AUTH,
    MultipathChoices, PartStarts, PathAccess, PathAdmissions, PathId, PathWaitNeeds,
    SharedConnection, list_pat,
};
use sakuya_connection::connection_driver::ConnectionComposition;

#[derive(Debug, Clone, Copy)]
pub(super) struct WaitSlot(usize);

#[derive(Debug)]
enum Slot {
    Vacant,
    Notified,
    Waiting(Waker),
}

#[derive(Debug, Default)]
pub(super) struct Waiters(Vec<Slot>);

pub(super) struct Waiter<'a> {
    slot: &'a mut Option<WaitSlot>,
    waker: &'a Waker,
}

impl<'a> Waiter<'a> {
    pub(super) fn new(slot: &'a mut Option<WaitSlot>, waker: &'a Waker) -> Self {
        Self { slot, waker }
    }

    /// Release a completed wait in the poll's own loan of the connection.
    pub(super) fn finish(self, states: &mut super::PathHandleStates, path: Option<PathId>) {
        if let Some(slot) = self.slot.take() {
            states.cancel_wait(path, slot);
        }
    }
}

impl Waiters {
    pub(super) fn keep(&mut self, waiter: Waiter<'_>) {
        let WaitSlot(index) = *waiter.slot.get_or_insert_with(|| {
            if let Some(index) = self.0.iter().position(|slot| matches!(slot, Slot::Vacant)) {
                return WaitSlot(index);
            }
            self.0.push(Slot::Vacant);
            WaitSlot(self.0.len() - 1)
        });
        self.0[index] = Slot::Waiting(waiter.waker.clone());
    }

    pub(super) fn cancel(&mut self, WaitSlot(index): WaitSlot) {
        // Only the owning future releases this slot. Neither a wake nor
        // the cancellation of another wait moves it.
        self.0[index] = Slot::Vacant;
        while matches!(self.0.last(), Some(Slot::Vacant)) {
            self.0.pop();
        }
    }

    pub(super) fn wake(&mut self) {
        for slot in &mut self.0 {
            if let Slot::Waiting(waker) = slot {
                waker.wake_by_ref();
                *slot = Slot::Notified;
            }
        }
    }
}

struct Registration<F: Fn(WaitSlot)> {
    slot: Option<WaitSlot>,
    cancel: F,
}

impl<F: Fn(WaitSlot)> Drop for Registration<F> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            (self.cancel)(slot);
        }
    }
}

/// Borrow the connection on cancellation only if the future registered.
/// A path ID never names another path once its record goes away.
pub(super) async fn wait_for<S, R>(
    handle: &ConnectionHandle<S>,
    path: Option<PathId>,
    mut poll: impl FnMut(Waiter<'_>) -> Poll<R>,
) -> R
where
    S: SharedConnection<Composition: PathAccess>,
    <S::Composition as ConnectionComposition>::Choices: Choices<Host: MultipathChoices>,
    <S::Composition as ConnectionComposition>::Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        > + ConnectionErrorsOf
        + 'static,
{
    let mut registration = Registration {
        slot: None,
        cancel: |slot| {
            handle.lend_connection_with::<PathWaitNeeds<
                <S::Composition as ConnectionComposition>::Choices,
                <S::Composition as ConnectionComposition>::Protocol,
            >, (), _>(list![MULTIPATH_AUTH, ()], (), |loan| {
                if let ConnectionLoan::Live(list_pat![states, _]) = loan {
                    states.cancel_wait(path, slot);
                }
            });
        },
    };
    poll_fn(|cx| poll(Waiter::new(&mut registration.slot, cx.waker()))).await
}
