//! The end of a binding or a link.

use std::sync::OnceLock;

use tokio::sync::Notify;

/// The end of a binding or a link, with the reason `R`. Its notification can
/// outlive the socket and its queues. Dropping every owner without ending
/// leaves a wait pending.
pub(crate) struct End<R> {
    reason: OnceLock<R>,
    notification: Notify,
}

impl<R> End<R> {
    pub(crate) fn new() -> Self {
        Self {
            reason: OnceLock::new(),
            notification: Notify::new(),
        }
    }

    /// Keeps `reason` unless there is one already; whether it was kept. The
    /// caller then calls [`notify`](Self::notify), outside its locks.
    pub(crate) fn set(&self, reason: R) -> bool {
        self.reason.set(reason).is_ok()
    }

    /// Wakes every wait for the end.
    pub(crate) fn notify(&self) {
        self.notification.notify_waiters();
    }

    pub(crate) fn get(&self) -> Option<&R> {
        self.reason.get()
    }

    pub(crate) async fn reached(&self) -> &R {
        loop {
            // Made before looking at the reason, so that an end in between
            // wakes it.
            let ended = self.notification.notified();
            if let Some(reason) = self.get() {
                return reason;
            }
            ended.await;
        }
    }
}
