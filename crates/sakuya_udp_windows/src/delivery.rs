//! A handler the system calls back with, kept until the system is done with it.
//!
//! Ending a registration waits for its callbacks. One may run while the owner of
//! the registration is dropped: further up on the same thread, or waiting for a
//! lock the dropping thread holds. So a drop never waits; a thread made for it
//! ends the registrations, and the handler is freed after them.
//!
//! Nothing here calls the system, and it is compiled on every system for its
//! tests.

use core::{
    mem::ManuallyDrop,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    thread,
};

/// A registration for callbacks that take a [`Context`]. One that is dropped
/// stays registered.
///
/// # Safety
///
/// Once `end` has returned `true`, no callback of the registration runs, and
/// none begins any more.
pub(crate) unsafe trait Registration: Send + 'static {
    /// Ends it, and waits until its callbacks have returned. `false` when it
    /// could not be ended, and may still call back.
    fn end(self) -> bool;
}

/// What a callback is given.
pub(crate) struct Context<H> {
    handler: H,
    /// The owner is being dropped, or was: a callback that begins now leaves the
    /// handler alone.
    ending: AtomicBool,
}

impl<H> Context<H> {
    pub(crate) fn new(handler: H) -> Self {
        Self {
            handler,
            ending: AtomicBool::new(false),
        }
    }

    /// Runs `call` with the handler, unless the owner was dropped. A panic is
    /// caught: the system, which called, cannot take it.
    pub(crate) fn deliver(&self, call: impl FnOnce(&H)) {
        if self.ending.load(Ordering::Acquire) {
            return;
        }
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| call(&self.handler))) {
            // The panic hook has reported it. Dropping it could panic too.
            core::mem::forget(panic);
        }
    }
}

/// Owns a handler and the registrations that call back with it.
///
/// Dropping it does not wait for a callback that runs: that one goes on, and can
/// still come to the handler, which is freed later, on another thread. A callback
/// that begins after the drop does nothing. If the registrations cannot be ended,
/// they and the handler stay for as long as the process does.
pub(crate) struct Delivery<H: Send + Sync + 'static, R: Registration> {
    /// Taken out when this is dropped, and only then.
    registrations: ManuallyDrop<Registrations<H, R>>,
}

impl<H: Send + Sync + 'static, R: Registration> Delivery<H, R> {
    pub(crate) fn new(handler: H) -> Self {
        Self {
            registrations: ManuallyDrop::new(Registrations::new(handler)),
        }
    }

    /// See [`Registrations::register`].
    pub(crate) fn register<E>(
        &mut self,
        register: impl FnOnce(NonNull<Context<H>>) -> Result<R, E>,
    ) -> Result<(), E> {
        self.registrations.register(register)
    }

    pub(crate) fn handler(&self) -> &H {
        &self.registrations.context().handler
    }
}

impl<H: Send + Sync + 'static, R: Registration> Drop for Delivery<H, R> {
    fn drop(&mut self) {
        // SAFETY: the field is not used again: this is the drop.
        let registrations = unsafe { ManuallyDrop::take(&mut self.registrations) };
        registrations.silence();
        // If no thread can be started, the closure is dropped without a call,
        // which leaves everything where it is.
        let _ = thread::Builder::new()
            .name("udp-unsubscribe".into())
            .spawn(move || registrations.end());
    }
}

/// A context and the registrations that call back with it. Only
/// [`end`](Self::end) frees the context. Dropping this leaves the context
/// allocated and the registrations in place, so a callback always has a context.
struct Registrations<H, R> {
    /// From a `Box`, which nothing else has.
    context: NonNull<Context<H>>,
    /// Every registration that was made with the context.
    made: Vec<R>,
}

// SAFETY: the context is shared with the threads of the callbacks and may be
// freed on any thread, which the bounds on `H` allow. The registrations move
// along, which the bound on `R` allows.
unsafe impl<H: Send + Sync, R: Send> Send for Registrations<H, R> {}
// SAFETY: a shared one gives out the handler, shared, and nothing of the
// registrations.
unsafe impl<H: Sync, R> Sync for Registrations<H, R> {}

impl<H, R: Registration> Registrations<H, R> {
    fn new(handler: H) -> Self {
        Self {
            context: NonNull::from(Box::leak(Box::new(Context::new(handler)))),
            made: Vec::new(),
        }
    }

    /// Has `register` register a callback that takes the pointer it is given. The
    /// context there is valid, for shared use, until the registration it returns
    /// has ended. If it returns none, that is only until it is left.
    fn register<E>(
        &mut self,
        register: impl FnOnce(NonNull<Context<H>>) -> Result<R, E>,
    ) -> Result<(), E> {
        // Before the call: a registration must not get lost once it is made.
        self.made.reserve(1);
        self.made.push(register(self.context)?);
        Ok(())
    }

    fn context(&self) -> &Context<H> {
        // SAFETY: only `end` frees the context, and it takes `self`. Nobody has
        // the context mutably.
        unsafe { self.context.as_ref() }
    }

    /// From now on, a callback that begins leaves the handler alone.
    fn silence(&self) {
        self.context().ending.store(true, Ordering::Release);
    }

    /// Ends every registration and frees the context, or leaves the context if
    /// one of them could not be ended. It waits for the callbacks, so it must not
    /// be called in one, nor with a lock one may wait for.
    fn end(self) {
        let mut all_ended = true;
        for registration in self.made {
            all_ended &= registration.end();
        }
        if all_ended {
            // SAFETY: it is from a `Box`, and freed only here, where `self` is
            // used up. No callback has it any more: `register` kept every
            // registration that has it, and each of them says that it has ended.
            drop(unsafe { Box::from_raw(self.context.as_ptr()) });
        }
    }
}

#[cfg(test)]
mod tests;
