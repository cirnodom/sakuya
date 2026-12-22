//! The sockets of a binding, and which of them have something to read. Which
//! sockets a binding has is in [`per_interface`].

mod per_interface;

use core::{
    future::poll_fn,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll, Waker},
};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, Weak},
    task::Wake,
};

use futures_util::task::AtomicWaker;
use tokio::net::UdpSocket;

pub(crate) use self::per_interface::Sockets;
use crate::shared::lock;

/// A socket of a binding.
pub(crate) struct Socket {
    pub(crate) io: UdpSocket,
    readiness: Arc<Readiness>,
}

impl Socket {
    fn new(socket: std::net::UdpSocket, ready: &Arc<Ready>) -> io::Result<Arc<Self>> {
        let io = UdpSocket::from_std(socket)?;
        Ok(Arc::new_cyclic(|socket| Self {
            io,
            readiness: Arc::new(Readiness {
                socket: Weak::clone(socket),
                queued: AtomicBool::new(false),
                ready: Arc::clone(ready),
            }),
        }))
    }

    /// Puts the socket back at the end of those that may have something to
    /// read, after it was taken from them ([`Sockets::take_ready`]).
    pub(crate) fn put_back(&self) {
        self.readiness.queue();
    }

    /// Has the socket come back to those that may have something to read once
    /// it does. A receive has just found nothing, or it is new.
    ///
    /// # Errors
    ///
    /// The runtime is shut down.
    pub(crate) fn wait_for_more(&self) -> io::Result<()> {
        self.readiness.queued.store(false, Ordering::Release);
        let waker = Waker::from(Arc::clone(&self.readiness));
        match self.io.poll_recv_ready(&mut Context::from_waker(&waker)) {
            Poll::Pending => Ok(()),
            Poll::Ready(Ok(())) => {
                waker.wake();
                Ok(())
            }
            Poll::Ready(Err(error)) => Err(error),
        }
    }
}

/// Whether a socket is among those that may have something to read. The runtime
/// holds it as the socket's waker.
struct Readiness {
    socket: Weak<Socket>,
    queued: AtomicBool,
    ready: Arc<Ready>,
}

impl Readiness {
    fn queue(&self) {
        self.queued.store(true, Ordering::Release);
        lock(&self.ready.queue).push_back(Weak::clone(&self.socket));
    }
}

impl Wake for Readiness {
    fn wake(self: Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            lock(&self.ready.queue).push_back(Weak::clone(&self.socket));
            self.ready.reader.wake();
        }
    }
}

/// The sockets that may have something to read, each at most once, and the
/// reader that waits for one. A reader looks at these only, however many
/// sockets the binding has, and takes them in turn.
#[derive(Default)]
struct Ready {
    queue: Mutex<VecDeque<Weak<Socket>>>,
    reader: AtomicWaker,
}

impl Sockets {
    /// Waits until a socket may have something to read. Only the reader waits
    /// for it.
    pub(crate) async fn readable(&self) {
        poll_fn(|cx| {
            self.register_reader(cx.waker());
            if lock(&self.ready.queue).is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    /// Makes `waker` the one that [`wake_reader`](Self::wake_reader), and a
    /// socket with something to read, wake.
    pub(crate) fn register_reader(&self, waker: &Waker) {
        self.ready.reader.register(waker);
    }

    /// Has the reader look again at what it waits for.
    pub(crate) fn wake_reader(&self) {
        self.ready.reader.wake();
    }

    /// Takes the next socket that may have something to read. The caller then
    /// calls [`Socket::put_back`] or [`Socket::wait_for_more`] on it.
    pub(crate) fn take_ready(&self) -> Option<Arc<Socket>> {
        let mut queue = lock(&self.ready.queue);
        // One that is closed is dropped here.
        core::iter::from_fn(|| queue.pop_front()).find_map(|socket| socket.upgrade())
    }
}
