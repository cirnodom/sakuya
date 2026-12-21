//! Exercise the queue state with the same single-threaded synchronization
//! as the endpoint. A nested borrow during a callback would panic.

use super::*;
use alloc::{
    rc::{Rc, Weak},
    sync::Arc,
    task::Wake,
};
use core::{
    cell::RefCell,
    future::Future as _,
    sync::atomic::{AtomicUsize, Ordering},
};
use futures_util::FutureExt as _;
use nitori_sync::RefCellSynchronization;
use sakuya_link::byte_quota::{ByteCharge, ByteQuota};

type LocalSender<I, V> = Sender<RefCellSynchronization, I, V>;

#[test]
fn pause_skips_retention_and_preserves_already_queued_items() {
    let sender = LocalSender::<ByteCharge, u8>::new(NonZeroUsize::MIN);
    let mut initials = sender.initials();
    let mut versions = sender.versions();
    let quota = ByteQuota::new(30);
    sender.initial(|| quota.charge(10));
    sender.initial(|| quota.charge(20));
    sender.initial(|| quota.charge(1));
    sender.version(|| Some(1));
    sender.version(|| Some(2));
    sender.shared.with(|state| state.paused = true);
    sender.initial(|| panic!("a paused receiver must not reserve a copy"));
    sender.version(|| panic!("a paused receiver must not extract a reply"));
    assert_eq!(sender.shared.with(|state| state.dropped), 1);
    assert_eq!(quota.used(), 30);
    assert_eq!(versions.pop().now_or_never(), Some(Some(1)));
    let first = initials.pop().now_or_never().unwrap().unwrap();
    assert_eq!(quota.used(), 30);
    drop(first);
    assert_eq!(quota.used(), 20);

    sender.shared.with(|state| state.paused = false);
    sender.initial(|| quota.charge(5));
    sender.version(|| Some(3));
    sender.close();
    // Resuming admission cannot undo close.
    sender.shared.with(|state| state.paused = false);
    sender.initial(|| panic!("closed"));
    sender.version(|| panic!("closed"));
    assert_eq!(versions.pop().now_or_never(), Some(Some(3)));
    assert_eq!(versions.pop().now_or_never(), Some(None));
    assert_eq!(quota.used(), 25);
    drop(initials.pop().now_or_never().unwrap().unwrap());
    assert_eq!(quota.used(), 5);
    drop(initials);
    assert_eq!(quota.used(), 0);
}

#[test]
fn a_consumer_can_disappear_while_input_is_being_retained() {
    let sender = LocalSender::<ByteCharge, u8>::new(NonZeroUsize::MIN);
    let initials = sender.initials();
    let mut versions = sender.versions();
    let quota = ByteQuota::new(40);
    sender.initial(|| quota.charge(10));
    sender.initial(|| {
        let retained = quota.charge(20);
        assert_eq!(quota.used(), 30);
        drop(initials);
        assert_eq!(quota.used(), 20);
        retained
    });
    assert_eq!(quota.used(), 0);
    sender.initial(|| panic!("the consumer is gone"));
    sender.version(|| Some(7));
    assert_eq!(versions.pop().now_or_never(), Some(Some(7)));
    sender.version(|| {
        sender.close();
        Some(8)
    });
    assert_eq!(versions.pop().now_or_never(), Some(None));
    assert_eq!(sender.shared.with(|state| state.dropped), 0);
}

#[test]
fn rejected_and_queued_items_are_released_outside_the_borrow() {
    struct Item(Weak<RefCell<State<u8, Item>>>);

    impl Drop for Item {
        fn drop(&mut self) {
            if let Some(state) = self.0.upgrade() {
                assert!(state.try_borrow_mut().is_ok());
            }
        }
    }

    let sender = LocalSender::<u8, Item>::new(NonZeroUsize::MIN);
    let mut initials = sender.initials();
    let versions = sender.versions();
    let response = || Some(Item(Rc::downgrade(&sender.shared)));
    sender.version(response);
    sender.version(response);
    assert_eq!(sender.shared.with(|state| state.dropped), 1);
    assert_eq!(Rc::weak_count(&sender.shared), 1);
    drop(versions);
    assert_eq!(Rc::weak_count(&sender.shared), 0);
    sender.version(|| panic!("an abandoned queue should reject before extraction"));
    sender.initial(|| Some(9));
    assert_eq!(initials.pop().now_or_never(), Some(Some(9)));
}

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn replacing_and_cancelling_waits_release_their_tasks_independently() {
    let sender = LocalSender::<u8, u8>::new(NonZeroUsize::MIN);
    let mut initials = sender.initials();
    let mut versions = sender.versions();
    let mut first = Box::pin(initials.pop());
    let mut other = core::pin::pin!(versions.pop());

    let old = Arc::<Signal>::default();
    let weak = Arc::downgrade(&old);
    let task = Waker::from(old);
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&task))
            .is_pending()
    );
    drop(task);
    assert!(weak.upgrade().is_some());

    let signal = Arc::<Signal>::default();
    let task = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&task);
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(weak.upgrade().is_none());
    assert!(other.as_mut().poll(&mut cx).is_pending());
    drop(first);
    sender.initial(|| Some(3));
    assert_eq!(signal.0.load(Ordering::Relaxed), 0);
    sender.version(|| Some(4));
    assert_eq!(signal.0.load(Ordering::Relaxed), 1);
    assert_eq!(other.as_mut().poll(&mut cx), Poll::Ready(Some(4)));
    assert_eq!(initials.pop().now_or_never(), Some(Some(3)));

    let mut cancelled = Box::pin(initials.pop());
    let weak = Arc::downgrade(&signal);
    assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    drop(signal);
    drop(task);
    assert!(weak.upgrade().is_some());
    drop(cancelled);
    assert!(weak.upgrade().is_none());
}

#[test]
fn both_close_and_sender_drop_wake_each_wait_exactly_once() {
    for explicit in [true, false] {
        let sender = LocalSender::<u8, u8>::new(NonZeroUsize::MIN);
        let mut initials = sender.initials();
        let mut versions = sender.versions();
        let mut first = core::pin::pin!(initials.pop());
        let mut other = core::pin::pin!(versions.pop());
        let a = Arc::<Signal>::default();
        let b = Arc::<Signal>::default();
        let task_a = Waker::from(Arc::clone(&a));
        let task_b = Waker::from(Arc::clone(&b));
        let mut cx_a = Context::from_waker(&task_a);
        let mut cx_b = Context::from_waker(&task_b);
        assert!(first.as_mut().poll(&mut cx_a).is_pending());
        assert!(other.as_mut().poll(&mut cx_b).is_pending());
        if explicit {
            sender.close();
            assert_eq!(a.0.load(Ordering::Relaxed), 1);
            assert_eq!(b.0.load(Ordering::Relaxed), 1);
        }
        drop(sender);
        assert_eq!(a.0.load(Ordering::Relaxed), 1);
        assert_eq!(b.0.load(Ordering::Relaxed), 1);
        assert_eq!(first.as_mut().poll(&mut cx_a), Poll::Ready(None));
        assert_eq!(other.as_mut().poll(&mut cx_b), Poll::Ready(None));
    }
}

#[test]
fn task_release_and_notification_can_reenter_the_queue_state() {
    // The waker is thread-safe. Only this polling thread has a reference
    // to the local queue, and all wake and drop calls run on this thread.
    std::thread_local! {
        static OBSERVED: RefCell<Weak<RefCell<State<u8, u8>>>> =
            const { RefCell::new(Weak::new()) };
    }
    struct Reenter;
    impl Reenter {
        fn observe(&self) {
            OBSERVED.with_borrow(|weak| {
                let shared = weak.upgrade().expect("the receiver is still alive");
                assert!(shared.try_borrow_mut().is_ok());
            });
        }
    }
    impl Wake for Reenter {
        fn wake(self: Arc<Self>) {
            self.observe();
        }
    }
    impl Drop for Reenter {
        fn drop(&mut self) {
            self.observe();
        }
    }

    let sender = LocalSender::<u8, u8>::new(NonZeroUsize::MIN);
    OBSERVED.set(Rc::downgrade(&sender.shared));
    let mut initials = sender.initials();
    let mut versions = sender.versions();
    let mut input = core::pin::pin!(initials.pop());
    let mut reply = Box::pin(versions.pop());
    for _ in 0..2 {
        let task = Waker::from(Arc::new(Reenter));
        assert!(
            input
                .as_mut()
                .poll(&mut Context::from_waker(&task))
                .is_pending()
        );
    }
    let task = Waker::from(Arc::new(Reenter));
    assert!(
        reply
            .as_mut()
            .poll(&mut Context::from_waker(&task))
            .is_pending()
    );
    drop(task);
    drop(reply);
    sender.initial(|| Some(1));
    assert_eq!(
        input.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Some(1))
    );
    OBSERVED.set(Weak::new());
}
