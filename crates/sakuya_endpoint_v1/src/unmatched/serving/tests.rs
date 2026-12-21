use super::*;
use alloc::{rc::Rc, sync::Arc, task::Wake};
use core::{
    cell::{Cell, RefCell},
    future::{Future, ready},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Waker},
};
use futures_util::FutureExt as _;
use nitori_sync::RefCellSynchronization;

type Local<T> = Channel<RefCellSynchronization, T>;

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_blocked_send_does_not_delay_a_different_link_or_free_its_slot() {
    let Channel { sender, driver } = Local::<u8>::new(NonZeroUsize::new(2).unwrap());
    let gate = RefCell::new(None::<Waker>);
    let open = Cell::new(false);
    let started = RefCell::new(Vec::new());
    let mut run = core::pin::pin!(driver.run(|id| {
        started.borrow_mut().push(id);
        let mut completed = false;
        let gate = &gate;
        let open = &open;
        poll_fn(move |cx| {
            assert!(!completed, "the driver polled a completed send again");
            if id == 1 && !open.get() {
                gate.replace(Some(cx.waker().clone()));
                return Poll::Pending;
            }
            completed = true;
            Poll::Ready(if id == 2 { Err(()) } else { Ok(()) })
        })
    }));
    let signal = Arc::<Signal>::default();
    let task = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&task);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    sender.submit(1);
    assert!(signal.0.load(Ordering::Relaxed) > 0);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    sender.submit(2);
    sender.submit(3);
    assert_eq!(sender.report().full, 1);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sender.report().failed, 1);
    sender.submit(4);
    sender.close();
    assert!(run.as_mut().poll(&mut cx).is_pending());
    assert_eq!(sender.report().sent, 1);
    assert_eq!(*started.borrow(), [1, 2, 4]);
    let wakes = signal.0.load(Ordering::Relaxed);
    open.set(true);
    gate.take().unwrap().wake();
    assert!(signal.0.load(Ordering::Relaxed) > wakes);
    assert_eq!(
        run.as_mut().poll(&mut cx),
        Poll::Ready(SendReport {
            sent: 2,
            failed: 1,
            full: 1,
            ..SendReport::default()
        })
    );
}

#[test]
fn cancellation_releases_both_reserved_items_and_replaces_the_task() {
    let Channel { sender, driver } = Local::<Rc<()>>::new(NonZeroUsize::new(2).unwrap());
    let parked = Rc::new(());
    let queued = Rc::new(());
    let mut run = Box::pin(driver.run(|held| async move {
        core::future::pending::<()>().await;
        drop(held);
        Ok::<_, ()>(())
    }));
    sender.submit(Rc::clone(&parked));
    let old = Arc::<Signal>::default();
    let previous = Arc::downgrade(&old);
    let waker = Waker::from(old);
    assert!(
        run.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert!(previous.upgrade().is_some());

    let new = Arc::<Signal>::default();
    let current = Arc::downgrade(&new);
    let waker = Waker::from(new);
    assert!(
        run.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(previous.upgrade().is_none());
    drop(waker);
    sender.submit(Rc::clone(&queued));
    assert_eq!(Rc::strong_count(&parked), 2);
    assert_eq!(Rc::strong_count(&queued), 2);
    drop(run);
    assert!(current.upgrade().is_none());
    assert_eq!(Rc::strong_count(&parked), 1);
    assert_eq!(Rc::strong_count(&queued), 1);
    assert_eq!(sender.report().cancelled, 2);
    sender.submit(Rc::clone(&queued));
    assert_eq!(sender.report().stopped, 1);
    assert_eq!(Rc::strong_count(&queued), 1);
}

#[test]
fn dropping_the_producer_drains_the_backlog_and_ends_the_task() {
    let Channel { sender, driver } = Local::<()>::new(NonZeroUsize::MIN);
    sender.submit(());
    drop(sender);
    let report = driver
        .run(|()| ready(Ok::<_, ()>(())))
        .now_or_never()
        .unwrap();
    assert_eq!(
        report,
        SendReport {
            sent: 1,
            ..SendReport::default()
        }
    );
}

#[test]
fn continuous_input_yields_and_schedules_another_poll() {
    let mut budget = Budget::default();
    for _ in 0..PER_TURN {
        assert!(budget.step().now_or_never().is_some());
    }
    let mut step = core::pin::pin!(budget.step());
    let task = Arc::<Signal>::default();
    let waker = Waker::from(Arc::clone(&task));
    let mut cx = Context::from_waker(&waker);
    assert!(step.as_mut().poll(&mut cx).is_pending());
    assert_eq!(task.0.load(Ordering::Relaxed), 1);
    assert!(step.as_mut().poll(&mut cx).is_ready());
}
