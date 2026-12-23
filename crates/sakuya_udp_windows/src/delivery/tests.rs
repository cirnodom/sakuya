//! The orders in which a drop, the callbacks and the end of the registrations can
//! come, with a system that calls back on the threads of the tests.

use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::{
    collections::BTreeMap,
    panic::resume_unwind,
    sync::{
        Arc, Barrier, Condvar, Mutex, MutexGuard, PoisonError,
        mpsc::{self, RecvTimeoutError, TryRecvError},
    },
    task::{Wake, Waker},
    thread,
    time::Duration,
};

use super::*;

/// After this long something is taken to be stuck.
const STUCK: Duration = Duration::from_secs(20);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `test` on a thread of its own, and fails if it gets stuck.
fn within_time(test: impl FnOnce() + Send + 'static) {
    let (done, finished) = mpsc::channel();
    let thread = thread::spawn(move || {
        test();
        done.send(())
    });
    if finished.recv_timeout(STUCK) == Err(RecvTimeoutError::Timeout) {
        panic!("stuck for {STUCK:?}");
    }
    if let Err(panic) = thread.join() {
        resume_unwind(panic);
    }
}

/// Calls back as Windows does: the end of a registration waits for its
/// callbacks, also for one further up on the same thread.
#[derive(Default)]
struct System {
    entries: Mutex<BTreeMap<usize, Entry>>,
    returned: Condvar,
    /// Refuses to end a registration.
    refuses: AtomicBool,
}

struct Entry {
    callback: unsafe fn(NonNull<()>),
    context: NonNull<()>,
    running: usize,
    ending: bool,
}

// SAFETY: the context is a `Context<Hook<_>>`, which any thread may use.
unsafe impl Send for Entry {}

impl System {
    fn register<F: Fn() + Send + Sync>(
        self: &Arc<Self>,
        context: NonNull<Context<Hook<F>>>,
    ) -> FakeRegistration {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, SeqCst);
        let entry = Entry {
            callback: call_back::<F>,
            context: context.cast(),
            running: 0,
            ending: false,
        };
        lock(&self.entries).insert(id, entry);
        FakeRegistration {
            system: self.clone(),
            id,
        }
    }

    fn registered(&self) -> usize {
        lock(&self.entries).len()
    }

    /// Runs the callback of every registration on this thread.
    fn report(&self) {
        let ids: Vec<_> = lock(&self.entries).keys().copied().collect();
        for id in ids {
            let (callback, context) = {
                let mut entries = lock(&self.entries);
                let Some(entry) = entries.get_mut(&id).filter(|entry| !entry.ending) else {
                    continue;
                };
                entry.running += 1;
                (entry.callback, entry.context)
            };
            // SAFETY: the registration has not ended, and does not while
            // `running` counts this call, so the context is valid.
            unsafe { callback(context) };
            if let Some(entry) = lock(&self.entries).get_mut(&id) {
                entry.running -= 1;
            }
            self.returned.notify_all();
        }
    }
}

struct FakeRegistration {
    system: Arc<System>,
    id: usize,
}

// SAFETY: `end` returns `true` only after the running callbacks are counted
// down, and with the entry gone `report` starts no other.
unsafe impl Registration for FakeRegistration {
    fn end(self) -> bool {
        if self.system.refuses.load(SeqCst) {
            return false;
        }
        let mut entries = lock(&self.system.entries);
        while let Some(entry) = entries.get_mut(&self.id) {
            entry.ending = true;
            if entry.running == 0 {
                entries.remove(&self.id);
                break;
            }
            entries = self
                .system
                .returned
                .wait(entries)
                .unwrap_or_else(PoisonError::into_inner);
        }
        true
    }
}

/// # Safety
///
/// `context` is a `Context<Hook<F>>` that is valid until this returns.
unsafe fn call_back<F: Fn()>(context: NonNull<()>) {
    // SAFETY: the caller promises it.
    let context = unsafe { context.cast::<Context<Hook<F>>>().as_ref() };
    context.deliver(Hook::call);
}

#[derive(Default)]
struct Calls {
    begun: AtomicUsize,
    running: AtomicUsize,
}

/// A handler that does `act` and tells when it is freed.
struct Hook<F> {
    act: F,
    calls: Arc<Calls>,
    /// Gets how many calls were running when the handler was freed.
    freed: mpsc::Sender<usize>,
}

impl<F: Fn()> Hook<F> {
    fn call(&self) {
        struct Running<'a>(&'a AtomicUsize);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        self.calls.begun.fetch_add(1, SeqCst);
        self.calls.running.fetch_add(1, SeqCst);
        let _running = Running(&self.calls.running);
        (self.act)();
    }
}

impl<F> Drop for Hook<F> {
    fn drop(&mut self) {
        let _ = self.freed.send(self.calls.running.load(SeqCst));
    }
}

/// What is seen of a handler, also after it is freed.
struct Watch {
    calls: Arc<Calls>,
    freed: mpsc::Receiver<usize>,
}

impl Watch {
    fn calls(&self) -> usize {
        self.calls.begun.load(SeqCst)
    }

    /// Waits until the handler is freed, which no call may see.
    fn wait_until_freed(&self) {
        assert_eq!(self.freed.recv_timeout(STUCK), Ok(0));
    }

    fn assert_kept(&self) {
        assert_eq!(self.freed.try_recv(), Err(TryRecvError::Empty));
    }
}

fn hook<F: Fn()>(act: F) -> (Hook<F>, Watch) {
    let (sender, freed) = mpsc::channel();
    let calls = Arc::new(Calls::default());
    let hook = Hook {
        act,
        calls: calls.clone(),
        freed: sender,
    };
    (hook, Watch { calls, freed })
}

/// Registers a handler that does `act` once with `system`.
fn subscribe<F: Fn() + Send + Sync + 'static>(
    system: &Arc<System>,
    act: F,
) -> (Delivery<Hook<F>, FakeRegistration>, Watch) {
    let (hook, watch) = hook(act);
    let mut delivery = Delivery::new(hook);
    let Ok(()) = delivery.register(|context| Ok::<_, !>(system.register(context)));
    (delivery, watch)
}

/// As [`subscribe`], without the thread that ends the registration.
fn register<F: Fn() + Send + Sync + 'static>(
    system: &Arc<System>,
    act: F,
) -> (Registrations<Hook<F>, FakeRegistration>, Watch) {
    let (hook, watch) = hook(act);
    let mut registrations = Registrations::new(hook);
    let Ok(()) = registrations.register(|context| Ok::<_, !>(system.register(context)));
    (registrations, watch)
}

/// Holds a subscription for whoever is to drop it.
type Slot = Arc<Mutex<Option<Box<dyn Send>>>>;

fn drop_in(slot: &Slot) {
    // The slot is not locked during the drop.
    let taken = lock(slot).take();
    drop(taken);
}

#[test]
fn a_drop_ends_the_registrations_and_then_frees_the_handler() {
    within_time(|| {
        let system = Arc::new(System::default());
        let (mut delivery, watch) = subscribe(&system, || {});
        let Ok(()) = delivery.register(|context| Ok::<_, !>(system.register(context)));
        system.report();
        assert_eq!(watch.calls(), 2);
        assert_eq!(delivery.handler().calls.begun.load(SeqCst), 2);
        watch.assert_kept();
        drop(delivery);
        watch.wait_until_freed();
        assert_eq!(system.registered(), 0);
        system.report();
        assert_eq!(watch.calls(), 2);
    });
}

/// Drops what is in its slot when it is woken, as an executor may do with a task
/// that has ended.
struct DropOnWake(Slot);

impl Wake for DropOnWake {
    fn wake(self: Arc<Self>) {
        drop_in(&self.0);
    }
}

#[test]
fn a_waker_can_drop_the_subscription_in_its_own_callback() {
    within_time(|| {
        let system = Arc::new(System::default());
        let slot = Slot::default();
        let waker = Waker::from(Arc::new(DropOnWake(slot.clone())));
        let (delivery, watch) = subscribe(&system, move || waker.wake_by_ref());
        // The last reference to it.
        *lock(&slot) = Some(Box::new(Arc::new(delivery)));
        system.report();
        assert!(lock(&slot).is_none());
        assert_eq!(watch.calls(), 1);
        watch.wait_until_freed();
        assert_eq!(system.registered(), 0);
    });
}

#[test]
fn a_drop_does_not_wait_for_a_callback_that_waits_for_its_lock() {
    within_time(|| {
        let system = Arc::new(System::default());
        let ours = Arc::new(Mutex::new(()));
        let theirs = ours.clone();
        let (entered, inside) = mpsc::channel();
        let (delivery, watch) = subscribe(&system, move || {
            entered.send(()).unwrap();
            drop(lock(&theirs));
        });
        let held = lock(&ours);
        let reporting = system.clone();
        let reporter = thread::spawn(move || reporting.report());
        inside.recv_timeout(STUCK).unwrap();
        drop(delivery);
        assert_eq!(watch.calls.running.load(SeqCst), 1);
        watch.assert_kept();
        drop(held);
        reporter.join().unwrap();
        watch.wait_until_freed();
        assert_eq!(system.registered(), 0);
    });
}

#[test]
fn two_subscriptions_can_drop_each_other_at_once() {
    within_time(|| {
        let both_inside = Arc::new(Barrier::new(2));
        let slots = [Slot::default(), Slot::default()];
        let systems = [(); 2].map(|()| Arc::new(System::default()));
        let mut watches = Vec::new();
        for this in 0..2 {
            let other = slots[1 - this].clone();
            let both_inside = both_inside.clone();
            let (delivery, watch) = subscribe(&systems[this], move || {
                both_inside.wait();
                drop_in(&other);
            });
            *lock(&slots[this]) = Some(Box::new(delivery));
            watches.push(watch);
        }
        let reporters = systems
            .clone()
            .map(|system| thread::spawn(move || system.report()));
        for reporter in reporters {
            reporter.join().unwrap();
        }
        for watch in watches {
            watch.wait_until_freed();
            assert_eq!(watch.calls(), 1);
        }
        for system in systems {
            assert_eq!(system.registered(), 0);
        }
    });
}

#[test]
fn a_callback_that_begins_after_the_drop_leaves_the_handler_alone() {
    within_time(|| {
        let system = Arc::new(System::default());
        // So the system goes on calling back.
        system.refuses.store(true, SeqCst);
        let (delivery, watch) = subscribe(&system, || {});
        system.report();
        assert_eq!(watch.calls(), 1);
        drop(delivery);
        system.report();
        assert_eq!(watch.calls(), 1);
        assert_eq!(system.registered(), 1);
    });
}

#[test]
fn what_cannot_be_ended_stays_and_does_nothing() {
    within_time(|| {
        let system = Arc::new(System::default());
        system.refuses.store(true, SeqCst);
        let (registrations, watch) = register(&system, || {});
        registrations.silence();
        registrations.end();
        watch.assert_kept();
        assert_eq!(system.registered(), 1);
        system.report();
        assert_eq!(watch.calls(), 0);
    });
}

#[test]
fn one_registration_that_stays_keeps_the_handler_and_no_other_registration() {
    within_time(|| {
        let refusing = Arc::new(System::default());
        refusing.refuses.store(true, SeqCst);
        let system = Arc::new(System::default());
        let (mut registrations, watch) = register(&refusing, || {});
        let Ok(()) = registrations.register(|context| Ok::<_, !>(system.register(context)));
        registrations.silence();
        registrations.end();
        watch.assert_kept();
        assert_eq!(system.registered(), 0);
        refusing.report();
        assert_eq!(watch.calls(), 0);
    });
}

#[test]
fn without_a_thread_to_end_it_everything_stays_and_does_nothing() {
    within_time(|| {
        let system = Arc::new(System::default());
        let (registrations, watch) = register(&system, || {});
        registrations.silence();
        // What a thread that cannot be started does with its closure.
        drop(registrations);
        watch.assert_kept();
        assert_eq!(system.registered(), 1);
        system.report();
        assert_eq!(watch.calls(), 0);
    });
}

#[test]
fn a_registration_that_fails_does_not_keep_the_one_before() {
    within_time(|| {
        let system = Arc::new(System::default());
        let (mut delivery, watch) = subscribe(&system, || {});
        assert_eq!(delivery.register(|_| Err("refused")), Err("refused"));
        drop(delivery);
        watch.wait_until_freed();
        assert_eq!(system.registered(), 0);
    });
}

#[test]
fn a_panic_of_the_handler_stops_neither_the_calls_nor_the_end() {
    within_time(|| {
        let system = Arc::new(System::default());
        let (delivery, watch) = subscribe(&system, || panic!("of the handler"));
        system.report();
        system.report();
        assert_eq!(watch.calls(), 2);
        drop(delivery);
        watch.wait_until_freed();
        assert_eq!(system.registered(), 0);
    });
}

#[test]
fn subscriptions_come_and_go_while_the_system_reports() {
    const THREADS: usize = 4;
    const TURNS: usize = 50;
    within_time(|| {
        let system = Arc::new(System::default());
        let stop = AtomicBool::new(false);
        let watches = thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    while !stop.load(SeqCst) {
                        system.report();
                        thread::yield_now();
                    }
                });
            }
            let subscribers = [(); THREADS].map(|()| {
                scope.spawn(|| {
                    let mut watches = Vec::new();
                    for turn in 0..TURNS {
                        let (delivery, watch) = subscribe(&system, thread::yield_now);
                        // In every other turn a drop during the calls is likely.
                        while turn % 2 == 0 && watch.calls() == 0 {
                            thread::yield_now();
                        }
                        drop(delivery);
                        watches.push(watch);
                    }
                    watches
                })
            });
            let watches = subscribers.map(|subscriber| subscriber.join().unwrap());
            for watch in watches.iter().flatten() {
                watch.wait_until_freed();
            }
            stop.store(true, SeqCst);
            watches
        });
        assert_eq!(watches.iter().flatten().count(), THREADS * TURNS);
        assert_eq!(system.registered(), 0);
    });
}
