use super::{WakerRegistration, WakerRegistry};
use core::task::Waker;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Wake;

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting() -> (Arc<Wakes>, Waker) {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    (wakes, waker)
}

#[test]
fn every_registration_is_woken_once() {
    let registry = WakerRegistry::default();
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    let _first = registry.register(&first_waker);
    let _second = registry.register(&second_waker);
    registry.wake_all();
    registry.wake_all();
    assert_eq!(first.0.load(Ordering::SeqCst), 1);
    assert_eq!(second.0.load(Ordering::SeqCst), 1);
    assert_eq!(registry.len(), 0);
}

#[test]
fn a_dropped_registration_keeps_nothing_and_wakes_nobody() {
    let registry = WakerRegistry::default();
    let (wakes, waker) = counting();
    let registration = registry.register(&waker);
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);
    drop(registration);
    assert_eq!(Arc::strong_count(&wakes), 1, "the waker is let go");
    registry.wake_all();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
}

#[test]
fn a_registration_dropped_after_its_wake_leaves_later_ones() {
    let registry = WakerRegistry::default();
    let (wakes, waker) = counting();
    let woken = registry.register(&waker);
    registry.wake_all();
    let later = registry.register(&waker);
    drop(woken);
    assert_eq!(registry.len(), 1);
    registry.wake_all();
    assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
    drop(later);
}

/// A waker whose drop withdraws another registration of the same registry,
/// as a task does that owns a stream waiting for the same thing.
#[test]
fn a_waker_is_dropped_outside_the_lock() {
    struct Owner {
        _owned: Mutex<Option<WakerRegistration>>,
    }
    #[expect(
        clippy::manual_noop_waker,
        reason = "the waker owns a registration, which the no-op waker cannot"
    )]
    impl Wake for Owner {
        fn wake(self: Arc<Self>) {}
    }

    let registry = WakerRegistry::default();
    let owned = registry.register(Waker::noop());
    let outer = registry.register(&Waker::from(Arc::new(Owner {
        _owned: Mutex::new(Some(owned)),
    })));
    assert_eq!(registry.len(), 2);
    drop(outer);
    assert_eq!(registry.len(), 0);
}
