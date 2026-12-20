//! A binding stops producing input. It does not withdraw queued datagrams.

use super::*;
use alloc::task::Wake;
use core::{
    future::{pending, poll_fn, ready},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
fn the_last_delivery_between_empty_and_stop_is_still_read() {
    let endpoint = bare_endpoint();
    let domain = endpoint.domain();
    let binding = MemoryBinding::new();
    let (handle, driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (link, _far) = link_on_handle(&handle, &binding);
    let mut receiver = ConnectionDatagramReceiver::<TestChoices>::new(64 << 10).unwrap();
    let _entry = domain.register(
        MatchAssociation::InitialDcid(NonEmptyCid::try_from(&[0x83; 8][..]).unwrap()),
        &receiver,
        [VERSION],
    );
    let mut driver = Some(driver);
    let bytes = initial(1200);
    let mut polls = 0;
    let mut cx = Context::from_waker(Waker::noop());
    {
        let receive = poll_fn(|cx| {
            polls += 1;
            let mut area = receiver.lock();
            if let Some(mut received) = area.box_front() {
                drop(area);
                return Poll::Ready(received.delivery().claim().to_vec());
            }
            assert!(area.poll_ready(cx).is_pending());
            drop(area);
            // Reproduce exactly the gap between the queue reporting
            // Pending and the outer wait registering with the domain.
            domain.router.route(ReceivedDatagram::new(
                bytes.as_slice(),
                ArrivalFacts::new(link.clone(), Duration::ZERO, None),
            ));
            drop(driver.take().expect("only the first read should wait"));
            Poll::Pending
        });
        let wait = domain.wait_for_input(Some(link.registration()), receive);
        assert_eq!(
            pin!(wait).poll(&mut cx),
            Poll::Ready(Ok(InputProgress::Ready(bytes.clone())))
        );
    }
    assert_eq!(polls, 2);
    assert!(receiver.lock().is_empty());
    assert!(
        domain
            .shared
            .with(|state| state.incoming_waiters.is_empty())
    );
    let empty = domain.wait_for_input(Some(link.registration()), pending::<()>());
    assert_eq!(
        pin!(empty).poll(&mut cx),
        Poll::Ready(Ok(InputProgress::BindingStopped))
    );
    let available = domain.wait_for_input(Some(link.registration()), ready(7));
    assert_eq!(
        pin!(available).poll(&mut cx),
        Poll::Ready(Ok(InputProgress::Ready(7)))
    );
}

// A task waker is Send + Sync. Only the polling thread may access the
// single-threaded test domain, so the waker carries no domain handle.
std::thread_local! {
    static OBSERVED: std::cell::RefCell<std::sync::Weak<Domain<TestChoices>>> =
        const { std::cell::RefCell::new(std::sync::Weak::new()) };
}

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        OBSERVED.with_borrow(|weak| {
            let domain = weak
                .upgrade()
                .expect("the polling thread still holds the domain");
            // This would panic if release_binding kept its RefCell borrow.
            let _ = domain.declarations_len_and_capacity();
        });
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_driver_wakes_only_its_generation_and_each_wait_unregisters_independently() {
    let endpoint = bare_endpoint();
    let domain = endpoint.domain();
    OBSERVED.set(Arc::downgrade(domain));
    let binding = MemoryBinding::new();
    let (first, first_driver) = endpoint
        .add_accepting_binding(binding.clone(), BindingDeclarations::default())
        .unwrap();
    let (second, second_driver) = endpoint
        .add_accepting_binding(binding, BindingDeclarations::default())
        .unwrap();
    let wait = || domain.wait_for_input(Some(first.shared().registration.clone()), pending::<()>());
    let mut first_wait = pin!(wait());
    let mut second_wait = pin!(wait());
    let mut cancelled = Box::pin(wait());
    let mut other =
        pin!(domain.wait_for_input(Some(second.shared().registration.clone()), pending::<()>()));
    let old = Arc::<Signal>::default();
    let old_ref = Arc::downgrade(&old);
    let old_waker = Waker::from(old);
    let mut old_cx = Context::from_waker(&old_waker);
    assert!(first_wait.as_mut().poll(&mut old_cx).is_pending());
    assert!(cancelled.as_mut().poll(&mut old_cx).is_pending());
    drop(old_waker);
    let current = Arc::<Signal>::default();
    let waker = Waker::from(Arc::clone(&current));
    let mut cx = Context::from_waker(&waker);
    assert!(first_wait.as_mut().poll(&mut cx).is_pending());
    assert!(second_wait.as_mut().poll(&mut cx).is_pending());
    assert!(other.as_mut().poll(&mut cx).is_pending());
    assert!(old_ref.upgrade().is_some());
    drop(cancelled);
    assert!(old_ref.upgrade().is_none());

    drop(first_driver);
    assert_eq!(current.0.load(Ordering::Relaxed), 2);
    assert_eq!(domain.shared.with(|state| state.incoming_waiters.len()), 1);
    for mut stopped in [first_wait, second_wait] {
        assert_eq!(
            stopped.as_mut().poll(&mut cx),
            Poll::Ready(Ok(InputProgress::BindingStopped))
        );
    }
    assert!(other.as_mut().poll(&mut cx).is_pending());
    drop(second_driver);
    assert_eq!(current.0.load(Ordering::Relaxed), 3);
    assert_eq!(
        other.as_mut().poll(&mut cx),
        Poll::Ready(Ok(InputProgress::BindingStopped))
    );
    assert!(
        domain
            .shared
            .with(|state| state.incoming_waiters.is_empty())
    );
    OBSERVED.set(std::sync::Weak::new());
}

#[test]
fn close_preempts_the_final_read_when_the_driver_stops_during_poll() {
    let endpoint = bare_endpoint();
    let domain = endpoint.domain();
    let (handle, driver) = endpoint
        .add_accepting_binding(MemoryBinding::new(), BindingDeclarations::default())
        .unwrap();
    let mut driver = Some(driver);
    let registration = handle.shared().registration.clone();
    let operation = poll_fn(|_| {
        drop(
            driver
                .take()
                .expect("there must be no final read after close"),
        );
        domain.close();
        Poll::<()>::Pending
    });
    let mut cx = Context::from_waker(Waker::noop());
    let wait = domain.wait_for_input(Some(registration.clone()), operation);
    assert_eq!(
        pin!(wait).poll(&mut cx),
        Poll::Ready(Err(crate::endpoint::EndpointClosedError))
    );
    let never = poll_fn(|_| -> Poll<()> { panic!("input consumed after close") });
    let closed = domain.wait_for_input(Some(registration), never);
    assert_eq!(
        pin!(closed).poll(&mut cx),
        Poll::Ready(Err(crate::endpoint::EndpointClosedError))
    );
}
