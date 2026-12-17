use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use nitori_driver::{
    capability::Capability,
    driver::AuthorizedCapability,
    need::{Cap, Pos, View},
    nitori_hetero::list::List0,
};
use sakuya_connection::{
    prelude::*,
    shared::{SharedConnection, SharedConnectionDriver},
    v1::application_handles::{
        atomic_caps::{AbandonPathCap, AbandonPathError, AddLinkPathCap, AddLinkPathError},
        connection::{ConnectionHandle, RetainedHandleStateOf},
        entry::{ConnectionLoan, LayerLoan},
        established_layer::EstablishedLayerHandle,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode};

use super::*;

type Cause = v1::CloseCauseOf<ServerChoices, Parts>;
type Handle = ConnectionHandle<SharedServer>;

#[derive(Debug)]
struct InjectedPanic;

fn is_link_end(reason: &CloseReason<Cause>) -> bool {
    matches!(
        reason,
        CloseReason::Local(cause) if matches!(**cause, v1::close::LocalCloseCause::LinkEnded(()))
    )
}

fn retained(server: &mut Server) -> RetainedHandleStateOf<ServerChoices, Parts> {
    server
        .lend::<_, nitori_driver::need::Mut<State>, _>(&root(), State::retain_after_end)
        .expect("the driver is live")
        .expect("the root exists")
}

#[test]
fn connection_driver_future_returns_close_reason_matching_handle_on_normal_end() {
    let (server, outer, link) = connected_server();
    let handle = Handle::new(Rc::clone(&server));

    common::end_link(&link);
    let polled =
        server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())));
    let Poll::Ready(reason) = polled else {
        panic!("driver should complete when the link ends");
    };
    assert!(is_link_end(&reason), "unexpected close reason: {reason:?}");
    let Poll::Ready(handle_reason) = poll_now(handle.closed()) else {
        panic!("handle.closed() should be ready after normal end");
    };
    assert!(is_link_end(&handle_reason));
}

#[test]
#[should_panic(expected = "a connection is not polled after it ended")]
fn connection_driver_panics_when_polled_after_completion() {
    let (server, outer, link) = connected_server();
    common::end_link(&link);
    let Poll::Ready(_) =
        server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())))
    else {
        panic!("driver should complete");
    };
    let _ = server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())));
}

#[test]
fn connection_driver_future_returns_panicked_after_operation_panic() {
    let (server, outer, _link) = connected_server();
    let handle = Handle::new(Rc::clone(&server));

    let panic = catch_unwind(AssertUnwindSafe(|| {
        server.with(|driver| {
            let _ = driver.operate(&root(), |_| panic_any(InjectedPanic));
        });
    }))
    .expect_err("operation panic unwinds through driver");
    assert!(panic.is::<InjectedPanic>());

    let polled =
        server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())));
    assert!(matches!(
        polled,
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
}

#[test]
fn connection_driver_drop_while_live_records_driver_dropped_and_poll_panic_keeps_first_close() {
    // Drop while live records Aborted(DriverDropped).
    {
        let mut drv = server();
        let outer = Outer::new();
        assert!(outer.poll(&mut drv).is_pending());
        let retained = retained(&mut drv);
        drop(drv);
        assert!(matches!(
            retained.closed(),
            Some(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
    }

    // Poll panic after first_close followed by drop keeps first_close.
    {
        let (server, outer, link) = connected_server();
        let retained = server.with(retained);
        events::on_close(Role::Server, || panic_any(InjectedPanic));
        common::end_link(&link);
        let panic = catch_unwind(AssertUnwindSafe(|| {
            server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())))
        }))
        .expect_err("close observer panic unwinds through poll");
        assert!(panic.is::<InjectedPanic>());
        drop(server);
        let reason = retained.closed().expect("close reason kept after drop");
        assert!(is_link_end(&reason), "expected first_close, got {reason:?}");
    }
}

#[test]
fn shared_connection_driver_future_returns_close_reason_matching_handle() {
    let (server, outer, link) = connected_server();
    let handle = Handle::new(Rc::clone(&server));
    let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
    assert!(outer.poll(&mut driving).is_pending());

    common::end_link(&link);
    let Poll::Ready(reason) = outer.poll(&mut driving) else {
        panic!("shared driver should complete when the link ends");
    };
    assert!(is_link_end(&reason));
    let Poll::Ready(handle_reason) = poll_now(handle.closed()) else {
        panic!("handle.closed() should be ready");
    };
    assert!(is_link_end(&handle_reason));
}

#[test]
#[should_panic(expected = "a connection is not polled after it ended")]
fn shared_connection_driver_panics_when_polled_after_completion() {
    let (server, outer, link) = connected_server();
    let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());
    let _ = outer.poll(&mut driving);
}

#[test]
fn shared_connection_driver_lifecycle_outcomes_match_close_reason() {
    // 1) Dropping SharedConnectionDriver while live sets Aborted(DriverDropped).
    {
        let (server, outer, _link) = connected_server();
        let handle = Handle::new(Rc::clone(&server));
        let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
        assert!(outer.poll(&mut driving).is_pending());
        drop(driving);
        assert!(matches!(
            poll_now(handle.closed()),
            Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
        let polled =
            server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())));
        assert!(matches!(
            polled,
            Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
        ));
    }

    // 2) Operation panic returns Aborted(Panicked) from SharedConnectionDriver::poll.
    {
        let (server, outer, _link) = connected_server();
        let handle = Handle::new(Rc::clone(&server));
        let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
        assert!(outer.poll(&mut driving).is_pending());
        let panic = catch_unwind(AssertUnwindSafe(|| {
            server.with(|driver| {
                let _ = driver.operate(&root(), |_| panic_any(InjectedPanic));
            });
        }))
        .expect_err("operation panic unwinds");
        assert!(panic.is::<InjectedPanic>());
        let polled = outer.poll(&mut driving);
        assert!(matches!(
            polled,
            Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
        ));
        assert!(matches!(
            poll_now(handle.closed()),
            Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
        ));
    }

    // 3) Poll panic after first_close followed by drop keeps first_close.
    {
        let (server, outer, link) = connected_server();
        let handle = Handle::new(Rc::clone(&server));
        let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
        events::on_close(Role::Server, || panic_any(InjectedPanic));
        common::end_link(&link);
        let panic = catch_unwind(AssertUnwindSafe(|| outer.poll(&mut driving)))
            .expect_err("close observer panic unwinds through shared poll");
        assert!(panic.is::<InjectedPanic>());
        drop(driving);
        let Poll::Ready(reason) = poll_now(handle.closed()) else {
            panic!("handle.closed() should be ready after dropping panicked driver");
        };
        assert!(is_link_end(&reason), "expected first_close, got {reason:?}");
        let Poll::Ready(driver_reason) =
            server.with(|driver| Pin::new(driver).poll(&mut Context::from_waker(outer.waker())))
        else {
            panic!("underlying driver should complete with first_close");
        };
        assert!(is_link_end(&driver_reason));
    }
}

#[test]
fn atomic_path_capabilities_return_not_open_and_occupied_errors_without_panicking() {
    let (server, outer, initial_link) = connected_server();
    let handle = Handle::new(Rc::clone(&server));

    // While open, adding a link path on the already-occupied initial link returns LinkPathOccupied.
    let occupied = handle.lend_connection::<Cap<AddLinkPathCap<ServerChoices, Parts>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Live(guard) => {
                guard.add(SoleLogicalPath, TestLink(initial_link.clone()), None)
            }
            ConnectionLoan::Ended(_) => panic!("connection must still be live"),
        },
    );
    assert_eq!(occupied, Err(AddLinkPathError::LinkPathOccupied));

    // Close the connection and poll once so Open ends while Connection root remains live (closing).
    handle.close(common::AppClose(7));
    assert!(server.with(|driver| outer.poll(driver)).is_pending());

    let extra_link = link();
    let add_not_open = handle.lend_connection::<Cap<AddLinkPathCap<ServerChoices, Parts>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Live(guard) => {
                guard.add(SoleLogicalPath, TestLink(extra_link.clone()), None)
            }
            ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
        },
    );
    assert_eq!(add_not_open, Err(AddLinkPathError::NotOpen));

    let abandon_not_open = handle
        .lend_connection::<Cap<AbandonPathCap<ServerChoices, Parts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => {
                guard.abandon(SoleLogicalPath, TransportErrorCode::NO_ERROR)
            }
            ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
        });
    assert_eq!(abandon_not_open, Err(AbandonPathError::NotOpen));
    let _ = Duration::ZERO;
}

thread_local! {
    static AUTHORIZE_COUNT: Cell<usize> = const { Cell::new(0) };
    static AUTHORIZE_PANIC: Cell<bool> = const { Cell::new(false) };
}

struct ProbeAuthCap;

impl Capability for ProbeAuthCap {
    type Needs = List0;
    type Object<'a, I: Pos> = ();

    fn assemble<'a, I: Pos>(_: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {}
}

impl AuthorizedCapability for ProbeAuthCap {
    fn proof() -> List0 {
        AUTHORIZE_COUNT.with(|count| count.set(count.get() + 1));
        if AUTHORIZE_PANIC.with(Cell::get) {
            panic!("probe authorization rejected");
        }
        List0
    }
}

#[test]
fn ended_loans_still_execute_authorize_before_entering_ended_branch() {
    let (server, outer, link) = connected_server();
    let handle = Handle::new(Rc::clone(&server));
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("established layer expected");
    };

    // Live branches work.
    assert!(handle.lend_connection::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, ConnectionLoan::Live(()))
    }));
    assert!(
        layer
            .reach()
            .lend_layer::<Cap<ProbeAuthCap>, (), _>(|loan| { matches!(loan, LayerLoan::Live(())) })
    );

    // End the connection.
    common::end_link(&link);
    assert!(server.with(|driver| outer.poll(driver)).is_ready());

    // Ended branches still execute N::authorize before entering Ended.
    AUTHORIZE_COUNT.with(|count| count.set(0));
    AUTHORIZE_PANIC.with(|p| p.set(false));

    assert!(handle.lend_connection::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, ConnectionLoan::Ended(ended) if is_link_end(&ended.reason))
    }));
    assert!(
        handle.lend_connection_with::<Cap<ProbeAuthCap>, (), _>((), (), |loan| {
            matches!(loan, ConnectionLoan::Ended(ended) if is_link_end(&ended.reason))
        })
    );
    assert!(layer.reach().lend_layer::<Cap<ProbeAuthCap>, (), _>(|loan| {
        matches!(loan, LayerLoan::Ended(ended) if matches!(&ended.end, LayerEnd::ConnectionClosed(r) if is_link_end(r)))
    }));
    assert!(
        layer
            .reach()
            .lend_layer_with::<Cap<ProbeAuthCap>, (), _>((), (), |loan| {
                matches!(loan, LayerLoan::Ended(ended) if matches!(&ended.end, LayerEnd::ConnectionClosed(r) if is_link_end(r)))
            })
    );
    assert_eq!(AUTHORIZE_COUNT.with(Cell::get), 4);

    // If N::authorize panics, it aborts before the Ended closure runs.
    AUTHORIZE_PANIC.with(|p| p.set(true));
    let check_panics = |op: fn(&Handle, &EstablishedLayerHandle<SharedServer>)| {
        let res = catch_unwind(AssertUnwindSafe(|| op(&handle, &layer)));
        assert!(res.is_err());
    };
    check_panics(|h, _| {
        h.lend_connection::<Cap<ProbeAuthCap>, (), _>(|_| unreachable!("must authorize first"));
    });
    check_panics(|h, _| {
        h.lend_connection_with::<Cap<ProbeAuthCap>, (), _>((), (), |_| {
            unreachable!("must authorize first")
        });
    });
    check_panics(|_, l| {
        l.reach()
            .lend_layer::<Cap<ProbeAuthCap>, (), _>(|_| unreachable!("must authorize first"));
    });
    check_panics(|_, l| {
        l.reach()
            .lend_layer_with::<Cap<ProbeAuthCap>, (), _>((), (), |_| {
                unreachable!("must authorize first")
            });
    });
    AUTHORIZE_PANIC.with(|p| p.set(false));
}
