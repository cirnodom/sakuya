//! Subscriptions that end. A change of the network takes privileges, so the
//! system need not report anything here.

use std::{sync::mpsc, thread, time::Duration};

use sakuya_udp_windows::{ChangeHandler, ChangeSubscription, NetworkChange};

use crate::harness::within_time;

/// Tells when it is dropped.
struct Handler(mpsc::Sender<()>);

impl ChangeHandler for Handler {
    fn network_changed(&self, _: NetworkChange) {}
}

impl Drop for Handler {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

const SOON: Duration = Duration::from_secs(10);

#[test]
fn the_handler_is_dropped_after_its_subscription() {
    within_time(|| {
        let (dropped, gone) = mpsc::channel();
        let subscription = ChangeSubscription::open(Handler(dropped)).unwrap();
        assert_eq!(gone.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(subscription);
        assert_eq!(gone.recv_timeout(SOON), Ok(()));
    });
}

#[test]
fn threads_can_subscribe_and_drop_at_once() {
    const THREADS: usize = 4;
    const TURNS: usize = 50;
    within_time(|| {
        let (dropped, gone) = mpsc::channel();
        thread::scope(|scope| {
            for _ in 0..THREADS {
                let dropped = dropped.clone();
                scope.spawn(move || {
                    for _ in 0..TURNS {
                        drop(ChangeSubscription::open(Handler(dropped.clone())).unwrap());
                    }
                });
            }
        });
        for turn in 0..THREADS * TURNS {
            assert_eq!(gone.recv_timeout(SOON), Ok(()), "{turn}");
        }
    });
}
