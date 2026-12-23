//! Who of several copies lets go last.

use std::vec::Vec;

use super::{sealed::Holder, *};

#[test]
fn of_copies_let_go_on_many_threads_one_is_the_last() {
    for _ in 0..20 {
        let first = ArcCounted::from(Exclusive::default());
        assert!(first.is_exclusive());
        let copies: Vec<_> = (0..32).map(|_| first.clone()).collect();
        assert!(!first.is_exclusive());
        let last = std::thread::scope(|scope| {
            let threads: Vec<_> = core::iter::once(first)
                .chain(copies)
                .map(|copy| scope.spawn(move || copy.let_go()))
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().expect("nothing panics"))
                .filter(|last| *last)
                .count()
        });
        assert_eq!(last, 1);
    }
}

#[test]
fn of_copies_on_one_thread_the_last_let_go_is_the_last() {
    let first = RcCounted::from(Exclusive::default());
    let second = first.clone();
    assert!(!first.let_go());
    assert!(second.is_exclusive());
    assert!(second.let_go());
}

/// What a handle learned before it was shared is known to every copy.
#[test]
fn copies_know_of_zero_rtt_data_in_common() {
    let alone = Exclusive::default();
    alone.note_zero_rtt();
    assert!(ArcCounted::from(alone).zero_rtt());
    let first = RcCounted::from(Exclusive::default());
    let second = first.clone();
    first.note_zero_rtt();
    assert!(second.zero_rtt());
}
