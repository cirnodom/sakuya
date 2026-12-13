use core::num::NonZeroUsize;

use super::{CongestionScaledSendBufferLimit, FloorAboveCeilingError, SendBufferLimit};

fn n(bytes: usize) -> NonZeroUsize {
    NonZeroUsize::new(bytes).expect("a test size is non-zero")
}

#[test]
fn new_rejects_a_floor_above_the_ceiling() {
    let error: FloorAboveCeilingError =
        CongestionScaledSendBufferLimit::new(n(2), n(101), n(100)).unwrap_err();
    assert_eq!((error.floor(), error.ceiling()), (n(101), n(100)));
}

#[test]
fn new_takes_a_floor_equal_to_the_ceiling() {
    let limit = CongestionScaledSendBufferLimit::new(n(3), n(100), n(100)).unwrap();
    assert_eq!(
        (limit.multiplier(), limit.floor(), limit.ceiling()),
        (n(3), n(100), n(100))
    );
    assert_eq!(limit.limit_for(0), n(100));
    assert_eq!(limit.limit_for(1_000), n(100));
}

#[test]
fn limit_for_keeps_the_scaled_window_between_floor_and_ceiling() {
    let limit = CongestionScaledSendBufferLimit::new(n(2), n(100), n(1_000)).unwrap();
    assert_eq!(limit.limit_for(0), n(100));
    assert_eq!(limit.limit_for(49), n(100));
    assert_eq!(limit.limit_for(300), n(600));
    assert_eq!(limit.limit_for(501), n(1_000));
    assert_eq!(limit.limit_for(usize::MAX), n(1_000));
}

#[test]
fn limit_for_saturates_an_overflowing_product_at_the_ceiling() {
    let limit = CongestionScaledSendBufferLimit::new(n(usize::MAX), n(1), n(usize::MAX)).unwrap();
    assert_eq!(limit.limit_for(2), n(usize::MAX));
}

#[test]
fn defaults_follow_twice_the_window_from_32_kib_to_64_mib() {
    let limit = CongestionScaledSendBufferLimit::default();
    assert_eq!(
        (limit.multiplier(), limit.floor(), limit.ceiling()),
        (n(2), n(32 * 1024), n(64 * 1024 * 1024))
    );
    assert_eq!(
        SendBufferLimit::default(),
        SendBufferLimit::CongestionScaled(limit)
    );
    assert_eq!(limit.limit_for(14_720), n(32 * 1024));
    assert_eq!(limit.limit_for(16 * 1024 + 1), n(32 * 1024 + 2));
    assert_eq!(limit.limit_for(100_000), n(200_000));
}

#[test]
fn the_budget_starts_at_the_floor_and_follows_only_a_scaled_limit() {
    let scaled = SendBufferLimit::CongestionScaled(
        CongestionScaledSendBufferLimit::new(n(2), n(100), n(1_000)).unwrap(),
    );
    let budget = scaled.budget();
    assert_eq!(budget.limit(), Some(n(100)));
    scaled.follow_congestion_window(&budget, 400);
    assert_eq!(budget.limit(), Some(n(800)));

    let fixed = SendBufferLimit::Fixed(n(30));
    let budget = fixed.budget();
    fixed.follow_congestion_window(&budget, 400);
    assert_eq!(budget.limit(), Some(n(30)));

    let budget = SendBufferLimit::Unbounded.budget();
    SendBufferLimit::Unbounded.follow_congestion_window(&budget, 400);
    assert_eq!(budget.limit(), None);
}
