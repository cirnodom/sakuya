use super::{NewReno, NewRenoConfig, NewRenoConfigError};
use crate::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, InitialWindow, SealedPacket,
    },
    pto::PtoPolicy,
    ratio::Ratio,
    rtt::RttEstimate,
};
use core::time::Duration;

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn context(now: u64) -> CongestionContext<Duration> {
    CongestionContext {
        now: ms(now),
        bytes_in_flight: 0,
        rtt: RttEstimate::initial(ms(40)),
        rtt_sampled: true,
        max_datagram_size: 1200,
    }
}

fn packet(sent: u64, bytes: usize) -> InFlightPacket<Duration, ()> {
    InFlightPacket {
        bytes,
        sent_at: ms(sent),
        app_limited: false,
        sent_state: (),
    }
}

/// A packet that counts as in flight, sealed at `now` ms with
/// `bytes_in_flight` in flight once it is.
fn sealed(bytes_in_flight: usize, now: u64) -> SealedPacket<Duration> {
    SealedPacket {
        bytes: 1200,
        app_limited: true,
        bytes_in_flight,
        now: ms(now),
    }
}

fn limited(sent: u64) -> InFlightPacket<Duration, ()> {
    InFlightPacket {
        app_limited: true,
        ..packet(sent, 1200)
    }
}

/// A marked packet sent at `sent`, an instant the link reported.
fn limited_at(sent: Duration) -> InFlightPacket<Duration, ()> {
    InFlightPacket {
        sent_at: sent,
        ..limited(0)
    }
}

fn controller() -> NewReno<Duration> {
    NewReno::new(NewRenoConfig::RECOMMENDED, 1200)
}

#[test]
fn the_configuration_is_checked() {
    assert_eq!(
        NewRenoConfig::new(InitialWindow::RECOMMENDED, 0, Ratio::literal(1, 2)),
        Err(NewRenoConfigError::ZeroMinimumWindow)
    );
    assert_eq!(
        NewRenoConfig::new(InitialWindow::new(1, 14720), 2, Ratio::literal(1, 2)),
        Err(NewRenoConfigError::InitialWindowBelowMinimum {
            initial_window_datagrams: 1,
            minimum_window_datagrams: 2,
        })
    );
    for loss_reduction in [Ratio::literal(0, 2), Ratio::literal(1, 1)] {
        assert_eq!(
            NewRenoConfig::new(InitialWindow::RECOMMENDED, 2, loss_reduction),
            Err(NewRenoConfigError::LossReductionOutOfRange { loss_reduction })
        );
    }
    assert_eq!(
        NewRenoConfig::new(InitialWindow::RECOMMENDED, 2, Ratio::literal(1, 2)),
        Ok(NewRenoConfig::RECOMMENDED)
    );
}

#[test]
fn slow_start_grows_by_the_bytes_acknowledged() {
    let mut reno = controller();
    assert_eq!(reno.window(), 12000);
    reno.on_acked([packet(0, 1200), packet(1, 1200)].into_iter(), &context(40));
    assert_eq!(reno.window(), 14400);
}

#[test]
fn packets_sealed_while_application_limited_do_not_grow_the_window() {
    let mut reno = controller();
    let mut limited = packet(0, 1200);
    limited.app_limited = true;
    reno.on_acked([limited].into_iter(), &context(40));
    assert_eq!(reno.window(), 12000);
}

/// RFC 9002 Appendix B.5 judges the limit when the acknowledgment arrives:
/// marked packets sent before the window was used up grow it.
#[test]
fn marked_packets_sent_before_the_window_was_used_up_grow_the_window() {
    let mut reno = controller();
    for in_flight in [1200, 2400, 3600] {
        reno.on_packet_sealed(&sealed(in_flight, 10));
    }
    // 12000 in flight leaves less than one datagram of the 12000 window.
    reno.on_packet_sealed(&sealed(12000, 10));
    reno.on_acked(
        [limited(10), limited(10), limited(10), limited(10)].into_iter(),
        &context(50),
    );
    assert_eq!(reno.window(), 12000 + 4 * 1200);
}

#[test]
fn a_window_that_still_has_a_datagram_free_is_not_used_up() {
    let mut reno = controller();
    // 10800 in flight leaves exactly one datagram free.
    reno.on_packet_sealed(&sealed(10800, 10));
    reno.on_acked([limited(10)].into_iter(), &context(50));
    assert_eq!(reno.window(), 12000);
}

#[test]
fn marked_packets_sent_after_the_window_was_used_up_do_not_grow_the_window() {
    let mut reno = controller();
    reno.on_packet_sealed(&sealed(12000, 10));
    reno.on_packet_sealed(&sealed(1200, 50));
    reno.on_acked([limited(50)].into_iter(), &context(90));
    assert_eq!(reno.window(), 12000);
    // The one sent when the window was used up still grows it.
    reno.on_acked([limited(10)].into_iter(), &context(90));
    assert_eq!(reno.window(), 13200);
}

/// A link that reads its clock after sending reports a send time a little
/// after the poll that sealed the packet.
#[test]
fn marked_packets_the_link_accepted_just_after_the_poll_that_used_the_window_up_grow_it() {
    let mut reno = controller();
    reno.on_packet_sealed(&sealed(6000, 10));
    reno.on_packet_sealed(&sealed(12000, 10));
    let accepted = ms(10) + Duration::from_micros(1);
    reno.on_acked(
        [limited_at(accepted), limited_at(accepted)].into_iter(),
        &context(50),
    );
    assert_eq!(reno.window(), 12000 + 2 * 1200);
}

/// The first poll after the one that used the window up that seals a packet
/// bounds the packets sent before it.
#[test]
fn a_later_poll_that_seals_a_packet_bounds_the_marked_packets_sent_before_it() {
    let mut reno = controller();
    reno.on_packet_sealed(&sealed(12000, 10));
    reno.on_packet_sealed(&sealed(1200, 50));
    // A third poll does not move the bound.
    reno.on_packet_sealed(&sealed(2400, 60));
    let micro = Duration::from_micros(1);
    reno.on_acked(
        [limited_at(ms(10) + micro), limited_at(ms(50) - micro)].into_iter(),
        &context(90),
    );
    assert_eq!(reno.window(), 12000 + 2 * 1200);
    let window = reno.window();
    reno.on_acked(
        [limited_at(ms(50)), limited_at(ms(50) + micro), limited(60)].into_iter(),
        &context(90),
    );
    assert_eq!(reno.window(), window);
}

/// The approximation the documentation names: a datagram sealed before the
/// later poll but accepted after it is taken for one sent after the window
/// was used up.
#[test]
fn marked_packets_the_link_accepted_after_a_later_poll_are_treated_as_limited() {
    let mut reno = controller();
    reno.on_packet_sealed(&sealed(12000, 10));
    reno.on_packet_sealed(&sealed(1200, 50));
    reno.on_acked([limited_at(ms(51))].into_iter(), &context(90));
    assert_eq!(reno.window(), 12000);
}

/// The window is used up when less than one `max_datagram_size` is free, not
/// less than one packet.
#[test]
fn a_small_packet_uses_the_window_up_by_the_datagram_size() {
    let small = |bytes_in_flight| SealedPacket {
        bytes: 600,
        ..sealed(bytes_in_flight, 10)
    };
    // 1100 free: room for the packet, not for a datagram.
    let mut reno = controller();
    reno.on_packet_sealed(&small(10900));
    reno.on_acked([limited(10)].into_iter(), &context(50));
    assert_eq!(reno.window(), 13200);
    // Exactly one datagram free.
    let mut reno = controller();
    reno.on_packet_sealed(&small(10800));
    reno.on_acked([limited(10)].into_iter(), &context(50));
    assert_eq!(reno.window(), 12000);
}

#[test]
fn the_window_is_used_up_by_the_datagram_size_of_the_moment() {
    let mut reno = controller();
    reno.on_max_datagram_size_changed(1452, true, &context(5));
    assert_eq!(reno.window(), 14520);
    // 1220 free: a datagram of 1200 would fit, one of 1452 would not.
    reno.on_packet_sealed(&sealed(13300, 10));
    reno.on_acked([limited(10)].into_iter(), &context(50));
    assert_eq!(reno.window(), 14520 + 1200);
}

#[test]
fn marked_packets_do_not_grow_a_window_that_was_never_used_up() {
    let mut reno = controller();
    reno.on_packet_sealed(&sealed(1200, 10));
    reno.on_packet_sealed(&sealed(2400, 10));
    reno.on_acked([limited(10), limited(10)].into_iter(), &context(50));
    assert_eq!(reno.window(), 12000);
}

#[test]
fn a_loss_halves_the_window_once_per_recovery_period() {
    let mut reno = controller();
    reno.on_lost(
        [packet(10, 1200), packet(20, 1200)].into_iter(),
        &context(100),
    );
    assert_eq!(reno.window(), 6000);
    assert_eq!(reno.slow_start_threshold(), 6000);
    assert!(reno.wants_recovery_send());
    assert!(!reno.wants_recovery_send());

    // A packet sent before the recovery period started: no second
    // reduction.
    reno.on_lost([packet(50, 1200)].into_iter(), &context(120));
    assert_eq!(reno.window(), 6000);
    assert!(!reno.wants_recovery_send());

    // No growth for packets of the recovery period either.
    reno.on_acked([packet(90, 1200)].into_iter(), &context(130));
    assert_eq!(reno.window(), 6000);

    // A packet sent after it ends the period: congestion avoidance adds
    // 1200 × 1200 / 6000 = 240.
    reno.on_acked([packet(110, 1200)].into_iter(), &context(150));
    assert_eq!(reno.window(), 6240);

    // A loss of a packet sent after the period started: a new event.
    reno.on_lost([packet(140, 1200)].into_iter(), &context(200));
    assert_eq!(reno.window(), 3120);
}

#[test]
fn congestion_avoidance_carries_the_fraction_over() {
    let mut reno = controller();
    reno.on_lost([packet(0, 1200)].into_iter(), &context(10));
    assert_eq!(reno.window(), 6000);
    // Each packet of 100 bytes adds 1200 × 100 / window: 20 at first, less
    // as the window grows. Rounded down one by one they would add 905;
    // with the fractions carried over they add 929.
    let small = (0..50).map(|index| packet(20 + index, 100));
    reno.on_acked(small, &context(100));
    assert_eq!(reno.window(), 6929);
}

#[test]
fn the_window_does_not_go_below_the_minimum() {
    let mut reno = controller();
    for round in 0..10 {
        let at = 100 * (round + 1);
        reno.on_lost([packet(at - 1, 1200)].into_iter(), &context(at));
        reno.on_acked([packet(at, 1200)].into_iter(), &context(at + 1));
    }
    assert_eq!(reno.window(), 2400);
}

#[test]
fn a_ce_increase_is_a_congestion_event() {
    let mut reno = controller();
    reno.on_ce(1, ms(30), &context(60));
    assert_eq!(reno.window(), 6000);
    assert!(reno.wants_recovery_send());
}

#[test]
fn persistent_congestion_goes_to_the_minimum_window() {
    let mut reno = controller();
    reno.on_lost([packet(0, 1200)].into_iter(), &context(500));
    reno.on_persistent_congestion(&context(500));
    assert_eq!(reno.window(), 2400);
    // The recovery period is over: the next loss is a new event.
    reno.on_lost([packet(10, 1200)].into_iter(), &context(510));
    assert_eq!(reno.slow_start_threshold(), 1200);
    assert_eq!(reno.window(), 2400);
}

#[test]
fn a_larger_datagram_size_replaces_the_initial_window() {
    let mut reno = controller();
    reno.on_max_datagram_size_changed(1452, true, &context(150));
    assert_eq!(reno.window(), 14520);
    assert_eq!(reno.minimum_window(), 2904);
}

#[test]
fn a_grown_window_only_keeps_the_new_minimum() {
    let mut reno = controller();
    reno.on_acked([packet(0, 1200)].into_iter(), &context(40));
    reno.on_max_datagram_size_changed(1452, true, &context(150));
    assert_eq!(reno.window(), 13200);
}

#[test]
fn shrinking_before_the_handshake_is_confirmed_sets_the_initial_window() {
    let mut reno = NewReno::<Duration>::new(NewRenoConfig::RECOMMENDED, 1400);
    reno.on_acked([packet(0, 1400)].into_iter(), &context(40));
    reno.on_max_datagram_size_changed(1200, false, &context(50));
    assert_eq!(reno.window(), 12000);
}

#[test]
fn only_the_first_duplicate_initial_crypto_is_answered() {
    let mut reno = controller();
    assert!(reno.on_duplicate_initial_crypto());
    assert!(!reno.on_duplicate_initial_crypto());
}
