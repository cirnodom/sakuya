//! Shuttle explores routing and receiver decisions over a shared index.
//! The production `DashMapRouteIndex` uses a DashMap shim whose lock is a
//! scheduling point. Claim-core atomics use their production implementation.

mod support;

use std::sync::Arc;
use std::time::Instant;

use sakuya_datagram_routing_v1::route::association::MatchAssociation;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdOccupancy;
use shuttle::thread;

use support::{Decision, Domain, Recorder, initial, key, register, zero_rtt};

/// A bound on the schedules of one scenario; the search must end below it.
const SCHEDULES: usize = 2_000_000;

/// Shuttle's default coroutine stacks are too small for unoptimized code
/// that keeps inline vectors on the stack.
fn config() -> shuttle::Config {
    let mut config = shuttle::Config::new();
    config.stack_size = 1 << 20;
    config
}

/// Runs `scenario` under every schedule, and fails if the bound cut the
/// search short.
fn check_dfs(name: &str, scenario: impl Fn() + Send + Sync + 'static) {
    let scheduler = shuttle::scheduler::DfsScheduler::new(Some(SCHEDULES), false);
    let started = Instant::now();
    let schedules = shuttle::Runner::new(scheduler, config()).run(scenario);
    assert!(
        schedules < SCHEDULES,
        "{name}: search cut short at {schedules} schedules"
    );
    println!(
        "{name}: explored all {schedules} schedules in {:.2?}",
        started.elapsed()
    );
}

/// The `N` items of `items`, which must have exactly `N`.
fn exactly<const N: usize, T>(items: Vec<T>, what: &str) -> [T; N] {
    let found = items.len();
    items
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} items, found {found}; {what}"))
}

/// A second datagram with the same destination and a different payload.
fn next_initial(label: u8) -> Vec<u8> {
    let mut bytes = initial(label);
    *bytes.last_mut().unwrap() = 0x5a;
    bytes
}

/// A key is handed from its Initial association to its local association:
/// the local entry is published before the Initial one is revoked. At every
/// instant one entry applies, so the 0-RTT lookup finds one or both.
#[test]
fn a_handover_is_never_missed() {
    check_dfs("a_handover_is_never_missed", || {
        let domain = Domain::new(Decision::Claim);
        let first = Recorder::new(Decision::Claim);
        let second = Recorder::new(Decision::Claim);
        let held = register(
            domain.index(),
            MatchAssociation::InitialDcid(key(1)),
            &first,
        );
        let writer = {
            let index = domain.index().clone();
            let second = Arc::clone(&second);
            thread::spawn(move || {
                let next = register(&index, MatchAssociation::LocalCid(key(1)), &second);
                drop(held);
                next
            })
        };
        domain.route(&zero_rtt(1));
        let next = writer.join().unwrap();
        let deliveries = (first.delivered(), second.delivered());
        assert!(
            matches!(deliveries, (1, 0) | (0, 1) | (1, 1)),
            "unexpected deliveries to the Initial and local entries: {deliveries:?}"
        );
        domain.assert_tickets(0, 0);
        drop(next);
        assert_eq!(domain.index().occupancy(&key(1)), 0);
    });
}

#[test]
fn concurrent_distinct_keys_return_to_their_own_callers() {
    check_dfs(
        "concurrent_distinct_keys_return_to_their_own_callers",
        || {
            let domain = Domain::new(Decision::Claim);
            let first = initial(1);
            let second = initial(2);
            domain.route(&first);
            domain.route(&second);
            let [a, b] = exactly(domain.reflow(), "both Initials reflow");
            let other = {
                let router = Arc::clone(&domain.router);
                thread::spawn(move || router.resume(a))
            };
            let here = domain.router.resume(b).expect("second key publishes");
            let there = other.join().unwrap().expect("first key publishes");
            assert_eq!(here.datagram.payload(), &second);
            assert_eq!(there.datagram.payload(), &first);
            domain.assert_tickets(2, 2);
            drop(there);
            assert_eq!(domain.index().occupancy(&key(1)), 0);
            assert_eq!(domain.index().occupancy(&key(2)), 1);
            drop(here);
            assert_eq!(domain.index().occupancy(&key(2)), 0);
        },
    );
}

/// Concurrent rechecks publish one receiver, which claims the other Initial.
#[test]
fn concurrent_rechecks_publish_once_and_offer_to_the_other() {
    check_dfs(
        "concurrent_rechecks_publish_once_and_offer_to_the_other",
        || {
            let domain = Domain::new(Decision::Claim);
            let first = initial(2);
            let second = next_initial(2);
            domain.route(&first);
            domain.route(&second);
            let [one, two] = exactly(domain.reflow(), "both Initials reflow");
            domain.assert_tickets(2, 0);
            let other = {
                let router = Arc::clone(&domain.router);
                thread::spawn(move || router.resume(one))
            };
            let here = domain.router.resume(two);
            let published = here
                .xor(other.join().unwrap())
                .expect("one receiver is published");
            domain.assert_tickets(2, 1);
            assert_eq!(
                published.deliverer.delivered(),
                1,
                "the other datagram is offered"
            );
            let [claimed] = exactly(
                published.deliverer.settle_all(),
                "the other Initial is claimed",
            );
            let mut received = [published.datagram.payload().clone(), claimed];
            received.sort();
            let mut expected = [first, second];
            expected.sort();
            assert_eq!(received, expected);
            assert!(domain.reflow().is_empty(), "a claim suppresses reflow");
            domain.assert_tickets(2, 2);
            assert_eq!(domain.index().occupancy(&key(2)), 1);
        },
    );
}

/// The first receiver exits its other candidate. The reflow has the same
/// ticket and publishes a separate receiver once every old entry had a chance.
#[test]
fn a_receiver_that_exits_lets_the_other_datagram_create() {
    check_dfs(
        "a_receiver_that_exits_lets_the_other_datagram_create",
        || {
            let domain = Domain::new(Decision::Exit);
            let original = initial(3);
            let later = next_initial(3);
            domain.route(&original);
            domain.route(&later);
            let [one, two] = exactly(domain.reflow(), "both Initials reflow");
            domain.assert_tickets(2, 0);
            let other = {
                let router = Arc::clone(&domain.router);
                thread::spawn(move || router.resume(one))
            };
            let here = domain.router.resume(two);
            let first = here
                .xor(other.join().unwrap())
                .expect("one receiver is published");
            domain.assert_tickets(2, 1);
            assert!(first.deliverer.settle_all().is_empty());
            let [work] = exactly(domain.reflow(), "the exit hands the datagram off once");
            domain.assert_tickets(2, 1);
            let reflowed = work.datagram().payload().clone();
            let second = domain
                .router
                .resume(work)
                .expect("the other Initial publishes");
            assert_eq!(&reflowed, second.datagram.payload());
            let mut received = [first.datagram.payload().clone(), reflowed];
            received.sort();
            let mut expected = [original, later];
            expected.sort();
            assert_eq!(received, expected);
            assert_eq!(first.deliverer.delivered(), 1, "one chance per datagram");
            assert!(domain.reflow().is_empty());
            domain.assert_tickets(2, 2);
            assert_eq!(domain.index().occupancy(&key(3)), 2);
        },
    );
}

/// A local entry registered while an Initial is rechecked either receives
/// the packet or arrives after the new receiver has been published.
#[test]
fn a_local_entry_races_the_recheck() {
    check_dfs("a_local_entry_races_the_recheck", || {
        let domain = Domain::new(Decision::Claim);
        let packet = initial(4);
        domain.route(&packet);
        let [work] = exactly(domain.reflow(), "the Initial reflows");
        let local = Recorder::new(Decision::Claim);
        let registering = {
            let index = domain.index().clone();
            let local = Arc::clone(&local);
            thread::spawn(move || register(&index, MatchAssociation::LocalCid(key(4)), &local))
        };
        let published = domain.router.resume(work);
        let registration = registering.join().unwrap();
        assert_eq!(local.delivered() + usize::from(published.is_some()), 1);
        let claimed = local.settle_all();
        assert_eq!(claimed.len(), local.delivered());
        for bytes in claimed
            .iter()
            .chain(published.iter().map(|entry| entry.datagram.payload()))
        {
            assert_eq!(bytes, &packet);
        }
        assert!(domain.reflow().is_empty(), "a claim suppresses reflow");
        domain.assert_tickets(1, 1);
        drop(published);
        drop(registration);
        assert_eq!(domain.index().occupancy(&key(4)), 0);
    });
}

/// Revoking one entry and registering another under the same key, while a
/// lookup runs: exactly the revoked instance goes, the bucket survives for the
/// other, and the lookup sees a consistent subset of the two.
#[test]
fn revocation_removes_exactly_its_instance() {
    check_dfs("revocation_removes_exactly_its_instance", || {
        let domain = Domain::new(Decision::Claim);
        let old = Recorder::new(Decision::Claim);
        let new = Recorder::new(Decision::Claim);
        let held = register(domain.index(), MatchAssociation::LocalCid(key(5)), &old);
        let revoking = thread::spawn(move || drop(held));
        let registering = {
            let index = domain.index().clone();
            let new = Arc::clone(&new);
            thread::spawn(move || register(&index, MatchAssociation::LocalCid(key(5)), &new))
        };
        domain.route(&zero_rtt(5));
        revoking.join().unwrap();
        let registration = registering.join().unwrap();
        let old_count = old.delivered();
        let new_count = new.delivered();
        assert!(old_count <= 1 && new_count <= 1);
        assert_eq!(domain.index().occupancy(&key(5)), 1);
        // Once both updates finish, only the new entry can receive a lookup.
        domain.route(&zero_rtt(5));
        assert_eq!(old.delivered(), old_count);
        assert_eq!(new.delivered(), new_count + 1);
        drop(registration);
        assert_eq!(domain.index().occupancy(&key(5)), 0);
    });
}

/// A receiver closes while another Initial of its key arrives. The datagram
/// reflows once whether it first reaches the old receiver or finds no entry.
#[test]
fn a_closing_receiver_races_a_new_datagram() {
    check_dfs("a_closing_receiver_races_a_new_datagram", || {
        let domain = Domain::new(Decision::Exit);
        domain.route(&initial(6));
        let [work] = exactly(domain.reflow(), "the Initial reflows");
        let first = domain
            .router
            .resume(work)
            .expect("the receiver is published");
        domain.assert_tickets(1, 1);
        let old = Arc::clone(&first.deliverer);
        let closing = thread::spawn(move || drop(first));
        let packet = next_initial(6);
        domain.route(&packet);
        closing.join().unwrap();
        assert!(old.delivered() <= 1);
        assert!(old.settle_all().is_empty());
        let [work] = exactly(domain.reflow(), "the second datagram reflows exactly once");
        assert_eq!(work.datagram().payload(), &packet);
        domain.assert_tickets(2, 1);
        drop(work);
        domain.assert_tickets(2, 2);
        assert_eq!(domain.index().occupancy(&key(6)), 0);
    });
}

/// Two receivers independently process their copies while another exits.
#[test]
fn concurrent_claims_process_independent_copies() {
    check_dfs("concurrent_claims_process_independent_copies", || {
        let domain = Domain::new(Decision::Claim);
        let decisions = [Decision::Claim, Decision::Claim, Decision::Exit];
        let recorders = decisions.map(Recorder::new);
        let registrations = recorders.each_ref().map(|recorder| {
            register(
                domain.index(),
                MatchAssociation::InitialDcid(key(7)),
                recorder,
            )
        });
        let packet = initial(7);
        domain.route(&packet);
        domain.assert_tickets(1, 0);
        let attempts = [0, 1, 2].map(|index| {
            let [delivery] = exactly(recorders[index].take(), "one delivery per entry");
            let decision = decisions[index];
            let marker = u8::try_from(index).unwrap();
            thread::spawn(move || {
                delivery.settle(decision).map(|mut copy| {
                    assert_eq!(copy, initial(7));
                    copy[0] = marker;
                    copy
                })
            })
        });
        let [one, two, exit] = attempts.map(|attempt| attempt.join().unwrap());
        let one = one.expect("the first receiver processes its copy");
        let two = two.expect("the second receiver processes its copy");
        assert!(exit.is_none());
        assert_eq!(one[0], 0);
        assert_eq!(two[0], 1);
        assert_eq!(one[1..], packet[1..]);
        assert_eq!(two[1..], packet[1..]);
        assert!(domain.reflow().is_empty(), "claims suppress reflow");
        domain.assert_tickets(1, 1);
        drop(registrations);
    });
}

/// A claim suppresses reflow, but the remaining candidate keeps the core
/// and its ticket alive until it too decides.
#[test]
fn a_claim_leaves_the_ticket_with_the_last_candidate() {
    check_dfs("a_claim_leaves_the_ticket_with_the_last_candidate", || {
        let domain = Domain::new(Decision::Claim);
        let claiming = Recorder::new(Decision::Claim);
        let waiting = Recorder::new(Decision::Exit);
        let _registrations = [&claiming, &waiting].map(|recorder| {
            register(
                domain.index(),
                MatchAssociation::InitialDcid(key(9)),
                recorder,
            )
        });
        let packet = initial(9);
        domain.route(&packet);
        let [last] = exactly(waiting.take(), "one undecided candidate");
        let claimed = thread::spawn(move || claiming.settle_all()).join().unwrap();
        assert_eq!(claimed, [packet]);
        domain.assert_tickets(1, 0);
        assert!(domain.reflow().is_empty());
        drop(last);
        domain.assert_tickets(1, 1);
        assert!(domain.reflow().is_empty());
    });
}

/// Every candidate exits concurrently. The reflow carries every prior
/// entry, so resuming it publishes a receiver without offering it again.
#[test]
fn concurrent_exits_hand_off_once() {
    check_dfs("concurrent_exits_hand_off_once", || {
        let domain = Domain::new(Decision::Claim);
        let recorders = [Recorder::new(Decision::Exit), Recorder::new(Decision::Exit)];
        let registrations = recorders.each_ref().map(|recorder| {
            register(
                domain.index(),
                MatchAssociation::InitialDcid(key(8)),
                recorder,
            )
        });
        let packet = initial(8);
        domain.route(&packet);
        domain.assert_tickets(1, 0);
        let exits = recorders.each_ref().map(|recorder| {
            let [delivery] = exactly(recorder.take(), "one delivery per entry");
            thread::spawn(move || assert!(delivery.settle(Decision::Exit).is_none()))
        });
        for exit in exits {
            exit.join().unwrap();
        }
        let [work] = exactly(domain.reflow(), "handed off once");
        assert_eq!(work.datagram().payload(), &packet);
        domain.assert_tickets(1, 0);
        let published = domain
            .router
            .resume(work)
            .expect("both entries had their chance");
        assert_eq!(published.datagram.payload(), &packet);
        for recorder in &recorders {
            assert_eq!(recorder.delivered(), 1);
        }
        assert!(domain.reflow().is_empty());
        domain.assert_tickets(1, 1);
        drop(registrations);
    });
}
