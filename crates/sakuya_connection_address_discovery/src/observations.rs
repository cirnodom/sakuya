//! What the peer reported on each link, and who waits for it to change.

use alloc::vec::Vec;
use core::{net::SocketAddr, task::Waker};

use sakuya_stream_v1::waker_registration::{WakerRegistration, WakerRegistry};
use sakuya_var_int::VarInt;

/// The newest report the peer sent on each link `L`.
#[derive(Debug)]
pub(crate) struct Observations<L> {
    latest: Vec<Observation<L>>,
    /// How many times `latest` changed.
    changes: u64,
    /// The waits for the next change.
    waiting: WakerRegistry,
}

/// The newest report on a link.
#[derive(Debug)]
pub(crate) struct Observation<L> {
    pub(crate) link: L,
    sequence_number: VarInt,
    pub(crate) address: SocketAddr,
}

impl<L> Default for Observations<L> {
    fn default() -> Self {
        Self {
            latest: Vec::new(),
            changes: 0,
            waiting: WakerRegistry::default(),
        }
    }
}

impl<L> Observations<L> {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Observation<L>> {
        self.latest.iter()
    }

    pub(crate) fn changes(&self) -> u64 {
        self.changes
    }

    /// Keep the waker of a wait until the next change, or until the wait
    /// drops the registration.
    pub(crate) fn register(&self, waker: &Waker) -> WakerRegistration {
        self.waiting.register(waker)
    }

    /// Wake every wait, to look again.
    pub(crate) fn wake_waiting(&self) {
        self.waiting.wake_all();
    }

    fn changed(&mut self) {
        self.changes += 1;
        self.wake_waiting();
    }
}

impl<L: PartialEq> Observations<L> {
    /// The peer reported `address` on `link`. A report no newer than the one
    /// the link has is ignored.
    pub(crate) fn observed(&mut self, link: L, sequence_number: VarInt, address: SocketAddr) {
        match self.latest.iter_mut().find(|known| known.link == link) {
            Some(known) if sequence_number <= known.sequence_number => return,
            Some(known) => {
                known.sequence_number = sequence_number;
                known.address = address;
            }
            None => self.latest.push(Observation {
                link,
                sequence_number,
                address,
            }),
        }
        self.changed();
    }

    /// `link` ended, and what was reported on it goes with it.
    pub(crate) fn link_ended(&mut self, link: &L) {
        if let Some(index) = self.latest.iter().position(|known| known.link == *link) {
            self.latest.swap_remove(index);
            self.changed();
        }
    }
}

/// A connection that ends takes the waits with it: each then finds the
/// reason it closed for.
impl<L> Drop for Observations<L> {
    fn drop(&mut self) {
        self.wake_waiting();
    }
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, task::Wake};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Wakes {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn latest(observations: &Observations<u8>) -> Vec<(u8, SocketAddr)> {
        observations
            .iter()
            .map(|known| (known.link, known.address))
            .collect()
    }

    #[test]
    fn a_link_keeps_only_its_newest_report() {
        let mut observations = Observations::default();
        let [first, second] = [addr("192.0.2.1:1"), addr("192.0.2.1:2")];
        observations.observed(1, VarInt::from_u32(5), first);
        observations.observed(1, VarInt::from_u32(5), second);
        observations.observed(1, VarInt::from_u32(4), second);
        assert_eq!(latest(&observations), [(1, first)]);
        assert_eq!(observations.changes(), 1);

        // Sequence numbers are compared within a link.
        observations.observed(2, VarInt::from_u32(4), second);
        observations.observed(1, VarInt::from_u32(6), second);
        assert_eq!(latest(&observations), [(1, second), (2, second)]);
        assert_eq!(observations.changes(), 3);
    }

    #[test]
    fn a_link_that_ends_takes_its_report_away() {
        let mut observations = Observations::default();
        observations.observed(1, VarInt::from_u32(5), addr("192.0.2.1:1"));
        observations.link_ended(&2);
        assert_eq!(observations.changes(), 1);
        observations.link_ended(&1);
        assert_eq!(latest(&observations), []);
        assert_eq!(observations.changes(), 2);
    }

    #[test]
    fn a_change_wakes_the_waits_that_are_left_once() {
        let mut observations = Observations::default();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let _kept = observations.register(&waker);
        drop(observations.register(&waker));

        observations.observed(1, VarInt::from_u32(0), addr("192.0.2.1:1"));
        assert_eq!(wakes.count(), 1);
        observations.link_ended(&1);
        assert_eq!(wakes.count(), 1);
    }

    #[test]
    fn dropping_the_observations_wakes_the_waits() {
        let observations = Observations::<u8>::default();
        let wakes = Arc::new(Wakes::default());
        let _registration = observations.register(&Waker::from(Arc::clone(&wakes)));
        drop(observations);
        assert_eq!(wakes.count(), 1);
    }
}
