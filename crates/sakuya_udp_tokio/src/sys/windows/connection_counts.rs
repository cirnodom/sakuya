//! How many times each interface was connected, counted from what was seen of it.

use core::hash::Hash;
use std::collections::HashMap;

/// The connections of interfaces, each named by a `K` that no other one ever has.
///
/// An interface that is gone is kept: if it comes back, its count goes on.
pub(super) struct ConnectionCounts<K>(HashMap<K, Connections>);

#[derive(Default)]
struct Connections {
    connected: bool,
    times: u32,
}

impl<K> Default for ConnectionCounts<K> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<K: Eq + Hash> ConnectionCounts<K> {
    /// Notes that `interface` is connected now, or is not. Gives how many times it
    /// was seen to get a connection.
    pub(super) fn observe(&mut self, interface: K, connected: bool) -> u32 {
        let connections = self.0.entry(interface).or_default();
        if connected && !connections.connected {
            connections.times = connections.times.wrapping_add(1);
        }
        connections.connected = connected;
        connections.times
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The count after each of the states seen in turn.
    fn counted(states: &[bool]) -> Vec<u32> {
        let mut counts = ConnectionCounts::default();
        states
            .iter()
            .map(|connected| counts.observe("one", *connected))
            .collect()
    }

    #[test]
    fn a_connection_counts_when_it_comes_and_not_while_it_lasts() {
        assert_eq!(counted(&[true, true, true]), [1, 1, 1]);
        assert_eq!(counted(&[false, false, true, true]), [0, 0, 1, 1]);
    }

    #[test]
    fn a_loss_between_two_looks_at_a_connected_interface_shows_in_the_count() {
        assert_eq!(counted(&[true, false, true]), [1, 1, 2]);
        assert_eq!(
            counted(&[true, false, false, true, false, true]).last(),
            Some(&3)
        );
    }

    #[test]
    fn each_interface_has_a_count_of_its_own() {
        let mut counts = ConnectionCounts::default();
        assert_eq!(counts.observe(1, true), 1);
        assert_eq!(counts.observe(2, false), 0);
        assert_eq!(counts.observe(1, false), 1);
        assert_eq!(counts.observe(2, true), 1);
        assert_eq!(counts.observe(1, true), 2);
    }

    #[test]
    fn the_count_goes_past_the_largest_number() {
        let mut counts = ConnectionCounts::default();
        let connections = Connections {
            connected: false,
            times: u32::MAX,
        };
        counts.0.insert(1, connections);
        assert_eq!(counts.observe(1, true), 0);
    }
}
