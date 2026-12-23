//! In which order the listeners hear of a change, and reading without a report.

use std::sync::Arc;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    Lost,
    Changed,
}

/// Writes down what it hears, under its own number.
struct Recorder {
    number: u8,
    heard: Arc<Mutex<Vec<(u8, Heard)>>>,
}

impl NetworkListener for Recorder {
    fn something_lost(&self) {
        lock(&self.heard).push((self.number, Heard::Lost));
    }

    fn network_changed(&self) {
        lock(&self.heard).push((self.number, Heard::Changed));
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
}

/// What two listeners hear of `change`.
fn heard_of(change: Change) -> Vec<(u8, Heard)> {
    let runtime = runtime();
    let _in_runtime = runtime.enter();
    let network = Network::open().expect("the interfaces are read");
    let heard = Arc::default();
    let listeners = [1, 2].map(|number| {
        Arc::new(Recorder {
            number,
            heard: Arc::clone(&heard),
        })
    });
    for listener in &listeners {
        network.listen(Arc::downgrade(listener));
    }
    network.tell(change);
    core::mem::take(&mut *lock(&heard))
}

#[test]
fn every_listener_hears_of_a_loss_before_any_hears_of_the_change() {
    assert_eq!(
        heard_of(Change::Loss),
        [
            (1, Heard::Lost),
            (2, Heard::Lost),
            (1, Heard::Changed),
            (2, Heard::Changed),
        ]
    );
}

#[test]
fn listeners_hear_of_no_loss_when_nothing_was_lost() {
    assert_eq!(
        heard_of(Change::Facts),
        [(1, Heard::Changed), (2, Heard::Changed)]
    );
}

#[test]
fn what_no_report_told_is_found_by_reading_again() {
    let runtime = runtime();
    let _in_runtime = runtime.enter();
    let network = Network::<Recorder>::open().expect("the interfaces are read");
    let local = IpAddr::from([127, 0, 0, 1]);
    let (loopback, address) = network
        .watch
        .read_all()
        .unwrap()
        .into_iter()
        .find_map(|update| match update {
            Update::Address {
                interface, address, ..
            } if address.local == local => Some((interface, address)),
            _ => None,
        })
        .expect("this host has the loopback address");
    let gone = Update::AddressGone(loopback, address);
    assert_eq!(network.interfaces().apply(gone), Change::Loss);
    let before = network.generation();

    network.catch_up();
    assert!(!network.interfaces().has_anywhere(local));
    network.read_again();
    assert!(network.interfaces().has_anywhere(local));
    assert_ne!(network.generation(), before);
}
