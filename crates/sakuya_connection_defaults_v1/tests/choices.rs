//! Choices on a public host outside the package that defines the macro.
use sakuya_connection_defaults_v1::extension_choices;

pub struct Host;
extension_choices!(impl for Host {});

#[cfg(feature = "datagram")]
#[test]
fn datagram_queue_override_is_local_to_its_host() {
    use sakuya_connection_datagram::{
        DatagramChoices, locked::LockedDatagramQueuesFamily, owned::OwnedDatagramQueuesFamily,
    };
    pub struct Locked;
    extension_choices!(impl for Locked {
        datagram { type DatagramQueues = LockedDatagramQueuesFamily; }
    });
    fn owned<H: DatagramChoices<DatagramQueues = OwnedDatagramQueuesFamily>>() {}
    fn locked<H: DatagramChoices<DatagramQueues = LockedDatagramQueuesFamily>>() {}
    owned::<Host>();
    locked::<Locked>();
}
