//! The size limit of a link, which follows the MTU of its interface.

use core::{net::SocketAddr, pin::pin};

use sakuya_link::Link;
use sakuya_udp_tokio::{IpVersions, UdpBindingRequest};

use crate::{
    harness::{
        Connection, Interface, as_root, bind, connect, driver, parsed, poll_once, run, takes,
        try_as_root, try_run, within,
    },
    host::{Host, unused_number},
};

/// What the send buffer of a socket takes.
const SEND_BUFFER: usize = 9216;

/// The largest MTU that virtual interfaces made from now on can be given; as it was
/// again when the test is done.
struct LargestMtu(String);

const LARGEST_MTU: &str = "net.link.fake.max_mtu";

impl LargestMtu {
    fn set(mtu: usize) -> Self {
        let before = try_run("/usr/sbin/sysctl", &["-n", LARGEST_MTU])
            .unwrap_or_else(|error| panic!("{error}"));
        as_root("/usr/sbin/sysctl", &format!("{LARGEST_MTU}={mtu}"));
        Self(before.trim().to_owned())
    }
}

impl Drop for LargestMtu {
    fn drop(&mut self) {
        let before = format!("{LARGEST_MTU}={}", self.0);
        if let Err(error) = try_as_root("/usr/sbin/sysctl", &before) {
            println!("{error}");
        }
    }
}

/// Checks that the size limit of `link` is `limit`, and that the system takes exactly
/// that.
async fn is_limited_to(link: &Connection, limit: usize) {
    let ends = link.id();
    assert_eq!(link.max_datagram_size(), Ok(limit), "{ends:?}");
    assert!(takes(link, limit).await, "{limit} bytes on {ends:?}");
    let more = limit + 1;
    assert!(!takes(link, more).await, "{more} bytes on {ends:?}");
}

#[test]
#[ignore = "changes interfaces, which takes root"]
fn the_size_limit_follows_the_mtu_up_to_the_send_buffer() {
    run(async {
        let _largest = LargestMtu::set(16_000);
        let lan = Interface::first(&["10.77.0.1/24", "fd77::1/64"]);
        let _host = Host::new(&lan, &["10.77.0.2", "fd77::2"]);
        let whole = bind(&driver(), &UdpBindingRequest::host(IpVersions::Both, 0));
        for (peer, headers) in [("10.77.0.2", 28), ("fd77::2", 48)] {
            let to_new_port = || SocketAddr::new(parsed(peer), unused_number());
            let link = connect(&whole, to_new_port()).await;
            is_limited_to(&link, 1500 - headers).await;
            for mtu in [1400, 2000, 16_000, 1500] {
                // One wait has begun, and one is only made.
                let mut waiting = pin!(link.max_datagram_size_changed());
                let unpolled = link.max_datagram_size_changed();
                assert!(poll_once(waiting.as_mut()).is_pending());
                lan.set(&format!("mtu {mtu}"));
                within("a change of the size limit", waiting).await;
                within("a change of the size limit", unpolled).await;
                let limit = (mtu - headers).min(SEND_BUFFER);
                println!("mtu {mtu}: {:?} to {peer}", link.max_datagram_size());
                // One that is made now, and then the one that has sent before.
                let another = connect(&whole, to_new_port()).await;
                is_limited_to(&another, limit).await;
                is_limited_to(&link, limit).await;
            }
        }
    });
}
