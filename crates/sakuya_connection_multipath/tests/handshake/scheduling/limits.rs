//! The paths have datagram size limits of their own. The test links give
//! each link a ceiling, and a link path sends datagrams of at most what its
//! ceiling and its path MTU conclusion allow; every link path starts with
//! the conclusion of 1200 bytes, and the fixtures' links never raise it, so
//! that a ceiling can only be told apart from the others by being under
//! 1200 bytes, which is a link that cannot carry a datagram of the
//! minimum size.

use super::*;

/// What path one's link carries: less than the 1200 bytes every path has to.
const PATH_ONE_CEILING: usize = 1_172;
/// What every other link carries.
const MINIMUM: usize = 1_200;

// Path one's link takes 1172 bytes at most, path zero's 1200: path one
// sends no datagram, and path zero carries the stream in datagrams that
// fit its own limit.
#[test]
fn a_path_whose_link_cannot_carry_the_minimum_datagram_sends_nothing_and_the_other_carries_the_stream()
 {
    let mut links = TwoLinks::prepared();
    common::set_link_ceiling(&links.extra, PATH_ONE_CEILING);
    links.add_path_one();
    links.poll();
    common::take_sent();
    common::take_sent_markings();
    let _stream = links.queue_stream(16_000);
    let sent = links.run_acknowledging_path_zero(100);
    let datagrams = common::take_sent();
    let markings = common::take_sent_markings();
    assert_eq!(datagrams.len(), markings.len());
    assert_eq!(datagrams.len(), sent.len());

    assert!(
        markings.iter().all(|(link, _)| *link == links.path_zero),
        "path one's link took a datagram"
    );
    assert!(sent.iter().all(|packet| !packet.on_path_one));
    for (_, datagram) in &datagrams {
        assert!(datagram.len() <= MINIMUM, "{} bytes", datagram.len());
    }
    assert!(
        datagrams
            .iter()
            .any(|(_, datagram)| datagram.len() > PATH_ONE_CEILING),
        "path zero did not use the room path one lacked"
    );
    // Path zero carries stream data as far as its own window goes.
    assert!(bytes(&stream_on(&sent, false)) > 10_000, "{sent:?}");
}

// With both links at the minimum, both carry; no datagram of either is
// longer than its limit.
#[test]
fn with_links_of_the_same_limit_each_path_sends_datagrams_up_to_that_limit() {
    let mut links = TwoLinks::new();
    common::take_sent();
    common::take_sent_markings();
    let _stream = links.queue_stream(16_000);
    let sent = links.run_acknowledging_path_zero(100);
    let datagrams = common::take_sent();
    let markings = common::take_sent_markings();
    assert_eq!(datagrams.len(), sent.len());
    for ((_, datagram), (link, _)) in datagrams.iter().zip(&markings) {
        assert!(*link == links.path_zero || *link == links.extra);
        assert!(datagram.len() <= MINIMUM, "{} bytes", datagram.len());
    }
    for on_path_one in [false, true] {
        assert!(bytes(&stream_on(&sent, on_path_one)) > 0, "{sent:?}");
    }
}
