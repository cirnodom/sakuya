//! Abandoning a path retires the peer's connection IDs for it at once
//! (RFC 10069 §3.4), so their stateless reset tokens no longer identify a
//! reset (RFC 9000 §10.3.1; RFC 10069 §3.4.2).

use super::*;

// Whether the client's routing domain detects a stateless reset with the
// token the server gave its ID `[byte; 8]`.
fn detects(links: &TwoLinks, byte: u8) -> bool {
    use sakuya_datagram_routing_v1::route::reset::StatelessResetDetector as _;

    links
        .routing
        .reset_tokens
        .detect(&StatelessResetToken::new([byte; 16]), &links.extra)
        .is_some()
}

// Path one sent stream data on its own link path, to one of the server's
// IDs 0x51 and 0x52, so the client registered that ID's token. Once
// either side abandons path one, neither token is registered any more,
// while path zero's, of the server's first ID, still is.
#[test]
fn an_abandonment_revokes_the_paths_reset_tokens() {
    for local in [true, false] {
        let (mut links, _stream) = TwoLinks::path_zero_full();
        links.drain_path_one();
        assert!(detects(&links, 0x51) || detects(&links, 0x52));
        assert!(detects(&links, 0x5e));
        if local {
            links.abandon_path_one();
            links.poll();
        } else {
            let mut payload = Vec::new();
            abandon(&mut payload);
            links.deliver(2000, &payload);
        }
        assert!(!links.has_send_side());
        assert!(!detects(&links, 0x51), "local: {local}");
        assert!(!detects(&links, 0x52), "local: {local}");
        assert!(detects(&links, 0x5e), "local: {local}");
    }
}
