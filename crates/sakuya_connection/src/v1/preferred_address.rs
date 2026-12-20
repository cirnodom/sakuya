//! The call that migrates a client to its server's preferred address (RFC
//! 9000 §9.6).
//!
//! The client's logical path runs this call once its handshake is
//! confirmed (§9.6.1). If the
//! server's transport parameters of this connection have a
//! `preferred_address` and this side's connection ID is not zero-length,
//! it asks the migration policy which address to go to
//! ([`choose_preferred_address`](super::migration::MigrationPolicy::choose_preferred_address)),
//! and takes a link to it beside the link of the active link path
//! ([`Link::connect_beside`](sakuya_link::Link::connect_beside)), awaiting
//! it in the call. The address becomes a peer of that link with the sum's
//! [`try_inject_same_alternative`](nitori_hetero::sum::Sum::try_inject_same_alternative),
//! so the link's peer type is a sum, and an address whose type is not the one
//! of the member the active link's peer is in is out of reach of the link:
//!
//! - With the link, it asks for a `Candidate` link path over it, unless the
//!   connection is closing or the logical path has one there already. The
//!   candidate challenges the address as soon as it is built and only
//!   probes (§9.6.2, §21.5.3), with a connection ID of the server's never
//!   used before, which the preferred address's own, numbered 1, is
//!   (§9.6.1, §9.5). The switch to it waits for its validation, with a new
//!   recovery layer, as the server's address changes: once it is validated
//!   the client sends there and the former active link path settles; when
//!   validation fails the candidate ends and the client stays on the
//!   original address (MUST). The server's `disable_active_migration` does
//!   not stop it (§9).
//! - Without (the address does not fit the active link's peer, the link has
//!   no way to give one, or getting it failed), the policy is asked again,
//!   the address among those that failed; no address is tried twice. The
//!   reason of a failed getting goes to the connection's events
//!   ([`preferred_address_connect_failed`](super::events::ConnectionEvents::preferred_address_connect_failed));
//!   an address that does not fit, and a link that gives none, have none.
//!
//! The call does nothing else, and ends once it asked for the candidate or
//! the policy chose no address.

use core::net::SocketAddr;

use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;

use super::migration::PreferredAddressContext;

pub(super) mod driver;

fn offered_addresses(offered: PreferredAddressFamilies) -> impl Iterator<Item = SocketAddr> {
    let addresses = match offered {
        PreferredAddressFamilies::Ipv4(ipv4) => [Some(ipv4.into()), None],
        PreferredAddressFamilies::Ipv6(ipv6) => [Some(ipv6.into()), None],
        PreferredAddressFamilies::Both(ipv4, ipv6) => [Some(ipv4.into()), Some(ipv6.into())],
    };
    addresses.into_iter().flatten()
}

pub(super) fn untried(cx: &PreferredAddressContext<'_>) -> impl Iterator<Item = SocketAddr> {
    offered_addresses(*cx.offered).filter(move |address| !cx.failed.contains(address))
}

// The policy chooses only among this server's addresses, each at most
// once. A link can decline synchronously, so the bound must hold even
// when every choice and every refusal happens in the same poll.
fn checked_choice(
    cx: &PreferredAddressContext<'_>,
    chosen: Option<SocketAddr>,
) -> Option<SocketAddr> {
    chosen.filter(|chosen| untried(cx).any(|address| address == *chosen))
}

/// The kind of the call that migrates a client to its server's preferred
/// address. It subscribes to the handshake confirmed, which it waits for;
/// a server's is not needed.
#[derive(Debug)]
pub struct PreferredAddressMigratingKind;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fresh_address_and_port_advertised_on_this_connection_may_be_tried() {
        let ipv4 = "192.0.2.1:443".parse().unwrap();
        let ipv6 = "[2001:db8::1]:443".parse().unwrap();
        let offered = PreferredAddressFamilies::Both(ipv4, ipv6);
        let choose = |failed: &[SocketAddr], chosen| {
            let cx = PreferredAddressContext {
                offered: &offered,
                failed,
            };
            checked_choice(&cx, chosen)
        };

        assert_eq!(choose(&[], None), None);
        assert_eq!(choose(&[], Some("192.0.2.1:444".parse().unwrap())), None);
        assert_eq!(
            choose(&[], Some("[2001:db8::2]:443".parse().unwrap())),
            None
        );
        assert_eq!(choose(&[], Some(ipv6.into())), Some(ipv6.into()));
        assert_eq!(choose(&[ipv6.into()], Some(ipv6.into())), None);
        assert_eq!(choose(&[ipv6.into()], Some(ipv4.into())), Some(ipv4.into()));
        assert_eq!(choose(&[ipv6.into(), ipv4.into()], Some(ipv4.into())), None);
    }
}
