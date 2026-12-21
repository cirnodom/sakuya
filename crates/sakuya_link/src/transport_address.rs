//! Comparing the transport endpoints of peers.

use core::net::{SocketAddr, SocketAddrV6};

use nitori_hetero::sum::{FullSum, Sum, for_sum_shapes};

/// The transport endpoint named by a [link peer](crate::Link::Peer).
///
/// Two peers name the same endpoint when their transport addresses have
/// the same type and value. In a sum the member position plays no part.
/// Transports with distinct address spaces should use distinct address types.
///
/// The address is for comparison only. Keep the original peer for opening
/// links and the [network address](crate::PeerAddress) for comparing networks.
pub trait PeerTransportAddress {
    /// The value that identifies the peer's transport endpoint.
    type Address: Eq + 'static;

    /// Returns the peer's transport address for comparison.
    fn transport_address(&self) -> Self::Address;
}

/// Compare the IP address and port, treating IPv4-mapped IPv6 as IPv4.
/// IPv6 flow information is ignored. Only link-local unicast addresses
/// retain the scope ID to distinguish interfaces.
impl PeerTransportAddress for SocketAddr {
    type Address = SocketAddr;

    fn transport_address(&self) -> Self::Address {
        let Self::V6(v6) = self else {
            return *self;
        };
        if let Some(v4) = v6.ip().to_ipv4_mapped() {
            return Self::from((v4, v6.port()));
        }
        let scope = if v6.ip().is_unicast_link_local() {
            v6.scope_id()
        } else {
            0
        };
        Self::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, scope))
    }
}

impl PeerTransportAddress for () {
    type Address = ();

    fn transport_address(&self) -> Self::Address {}
}

// Always inject into the full address sum, even when the active member is
// in a later segment. The first slot of its address type may be in the head.
trait InjectAddress {
    fn inject_address<Root: Sum + 'static>(&self) -> Root;
}

macro_rules! transport_address {
    (empty $empty:path) => {
        impl PeerTransportAddress for $empty {
            type Address = Self;

            fn transport_address(&self) -> Self::Address {
                match *self {}
            }
        }

        impl InjectAddress for $empty {
            fn inject_address<Root: Sum + 'static>(&self) -> Root {
                match *self {}
            }
        }
    };
    (segment $krate:ident::sum::$shape:ident; $r:ident $next:ident;
        $(($ty:ident $value:ident $variant:ident))+) => {
        impl<$($ty: PeerTransportAddress,)+ $r: FullSum + PeerTransportAddress + InjectAddress>
            PeerTransportAddress for $krate::sum::$shape<$($ty,)+ $r>
        where
            $r::Address: FullSum,
        {
            type Address = $krate::sum::$shape<$($ty::Address,)+ $r::Address>;

            fn transport_address(&self) -> Self::Address {
                self.inject_address()
            }
        }

        impl<$($ty: PeerTransportAddress,)+ $r: FullSum + InjectAddress>
            InjectAddress for $krate::sum::$shape<$($ty,)+ $r>
        {
            fn inject_address<Root: Sum + 'static>(&self) -> Root {
                match self {
                    $(Self::$variant($value) => {
                        // The root contains every member's address type by construction.
                        Root::try_inject($value.transport_address())
                            .unwrap_or_else(|_| unreachable!("missing member address type"))
                    },)+
                    Self::$next(rest) => rest.inject_address(),
                }
            }
        }
    };
}

for_sum_shapes!(transport_address);

#[cfg(test)]
mod tests {
    use super::*;
    use nitori_hetero::sum::{Sum1, Sum2, Sum7};

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn mapped_ipv4_compares_by_ip_and_port() {
        let peer = addr("192.0.2.1:443").transport_address();
        assert_eq!(peer, addr("[::ffff:192.0.2.1]:443").transport_address());
        assert_ne!(peer, addr("192.0.2.1:8443").transport_address());
        assert_ne!(peer, addr("192.0.2.2:443").transport_address());
    }

    #[test]
    fn ipv6_keeps_only_the_link_local_scope() {
        let endpoint = |ip: &str, flow, scope| {
            SocketAddr::V6(SocketAddrV6::new(ip.parse().unwrap(), 443, flow, scope))
                .transport_address()
        };
        assert_eq!(endpoint("2001:db8::1", 1, 2), endpoint("2001:db8::1", 3, 4));
        assert_eq!(endpoint("fe80::1", 1, 2), endpoint("fe80::1", 3, 2));
        assert_ne!(endpoint("fe80::1", 1, 2), endpoint("fe80::1", 1, 4));
    }

    #[test]
    fn repeated_peer_types_compare_across_segments() {
        type Peers = Sum![SocketAddr, (), (), (), (), (), (), SocketAddr];
        let peer = addr("192.0.2.1:443");
        let first = Peers::V0(peer);
        let last: Peers = Sum1::Next(Sum7::V6(peer));
        assert_eq!(first.transport_address(), last.transport_address());
    }

    #[test]
    fn distinct_peers_can_share_an_address_type() {
        struct Wrapped(SocketAddr);

        impl PeerTransportAddress for Wrapped {
            type Address = SocketAddr;

            fn transport_address(&self) -> Self::Address {
                self.0.transport_address()
            }
        }

        type Peers = Sum2<SocketAddr, Wrapped>;
        let first = Peers::V0(addr("192.0.2.1:443"));
        let same = Peers::V1(Wrapped(addr("[::ffff:192.0.2.1]:443")));
        let other = Peers::V1(Wrapped(addr("192.0.2.1:8443")));
        assert_eq!(first.transport_address(), same.transport_address());
        assert_ne!(first.transport_address(), other.transport_address());
    }
}
