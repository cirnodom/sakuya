//! The socket address of a link's peer.

use core::net::SocketAddr;

use nitori_hetero::sum::{FullSum, for_sum_shapes};

/// The socket address a [link peer](sakuya_link::Link::Peer) is seen at,
/// which address discovery reports to the peer.
///
/// A peer that is reached through no IP address and port of its own, such as
/// one behind a relay, has none, and is reported nothing.
pub trait PeerSocketAddress {
    /// The IP address and port of the peer, an IPv4-mapped IPv6 address as
    /// the IPv4 address it stands for.
    fn socket_address(&self) -> Option<SocketAddr>;
}

impl PeerSocketAddress for SocketAddr {
    fn socket_address(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.ip().to_canonical(), self.port()))
    }
}

/// The peer of a transport without addresses.
impl PeerSocketAddress for () {
    fn socket_address(&self) -> Option<SocketAddr> {
        None
    }
}

macro_rules! socket_address {
    (empty $empty:path) => {
        impl PeerSocketAddress for $empty {
            fn socket_address(&self) -> Option<SocketAddr> {
                match *self {}
            }
        }
    };
    (segment $krate:ident::sum::$shape:ident; $r:ident $next:ident;
        $(($ty:ident $value:ident $variant:ident))+) => {
        impl<$($ty: PeerSocketAddress,)+ $r: FullSum + PeerSocketAddress>
            PeerSocketAddress for $krate::sum::$shape<$($ty,)+ $r>
        {
            fn socket_address(&self) -> Option<SocketAddr> {
                match self {
                    $(Self::$variant($value) => $value.socket_address(),)+
                    Self::$next(rest) => rest.socket_address(),
                }
            }
        }
    };
}

for_sum_shapes!(socket_address);

#[cfg(test)]
mod tests {
    use super::*;
    use nitori_hetero::{
        Sum,
        sum::{Sum1, Sum7},
    };

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_mapped_address_is_the_ipv4_address() {
        assert_eq!(
            addr("[::ffff:192.0.2.1]:443").socket_address(),
            Some(addr("192.0.2.1:443")),
        );
    }

    #[test]
    fn flow_information_and_scope_are_left_out() {
        let peer = core::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3);
        assert_eq!(
            SocketAddr::V6(peer).socket_address(),
            Some(addr("[fe80::1]:443")),
        );
    }

    #[test]
    fn a_sum_has_the_address_of_its_member() {
        type Peers = Sum![(), (), (), (), (), (), (), SocketAddr];
        assert_eq!(Peers::V0(()).socket_address(), None);
        let far: Peers = Sum1::Next(Sum7::V6(addr("192.0.2.1:443")));
        assert_eq!(far.socket_address(), Some(addr("192.0.2.1:443")));
    }
}
