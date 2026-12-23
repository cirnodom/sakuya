//! The local address the system sends from, for systems that are asked for it by
//! connecting a socket.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
};

/// The local address the system sends from to `peer`, by its routes; a link-local
/// one with the number of its interface.
///
/// `connect` on a socket for datagrams only looks that up, and sends nothing.
pub(crate) fn source_towards(mut peer: SocketAddr) -> io::Result<SocketAddr> {
    let any: IpAddr = if peer.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    // There is no connecting to port 0, but the way does not go by the port.
    if peer.port() == 0 {
        peer.set_port(1);
    }
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(peer)?;
    let mut source = socket.local_addr()?;
    // The system may leave the interface out.
    if let (SocketAddr::V6(source), SocketAddr::V6(peer)) = (&mut source, peer)
        && source.ip().is_unicast_link_local()
        && source.scope_id() == 0
    {
        source.set_scope_id(peer.scope_id());
    }
    Ok(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_towards_a_loopback_peer_is_its_address() {
        for address in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            // The way does not go by the port, and there may be none.
            for port in [0, 443] {
                let source = source_towards(SocketAddr::new(address, port)).unwrap();
                assert_eq!(source.ip(), address);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_source_towards_a_link_local_peer_has_its_interface() {
        let scope = nix::net::if_::if_nametoindex("lo0").unwrap();
        let peer = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 0, scope);
        let SocketAddr::V6(source) = source_towards(peer.into()).unwrap() else {
            panic!("the source has the family of the peer");
        };
        assert_eq!((source.ip(), source.scope_id()), (peer.ip(), scope));
    }
}
