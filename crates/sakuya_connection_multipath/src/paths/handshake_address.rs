//! RFC 10069 §2.2 restricts the destination of an additional path even
//! after the initial path has migrated or ended.

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::list::List0,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind,
    share::LogicalPathKeys,
    start::{OpenStartOf, PartStarts},
    v1::Choices,
};
use sakuya_link::{Link, PeerTransportAddress};
use snafu::Snafu;

/// The peer sent `disable_active_migration` and the new path would lead
/// to its handshake address. A different peer address can still be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the peer forbids additional paths to its handshake address"))]
pub struct HandshakeAddressForbiddenError;

/// The peer of the very first link and the restriction from this handshake.
#[doc(hidden)]
pub struct HandshakeAddress<Peer> {
    peer: Option<Peer>,
    forbidden: bool,
    // Bind the comparison when composing multipath. Neither an opener
    // nor a part claiming a path chooses how to compare addresses.
    same_address: fn(&Peer, &Peer) -> bool,
}

impl<Peer> HandshakeAddress<Peer> {
    fn new() -> Self
    where
        Peer: PeerTransportAddress,
    {
        Self {
            peer: None,
            forbidden: false,
            same_address: |first, other| first.transport_address() == other.transport_address(),
        }
    }

    pub(crate) fn note_initial(&mut self, peer: Peer) {
        self.peer.get_or_insert(peer);
    }

    pub(crate) fn forbid_additional_paths(&mut self) {
        self.forbidden = true;
    }

    pub(crate) fn check(&self, peer: &Peer) -> Result<(), HandshakeAddressForbiddenError> {
        if self.forbidden
            && self
                .peer
                .as_ref()
                .is_some_and(|first| (self.same_address)(first, peer))
        {
            Err(HandshakeAddressForbiddenError)
        } else {
            Ok(())
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeAddress;
}

impl<Peer> Numbered for HandshakeAddress<Peer> {
    type Number = <number::HandshakeAddress as Numbered>::Number;
}

/// The handshake address of the open connection.
#[doc(hidden)]
pub type HandshakeAddressOf<T> = HandshakeAddress<<<T as ConnectionChoices>::Link as Link>::Peer>;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Open<T, P>> for HandshakeAddressOf<T>
where
    T: Choices<Link: Link<Peer: PeerTransportAddress>>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Open<T, P>> for HandshakeAddressOf<T>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::SocketAddr;
    use nitori_hetero::sum::Sum2;

    #[test]
    fn a_later_link_on_the_initial_path_does_not_replace_the_handshake_peer() {
        let first = SocketAddr::from(([192, 0, 2, 1], 443));
        let later = SocketAddr::from(([192, 0, 2, 2], 443));
        let mut address = HandshakeAddress::new();
        address.note_initial(first);
        address.forbid_additional_paths();
        address.note_initial(later);
        assert_eq!(address.check(&first), Err(HandshakeAddressForbiddenError));
        assert_eq!(address.check(&later), Ok(()));
    }

    #[test]
    fn another_binding_alternative_can_still_reach_the_handshake_address() {
        type Peer = Sum2<SocketAddr, SocketAddr>;
        let first = SocketAddr::from(([192, 0, 2, 1], 443));
        let mut address = HandshakeAddress::<Peer>::new();
        address.note_initial(Peer::V0(first));
        assert_eq!(address.check(&Peer::V1(first)), Ok(()));
        address.forbid_additional_paths();
        assert_eq!(
            address.check(&Peer::V1(first)),
            Err(HandshakeAddressForbiddenError)
        );
        let other_port = SocketAddr::new(first.ip(), 8443);
        assert_eq!(address.check(&Peer::V1(other_port)), Ok(()));
    }
}
