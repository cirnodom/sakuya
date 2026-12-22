//! Using the server's preferred address from the local address of the
//! initial path migrates that path; it does not open another one (RFC 10069
//! §2.2). From another local address it can be used for an additional path,
//! once it is validated (RFC 9000 §21.5.3).

use alloc::vec::Vec;
use core::net::SocketAddr;

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    id::Numbered,
    need::{Pos, Ref, Under, View},
    nitori_hetero::{List, list::List0, sum::Sum},
};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    kind,
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::{OpenStartOf, PartStarts},
    v1::{Choices, close_request::DatagramAcceptance, migration::rules::ConnectionMigrationOf},
};
use sakuya_link::{Link, LinkId, PeerTransportAddress};
use snafu::Snafu;

/// The new path would lead to the server's preferred address from the local
/// address of the initial path, which has not migrated there. Migrate the
/// initial path instead, or open the path from another local address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "the initial path has to migrate to the preferred address before another path uses it from the same local address"
))]
pub struct PreferredAddressRequiresMigrationError;

/// When an additional path may carry non-probing packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstUse {
    /// From the start.
    AtOnce,
    /// Once its address is validated (RFC 9000 §21.5.3).
    AfterValidation,
}

/// The preferred addresses the server offered in this handshake.
#[doc(hidden)]
pub struct PreferredAddresses<Peer> {
    peers: Vec<Peer>,
    // Bind both when composing multipath, as the handshake address does.
    peer_at: fn(SocketAddr) -> Option<Peer>,
    same_address: fn(&Peer, &Peer) -> bool,
}

impl<Peer> PreferredAddresses<Peer> {
    fn new() -> Self
    where
        Peer: PeerTransportAddress + Sum + 'static,
    {
        Self {
            peers: Vec::new(),
            peer_at: |address| Peer::try_inject(address).ok(),
            same_address: |offered, other| offered.transport_address() == other.transport_address(),
        }
    }

    /// Keep the addresses a link's peer can be. A sum without a socket
    /// address cannot reach any of them.
    pub(crate) fn note_offered(&mut self, addresses: impl Iterator<Item = SocketAddr>) {
        self.peers = addresses.filter_map(self.peer_at).collect();
    }

    /// Check an additional path over `target`. `initial` is the active link
    /// of the initial path, unless that path is abandoned.
    pub(crate) fn check<Local: PartialEq>(
        &self,
        target: &LinkId<Local, Peer>,
        initial: Option<&LinkId<Local, Peer>>,
    ) -> Result<FirstUse, PreferredAddressRequiresMigrationError> {
        let is_offered = self
            .peers
            .iter()
            .any(|offered| (self.same_address)(offered, &target.peer));
        if !is_offered {
            return Ok(FirstUse::AtOnce);
        }
        match initial {
            Some(initial) if (self.same_address)(&initial.peer, &target.peer) => {
                Ok(FirstUse::AtOnce)
            }
            Some(initial) if initial.local == target.local => {
                Err(PreferredAddressRequiresMigrationError)
            }
            _ => Ok(FirstUse::AfterValidation),
        }
    }
}

/// The migration state and the active link of each path.
pub(crate) type LiveLinksNeed<T> = Under<
    DatagramAcceptance,
    List![
        Ref<ConnectionMigrationOf<T>>,
        Ref<ActiveLinkPath<LinkIdOf<T>>>
    ],
>;

/// The active link of a path, unless the path is abandoned.
pub(crate) fn live_link<T: Choices>(
    migration: &ConnectionMigrationOf<T>,
    active: &ActiveLinkPath<LinkIdOf<T>>,
) -> Option<LinkIdOf<T>> {
    active.link().filter(|_| !migration.is_abandoned()).cloned()
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PreferredAddresses;
}

impl<Peer> Numbered for PreferredAddresses<Peer> {
    type Number = <number::PreferredAddresses as Numbered>::Number;
}

/// The preferred addresses of the open connection's server.
#[doc(hidden)]
pub type PreferredAddressesOf<T> =
    PreferredAddresses<<<T as ConnectionChoices>::Link as Link>::Peer>;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Open<T, P>> for PreferredAddressesOf<T>
where
    T: Choices<Link: Link<Peer: PeerTransportAddress + Sum + 'static>>,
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
impl<T, P, O, L> Component<O, L, kind::Open<T, P>> for PreferredAddressesOf<T>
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
    use nitori_hetero::sum::{Sum1, Sum2};
    use sakuya_link::BindingId;

    fn link<Peer>(local: u8, peer: Peer) -> LinkId<u8, Peer> {
        LinkId::new::<()>(local, peer, &BindingId::new())
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_local_address_and_the_initial_path_decide_how_the_preferred_address_is_used() {
        type Peer = Sum2<SocketAddr, SocketAddr>;
        let preferred = address("192.0.2.2:443");
        let old = link(1, Peer::V0(address("192.0.2.1:443")));
        let mut addresses = PreferredAddresses::<Peer>::new();
        let target = link(1, Peer::V1(preferred));
        assert_eq!(addresses.check(&target, Some(&old)), Ok(FirstUse::AtOnce));

        addresses.note_offered([preferred].into_iter());
        assert_eq!(
            addresses.check(&target, Some(&old)),
            Err(PreferredAddressRequiresMigrationError)
        );
        let mapped = link(1, Peer::V1(address("[::ffff:192.0.2.2]:443")));
        assert_eq!(
            addresses.check(&mapped, Some(&old)),
            Err(PreferredAddressRequiresMigrationError)
        );
        let other_port = link(1, Peer::V1(address("192.0.2.2:8443")));
        assert_eq!(
            addresses.check(&other_port, Some(&old)),
            Ok(FirstUse::AtOnce)
        );

        let other_local = link(2, Peer::V1(preferred));
        assert_eq!(
            addresses.check(&other_local, Some(&old)),
            Ok(FirstUse::AfterValidation)
        );
        assert_eq!(
            addresses.check(&target, None),
            Ok(FirstUse::AfterValidation)
        );

        let migrated = link(1, Peer::V0(preferred));
        assert_eq!(
            addresses.check(&target, Some(&migrated)),
            Ok(FirstUse::AtOnce)
        );
        assert_eq!(
            addresses.check(&other_local, Some(&migrated)),
            Ok(FirstUse::AtOnce)
        );
    }

    #[test]
    fn a_peer_that_is_never_a_socket_address_is_not_the_preferred_address() {
        type Peer = Sum1<()>;
        let mut addresses = PreferredAddresses::<Peer>::new();
        addresses.note_offered([address("192.0.2.2:443")].into_iter());
        assert_eq!(
            addresses.check(&link(1, Peer::V0(())), Some(&link(1, Peer::V0(())))),
            Ok(FirstUse::AtOnce)
        );
    }
}
