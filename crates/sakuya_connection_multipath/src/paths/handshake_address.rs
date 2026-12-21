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
use sakuya_link::Link;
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
}

impl<Peer: Eq> HandshakeAddress<Peer> {
    pub(crate) fn note_initial(&mut self, peer: Peer) {
        self.peer.get_or_insert(peer);
    }

    pub(crate) fn forbid_additional_paths(&mut self) {
        self.forbidden = true;
    }

    pub(crate) fn check(&self, peer: &Peer) -> Result<(), HandshakeAddressForbiddenError> {
        if self.forbidden && self.peer.as_ref() == Some(peer) {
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
    T: Choices,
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
        Self {
            peer: None,
            forbidden: false,
        }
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

    #[test]
    fn a_later_link_on_the_initial_path_does_not_replace_the_handshake_peer() {
        let mut address = HandshakeAddress {
            peer: None,
            forbidden: false,
        };
        address.note_initial("first");
        address.forbid_additional_paths();
        address.note_initial("later");
        assert_eq!(address.check(&"first"), Err(HandshakeAddressForbiddenError));
        assert_eq!(address.check(&"later"), Ok(()));
    }
}
