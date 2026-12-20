//! What the connection keeps about each logical link it uses, besides the
//! anti-amplification limit.

use nitori_driver::{
    component::{ArgsOf, Component, Part, PartList},
    id::Numbered,
    need::{AtTarget, ExactlyOne, Pos, View},
};

use crate::{clock::ConnectionChoices, kind, share::LogicalPathKeys};

use super::amplification::AddressValidation;

/// The connection's one clone of a logical link, in the entry of that
/// logical link: every link path over it sends through this clone.
#[derive(Debug)]
pub struct LinkClone<Lk>(pub(crate) Lk);

impl<Lk: sakuya_link::Link> LinkClone<Lk> {
    /// The identity of this link, the same for all its clones.
    pub fn id(&self) -> &sakuya_link::LinkId<Lk::Local, Lk::Peer> {
        self.0.id()
    }

    /// The largest UDP payload this link can send without fragmenting at
    /// its own layer, as far as it knows locally.
    pub fn max_datagram_size(&self) -> Result<usize, Lk::MaxDatagramSizeError> {
        self.0.max_datagram_size()
    }

    /// A link beside this one, to `peer`, as the link itself gives it
    /// ([`Link::connect_beside`](sakuya_link::Link::connect_beside)):
    /// `None` when the link has no way to.
    ///
    /// Any component that holds the clone may ask; the link that comes of
    /// it is not the connection's until a link entry is started over it.
    pub fn connect_beside(&self, peer: Lk::Peer) -> Option<Lk::ConnectBeside> {
        self.0.connect_beside(peer)
    }
}

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LinkClone;
}

impl<Lk> Numbered for LinkClone<Lk> {
    type Number = <number::LinkClone as Numbered>::Number;
}

impl<Lk> AtTarget for LinkClone<Lk> {
    type Count = ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Build<O, L, kind::LinkEntry<T, P>> for LinkClone<T::Link>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
    fn build<I: Pos>(
        start: &mut kind::LinkEntryStart<T::Link, P::InitialLinkStarts>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(
            start
                .link
                .take()
                .expect("the entry takes its link clone once"),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::LinkEntry<T, P>> for LinkClone<T::Link>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
}

/// What the connection knows about a logical link.
///
/// It belongs to the connection, not to the link: whether an address is
/// validated depends on what this connection has seen, such as a token
/// that the endpoint checked before making it (RFC 9000 §8.1.2, §8.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LinkFacts {
    /// Whether the address of the logical link is validated.
    pub validation: AddressValidation,
}

/// Validation and received bytes given only to the first link entry.
#[derive(Debug)]
pub struct FirstLinkStart {
    facts: Option<LinkFacts>,
    pub(super) received_bytes: usize,
}

impl FirstLinkStart {
    /// A first link with no datagrams already processed.
    pub fn new(facts: LinkFacts) -> Self {
        Self::from_first_flight(facts, 0)
    }

    pub(super) fn from_first_flight(facts: LinkFacts, received_bytes: usize) -> Self {
        Self {
            facts: Some(facts),
            received_bytes,
        }
    }

    /// The initial facts, once for the entry that takes them.
    pub fn take_facts(&mut self) -> Option<LinkFacts> {
        self.facts.take()
    }
}
