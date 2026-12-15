//! How much one datagram's frames may take now for a destination, as the
//! send strategy answers it ([`AnswerDatagramRoom`]).
//!
//! What a destination means is the strategy's, so the strategy answers for
//! it: the connection reads afresh, from each link path's own components,
//! how many bytes the frames of one 1-RTT packet of it can take now
//! ([`LinkPathDatagramRoom`]), and hands them to the strategy, which
//! answers for the destination from them. Nothing keeps a copy of them.
//! Answering is a capability a strategy may have: what asks for the answer
//! asks for it on its own `where` clause.

use super::{LinkPathRoleKind, SendStrategy, SendStrategyTypes};

/// What one link path can give the frames of one 1-RTT packet now
/// (`LinkPathDatagramRoom`), as the connection reads it from the link
/// path's components when it is asked: `Id` is what identifies the link
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkPathDatagramRoom<Id> {
    /// The link path.
    pub link_path: Id,
    /// What it does, as the strategy is told of its role.
    pub role: LinkPathRoleKind,
    /// The bytes the frames of one 1-RTT packet of the link path can take
    /// now: the size its datagrams are sent at, less the packet's header,
    /// with the shortest connection ID offered for it, and its AEAD tag.
    pub frame_room: usize,
}

/// A send strategy that answers how much one datagram's frames may take now
/// for a destination (`AnswerDatagramRoom`): a capability a strategy may
/// have beside [`SendStrategy`]; what asks for the answer, such as a
/// datagram writer, asks for it on its own `where` clause.
pub trait AnswerDatagramRoom<I: SendStrategyTypes>: SendStrategy<I> {
    /// The most bytes the frames of one 1-RTT packet may take now for
    /// content sent to `destination`, from what each link path can give
    /// them now (`link_paths`); `None` when none of the link paths the
    /// destination allows can send it now.
    fn frame_room(
        &self,
        destination: &Self::Destination,
        link_paths: impl Iterator<Item = LinkPathDatagramRoom<I::LinkPathIdentifier>>,
    ) -> Option<usize>;
}
