//! How many bytes of content may be in flight now for a destination, as the
//! send strategy answers it ([`AnswerCongestionWindow`]).
//!
//! What a destination means is the strategy's, so the strategy answers for
//! it: the connection reads afresh, from each link path's own congestion
//! control, the window it allows now ([`LinkPathCongestionWindow`]), and
//! hands them to the strategy, which answers for the destination from them.
//! Nothing keeps a copy of them. Answering is a capability a strategy may
//! have: what asks for the answer, such as the connection giving the send
//! buffer limit of its streams, asks for it on its own `where` clause.

use super::{LinkPathRoleKind, SendStrategy, SendStrategyTypes};

/// What one link path's congestion control allows now
/// (`LinkPathCongestionWindow`), as the connection reads it when it is
/// asked: `Id` is what identifies the link path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPathCongestionWindow<Id> {
    /// The link path.
    pub link_path: Id,
    /// What it does, as the strategy is told of its role.
    pub role: LinkPathRoleKind,
    /// The congestion window of the link path's congestion control now, in
    /// bytes.
    pub congestion_window: usize,
}

/// A send strategy that answers how many bytes of content sent to a
/// destination may be in flight now (`AnswerCongestionWindow`): a
/// capability a strategy may have beside [`SendStrategy`]; what asks for
/// the answer, such as the connection that sets the send buffer limit of
/// its streams from it, asks for it on its own `where` clause.
pub trait AnswerCongestionWindow<I: SendStrategyTypes>: SendStrategy<I> {
    /// The most bytes of content sent to `destination` that may be in
    /// flight now, from the congestion window of each link path
    /// (`link_paths`); `None` when none of the link paths the destination
    /// allows can carry it now.
    ///
    /// `link_paths` holds every link path with a recovery layer, whatever
    /// its role, and none is left out for being unable to carry content at
    /// this moment, such as a stalled one or one with no room for a
    /// datagram now: which of them count is the strategy's to say, from the
    /// role and the identifier of each. The answer of
    /// [`RankedSendStrategy`](super::ranked::RankedSendStrategy) counts every one
    /// whose role is active.
    fn congestion_window(
        &self,
        destination: &Self::Destination,
        link_paths: impl Iterator<Item = LinkPathCongestionWindow<I::LinkPathIdentifier>>,
    ) -> Option<usize>;
}
