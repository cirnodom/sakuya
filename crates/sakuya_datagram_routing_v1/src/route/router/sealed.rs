//! Sealed operations for the Initial acceptance modes.

use super::super::acceptance::{ResumeOutcome, UnclaimedWork};
use super::super::index::{FrozenEntries, RouteIndex};
use super::super::interpretation::RecognizedInitial;
use crate::claim::finish::UnclaimedHandoff;
use crate::claim::shared::DatagramFinishPolicy;
use sakuya_link::ReceivedDatagram;

/// The routing decisions that depend on Initial acceptance.
pub trait AcceptanceMode<Payload, Link: sakuya_link::Link, Index: RouteIndex<Link::Local>> {
    /// What takes over an acceptable Initial that every candidate left.
    type Handoff: UnclaimedHandoff<ReceivedDatagram<Payload, Link>>;

    /// What the reflow copy of a datagram carries until it is released.
    type Ticket;

    /// The new receiver’s answer, when a receiver is published.
    type Output;

    /// The finish policy, or None when the provider already handled
    /// the borrowed first-round input without candidates.
    fn first_round(
        &self,
        initial: &RecognizedInitial<Link::Local>,
        datagram: &ReceivedDatagram<&[u8], Link>,
        frozen: &FrozenEntries<Index::Target, Link::Local>,
    ) -> Option<DatagramFinishPolicy<Self::Handoff>>;

    /// Runs one reflow round.
    fn try_resume(
        &self,
        index: &Index,
        work: UnclaimedWork<Payload, Link, Self::Ticket>,
    ) -> ResumeOutcome<Self::Output, UnclaimedWork<Payload, Link, Self::Ticket>>;

    /// Offers the work to the existing entries that had no chance at it
    /// yet, or gives it back.
    fn offer_to_existing_entries(
        &self,
        index: &Index,
        work: UnclaimedWork<Payload, Link, Self::Ticket>,
    ) -> Option<UnclaimedWork<Payload, Link, Self::Ticket>>;
}
