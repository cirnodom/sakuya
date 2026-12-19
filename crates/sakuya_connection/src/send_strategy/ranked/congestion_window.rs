//! The answer to how many bytes of content may be in flight for any active
//! link path ([`AnswerCongestionWindow`]).

use super::{
    AnswerCongestionWindow, AnyActiveLinkPath, LinkPathRoleKind, RankedIntent, RankedSendStrategy,
    SendStrategyTypes,
};
use crate::send_strategy::congestion_window::LinkPathCongestionWindow;

/// Any active link path, the one destination, may be sent content by every
/// active link path, so the content in flight may be as much as all their
/// windows allow together: the sum of the windows of the active link paths,
/// saturating. It counts every active link path, whichever of them
/// the strategy has carry the content now, such as one that gives way to
/// others or one that is not reachable at the moment. Candidate, settling,
/// closing and draining link paths do not count, as they send no
/// application data; with no active link path there is no answer.
impl<I> AnswerCongestionWindow<I> for RankedSendStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn congestion_window(
        &self,
        _: &AnyActiveLinkPath,
        link_paths: impl Iterator<Item = LinkPathCongestionWindow<I::LinkPathIdentifier>>,
    ) -> Option<usize> {
        link_paths
            .filter(|link_path| link_path.role == LinkPathRoleKind::Active)
            .map(|link_path| link_path.congestion_window)
            .reduce(usize::saturating_add)
    }
}
