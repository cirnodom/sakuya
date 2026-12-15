//! PATH_CIDS_BLOCKED is a hint to the target's issuer (RFC 10069 §4.7).

use core::{ops::Add, time::Duration};
use sakuya_connection::connection_id::local::{
    ConnectionIdIssuer, SequenceMapLocalConnectionIdStrategy,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::frame::path_limits::PathCidsBlockedFrame;

use crate::error::ConnectionError;

/// The additional capability of a local ID strategy on a multipath connection.
pub trait MultipathLocalConnectionIdStrategy<R> {
    /// The next sequence this path would issue. Once all representable
    /// values have been issued, every possible hint is stale.
    fn next_sequence_number(&self) -> Option<VarInt>;

    /// The peer lacks an unused ID and expects exactly the next sequence.
    /// The peer can repeat a hint. The strategy must respect its existing
    /// issuance limits, and reports any change to disclosures or deadlines.
    fn on_path_cids_blocked<C: ConnectionIdIssuer<Registration = R>>(
        &mut self,
        _issuer: &mut C,
        _expected: VarInt,
    ) -> bool {
        false
    }

    /// Whether the path has no connection ID of this endpoint left that
    /// the peer can use, and the strategy can issue none any more: its
    /// generator failed. An open that needs a new ID then fails rather
    /// than waits. The connection asks as the path's
    /// logical path starts, once the strategy was told what it starts with.
    /// The default answers `false`, as of a strategy that can always issue.
    fn issuance_exhausted(&self) -> bool {
        false
    }
}

impl<R, I: Ord + Copy + Add<Duration, Output = I>> MultipathLocalConnectionIdStrategy<R>
    for SequenceMapLocalConnectionIdStrategy<R, I>
{
    fn next_sequence_number(&self) -> Option<VarInt> {
        self.next_sequence_number()
    }

    // It stops issuing at the first failure of its generator.
    fn issuance_exhausted(&self) -> bool {
        self.issuance_error().is_some() && self.active().next().is_none()
    }
    // The built-in strategy already tops up to its target on issuance
    // and retirement. A hint changes neither the target nor the limit.
}

pub(crate) fn current(frame: &PathCidsBlockedFrame, next: VarInt) -> Result<bool, ConnectionError> {
    let received = frame.next_sequence_number().get();
    if received > next {
        return Err(ConnectionError::BlockedSequenceExceeded {
            path: frame.path_id().get(),
            received,
            next,
        });
    }
    Ok(received == next)
}

pub(crate) fn notify<C: ConnectionIdIssuer>(
    frame: &PathCidsBlockedFrame,
    strategy: &mut impl MultipathLocalConnectionIdStrategy<C::Registration>,
    issuer: &mut C,
) -> Result<bool, ConnectionError> {
    let Some(next) = strategy.next_sequence_number() else {
        return Ok(false);
    };
    Ok(current(frame, next)? && strategy.on_path_cids_blocked(issuer, next))
}
