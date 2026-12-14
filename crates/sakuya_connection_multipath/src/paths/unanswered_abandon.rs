//! What the connection does when the peer does not answer this endpoint's
//! PATH_ABANDON (RFC 10069 §3.4).
//!
//! Once the packet carrying this endpoint's own PATH_ABANDON is
//! acknowledged and the peer's PATH_ABANDON for the path has not arrived,
//! the connection asks its policy once for that path. By default it keeps
//! the path's receive state and goes on over its other paths. The policy
//! can instead close the whole connection at an instant, no earlier than
//! three probe timeouts after the frame was sent; the peer's PATH_ABANDON
//! arriving before then cancels the close. There is no choice to drop
//! only the path's receive state: late packets on it could then trigger
//! spurious stateless resets (RFC 10069 §3.4.2).

use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;

/// The path whose PATH_ABANDON the peer has not answered, when the frame
/// is acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnansweredPathAbandonContext<I> {
    /// The abandoned path.
    pub path: PathId,
    /// The Error Code of this endpoint's PATH_ABANDON.
    pub error_code: TransportErrorCode,
    /// The connection clock at the decision.
    pub now: I,
    /// The earliest instant a close can take effect: three probe timeouts
    /// after the frame was last sent. A close asked for earlier takes
    /// effect then.
    pub earliest_close: I,
}

/// What to do with a path whose PATH_ABANDON the peer has not answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnansweredPathAbandonDecision<I> {
    /// Keep the path's receive state, serving over the other paths, until
    /// the peer answers or the connection ends.
    Retain,
    /// Close the connection at this instant on the connection clock, or at
    /// [`earliest_close`](UnansweredPathAbandonContext::earliest_close) if
    /// that is later, unless the peer answers first.
    CloseAt(I),
}

/// Decides, once per path, what to do when the peer does not answer this
/// endpoint's PATH_ABANDON.
pub trait UnansweredPathAbandonPolicy<I> {
    /// Decide for the path in `context`.
    fn on_unanswered_path_abandon(
        &mut self,
        context: UnansweredPathAbandonContext<I>,
    ) -> UnansweredPathAbandonDecision<I>;
}

/// Keep every unanswered path's receive state.
#[derive(Clone, Copy, Debug, Default)]
pub struct RetainUnansweredPath;

impl<I> UnansweredPathAbandonPolicy<I> for RetainUnansweredPath {
    fn on_unanswered_path_abandon(
        &mut self,
        _: UnansweredPathAbandonContext<I>,
    ) -> UnansweredPathAbandonDecision<I> {
        UnansweredPathAbandonDecision::Retain
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

    #[test]
    fn the_default_keeps_the_path() {
        let context = UnansweredPathAbandonContext {
            path: PathId::new(1),
            error_code: TransportErrorCode::NO_ERROR,
            now: Duration::ZERO,
            earliest_close: Duration::from_secs(1),
        };
        assert_eq!(
            RetainUnansweredPath.on_unanswered_path_abandon(context),
            UnansweredPathAbandonDecision::Retain
        );
    }
}
