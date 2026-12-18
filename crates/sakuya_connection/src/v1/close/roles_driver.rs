//! Apply the recorded close to the connection's established and link paths.

use nitori_driver::need::LentClock;
use sakuya_recovery_v1::rtt::{RttEstimate, RttEstimator};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::role::Role;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    role::driver::LinkPathExpiry,
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        idle::IdleTimeout,
        keys::timer::retirement_delay,
        pto::driver::RecoveryThresholds,
        recovery::{driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
    },
};

use super::{CloseReasonRecord, LocalCloseCause};

/// The request and reaction phases that apply a connection-level close.
#[doc(hidden)]
pub trait CloseDisposition<T: Choices, P: ConnectionErrorsOf> {
    /// Write the first reason before borrowing the reaction columns.
    fn write_reason(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool;

    /// Notify the reactions to a newly written reason.
    fn notify_close(&mut self);

    /// Apply the disposition of the recorded close.
    fn begin_closing(&mut self);

    /// Drain all live paths, whether or not the peer supplied the first reason.
    fn begin_draining(&mut self);

    /// Queue the end of the connection regardless of its stored reason.
    fn end_connection(&mut self);
}

/// End the established layer and apply the recorded reason to its link paths.
#[doc(hidden)]
pub fn begin_closing<T, P>(mut closing: impl CloseDisposition<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    closing.begin_closing();
}

/// How the close should be applied.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Disposition {
    /// Keep the link paths through their closing period.
    Wait(CloseMode),
    /// End the connection without waiting for its paths.
    End,
}

/// What the paths do through their closing period.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum CloseMode {
    /// Start sending the local close where appropriate.
    Close,
    /// Silence every path, preserving an existing close deadline.
    Drain,
}

/// Choose a disposition after the first close was recorded.
#[doc(hidden)]
pub fn disposition<T, P>(
    record: &CloseReasonRecord<CloseCauseOf<T, P>>,
    acceptance: DatagramAcceptance,
) -> Option<Disposition>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    Some(match record.reason()? {
        CloseReason::Peer(_) | CloseReason::StatelessReset => Disposition::Wait(CloseMode::Drain),
        CloseReason::Local(cause) => match &**cause {
            LocalCloseCause::LinkEnded(_) => Disposition::End,
            // The abandoned path sends nothing more and no other path is
            // left: the connection drains (RFC 10069 §3.4).
            LocalCloseCause::LastPathAbandoned { .. } => Disposition::Wait(CloseMode::Drain),
            LocalCloseCause::Application(_)
                if <T::Side as CommonSide>::ROLE == Role::Client
                    && acceptance == DatagramAcceptance::NoneAccepted =>
            {
                Disposition::End
            }
            _ => Disposition::Wait(CloseMode::Close),
        },
        CloseReason::IdleTimeout
        | CloseReason::Aborted(_)
        | CloseReason::VersionNegotiation { .. }
        | CloseReason::RetryAbandoned => Disposition::End,
    })
}

/// Limit the close period using the same recovery estimates as the live connection.
#[doc(hidden)]
pub fn close_deadline<T: Choices>(
    idle: &IdleTimeout<InstantOf<T>>,
    peer: &RecoveryPeerLimits,
    thresholds: &RecoveryThresholds,
    rtts: impl Iterator<Item = RttEstimate>,
    clock: &LentClock<T::Clock>,
) -> InstantOf<T> {
    let now = clock.now();
    let delay = retirement_delay(
        rtts,
        thresholds.0.granularity(),
        peer.max_ack_delay,
        idle.probe_timeout(),
    );
    clock.checked_add(now, delay).unwrap_or(now)
}

/// Read the recovery estimate used when a path enters closing or draining.
#[doc(hidden)]
pub fn close_rtt_estimate<I, R: RttEstimator<I>>(rtt: &RecoveryRtt<R>) -> RttEstimate {
    rtt.0.estimate()
}

/// The requests and reaction a visited link path needs.
#[doc(hidden)]
pub enum ClosingLinkAction {
    /// A candidate path must end immediately on a local close.
    End,
    /// Keep the path while it closes or drains.
    Keep {
        /// Whether the link path's expiry deadline changed.
        changed: bool,
        /// Whether recovery existed before closing.
        end_recovery: bool,
    },
}

/// Apply the closing or draining deadline to one link path without writing
/// any role component.
#[doc(hidden)]
pub fn apply_link_close<I: Copy>(
    expiry: &mut LinkPathExpiry<I>,
    is_active: bool,
    has_recovery: bool,
    mode: CloseMode,
    end: Option<I>,
) -> ClosingLinkAction {
    if !expiry.is_closing() && (matches!(mode, CloseMode::Close) && !has_recovery && !is_active) {
        return ClosingLinkAction::End;
    }
    let changed = if !expiry.is_closing() {
        let Some(at) = end else {
            return ClosingLinkAction::End;
        };
        expiry.enter_close(at).is_some()
    } else if let Some(at) = end {
        expiry.enter_close(at).is_some()
    } else {
        false
    };
    ClosingLinkAction::Keep {
        changed,
        end_recovery: has_recovery,
    }
}

mod declared;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::CloseFromAnyNode;
