//! How often a connection is kept alive.

use core::time::Duration;

use snafu::{Snafu, ensure};

/// The time from one PING to the next, which is not zero.
///
/// It has to be shorter than the idle timeout of both ends, whichever is
/// shorter, and by enough that a PING that is lost is sent again, and
/// acknowledged, before the timeout. An endpoint knows only its own idle
/// timeout before the handshake completes, and a longer interval is not
/// refused: the connection then ends by its idle timeout as it would
/// without.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeepAliveInterval(Duration);

impl KeepAliveInterval {
    /// Ten seconds: a PING may be lost and sent again within the thirty
    /// seconds after which many middleboxes forget a UDP flow (RFC 9000
    /// §10.1.2).
    pub const TEN_SECONDS: Self = Self(Duration::from_secs(10));

    /// The interval `interval`.
    ///
    /// # Errors
    ///
    /// [`ZeroKeepAliveIntervalError`] when it is zero.
    pub fn new(interval: Duration) -> Result<Self, ZeroKeepAliveIntervalError> {
        ensure!(!interval.is_zero(), ZeroKeepAliveIntervalSnafu);
        Ok(Self(interval))
    }

    /// The interval as a duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Ten seconds ([`KeepAliveInterval::TEN_SECONDS`]).
impl Default for KeepAliveInterval {
    fn default() -> Self {
        Self::TEN_SECONDS
    }
}

/// An interval of zero, which would send PINGs without end
/// ([`KeepAliveInterval::new`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the keep-alive interval is zero"))]
pub struct ZeroKeepAliveIntervalError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interval_is_not_zero() {
        assert_eq!(
            KeepAliveInterval::new(Duration::ZERO),
            Err(ZeroKeepAliveIntervalError),
        );
        let shortest = Duration::from_nanos(1);
        assert_eq!(
            KeepAliveInterval::new(shortest).map(KeepAliveInterval::get),
            Ok(shortest),
        );
    }
}
