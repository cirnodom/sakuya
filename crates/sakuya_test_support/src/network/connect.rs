//! What can go wrong when a binding of the network in memory connects a
//! link.

use core::net::SocketAddr;

use snafu::Snafu;

use super::BindingEndedError;

/// A link could not be got by [`MemoryBinding::connect`](super::MemoryBinding).
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
#[non_exhaustive]
pub enum ConnectError {
    /// The binding does not reach the peer.
    #[snafu(display("the peer is not reachable"), context(false))]
    Unreachable {
        /// Why not.
        source: UnreachablePeerError,
    },
    /// The binding has ended.
    #[snafu(display("the binding has ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// A [`MemoryBinding`](super::MemoryBinding) does not reach the peer: it is of the other IP
/// version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreachablePeerError {
    /// The peer.
    pub peer: SocketAddr,
}

impl core::fmt::Display for UnreachablePeerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the binding cannot reach {}", self.peer)
    }
}

impl std::error::Error for UnreachablePeerError {}
