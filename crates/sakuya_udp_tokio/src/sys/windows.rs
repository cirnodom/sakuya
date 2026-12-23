//! The system calls of Windows: the sockets of a binding are in `udp_socket`,
//! reading the interfaces and hearing of their changes in `network_watch`.
//!
//! What takes no system call is in modules of its own, so every system can test
//! it.

mod change_signal;
mod connection_counts;
mod known_adapters;
#[cfg(windows)]
mod network_watch;
mod send_control;
#[cfg(windows)]
mod udp_socket;

#[cfg(windows)]
pub(crate) use self::{
    network_watch::NetworkWatch,
    udp_socket::{
        ADDRESS_IN_USE, ADDRESS_NOT_AVAILABLE, BAD_SOCKET, ControlSpace, INTERFACE_GONE, IoSocket,
        MAX_GSO_BYTES, MAX_GSO_SEGMENTS, failure, open_at,
    },
};

/// Whether a loopback interface has every address of its prefixes, not only
/// those put on it: `127.0.0.5` can be used as it is.
#[cfg(windows)]
pub(crate) const LOOPBACK_TAKES_ITS_PREFIXES: bool = true;
