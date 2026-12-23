//! The system calls of macOS: the sockets of a binding are in `udp_socket`,
//! reading the interfaces and hearing of their changes in `network_watch`.
//!
//! What the messages of the kernel mean takes no system call, so every system can
//! test it.

mod backlog;
mod network_changes;
mod network_events;
#[cfg(target_os = "macos")]
mod network_watch;
mod routing_socket;
#[cfg(target_os = "macos")]
mod udp_socket;

#[cfg(target_os = "macos")]
pub(crate) use self::{
    network_watch::NetworkWatch,
    udp_socket::{
        ADDRESS_IN_USE, ADDRESS_NOT_AVAILABLE, BAD_SOCKET, ControlSpace, INTERFACE_GONE, IoSocket,
        MAX_GSO_BYTES, MAX_GSO_SEGMENTS, failure, open_at, source_towards,
    },
};

/// Whether a loopback interface has every address of its prefixes, not only
/// those put on it: `127.0.0.5` cannot be used unless someone adds it.
#[cfg(target_os = "macos")]
pub(crate) const LOOPBACK_TAKES_ITS_PREFIXES: bool = false;
