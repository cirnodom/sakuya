//! The socket of the kernel's network events.

use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
};

use nix::{
    libc,
    sys::socket::{AddressFamily, SockFlag, SockProtocol, SockType, socket},
};
use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
use snafu::{ResultExt, Snafu};

/// `struct kev_request` of `<sys/kern_event.h>`: which events a socket
/// receives.
#[repr(C)]
struct KernelEventRequest {
    vendor_code: u32,
    kev_class: u32,
    kev_subclass: u32,
}

const _: () =
    assert!(size_of::<KernelEventRequest>() == 12 && align_of::<KernelEventRequest>() == 4);

/// `KEV_VENDOR_APPLE`, `KEV_NETWORK_CLASS` and `KEV_ANY_SUBCLASS`: a socket can
/// choose one subclass or all, and those of links and of addresses are three.
static NETWORK_EVENTS: KernelEventRequest = KernelEventRequest {
    vendor_code: 1,
    kev_class: 1,
    kev_subclass: 0,
};

/// `SIOCSKEVFILT`: `_IOW('e', 2, struct kev_request)`.
const SET_KERNEL_EVENT_FILTER: libc::c_ulong = 0x800c_6502;

/// Why the kernel's network events cannot be received.
#[derive(Debug, Snafu)]
pub enum OpenNetworkEventsError {
    /// The system gave no kernel event socket. In the App Sandbox it gives
    /// none, with an error of the kind
    /// [`PermissionDenied`](io::ErrorKind::PermissionDenied).
    #[snafu(display("cannot create a kernel event socket"))]
    Create {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket cannot be kept from the programs this process starts.
    #[snafu(display("cannot make the kernel event socket close on exec"))]
    CloseOnExec {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket cannot be made non-blocking.
    #[snafu(display("cannot make the kernel event socket non-blocking"))]
    NonBlocking {
        /// The error of the system.
        source: io::Error,
    },
    /// The socket cannot be limited to the network events.
    #[snafu(display("cannot choose the network events for the kernel event socket"))]
    Filter {
        /// The error of the system.
        source: io::Error,
    },
}

/// Opens a socket that receives the kernel's network events from now on: among
/// them those about the data link and the addresses of every interface.
///
/// Each receive gives one event: a `struct kern_event_msg` of
/// `<sys/kern_event.h>` with the data of its subclass and event code. The kernel drops
/// events, and does not tell, while the socket's receive buffer is full.
///
/// The socket is non-blocking and closes on exec. It takes no privilege.
///
/// # Errors
///
/// See [`OpenNetworkEventsError`].
pub fn open_network_events() -> Result<OwnedFd, OpenNetworkEventsError> {
    // macOS cannot create a socket with these two already set.
    let events = socket(
        AddressFamily::System,
        SockType::Raw,
        SockFlag::empty(),
        SockProtocol::KextEvent,
    )
    .map_err(io::Error::from)
    .context(CreateSnafu)?;
    fcntl_setfd(&events, FdFlags::CLOEXEC)
        .map_err(io::Error::from)
        .context(CloseOnExecSnafu)?;
    ioctl_fionbio(&events, true)
        .map_err(io::Error::from)
        .context(NonBlockingSnafu)?;
    // SAFETY: `events` is an open descriptor for the whole call. The request
    // has the kernel read `size_of::<KernelEventRequest>()` bytes at the
    // pointer, and only during the call; the static there is that long.
    let result = unsafe {
        libc::ioctl(
            events.as_raw_fd(),
            SET_KERNEL_EVENT_FILTER,
            &raw const NETWORK_EVENTS,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error()).context(FilterSnafu);
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use rustix::{
        fs::{OFlags, fcntl_getfl},
        io::{FdFlags, fcntl_getfd},
    };

    use super::open_network_events;

    #[test]
    fn the_socket_is_non_blocking_and_closes_on_exec() {
        let events = open_network_events().expect("it takes no privilege");
        assert!(fcntl_getfl(&events).unwrap().contains(OFlags::NONBLOCK));
        assert!(fcntl_getfd(&events).unwrap().contains(FdFlags::CLOEXEC));
    }
}
