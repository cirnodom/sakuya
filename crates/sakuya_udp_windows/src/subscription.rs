//! The reports of changes of the interfaces and addresses.

use core::{ffi::c_void, fmt, net::IpAddr, num::NonZeroU32, ptr};
use std::io;

use snafu::{ResultExt, Snafu};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, MibAddInstance, MibDeleteInstance, MibParameterNotification,
        NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

use crate::{
    InterfaceLuid, IpVersion, address,
    delivery::{Context, Delivery, Registration},
    interfaces::{check, luid, version},
};

/// What takes in the changes.
///
/// It can still be called after its [`ChangeSubscription`] was dropped, by a
/// report the system had begun by then.
pub trait ChangeHandler: Send + Sync + 'static {
    /// Something changed. Called on a thread of the system, which may report
    /// nothing more until it returns; calls can also come on several threads at
    /// once. A panic is caught here and goes no further.
    fn network_changed(&self, change: NetworkChange);
}

/// How something changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    /// It is new.
    Added,
    /// One of its properties is another one now.
    Changed,
    /// It is gone.
    Removed,
}

/// A change the system reports. It tells what to look at again; what is there
/// now can already be something else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkChange {
    /// One version of IP on an adapter.
    IpInterface {
        /// The adapter.
        luid: InterfaceLuid,
        /// Its index.
        index: NonZeroU32,
        /// The version.
        version: IpVersion,
        /// How it changed.
        kind: ChangeKind,
    },
    /// A unicast address of an adapter.
    UnicastAddress {
        /// The adapter.
        luid: InterfaceLuid,
        /// Its index.
        index: NonZeroU32,
        /// The address.
        address: IpAddr,
        /// How it changed.
        kind: ChangeKind,
    },
    /// Something, in a report that does not say what in a way known here.
    Unknown,
}

/// The system does not report changes.
#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum SubscribeError {
    /// Those of the interfaces.
    #[snafu(display("could not subscribe to changes of the interfaces"))]
    IpInterfaces {
        /// The error of the system.
        source: io::Error,
    },
    /// Those of the addresses.
    #[snafu(display("could not subscribe to changes of the addresses"))]
    UnicastAddresses {
        /// The error of the system.
        source: io::Error,
    },
}

/// Has the system tell a handler of changes for as long as it exists.
///
/// It can be dropped anywhere, also in a call of its handler or with a lock held
/// that the handler waits for: dropping it does not wait. So a report the system
/// began before the drop can still be running the handler when the drop returns,
/// or call it only then. Later reports do not reach it. The handler is dropped
/// after its last call, on another thread.
///
/// If the system refuses to end the reports, or a thread to end them cannot be
/// started, the handler is not called any more, but is never dropped.
pub struct ChangeSubscription<H: ChangeHandler> {
    delivery: Delivery<H, ChangeRegistration>,
}

impl<H: ChangeHandler> fmt::Debug for ChangeSubscription<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeSubscription").finish_non_exhaustive()
    }
}

impl<H: ChangeHandler> ChangeSubscription<H> {
    /// Subscribes `handler`. What changes before this returns can already have
    /// been reported to it.
    ///
    /// # Errors
    ///
    /// See [`SubscribeError`].
    pub fn open(handler: H) -> Result<Self, SubscribeError> {
        // Dropped on an error below, which ends what was already registered.
        let mut delivery = Delivery::new(handler);
        delivery
            .register(|context| {
                let mut handle = ptr::null_mut();
                // SAFETY: the callback has the type the function wants and takes
                // this context, which is valid until the registration has ended.
                // The place for the handle is writable.
                check(unsafe {
                    NotifyIpInterfaceChange(
                        AF_UNSPEC,
                        Some(ip_interface_changed::<H>),
                        context.as_ptr().cast_const().cast(),
                        false,
                        &raw mut handle,
                    )
                })?;
                Ok(ChangeRegistration(handle))
            })
            .context(IpInterfacesSnafu)?;
        delivery
            .register(|context| {
                let mut handle = ptr::null_mut();
                // SAFETY: as above.
                check(unsafe {
                    NotifyUnicastIpAddressChange(
                        AF_UNSPEC,
                        Some(unicast_address_changed::<H>),
                        context.as_ptr().cast_const().cast(),
                        false,
                        &raw mut handle,
                    )
                })?;
                Ok(ChangeRegistration(handle))
            })
            .context(UnicastAddressesSnafu)?;
        Ok(Self { delivery })
    }

    /// The handler.
    #[must_use]
    pub fn handler(&self) -> &H {
        self.delivery.handler()
    }
}

/// The handle of a registration that has not ended.
struct ChangeRegistration(HANDLE);

// SAFETY: the system takes the handle on any thread.
unsafe impl Send for ChangeRegistration {}

// SAFETY: when `CancelMibChangeNotify2` succeeds, the callbacks of the
// registration have returned, and none begins any more. The documentation says so
// only indirectly, by the warning that a cancel within the callback deadlocks. On
// Windows Server 2022 and 2025 the function was seen to wait for them.
unsafe impl Registration for ChangeRegistration {
    fn end(self) -> bool {
        // SAFETY: the handle is of a registration that has not ended: only this
        // ends it, and uses it up.
        check(unsafe { CancelMibChangeNotify2(self.0) }).is_ok()
    }
}

/// # Safety
///
/// `context` is a `Context<H>` that is valid until this returns. `row` is as for
/// [`ip_interface_change`].
unsafe extern "system" fn ip_interface_changed<H: ChangeHandler>(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the caller promises it.
    let context = unsafe { &*context.cast::<Context<H>>() };
    // SAFETY: the caller promises it.
    let change = unsafe { ip_interface_change(row, kind) };
    context.deliver(|handler| handler.network_changed(change.unwrap_or(NetworkChange::Unknown)));
}

/// # Safety
///
/// As for [`ip_interface_changed`], with the row of [`unicast_address_change`].
unsafe extern "system" fn unicast_address_changed<H: ChangeHandler>(
    context: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the caller promises it.
    let context = unsafe { &*context.cast::<Context<H>>() };
    // SAFETY: the caller promises it.
    let change = unsafe { unicast_address_change(row, kind) };
    context.deliver(|handler| handler.network_changed(change.unwrap_or(NetworkChange::Unknown)));
}

/// # Safety
///
/// `row` is null, or a row of which the system has set the family, the LUID and
/// the index. The other fields can be unset, so there must be no reference to
/// the row.
unsafe fn ip_interface_change(
    row: *const MIB_IPINTERFACE_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) -> Option<NetworkChange> {
    if row.is_null() {
        return None;
    }
    // SAFETY: the row is there.
    let family = unsafe { &raw const (*row).Family };
    // SAFETY: the row is there.
    let adapter = unsafe { &raw const (*row).InterfaceLuid };
    // SAFETY: the row is there.
    let index = unsafe { &raw const (*row).InterfaceIndex };
    // SAFETY: the system has set this field.
    let family = unsafe { family.read() };
    // SAFETY: the system has set this field.
    let adapter = unsafe { adapter.read() };
    // SAFETY: the system has set this field.
    let index = unsafe { index.read() };
    Some(NetworkChange::IpInterface {
        luid: luid(adapter),
        index: NonZeroU32::new(index)?,
        version: version(family)?,
        kind: change_kind(kind)?,
    })
}

/// # Safety
///
/// `row` is null, or a row of which the system has set the family and the IP
/// address in `Address`, the LUID and the index. The other fields can be unset,
/// so there must be no reference to the row.
unsafe fn unicast_address_change(
    row: *const MIB_UNICASTIPADDRESS_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) -> Option<NetworkChange> {
    if row.is_null() {
        return None;
    }
    // SAFETY: the row is there.
    let address = unsafe { &raw const (*row).Address };
    // SAFETY: the row is there.
    let adapter = unsafe { &raw const (*row).InterfaceLuid };
    // SAFETY: the row is there.
    let index = unsafe { &raw const (*row).InterfaceIndex };
    // SAFETY: the field is readable, and a union, which can be copied with bytes
    // that are not set.
    let address = unsafe { address.read() };
    // SAFETY: the system has set this field.
    let adapter = unsafe { adapter.read() };
    // SAFETY: the system has set this field.
    let index = unsafe { index.read() };
    Some(NetworkChange::UnicastAddress {
        luid: luid(adapter),
        index: NonZeroU32::new(index)?,
        // SAFETY: the caller promises that the family and the address are set.
        address: unsafe { address::ip_from_system(&address) }?,
        kind: change_kind(kind)?,
    })
}

#[expect(
    non_upper_case_globals,
    reason = "the constants have the names of the system"
)]
fn change_kind(kind: MIB_NOTIFICATION_TYPE) -> Option<ChangeKind> {
    match kind {
        MibAddInstance => Some(ChangeKind::Added),
        MibDeleteInstance => Some(ChangeKind::Removed),
        MibParameterNotification => Some(ChangeKind::Changed),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
