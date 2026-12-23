//! The adapters, their IP interfaces and their addresses.

use core::{net::IpAddr, num::NonZeroU32, ptr::NonNull, slice};
use std::io;

use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, NO_ERROR, WIN32_ERROR},
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetIfEntry2, GetIpInterfaceTable, GetUnicastIpAddressTable,
            IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE,
            MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::{IfOperStatusUp, MediaConnectStateDisconnected, NET_LUID_LH},
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStateDuplicate,
        IpDadStateInvalid, IpDadStatePreferred, IpDadStateTentative, NL_DAD_STATE,
    },
};

use crate::address;

/// A version of IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// What names an adapter for as long as it is there. Its index can change, or
/// go to another adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceLuid(u64);

/// One version of IP on an adapter. A disabled adapter has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpInterface {
    /// The adapter.
    pub luid: InterfaceLuid,
    /// Its index.
    pub index: NonZeroU32,
    /// The version.
    pub version: IpVersion,
    /// The largest packet, in bytes; 4294967295 on the loopback interface.
    pub mtu: u32,
    /// Whether the interface is connected to a network access point.
    pub connected: bool,
}

/// An adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    /// Its index.
    pub index: NonZeroU32,
    /// The name people see and can change, as in `Get-NetAdapter`.
    pub alias: String,
    /// The MTU of the adapter itself, which that of its IP interfaces need not
    /// follow.
    pub mtu: u32,
    /// Whether it is the loopback interface.
    pub loopback: bool,
    /// Whether it can pass packets: it is up and its medium not disconnected.
    pub running: bool,
}

/// A unicast address of an adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicastAddress {
    /// The adapter.
    pub luid: InterfaceLuid,
    /// Its index.
    pub index: NonZeroU32,
    /// The address.
    pub address: IpAddr,
    /// The length of the prefix that is on the link.
    pub prefix_length: u8,
    /// How far the check for duplicates is, and what came of it.
    pub dad_state: DadState,
    /// The time stamp of its creation, in units of 100 ns. An address that was
    /// taken away and put back has another one.
    pub created: i64,
}

/// The state of duplicate address detection for an address, `NL_DAD_STATE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DadState {
    /// The address is not valid.
    Invalid,
    /// The check goes on. A bind to the address fails until it is done.
    Tentative,
    /// Another host has the address.
    Duplicate,
    /// The address is valid, but not to be chosen for new communication. Those
    /// of an adapter that is enabled and has lost its link can be so too.
    Deprecated,
    /// The address is valid.
    Preferred,
    /// A state that is not known here.
    Unknown,
}

/// Every IP interface.
///
/// # Errors
///
/// The error of the system.
pub fn ip_interfaces() -> io::Result<Vec<IpInterface>> {
    // SAFETY: it is the function that allocates this table.
    let table = unsafe { Table::<MIB_IPINTERFACE_TABLE>::read(GetIpInterfaceTable) }?;
    Ok(table.rows().iter().filter_map(ip_interface).collect())
}

/// Every unicast address.
///
/// # Errors
///
/// The error of the system.
pub fn unicast_addresses() -> io::Result<Vec<UnicastAddress>> {
    // SAFETY: it is the function that allocates this table.
    let table = unsafe { Table::<MIB_UNICASTIPADDRESS_TABLE>::read(GetUnicastIpAddressTable) }?;
    Ok(table.rows().iter().filter_map(unicast_address).collect())
}

/// The adapter `luid` names.
///
/// # Errors
///
/// `NotFound` when there is none; otherwise the error of the system.
pub fn adapter(luid: InterfaceLuid) -> io::Result<Adapter> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid.0 },
        ..MIB_IF_ROW2::default()
    };
    // SAFETY: the row is writable, outlives the call, and has the LUID set and
    // the index zero, as the call wants.
    check(unsafe { GetIfEntry2(&raw mut row) })?;
    let alias = row
        .Alias
        .split(|unit| *unit == 0)
        .next()
        .unwrap_or_default();
    Ok(Adapter {
        index: NonZeroU32::new(row.InterfaceIndex).ok_or(io::ErrorKind::NotFound)?,
        alias: String::from_utf16_lossy(alias),
        mtu: row.Mtu,
        loopback: row.Type == IF_TYPE_SOFTWARE_LOOPBACK,
        running: row.OperStatus == IfOperStatusUp
            && row.MediaConnectState != MediaConnectStateDisconnected,
    })
}

fn ip_interface(row: &MIB_IPINTERFACE_ROW) -> Option<IpInterface> {
    Some(IpInterface {
        luid: luid(row.InterfaceLuid),
        index: NonZeroU32::new(row.InterfaceIndex)?,
        version: version(row.Family)?,
        mtu: row.NlMtu,
        connected: row.Connected,
    })
}

fn unicast_address(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<UnicastAddress> {
    Some(UnicastAddress {
        luid: luid(row.InterfaceLuid),
        index: NonZeroU32::new(row.InterfaceIndex)?,
        // SAFETY: it is a row of a table, which the system initialized.
        address: unsafe { address::ip_from_system(&row.Address) }?,
        prefix_length: row.OnLinkPrefixLength,
        dad_state: dad_state(row.DadState),
        created: row.CreationTimeStamp,
    })
}

#[expect(
    non_upper_case_globals,
    reason = "the constants have the names of the system"
)]
fn dad_state(state: NL_DAD_STATE) -> DadState {
    match state {
        IpDadStateInvalid => DadState::Invalid,
        IpDadStateTentative => DadState::Tentative,
        IpDadStateDuplicate => DadState::Duplicate,
        IpDadStateDeprecated => DadState::Deprecated,
        IpDadStatePreferred => DadState::Preferred,
        _ => DadState::Unknown,
    }
}

pub(crate) fn luid(luid: NET_LUID_LH) -> InterfaceLuid {
    // SAFETY: both variants are the same eight bytes.
    InterfaceLuid(unsafe { luid.Value })
}

pub(crate) fn version(family: ADDRESS_FAMILY) -> Option<IpVersion> {
    match family {
        AF_INET => Some(IpVersion::V4),
        AF_INET6 => Some(IpVersion::V6),
        _ => None,
    }
}

pub(crate) fn check(code: WIN32_ERROR) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// A table of the IP helper library: a count, and as many rows after it.
///
/// # Safety
///
/// `start` gives the address of the first row and the count, which the system
/// has set to the number of rows in the same allocation.
unsafe trait Rows {
    type Row;
    /// # Safety
    ///
    /// The system allocated and filled `table`, and it is not freed yet.
    unsafe fn start(table: NonNull<Self>) -> (*const Self::Row, u32);
}

// SAFETY: this is how the system lays the table out.
unsafe impl Rows for MIB_IPINTERFACE_TABLE {
    type Row = MIB_IPINTERFACE_ROW;
    unsafe fn start(table: NonNull<Self>) -> (*const Self::Row, u32) {
        let table = table.as_ptr();
        // SAFETY: the caller promises that the table is there. The place of the rows
        // is computed without a reference, which would cover the first row alone.
        let rows = unsafe { &raw const (*table).Table };
        // SAFETY: as above.
        (rows.cast(), unsafe { (*table).NumEntries })
    }
}

// SAFETY: this is how the system lays the table out.
unsafe impl Rows for MIB_UNICASTIPADDRESS_TABLE {
    type Row = MIB_UNICASTIPADDRESS_ROW;
    unsafe fn start(table: NonNull<Self>) -> (*const Self::Row, u32) {
        let table = table.as_ptr();
        // SAFETY: the caller promises that the table is there. The place of the rows
        // is computed without a reference, which would cover the first row alone.
        let rows = unsafe { &raw const (*table).Table };
        // SAFETY: as above.
        (rows.cast(), unsafe { (*table).NumEntries })
    }
}

/// A table the system allocated and filled, which is freed when this is dropped;
/// `None` for one without rows.
struct Table<T: Rows>(Option<NonNull<T>>);

impl<T: Rows> Table<T> {
    /// # Safety
    ///
    /// When `get` succeeds it has stored null or the address of a `T` that it
    /// allocated with its rows, that is filled, and that is for the caller to
    /// free with `FreeMibTable`.
    unsafe fn read(
        get: unsafe extern "system" fn(ADDRESS_FAMILY, *mut *mut T) -> WIN32_ERROR,
    ) -> io::Result<Self> {
        let mut table = core::ptr::null_mut();
        // SAFETY: the family is one it takes, and the place for the address is
        // writable.
        match unsafe { get(AF_UNSPEC, &raw mut table) } {
            ERROR_NOT_FOUND => Ok(Self(None)),
            code => check(code).map(|()| Self(NonNull::new(table))),
        }
    }

    fn rows(&self) -> &[T::Row] {
        let Some(table) = self.0 else {
            return &[];
        };
        // SAFETY: `read` got it from the system, and `self` still has it.
        let (first, count) = unsafe { T::start(table) };
        // SAFETY: `Rows` promises that many rows from there on, initialized by
        // the system and aligned as their type is. Nobody writes them, and they
        // are freed only when `self` is dropped.
        unsafe { slice::from_raw_parts(first, count as usize) }
    }
}

impl<T: Rows> Drop for Table<T> {
    fn drop(&mut self) {
        if let Some(table) = self.0 {
            // SAFETY: the system allocated it for `read`, and it is freed once.
            unsafe { FreeMibTable(table.as_ptr().cast()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_adapter_that_is_not_there_is_not_found() {
        let error = adapter(InterfaceLuid(u64::MAX)).expect_err("no adapter has this LUID");
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }

    #[test]
    fn every_state_of_the_system_is_told_apart() {
        let states = [0, 1, 2, 3, 4, 5].map(dad_state);
        assert_eq!(
            states,
            [
                DadState::Invalid,
                DadState::Tentative,
                DadState::Duplicate,
                DadState::Deprecated,
                DadState::Preferred,
                DadState::Unknown,
            ]
        );
    }
}
