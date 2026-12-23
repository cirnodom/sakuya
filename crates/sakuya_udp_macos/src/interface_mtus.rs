//! The MTU of each interface, which `getifaddrs` gives and `nix` leaves out.

use std::{ffi::CStr, io, ptr};

use nix::libc;

/// The MTU of an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceMtu {
    /// The name of the interface, such as `en0`.
    pub interface: String,
    /// The largest IP packet it sends, in bytes.
    pub mtu: u32,
}

const _: () = assert!(size_of::<libc::if_data>() == 96);

/// The list `getifaddrs` made, freed on drop.
struct InterfaceList(*mut libc::ifaddrs);

impl Drop for InterfaceList {
    fn drop(&mut self) {
        // SAFETY: the pointer is the one `getifaddrs` gave, and is freed once.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

/// Reads the MTU of every interface, whether it is up or not.
///
/// # Errors
///
/// The error of `getifaddrs`.
pub fn interface_mtus() -> io::Result<Vec<InterfaceMtu>> {
    let mut first = ptr::null_mut();
    // SAFETY: `first` is a valid place for the pointer the call writes.
    if unsafe { libc::getifaddrs(&raw mut first) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let list = InterfaceList(first);
    let mut found = Vec::new();
    let mut next = list.0;
    // SAFETY: `next` is null or an entry of the list, which stays allocated and
    // unchanged until `list` is dropped.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_data.is_null() {
            continue;
        }
        // SAFETY: `ifa_addr` is not null, so it points to an address of the
        // list. Only its family is read, which an address of any length has.
        let family = unsafe { (&raw const (*entry.ifa_addr).sa_family).read() };
        if libc::c_int::from(family) != libc::AF_LINK {
            continue;
        }
        // SAFETY: `ifa_data` of an entry of the family `AF_LINK` that is not
        // null points to a `struct if_data` of the list; the read needs no
        // alignment.
        let data = unsafe { entry.ifa_data.cast::<libc::if_data>().read_unaligned() };
        // SAFETY: `ifa_name` is a string of the list that ends in a zero byte.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        found.push(InterfaceMtu {
            interface: name.to_string_lossy().into_owned(),
            mtu: data.ifi_mtu,
        });
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::interface_mtus;

    #[test]
    fn every_interface_comes_once_with_its_mtu() {
        let mtus = interface_mtus().unwrap();
        let loopback = mtus.iter().find(|known| known.interface == "lo0");
        assert!(loopback.is_some_and(|known| known.mtu > 0), "{mtus:?}");
        let names: BTreeSet<_> = mtus.iter().map(|known| &known.interface).collect();
        assert_eq!(names.len(), mtus.len(), "{mtus:?}");
    }
}
