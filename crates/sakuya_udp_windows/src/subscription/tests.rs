use core::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::{
    NetworkManagement::{IpHelper::MibInitialNotification, Ndis::NET_LUID_LH},
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
        SOCKADDR_IN6, SOCKADDR_INET,
    },
};

use super::*;

const LUID: NET_LUID_LH = NET_LUID_LH {
    Value: 0x0006_0080_0500_0000,
};
const INDEX: u32 = 14;

#[derive(Default)]
struct Recorder(Arc<Mutex<Vec<NetworkChange>>>);

impl ChangeHandler for Recorder {
    fn network_changed(&self, change: NetworkChange) {
        self.0.lock().unwrap().push(change);
    }
}

/// What the handler gets when the system reports `row`.
fn interface_report(
    row: Option<&MIB_IPINTERFACE_ROW>,
    kind: MIB_NOTIFICATION_TYPE,
) -> Vec<NetworkChange> {
    let recorder = Recorder::default();
    let changes = recorder.0.clone();
    let context = Context::new(recorder);
    let row = row.map_or(ptr::null(), ptr::from_ref);
    // SAFETY: the context is one of a `Recorder`, and the row is null or
    // initialized; both outlive the call.
    unsafe { ip_interface_changed::<Recorder>((&raw const context).cast(), row, kind) };
    changes.lock().unwrap().clone()
}

/// As [`interface_report`], for a row of an address.
fn address_report(
    row: Option<&MIB_UNICASTIPADDRESS_ROW>,
    kind: MIB_NOTIFICATION_TYPE,
) -> Vec<NetworkChange> {
    let recorder = Recorder::default();
    let changes = recorder.0.clone();
    let context = Context::new(recorder);
    let row = row.map_or(ptr::null(), ptr::from_ref);
    // SAFETY: the context is one of a `Recorder`, and the row is null or
    // initialized; both outlive the call.
    unsafe { unicast_address_changed::<Recorder>((&raw const context).cast(), row, kind) };
    changes.lock().unwrap().clone()
}

fn interface_row(family: ADDRESS_FAMILY, index: u32) -> MIB_IPINTERFACE_ROW {
    MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: LUID,
        InterfaceIndex: index,
        ..MIB_IPINTERFACE_ROW::default()
    }
}

fn address_row(address: SOCKADDR_INET, index: u32) -> MIB_UNICASTIPADDRESS_ROW {
    MIB_UNICASTIPADDRESS_ROW {
        Address: address,
        InterfaceLuid: LUID,
        InterfaceIndex: index,
        ..MIB_UNICASTIPADDRESS_ROW::default()
    }
}

fn ipv4(address: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            ..SOCKADDR_IN::default()
        },
    }
}

fn ipv6(address: Ipv6Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv6: SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: address.octets(),
                },
            },
            ..SOCKADDR_IN6::default()
        },
    }
}

#[test]
fn a_report_of_an_interface_says_which_and_how_it_changed() {
    for (family, version) in [(AF_INET, IpVersion::V4), (AF_INET6, IpVersion::V6)] {
        for (reported, kind) in [
            (MibAddInstance, ChangeKind::Added),
            (MibParameterNotification, ChangeKind::Changed),
            (MibDeleteInstance, ChangeKind::Removed),
        ] {
            assert_eq!(
                interface_report(Some(&interface_row(family, INDEX)), reported),
                [NetworkChange::IpInterface {
                    luid: luid(LUID),
                    index: NonZeroU32::new(INDEX).unwrap(),
                    version,
                    kind,
                }]
            );
        }
    }
}

#[test]
fn a_report_of_an_address_says_which_and_how_it_changed() {
    let (v4, v6) = (
        Ipv4Addr::new(192, 0, 2, 7),
        "2001:db8::7".parse::<Ipv6Addr>().unwrap(),
    );
    for (row, address) in [(ipv4(v4), IpAddr::from(v4)), (ipv6(v6), IpAddr::from(v6))] {
        for (reported, kind) in [
            (MibAddInstance, ChangeKind::Added),
            (MibParameterNotification, ChangeKind::Changed),
            (MibDeleteInstance, ChangeKind::Removed),
        ] {
            assert_eq!(
                address_report(Some(&address_row(row, INDEX)), reported),
                [NetworkChange::UnicastAddress {
                    luid: luid(LUID),
                    index: NonZeroU32::new(INDEX).unwrap(),
                    address,
                    kind,
                }]
            );
        }
    }
}

#[test]
fn a_report_that_is_not_understood_reaches_the_handler_too() {
    let unknown = [NetworkChange::Unknown];
    assert_eq!(interface_report(None, MibAddInstance), unknown);
    for (family, index, kind) in [
        (AF_UNSPEC, INDEX, MibAddInstance),
        (AF_INET, 0, MibAddInstance),
        (AF_INET, INDEX, MibInitialNotification),
    ] {
        assert_eq!(
            interface_report(Some(&interface_row(family, index)), kind),
            unknown,
            "{family} {index} {kind}"
        );
    }
    let v4 = ipv4(Ipv4Addr::LOCALHOST);
    assert_eq!(address_report(None, MibAddInstance), unknown);
    for (address, index, kind) in [
        (SOCKADDR_INET::default(), INDEX, MibAddInstance),
        (v4, 0, MibAddInstance),
        (v4, INDEX, MibInitialNotification),
    ] {
        assert_eq!(
            address_report(Some(&address_row(address, index)), kind),
            unknown,
            "{index} {kind}"
        );
    }
}
