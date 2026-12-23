//! The tables of the interfaces and addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sakuya_udp_windows::{DadState, IpVersion, adapter, ip_interfaces, unicast_addresses};

use crate::harness::within_time;

#[test]
fn the_tables_have_the_loopback_interface() {
    within_time(|| {
        let addresses = unicast_addresses().unwrap();
        let interfaces = ip_interfaces().unwrap();
        for (ip, version, prefix_length) in [
            (IpAddr::from(Ipv4Addr::LOCALHOST), IpVersion::V4, 8),
            (IpAddr::from(Ipv6Addr::LOCALHOST), IpVersion::V6, 128),
        ] {
            let address = addresses
                .iter()
                .find(|known| known.address == ip)
                .unwrap_or_else(|| panic!("no {ip} in {addresses:?}"));
            assert_eq!(address.prefix_length, prefix_length);
            assert_eq!(address.dad_state, DadState::Preferred);
            assert!(address.created > 0, "{address:?}");

            let interface = interfaces
                .iter()
                .find(|known| known.luid == address.luid && known.version == version)
                .unwrap_or_else(|| panic!("no interface of {ip} in {interfaces:?}"));
            assert_eq!(interface.index, address.index);
            assert!(interface.mtu > 0, "{interface:?}");

            let adapter = adapter(address.luid).unwrap();
            assert_eq!(adapter.index, address.index);
            assert!(adapter.loopback, "{adapter:?}");
            assert!(adapter.running, "{adapter:?}");
            assert!(!adapter.alias.is_empty(), "{adapter:?}");
        }
    });
}
