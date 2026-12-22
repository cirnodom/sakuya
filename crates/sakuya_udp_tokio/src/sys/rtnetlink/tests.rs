//! The parsing of rtnetlink messages.

use super::*;

fn message(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let length = HEADER_SIZE + body.len();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&u32::try_from(length).unwrap().to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&7_u32.to_ne_bytes());
    bytes.extend_from_slice(&0_u32.to_ne_bytes());
    bytes.extend_from_slice(body);
    bytes.resize(aligned(length), 0);
    bytes
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = ATTRIBUTE_HEADER_SIZE + value.len();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&u16::try_from(length).unwrap().to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize(aligned(length), 0);
    bytes
}

fn link(family: u8, index: u32, flags: libc::c_int, attributes: &[u8]) -> Vec<u8> {
    let mut body = vec![family, 0, 0, 0];
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(&flags.to_ne_bytes());
    body.extend_from_slice(&[0; 4]);
    body.extend_from_slice(attributes);
    body
}

fn address(family: libc::c_int, prefix_length: u8, index: u32, attributes: &[u8]) -> Vec<u8> {
    let mut body = vec![u8::try_from(family).unwrap(), prefix_length, 0, 0];
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(attributes);
    body
}

fn updates(bytes: &[u8]) -> Vec<Update> {
    Messages(bytes)
        .filter_map(|message| message.update())
        .collect()
}

fn index(index: u32) -> InterfaceIndex {
    InterfaceIndex::new(index).unwrap()
}

#[test]
fn links_and_addresses_are_read_from_a_batch_of_messages() {
    let mut attributes = attribute(libc::IFLA_IFNAME, b"wg0\0");
    attributes.extend(attribute(libc::IFLA_MTU, &1420_u32.to_ne_bytes()));
    let mut bytes = message(libc::RTM_NEWLINK, 0, &link(0, 3, libc::IFF_UP, &attributes));

    let mut attributes = attribute(libc::IFA_ADDRESS, &[10, 0, 0, 2]);
    attributes.extend(attribute(libc::IFA_LOCAL, &[10, 0, 0, 1]));
    attributes.extend(attribute(libc::IFA_LABEL, b"wg0\0"));
    bytes.extend(message(
        libc::RTM_NEWADDR,
        0,
        &address(libc::AF_INET, 32, 3, &attributes),
    ));

    let v6: Ipv6Addr = "2001:db8::5".parse().unwrap();
    let attributes = attribute(libc::IFA_ADDRESS, &v6.octets());
    bytes.extend(message(
        libc::RTM_DELADDR,
        0,
        &address(libc::AF_INET6, 64, 3, &attributes),
    ));
    bytes.extend(message(libc::RTM_DELLINK, 0, &link(0, 3, 0, &[])));

    let facts = InterfaceFacts {
        mtu: 1420,
        loopback: false,
    };
    assert_eq!(
        updates(&bytes),
        [
            Update::Interface(index(3), facts),
            Update::Address(
                index(3),
                InterfaceAddress {
                    local: Ipv4Addr::new(10, 0, 0, 1).into(),
                    prefix: Ipv4Addr::new(10, 0, 0, 2).into(),
                    prefix_length: 32,
                }
            ),
            Update::AddressGone(
                index(3),
                InterfaceAddress {
                    local: v6.into(),
                    prefix: v6.into(),
                    prefix_length: 64,
                }
            ),
            Update::InterfaceGone(index(3)),
        ]
    );
}

#[test]
fn a_port_that_leaves_a_bridge_is_not_an_interface_that_is_gone() {
    let bridge = u8::try_from(libc::AF_BRIDGE).unwrap();
    let bytes = message(libc::RTM_DELLINK, 0, &link(bridge, 3, libc::IFF_UP, &[]));
    assert_eq!(updates(&bytes), []);
}

#[test]
fn cut_off_messages_and_attributes_are_not_read() {
    let mtu = attribute(libc::IFLA_MTU, &1500_u32.to_ne_bytes());
    let whole = message(libc::RTM_NEWLINK, 0, &link(0, 2, 0, &mtu));
    assert_eq!(updates(&whole).len(), 1);
    for length in 0..whole.len() {
        assert_eq!(updates(&whole[..length]), [], "{length} bytes");
    }
    // A length of an attribute that goes past the message, and one that does
    // not even hold its header.
    for length in [0_u16, 3, 9] {
        let mut attributes = mtu.clone();
        attributes[..2].copy_from_slice(&length.to_ne_bytes());
        let bytes = message(libc::RTM_NEWLINK, 0, &link(0, 2, 0, &attributes));
        assert_eq!(updates(&bytes), [], "an attribute of {length} bytes");
    }
    // A message shorter than its header ends the batch.
    assert_eq!(updates(&[0; 32]), []);
}

#[test]
fn the_error_of_a_refused_request_is_read() {
    let mut body = (-libc::EPERM).to_ne_bytes().to_vec();
    body.extend_from_slice(&[0; 16]);
    let kind = u16::try_from(libc::NLMSG_ERROR).unwrap();
    let bytes = message(kind, 0, &body);
    let refused = Messages(&bytes).next().unwrap();
    assert_eq!(refused.error(), Errno::EPERM);
}

#[test]
fn everything_is_read_from_the_kernel() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap()
        .block_on(async {
            let watch = NetworkWatch::open().unwrap();
            let interfaces = watch.read_all().unwrap();
            // Every network namespace has a loopback interface.
            assert_ne!(interfaces, Interfaces::default());
        });
}
