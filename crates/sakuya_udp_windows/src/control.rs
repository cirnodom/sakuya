//! The control messages of a received datagram. Nothing here is unsafe, and it
//! is compiled on every system for its tests.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

/// Room for the packet information and the ECN codepoint of either IP version:
/// 24 + 24 and 40 + 24 bytes on 64-bit Windows.
#[cfg(windows)]
pub(crate) const CONTROL_SPACE: usize = 128;

/// Aligned for the headers in it.
#[cfg(windows)]
#[repr(C, align(8))]
pub(crate) struct ControlBuffer(pub(crate) [u8; CONTROL_SPACE]);

/// `WSACMSGHDR`: `cmsg_len: usize`, `cmsg_level: i32`, `cmsg_type: i32`.
const HEADER: usize = size_of::<usize>() + 8;
/// `TYPE_ALIGNMENT(WSACMSGHDR)` and `MAX_NATURAL_ALIGNMENT`.
const ALIGNMENT: usize = size_of::<usize>();

pub(crate) const IPPROTO_IP: i32 = 0;
pub(crate) const IPPROTO_IPV6: i32 = 41;
/// `IP_PKTINFO` and `IPV6_PKTINFO`.
pub(crate) const PACKET_INFO: i32 = 19;
/// `IP_ECN` and `IPV6_ECN`.
pub(crate) const ECN: i32 = 50;

/// Where a datagram arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// The destination address of the datagram, which is a broadcast or
    /// multicast address for one sent to a group.
    pub address: IpAddr,
    /// The index of the interface.
    pub interface: NonZeroU32,
}

/// What the control messages of one datagram say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Controls {
    pub(crate) arrival: Option<Arrival>,
    pub(crate) ecn: Option<u8>,
}

impl Controls {
    /// Reads `bytes`, the part of the buffer the system filled. A message that
    /// does not fit in it ends the read.
    pub(crate) fn parse(mut bytes: &[u8]) -> Self {
        let mut controls = Self::default();
        while let Some((length, level, kind)) = header(bytes) {
            let Some(data) = bytes.get(HEADER..length) else {
                break;
            };
            controls.take(level, kind, data);
            let next = length.next_multiple_of(ALIGNMENT);
            bytes = bytes.get(next..).unwrap_or_default();
        }
        controls
    }

    fn take(&mut self, level: i32, kind: i32, data: &[u8]) {
        match (level, kind) {
            (IPPROTO_IP, PACKET_INFO) => {
                if let Some((address, interface)) = split::<4>(data) {
                    self.arrive(Ipv4Addr::from(address).into(), interface);
                }
            }
            (IPPROTO_IPV6, PACKET_INFO) => {
                if let Some((address, interface)) = split::<16>(data) {
                    self.arrive(Ipv6Addr::from(address).into(), interface);
                }
            }
            (IPPROTO_IP | IPPROTO_IPV6, ECN) => {
                if let Some(value) = data.first_chunk() {
                    self.ecn = Some(i32::from_ne_bytes(*value).to_le_bytes()[0] & 0b11);
                }
            }
            _ => {}
        }
    }

    fn arrive(&mut self, address: IpAddr, interface: u32) {
        self.arrival = NonZeroU32::new(interface).map(|interface| Arrival { address, interface });
    }
}

fn header(bytes: &[u8]) -> Option<(usize, i32, i32)> {
    let (length, rest) = bytes.split_first_chunk()?;
    let (level, rest) = rest.split_first_chunk()?;
    let kind = rest.first_chunk()?;
    let length = usize::from_ne_bytes(*length);
    // A length below the header would never move on.
    (length >= HEADER).then(|| {
        (
            length,
            i32::from_ne_bytes(*level),
            i32::from_ne_bytes(*kind),
        )
    })
}

/// `IN_PKTINFO` and `IN6_PKTINFO`: the address in network order, then the
/// interface index in host order.
fn split<const N: usize>(data: &[u8]) -> Option<([u8; N], u32)> {
    let (address, rest) = data.split_first_chunk()?;
    Some((*address, u32::from_ne_bytes(*rest.first_chunk()?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let mut bytes = (HEADER + data.len()).to_ne_bytes().to_vec();
        bytes.extend(level.to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(ALIGNMENT), 0);
        bytes
    }

    #[test]
    fn an_ipv4_datagram_says_where_it_arrived_and_its_codepoint() {
        let mut bytes = message(IPPROTO_IP, PACKET_INFO, &[127, 0, 0, 1, 1, 0, 0, 0]);
        bytes.extend(message(IPPROTO_IP, ECN, &2_i32.to_ne_bytes()));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(bytes.len(), 48);
        assert_eq!(
            Controls::parse(&bytes),
            Controls {
                arrival: Some(Arrival {
                    address: Ipv4Addr::LOCALHOST.into(),
                    interface: NonZeroU32::MIN,
                }),
                ecn: Some(2),
            }
        );
    }

    #[test]
    fn an_unmarked_datagram_differs_from_an_unknown_codepoint() {
        let bytes = message(IPPROTO_IPV6, ECN, &0_i32.to_ne_bytes());
        assert_eq!(Controls::parse(&bytes).ecn, Some(0));
        assert_eq!(Controls::parse(&[]).ecn, None);
    }

    #[test]
    fn broken_messages_end_the_read() {
        let whole = message(IPPROTO_IPV6, PACKET_INFO, &[1; 20]);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(whole.len(), 40);
        for end in 0..HEADER + 20 {
            assert_eq!(Controls::parse(&whole[..end]), Controls::default(), "{end}");
        }
        for length in [0, 1, HEADER - 1, usize::MAX] {
            let mut bytes = whole.clone();
            bytes[..size_of::<usize>()].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(Controls::parse(&bytes), Controls::default(), "{length}");
        }
    }
}
