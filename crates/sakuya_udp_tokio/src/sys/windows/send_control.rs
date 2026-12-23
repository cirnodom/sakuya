//! The control messages of a send: each is a `WSACMSGHDR` of `<ws2def.h>` with
//! its value after it.

use core::net::SocketAddr;

/// `IPPROTO_IP`
const IPV4: i32 = 0;
/// `IPPROTO_IPV6`
const IPV6: i32 = 41;
/// `IPPROTO_UDP`
const UDP: i32 = 17;

/// `IP_ECN` and `IPV6_ECN`
const ECN: i32 = 50;
/// `UDP_SEND_MSG_SIZE`
const SEGMENT_SIZE: i32 = 2;

/// The bytes of a value: each is an `INT` or a `DWORD`.
const VALUE: usize = size_of::<u32>();

/// Room for both messages with the larger header, that of a 64-bit system.
const ROOM: usize = 2 * 24;

/// What a send says besides its datagrams. `WORD` is the size of a pointer, which
/// the length in a header has and which headers are aligned to.
pub(super) struct SendControl<const WORD: usize = { size_of::<usize>() }> {
    bytes: Aligned,
    length: usize,
}

#[repr(align(8))]
struct Aligned([u8; ROOM]);

impl<const WORD: usize> SendControl<WORD> {
    /// `cmsg_len`, `cmsg_level` and `cmsg_type`.
    const HEADER: usize = WORD + 2 * size_of::<i32>();

    /// For a send to `peer` with the ECN bits `ecn`, split into datagrams of
    /// `segment` bytes.
    pub(super) fn new(peer: SocketAddr, ecn: Option<u8>, segment: Option<u16>) -> Self {
        let mut control = Self {
            bytes: Aligned([0; ROOM]),
            length: 0,
        };
        if let Some(ecn) = ecn {
            let level = if peer.is_ipv4() { IPV4 } else { IPV6 };
            control.push(level, ECN, ecn.into());
        }
        if let Some(segment) = segment {
            control.push(UDP, SEGMENT_SIZE, segment.into());
        }
        control
    }

    fn push(&mut self, level: i32, kind: i32, value: u32) {
        let length = Self::HEADER + VALUE;
        let message = &mut self.bytes.0[self.length..][..length];
        let (header, data) = message.split_at_mut(Self::HEADER);
        let (header_length, rest) = header.split_at_mut(WORD);
        // Windows is little-endian on everything it runs on.
        header_length.copy_from_slice(&length.to_le_bytes()[..WORD]);
        rest[..4].copy_from_slice(&level.to_le_bytes());
        rest[4..].copy_from_slice(&kind.to_le_bytes());
        data.copy_from_slice(&value.to_le_bytes());
        self.length += length.next_multiple_of(WORD);
    }

    /// The messages; empty without any.
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes.0[..self.length]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4() -> SocketAddr {
        "192.0.2.1:443".parse().unwrap()
    }

    fn v6() -> SocketAddr {
        "[2001:db8::1]:443".parse().unwrap()
    }

    #[test]
    fn a_plain_send_has_no_message() {
        assert!(SendControl::<8>::new(v4(), None, None).bytes().is_empty());
        assert!(SendControl::<4>::new(v6(), None, None).bytes().is_empty());
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn each_message_is_aligned_for_its_header_on_a_64_bit_system() {
        let control = SendControl::<8>::new(v4(), Some(0b10), Some(1200));
        #[rustfmt::skip]
        let expected = [
            20, 0, 0, 0, 0, 0, 0, 0,  0, 0, 0, 0,  50, 0, 0, 0,  2, 0, 0, 0,  0, 0, 0, 0,
            20, 0, 0, 0, 0, 0, 0, 0,  17, 0, 0, 0,  2, 0, 0, 0,  0xb0, 4, 0, 0,  0, 0, 0, 0,
        ];
        assert_eq!(control.bytes(), expected);
        assert_eq!(control.bytes().as_ptr().addr() % 8, 0);

        let control = SendControl::<8>::new(v6(), Some(0b01), None);
        #[rustfmt::skip]
        let expected = [
            20, 0, 0, 0, 0, 0, 0, 0,  41, 0, 0, 0,  50, 0, 0, 0,  1, 0, 0, 0,  0, 0, 0, 0,
        ];
        assert_eq!(control.bytes(), expected);
    }

    #[test]
    fn the_header_is_shorter_on_a_32_bit_system() {
        let control = SendControl::<4>::new(v6(), Some(0b01), Some(1200));
        #[rustfmt::skip]
        let expected = [
            16, 0, 0, 0,  41, 0, 0, 0,  50, 0, 0, 0,  1, 0, 0, 0,
            16, 0, 0, 0,  17, 0, 0, 0,  2, 0, 0, 0,  0xb0, 4, 0, 0,
        ];
        assert_eq!(control.bytes(), expected);
    }
}
