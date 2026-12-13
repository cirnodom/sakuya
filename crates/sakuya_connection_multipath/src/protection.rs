//! Path-scoped 1-RTT protection. The packet key owns the path-dependent
//! nonce calculation, including the single-space case at path ID zero.

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::keys::{OneRttProtection, OneRttProtectionSpec};
use sakuya_packet_protection_multipath::{MultipathKey, MultipathPacketKey};
use sakuya_packet_protection_v1::{
    backend::{CryptoBackend, UnsupportedAlgorithmError},
    packet_key::{OpenPacketError, SealPacketError},
    version::{VersionCryptoLabels, VersionProtection},
};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::packet_number::PacketNumber;

impl<V: VersionCryptoLabels> OneRttProtectionSpec<PathId, V> for crate::Part {
    type Key<B: CryptoBackend>
        = MultipathOneRtt<MultipathKey<B, V>>
    where
        V: VersionProtection<B>;
}

/// A 1-RTT key that requires a path ID for each packet operation.
pub struct MultipathOneRtt<K>(K);

impl<B, V, K> OneRttProtection<B, V, PathId> for MultipathOneRtt<K>
where
    B: CryptoBackend,
    V: VersionProtection<B>,
    K: MultipathPacketKey<B, V>,
{
    fn derive(
        version: V,
        backend: &B,
        aead: AeadAlgorithm,
        secret: &TrafficSecret,
    ) -> Result<Self, UnsupportedAlgorithmError> {
        K::derive(version, backend, aead, secret).map(Self)
    }

    fn version(&self) -> V {
        self.0.version()
    }

    fn open<'p>(
        &self,
        path: &PathId,
        number: PacketNumber,
        packet: &'p mut [u8],
        header_len: usize,
    ) -> Result<&'p mut [u8], OpenPacketError> {
        self.0.open_on_path(*path, number, packet, header_len)
    }

    fn seal(
        &self,
        path: &PathId,
        number: PacketNumber,
        packet: &mut [u8],
        header_len: usize,
    ) -> Result<(), SealPacketError> {
        self.0.seal_on_path(*path, number, packet, header_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nitori_crypto::HashAlgorithm;
    use nitori_crypto_ring::RingBackend;
    use sakuya_connection::protocol::{OneRttKeyOf, ProtocolList, VersionOf};
    use sakuya_connection::{share::SoleLogicalPath, v1::keys::SingleSpaceOneRtt};
    use sakuya_connection_v2::{CompatibleV1V2Part, OnlyV2Part};
    use sakuya_packet_protection_v2::{V1OrV2, V2};
    use sakuya_wire::parts::List;
    use sakuya_wire_v1::header::V1;

    fn check_version<P: ProtocolList>(version: VersionOf<P>)
    where
        VersionOf<P>: VersionProtection<RingBackend>,
        OneRttKeyOf<RingBackend, P>: OneRttProtection<RingBackend, VersionOf<P>, PathId>,
    {
        let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x59; 32]).unwrap();
        let aead = AeadAlgorithm::Aes128Gcm;
        let single = SingleSpaceOneRtt::derive(version, &RingBackend, aead, &secret).unwrap();
        let multi =
            OneRttKeyOf::<RingBackend, P>::derive(version, &RingBackend, aead, &secret).unwrap();
        assert_eq!(multi.version(), version);
        let number = PacketNumber::new(27).unwrap();
        let mut original = [0x40; 40];
        let mut initial = original;
        let mut extra = original;
        single
            .seal(&SoleLogicalPath, number, &mut original, 5)
            .unwrap();
        multi.seal(&PathId::ZERO, number, &mut initial, 5).unwrap();
        assert_eq!(initial, original);
        multi.seal(&PathId::MAX, number, &mut extra, 5).unwrap();
        assert_ne!(extra, initial);
        assert!(
            multi
                .open(&PathId::ZERO, number, &mut extra.clone(), 5)
                .is_err()
        );
        assert_eq!(
            multi.open(&PathId::MAX, number, &mut extra, 5).unwrap(),
            &[0x40; 19]
        );
    }

    #[test]
    fn path_zero_interoperates_with_single_space_and_other_paths_are_distinct() {
        check_version::<List![sakuya_connection::v1::Part, crate::Part]>(V1);
        check_version::<List![OnlyV2Part, crate::Part]>(V2);
        check_version::<List![CompatibleV1V2Part, crate::Part]>(V1OrV2::V1);
        check_version::<List![CompatibleV1V2Part, crate::Part]>(V1OrV2::V2);
    }
}
