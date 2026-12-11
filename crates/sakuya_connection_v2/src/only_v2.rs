//! Single-version QUIC v2 suite ([`OnlyV2`], [RFC 9369 §4]).
//!
//! [RFC 9369 §4]: https://www.rfc-editor.org/rfc/rfc9369.html#section-4

use sakuya_packet_protection_v2::V2;
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::LongHeaderVersion as _;
use sakuya_wire_version_negotiation::VersionInformation;
use smallvec::{SmallVec, smallvec};

use sakuya_connection_version_negotiation::{
    ServerNegotiation, VersionNegotiationError, VersionSuite,
};

/// Client arguments for [`OnlyV2`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2ClientArgs {
    /// Whether this attempt reacted to an incompatible Version Negotiation
    /// packet ([RFC 9368 §2.2]).
    pub reacted_to_vn: bool,
    /// Optional Supported Versions list from the triggering Version Negotiation
    /// packet.
    pub previous_vn_versions: Option<Vec<Version>>,
}

impl OnlyV2ClientArgs {
    /// Creates default client arguments (`reacted_to_vn = false`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets whether this attempt reacted to an incompatible Version Negotiation
    /// packet.
    pub fn with_reacted_to_vn(mut self, reacted: bool) -> Self {
        self.reacted_to_vn = reacted;
        self
    }

    /// Records the Supported Versions from the triggering Version Negotiation
    /// packet.
    pub fn with_previous_vn_versions(mut self, versions: Vec<Version>) -> Self {
        self.previous_vn_versions = Some(versions);
        self
    }
}

/// Server arguments for [`OnlyV2`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2ServerArgs;

/// Single-version QUIC version 2 suite ([RFC 9369 §4]).
///
/// Both client and server MUST send `version_information` (`0x11`) with
/// `chosen_version == V2` and reject peers that omit it or advertise a
/// different `chosen_version` with `VERSION_NEGOTIATION_ERROR`.
///
/// [RFC 9369 §4]: https://www.rfc-editor.org/rfc/rfc9369.html#section-4
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV2;

fn v2_version_information() -> VersionInformation {
    let v2 = V2.version();
    VersionInformation::new(v2, vec![v2]).expect("QUIC v2 version is non-zero")
}

impl VersionSuite for OnlyV2 {
    type Version = V2;
    type Recognizer = V2;
    type ServerArgs = OnlyV2ServerArgs;
    type ClientArgs = OnlyV2ClientArgs;
    type Error = VersionNegotiationError;

    fn original_version(_: &Self::ClientArgs) -> V2 {
        V2
    }

    fn compatible_targets(original: V2, _: &Self::ClientArgs) -> SmallVec<[V2; 4]> {
        smallvec![original]
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        args.reacted_to_vn
    }

    fn local_client(_: &Self::ClientArgs) -> Option<VersionInformation> {
        Some(v2_version_information())
    }

    fn negotiate_server(
        _: &Self::ServerArgs,
        original: V2,
        peer_info: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V2>, VersionNegotiationError> {
        let Some(vi) = peer_info else {
            return Err(VersionNegotiationError::ClientVersionInformationMissing {
                original: original.version(),
            });
        };
        let chosen = vi.chosen_version();
        if chosen != original.version() {
            return Err(VersionNegotiationError::ClientChosenVersionMismatch {
                original: original.version(),
                chosen,
            });
        }
        Ok(ServerNegotiation {
            negotiated: V2,
            local_info: Some(v2_version_information()),
        })
    }

    fn validate_client(
        args: &Self::ClientArgs,
        original: V2,
        negotiated: V2,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        let Some(vi) = peer_info else {
            return Err(VersionNegotiationError::ServerVersionInformationMissing {
                original: original.version(),
                negotiated: negotiated.version(),
            });
        };
        let chosen = vi.chosen_version();
        if chosen != negotiated.version() {
            return Err(VersionNegotiationError::ServerChosenVersionMismatch {
                negotiated: negotiated.version(),
                chosen,
            });
        }
        if args.reacted_to_vn && !vi.available_versions().contains(&V2.version()) {
            return Err(VersionNegotiationError::DowngradeCheckNoSelectedVersion {
                negotiated: negotiated.version(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_connection::v1::close::TransportClose as _;
    use sakuya_wire_v1::role::Role;
    use sakuya_wire_version_negotiation::VERSION_NEGOTIATION_ERROR;

    const V1_WIRE: Version = Version::new(1);

    #[test]
    fn only_v2_accepts_valid_v2_peers() {
        let client_vi = OnlyV2::local_client(&OnlyV2ClientArgs::new()).unwrap();
        client_vi.validate_for_sender(Role::Client).unwrap();

        let neg = OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, Some(&client_vi)).unwrap();
        assert_eq!(neg.negotiated, V2);
        let server_vi = neg.local_info.unwrap();

        OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, Some(&server_vi)).unwrap();
    }

    #[test]
    fn only_v2_rejects_missing_version_information_on_either_side() {
        let err = OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, None).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ClientVersionInformationMissing { .. }
        ));

        let err = OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, None).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ServerVersionInformationMissing { .. }
        ));
    }

    #[test]
    fn only_v2_rejects_mismatched_chosen_version_and_vn_downgrade() {
        let wrong_chosen = VersionInformation::new(V1_WIRE, vec![V2.version(), V1_WIRE]).unwrap();
        let err = OnlyV2::negotiate_server(&OnlyV2ServerArgs, V2, Some(&wrong_chosen)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);

        let err = OnlyV2::validate_client(&OnlyV2ClientArgs::new(), V2, V2, Some(&wrong_chosen))
            .unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);

        let reacted = OnlyV2ClientArgs::new().with_reacted_to_vn(true);
        let missing_v2_avail = VersionInformation::new(V2.version(), vec![V1_WIRE]).unwrap();
        let err = OnlyV2::validate_client(&reacted, V2, V2, Some(&missing_v2_avail)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::DowngradeCheckNoSelectedVersion { .. }
        ));
    }
}
