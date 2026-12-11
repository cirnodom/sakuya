//! Version-negotiation suites ([`VersionSuite`]), errors
//! ([`VersionNegotiationError`]), and the single-version [`OnlyV1`] suite.

use core::{error::Error, fmt::Debug};

use bytes::Bytes;
use sakuya_connection::v1::close::TransportClose;
use sakuya_var_int::VarInt;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    header::{LongHeaderVersion, V1, VERSION as V1_VERSION, VersionRecognizer},
    parameters::ParameterSpace as _,
    transport_error::TransportErrorCode,
    transport_parameters::TransportParameterSpace,
};
use sakuya_wire_version_negotiation::{
    ClientChosenVersionMissingError, VERSION_NEGOTIATION_ERROR, VersionInformation,
};
use smallvec::{SmallVec, smallvec};
use snafu::Snafu;

/// Outcome of a server's version negotiation check during the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerNegotiation<V> {
    /// The version selected for the remainder of the connection.
    pub negotiated: V,
    /// The server's `version_information` (`0x11`) transport parameter to send,
    /// if any.
    pub local_info: Option<VersionInformation>,
}

/// Errors produced by compatible version negotiation ([RFC 9368], [RFC 9369]).
///
/// [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html
/// [RFC 9369]: https://www.rfc-editor.org/rfc/rfc9369.html
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum VersionNegotiationError {
    /// A client's `version_information` omitted its `chosen_version` from
    /// `available_versions` ([RFC 9368 §4]).
    #[snafu(transparent)]
    ClientChosenVersionMissing {
        /// The missing chosen version failure.
        source: ClientChosenVersionMissingError,
    },
    /// A client omitted the required `version_information` transport parameter.
    #[snafu(display("client version_information is missing for initial version {original}"))]
    ClientVersionInformationMissing {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// A server omitted the required `version_information` transport parameter.
    #[snafu(display(
        "server version_information is missing (original {original}, negotiated {negotiated})"
    ))]
    ServerVersionInformationMissing {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The negotiated version in use.
        negotiated: Version,
    },
    /// The client's `version_information.chosen_version` differs from the
    /// version of its first Initial packet.
    #[snafu(display(
        "client version_information chosen_version {chosen} differs from initial version {original}"
    ))]
    ClientChosenVersionMismatch {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The `chosen_version` reported by the client.
        chosen: Version,
    },
    /// The server's `version_information.chosen_version` differs from the
    /// negotiated version in use.
    #[snafu(display(
        "server version_information chosen_version {chosen} differs from negotiated version {negotiated}"
    ))]
    ServerChosenVersionMismatch {
        /// The negotiated version in use.
        negotiated: Version,
        /// The `chosen_version` reported by the server.
        chosen: Version,
    },
    /// The client's initial version is not acceptable to this server.
    #[snafu(display("initial version {original} is not supported"))]
    UnsupportedInitialVersion {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// No mutually acceptable compatible version exists between client and server.
    #[snafu(display("no compatible version available for initial version {original}"))]
    NoCompatibleVersion {
        /// The version of the client's first Initial packet.
        original: Version,
    },
    /// The negotiated version differs from `original` and was not offered by
    /// the client.
    #[snafu(display(
        "negotiated version {negotiated} (from {original}) was not offered by the client"
    ))]
    NegotiatedVersionNotOffered {
        /// The version of the client's first Initial packet.
        original: Version,
        /// The version negotiated by the server.
        negotiated: Version,
    },
    /// Re-applying the client's Version Negotiation selection algorithm to the
    /// server's `available_versions` selected a different version ([RFC 9368 §4]).
    #[snafu(display(
        "version downgrade detected: negotiated {negotiated}, expected {expected} from server available_versions"
    ))]
    VersionNegotiationDowngrade {
        /// The version currently in use.
        negotiated: Version,
        /// The version selected from the server's `available_versions`.
        expected: Version,
    },
    /// Re-applying the client's Version Negotiation selection algorithm to the
    /// server's `available_versions` produced no acceptable version ([RFC 9368 §4]).
    #[snafu(display(
        "version downgrade check failed: negotiated {negotiated} was not selected from server available_versions"
    ))]
    DowngradeCheckNoSelectedVersion {
        /// The negotiated version currently in use.
        negotiated: Version,
    },
}

impl TransportClose for VersionNegotiationError {
    fn code(&self) -> TransportErrorCode {
        match self {
            Self::ClientChosenVersionMissing { .. } => TransportParameterSpace::ERROR_CODE,
            Self::ClientVersionInformationMissing { .. }
            | Self::ServerVersionInformationMissing { .. }
            | Self::ClientChosenVersionMismatch { .. }
            | Self::ServerChosenVersionMismatch { .. }
            | Self::UnsupportedInitialVersion { .. }
            | Self::NoCompatibleVersion { .. }
            | Self::NegotiatedVersionNotOffered { .. }
            | Self::VersionNegotiationDowngrade { .. }
            | Self::DowngradeCheckNoSelectedVersion { .. } => VERSION_NEGOTIATION_ERROR,
        }
    }

    fn frame_type(&self) -> Option<VarInt> {
        None
    }

    fn reason_phrase(&self) -> Bytes {
        Bytes::from(self.to_string())
    }
}

/// A QUIC version negotiation policy suite driving [`crate::Part<Self>`].
///
/// Implementations specify the recognized wire version tag type, pre-derived
/// client Initial key targets, client and server `version_information`
/// construction, server version selection, and client validation (including
/// [RFC 9368 §4] downgrade checks).
///
/// [RFC 9368 §4]: https://www.rfc-editor.org/rfc/rfc9368.html#section-4
pub trait VersionSuite: Sized + 'static {
    /// Recognized QUIC long-header version tag type.
    type Version: LongHeaderVersion + Copy + Eq + Debug + Send + Sync + 'static;
    /// Stateless recognizer mapping 32-bit wire versions to [`Self::Version`].
    type Recognizer: VersionRecognizer<Version = Self::Version>
        + Default
        + Copy
        + Send
        + Sync
        + 'static;
    /// Per-connection server configuration for version negotiation.
    type ServerArgs: Send + Sync + 'static;
    /// Per-connection client configuration for version negotiation.
    type ClientArgs: Send + Sync + 'static;
    /// Version negotiation error injected into the connection's error sum.
    type Error: From<VersionNegotiationError>
        + TransportClose
        + Error
        + Debug
        + Send
        + Sync
        + 'static;

    /// Returns the version used for the client's first Initial packet.
    fn original_version(args: &Self::ClientArgs) -> Self::Version;

    /// Lists all compatible target versions (necessarily including `original`,
    /// with no duplicates) for which the client pre-derives Initial receive
    /// keys before the negotiated version is locked.
    fn compatible_targets(
        original: Self::Version,
        args: &Self::ClientArgs,
    ) -> SmallVec<[Self::Version; 4]>;

    /// Returns whether this client attempt was initiated in response to an
    /// incompatible Version Negotiation packet ([RFC 9368 §2.2]).
    fn reacted_to_vn(args: &Self::ClientArgs) -> bool;

    /// Returns the `version_information` parameter to include in the client's
    /// transport parameters, if any.
    fn local_client(args: &Self::ClientArgs) -> Option<VersionInformation>;

    /// Selects the negotiated version on the server from the client's
    /// `original` Initial version and validated `peer_info`.
    ///
    /// When `peer_info` is `Some`, the caller has already verified
    /// `validate_for_sender(Role::Client)`.
    fn negotiate_server(
        args: &Self::ServerArgs,
        original: Self::Version,
        peer_info: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<Self::Version>, Self::Error>;

    /// Validates the negotiated version and server `version_information` on the
    /// client ([RFC 9368 §4], [RFC 9368 §8]).
    fn validate_client(
        args: &Self::ClientArgs,
        original: Self::Version,
        negotiated: Self::Version,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), Self::Error>;
}

/// Client arguments for [`OnlyV1`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1ClientArgs {
    /// Whether this attempt reacted to an incompatible Version Negotiation
    /// packet ([RFC 9368 §2.2]).
    pub reacted_to_vn: bool,
    /// Optional Supported Versions list from the triggering Version Negotiation
    /// packet.
    pub previous_vn_versions: Option<Vec<Version>>,
}

impl OnlyV1ClientArgs {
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

/// Server arguments for [`OnlyV1`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1ServerArgs;

/// Single-version QUIC v1 suite implementing Compatible Version Negotiation
/// (`0x11`) while interoperating with pure RFC 9000 v1 peers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnlyV1;

impl VersionSuite for OnlyV1 {
    type Version = V1;
    type Recognizer = V1;
    type ServerArgs = OnlyV1ServerArgs;
    type ClientArgs = OnlyV1ClientArgs;
    type Error = VersionNegotiationError;

    fn original_version(_: &Self::ClientArgs) -> V1 {
        V1
    }

    fn compatible_targets(original: V1, _: &Self::ClientArgs) -> SmallVec<[V1; 4]> {
        smallvec![original]
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        args.reacted_to_vn
    }

    fn local_client(_: &Self::ClientArgs) -> Option<VersionInformation> {
        Some(
            VersionInformation::new(V1_VERSION, vec![V1_VERSION])
                .expect("QUIC v1 version is non-zero"),
        )
    }

    fn negotiate_server(
        _: &Self::ServerArgs,
        original: V1,
        peer_info: Option<&VersionInformation>,
    ) -> Result<ServerNegotiation<V1>, VersionNegotiationError> {
        if let Some(vi) = peer_info {
            let chosen = vi.chosen_version();
            if chosen != V1_VERSION {
                return Err(VersionNegotiationError::ClientChosenVersionMismatch {
                    original: original.version(),
                    chosen,
                });
            }
            if !vi.available_versions().contains(&V1_VERSION) {
                return Err(VersionNegotiationError::NoCompatibleVersion {
                    original: original.version(),
                });
            }
        }
        Ok(ServerNegotiation {
            negotiated: V1,
            local_info: Some(
                VersionInformation::new(V1_VERSION, vec![V1_VERSION])
                    .expect("QUIC v1 version is non-zero"),
            ),
        })
    }

    fn validate_client(
        args: &Self::ClientArgs,
        _original: V1,
        negotiated: V1,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), VersionNegotiationError> {
        let Some(vi) = peer_info else {
            // Pure RFC 9000 v1 servers omit `version_information` (RFC 9368 §8).
            return Ok(());
        };
        let chosen = vi.chosen_version();
        if chosen != negotiated.version() {
            return Err(VersionNegotiationError::ServerChosenVersionMismatch {
                negotiated: negotiated.version(),
                chosen,
            });
        }
        if args.reacted_to_vn && !vi.available_versions().contains(&V1_VERSION) {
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
    use sakuya_wire_v1::role::Role;

    const V2_WIRE: Version = Version::new(0x6b33_43cf);

    #[test]
    fn only_v1_server_accepts_client_with_and_without_version_information() {
        let bare = OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, None).unwrap();
        assert_eq!(bare.negotiated, V1);
        assert_eq!(
            bare.local_info,
            Some(VersionInformation::new(V1_VERSION, vec![V1_VERSION]).unwrap())
        );

        let vi = VersionInformation::new(V1_VERSION, vec![V2_WIRE, V1_VERSION]).unwrap();
        vi.validate_for_sender(Role::Client).unwrap();
        let with_vi = OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, Some(&vi)).unwrap();
        assert_eq!(with_vi.negotiated, V1);
    }

    #[test]
    fn only_v1_server_rejects_mismatched_chosen_version() {
        let vi = VersionInformation::new(V2_WIRE, vec![V2_WIRE, V1_VERSION]).unwrap();
        let err = OnlyV1::negotiate_server(&OnlyV1ServerArgs, V1, Some(&vi)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::ClientChosenVersionMismatch { .. }
        ));
    }

    #[test]
    fn only_v1_client_allows_pure_v1_server_and_checks_vn_downgrade() {
        let no_vn = OnlyV1ClientArgs::new();
        OnlyV1::validate_client(&no_vn, V1, V1, None).unwrap();

        let bad_chosen = VersionInformation::new(V2_WIRE, vec![V1_VERSION]).unwrap();
        let err = OnlyV1::validate_client(&no_vn, V1, V1, Some(&bad_chosen)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);

        let reacted = OnlyV1ClientArgs::new()
            .with_reacted_to_vn(true)
            .with_previous_vn_versions(vec![V1_VERSION]);
        // Pure RFC 9000 v1 server (RFC 9368 §8).
        OnlyV1::validate_client(&reacted, V1, V1, None).unwrap();

        // Server sent version_information without v1 after client reacted to VN -> RFC 9368 §4.
        let empty_avail = VersionInformation::new(V1_VERSION, vec![]).unwrap();
        let err = OnlyV1::validate_client(&reacted, V1, V1, Some(&empty_avail)).unwrap_err();
        assert_eq!(err.code(), VERSION_NEGOTIATION_ERROR);
        assert!(matches!(
            err,
            VersionNegotiationError::DowngradeCheckNoSelectedVersion { .. }
        ));

        let valid_avail = VersionInformation::new(V1_VERSION, vec![V1_VERSION]).unwrap();
        OnlyV1::validate_client(&reacted, V1, V1, Some(&valid_avail)).unwrap();
    }

    #[test]
    fn error_maps_client_chosen_missing_to_transport_parameter_error() {
        let vi = VersionInformation::new(V1_VERSION, vec![]).unwrap();
        let missing = vi.validate_for_sender(Role::Client).unwrap_err();
        let err = VersionNegotiationError::from(missing);
        assert_eq!(err.code(), TransportParameterSpace::ERROR_CODE);
    }
}
