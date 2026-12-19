//! `[v1 and v2 compatible, multipath]`: the client begins in version 1 and
//! both ends negotiate version 2 within the handshake (compatible version
//! negotiation), and multipath; then path one's 1-RTT packets are protected
//! with the keys of version 2 and opened by the peer (see
//! [`version_paths`]).
//!
//! The parts end with the external part the claims of paths need; see
//! [`fixture`].

use sakuya_connection::v1;
use sakuya_connection_multipath as multipath;
use sakuya_connection_multipath::application::ReadPathStatuses as _;
use sakuya_connection_v2::{
    CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs,
};
use sakuya_connection_version_negotiation::VnConnectionArgs;
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_wire::parts::List;
use sakuya_wire_v1::{
    connection_id::ConnectionId, encryption_level::EncryptionLevel, header::VERSION as V1_VERSION,
    role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;

use self::{
    fixture::{PATH_ONE, Wire},
    version_paths::{Seen, long_headers, seen},
};
use crate::{
    Routing, TestReceiver, common,
    ext_fixture::{ExtChoices, mock_ext},
    fixtures::{ClientEngine, ServerEngine},
};

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the tests of the versions on the types of its own"
)]
#[path = "version_paths.rs"]
mod version_paths;

type ClientChoices =
    ExtChoices<v1::Client<ClientEngine, common::TestTokenSink, v1::retry::ContinueOnRetry>>;
type ServerChoices = ExtChoices<v1::Server<ServerEngine, common::TestNewTokenIssuer>>;

type Parts = List![CompatibleV1V2Part, multipath::Part, mock_ext::Part];

struct ClientComp;
sakuya_connection::composition!(
    impl for ClientComp: client ClientChoices,
    [CompatibleV1V2Part, multipath::Part, mock_ext::Part]
);
struct ServerComp;
sakuya_connection::composition!(
    impl for ServerComp: server ServerChoices,
    [CompatibleV1V2Part, multipath::Part, mock_ext::Part]
);

/// The version of the packet protection: version 1 or version 2, as the
/// negotiation goes.
type Version = V1OrV2;
/// What recognizes the versions of long headers.
type Recognizer = V1OrV2Recognizer;

/// A routing domain for `ids`, over connection IDs of the `lengths`, that
/// matches the long headers of both versions.
fn routing(ids: &[ConnectionId], lengths: &[usize]) -> (Routing<Recognizer>, TestReceiver) {
    Routing::with_recognizer(ids, lengths, V1OrV2Recognizer, [V1_VERSION, V2_VERSION])
}

/// The client's first arguments: those of version 1, and the client's of
/// the compatible negotiation: it begins in version 1 and takes either.
fn client_head(
    base: v1::ConnectionArgs<ClientChoices, Parts, Version>,
) -> VnConnectionArgs<ClientChoices, Parts, CompatibleV1V2> {
    let args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2])
        .expect("version 1 is among the versions");
    VnConnectionArgs::client(base, args)
}

/// The server's first arguments: those of version 1, and the server's of
/// the compatible negotiation: the client began in version 1, and the
/// server prefers version 2.
fn server_head(
    base: v1::ConnectionArgs<ServerChoices, Parts, Version>,
) -> VnConnectionArgs<ServerChoices, Parts, CompatibleV1V2> {
    let args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1])
        .expect("the versions are not empty");
    VnConnectionArgs::server(base, V1OrV2::V1, args)
}

/// The argument list: those of the version and of multipath, and those of
/// the external part.
macro_rules! arguments {
    ($head:expr, $multipath:expr, $role:expr) => {
        nitori_driver::nitori_hetero::list![$head, $multipath, ()]
    };
}

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the fixture on the types of its own"
)]
#[path = "fixture.rs"]
mod fixture;

/// The client began in version 1 and both ends went to version 2 within the
/// handshake: the client's first packet is a version 1 Initial, the packets
/// with a long header it sent after that and all that the server sent are of
/// version 2, each end sent such packets of the Initial and of the Handshake
/// level, and path one is open, so that multipath was negotiated.
#[test]
fn the_client_begins_in_version_one_and_both_ends_go_to_version_two_and_negotiate_multipath() {
    let wire = Wire::open(8);
    assert!(wire.net.client.path_statuses(PATH_ONE).is_some());
    assert!(wire.net.server.path_statuses(PATH_ONE).is_some());

    let client = long_headers(Role::Client);
    let server = long_headers(Role::Server);
    // The client's version 1 packets are the first flight, which it sent
    // before it knew the server's choice.
    let first_flight = client
        .iter()
        .take_while(|(_, version)| *version == V1_VERSION.get())
        .count();
    assert!(
        first_flight > 0
            && client[..first_flight]
                .iter()
                .all(|(level, _)| *level == EncryptionLevel::Initial),
        "the client did not begin with version 1 Initial packets: {client:?}"
    );
    for (role, packets) in [
        (Role::Client, &client[first_flight..]),
        (Role::Server, &server[..]),
    ] {
        for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
            assert!(
                packets.contains(&(level, V2_VERSION.get())),
                "{role:?} sent no {level:?} packet of version 2: {packets:?}"
            );
        }
        assert!(
            packets
                .iter()
                .all(|(_, version)| *version == V2_VERSION.get()),
            "{role:?} sent a long header of version 1 after the switch: {packets:?}"
        );
    }
}
