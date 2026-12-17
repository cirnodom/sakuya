//! QUIC v2 handshakes with conforming and malformed peers.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "2048"]

mod common;
#[path = "v2/handshake_versions.rs"]
mod handshake_versions;
#[path = "v2/protocol_boundaries.rs"]
mod protocol_boundaries;
mod vn_pair;

use sakuya_connection_v2::{OnlyV2, OnlyV2Part};
use sakuya_connection_version_negotiation as vn;
use sakuya_wire::parts::List;

use common::{ClientChoices, ServerChoices};
use protocol_boundaries::{BadClientViV2, BadServerViV2};

struct OnlyV2ClientHost;
struct OnlyV2ServerHost;
type OnlyV2Protocol = List![OnlyV2Part];

sakuya_connection::composition!(impl for OnlyV2ClientHost: client ClientChoices, [OnlyV2Part]);
sakuya_connection::composition!(
    impl for OnlyV2ServerHost: server ServerChoices,
    [sakuya_connection_version_negotiation::Part<OnlyV2>]
);

struct BadServerHost;
sakuya_connection::composition!(impl for BadServerHost: server ServerChoices, [vn::Part<BadServerViV2>]);
struct BadClientHost;
sakuya_connection::composition!(impl for BadClientHost: client ClientChoices, [vn::Part<BadClientViV2>]);
