//! Compatible version negotiation between QUIC v1 and v2.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "2048"]

mod common;
#[path = "compatible_versions/handshake_versions.rs"]
mod handshake_versions;
#[path = "compatible_versions/protocol_boundaries.rs"]
mod protocol_boundaries;
#[path = "compatible_versions/resumption_isolation.rs"]
mod resumption_isolation;
#[path = "compatible_versions/security_regressions.rs"]
mod security_regressions;
mod vn_pair;

use sakuya_connection_v2::{CompatibleV1V2, CompatibleV1V2Part};
use sakuya_wire::parts::List;

use common::{ClientChoices, ServerChoices};

struct CompatibleClientHost;
struct CompatibleServerHost;
type CompatibleProtocol = List![CompatibleV1V2Part];

sakuya_connection::composition!(impl for CompatibleClientHost: client ClientChoices, [CompatibleV1V2Part]);
sakuya_connection::composition!(
    impl for CompatibleServerHost: server ServerChoices,
    [sakuya_connection_version_negotiation::Part<CompatibleV1V2>]
);
