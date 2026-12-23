//! End-to-end UDP loopback tests for QUIC v2 (RFC 9369) and Compatible
//! Version Negotiation (RFC 9368) on `sakuya_endpoint_v1`.

#![cfg(target_os = "linux")]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod common;
use common::vn::*;

// ---- compositions and roles ----

struct ServerPureV1Comp;
struct ServerOnlyV2Comp;
struct ServerCompatComp;
struct ClientOnlyV2Comp;
struct ClientCompatComp;

sakuya_connection::composition!(impl Send for ServerPureV1Comp: ServerChoicesV1 => sakuya_v1_test_server);
sakuya_connection::composition!(impl Send for ServerOnlyV2Comp: server ServerChoicesV2, [OnlyV2Part]);
sakuya_connection::composition!(
    impl Send for ServerCompatComp: server ServerChoicesCompat,
    [CompatibleV1V2Part]
);

sakuya_connection::composition!(impl Send for ClientOnlyV2Comp: client ClientChoicesV2, [OnlyV2Part]);
sakuya_connection::composition!(
    impl Send for ClientCompatComp: client ClientChoicesCompat,
    [CompatibleV1V2Part]
);

type ServerPureV1 = AcceptingServer<ServerPureV1Comp, PartsPureV1, AeadAddressTokens<AwsLcBackend>>;
type ServerOnlyV2 = AcceptingServer<ServerOnlyV2Comp, PartsOnlyV2, AeadAddressTokens<AwsLcBackend>>;
type ServerCompat = AcceptingServer<ServerCompatComp, PartsCompat, AeadAddressTokens<AwsLcBackend>>;

type ClientOnlyV2 =
    ConnectingClient<ClientOnlyV2Comp, PartsOnlyV2, WatchedAddressTokens, ContinueOnRetry>;
type ClientCompat =
    ConnectingClient<ClientCompatComp, PartsCompat, WatchedAddressTokens, ContinueOnRetry>;

#[path = "version_negotiation_loopback/basic_and_compatible.rs"]
mod basic_and_compatible;
#[path = "version_negotiation_loopback/incompatible_vn.rs"]
mod incompatible_vn;
#[path = "version_negotiation_loopback/security_regressions.rs"]
mod security_regressions;
#[path = "version_negotiation_loopback/stateless_v2.rs"]
mod stateless_v2;
#[path = "version_negotiation_loopback/tokens_and_resumption.rs"]
mod tokens_and_resumption;
