//! Version negotiation must start with the tag admitted by the endpoint.

#![cfg(target_os = "linux")]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

mod common;
use common::vn::*;

struct ClientPureV1Comp;

sakuya_connection::composition!(impl Send for ClientPureV1Comp: ClientChoicesV1 => sakuya_v1_test_client);

type ClientPureV1 =
    ConnectingClient<ClientPureV1Comp, PartsPureV1, WatchedAddressTokens, ContinueOnRetry>;

#[path = "version_negotiation_loopback/admitted_version.rs"]
mod admitted_version;
