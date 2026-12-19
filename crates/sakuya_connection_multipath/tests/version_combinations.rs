//! Multipath beside each other version of QUIC, over a real client and a
//! real server that each have two links: the packets of the version, on which
//! path they go and what comes of them. A target of its own, apart from the
//! combinations with the extensions of version 1 (`combinations.rs`), which
//! are built from the same fixture: with the four combinations in one target
//! the compiler needs more than 24 GiB.
//!
//! Every combination is a module of its own with its own parts, choices,
//! version and arguments (see `combinations/fixture.rs` for what a module
//! gives the pair it runs).
#![recursion_limit = "1024"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "support/ext_fixture.rs"]
mod ext_fixture;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
#[allow(unused_macros, reason = "only the routed-link driver is needed")]
#[path = "../../sakuya_connection/tests/common/native_link.rs"]
mod native_link;

use common::{TestClock, TestLink, TestLinkId, TestReceiver, advance_to, ms};
use fixtures::{CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, cid};

#[path = "support/connection_ids.rs"]
mod connection_ids;

#[path = "combinations/compatible_v1_v2.rs"]
mod compatible_v1_v2;
#[path = "combinations/v2.rs"]
mod v2;
