//! Each extension of version 1 beside multipath, over a real client and a
//! real server that each have two links: the frames of the extension, on
//! which path they go and what comes of them.
//!
//! Every combination is a module of its own with its own parts, choices
//! and arguments (see `combinations/fixture.rs` for what a module gives
//! the pair it runs), so that another combination is another module
//! beside them.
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
use sakuya_connection_multipath::{
    blocked::MultipathLocalConnectionIdStrategy, paths::MultipathConnectionIdFactory,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;

// The host's connection IDs for the paths the extension asks for: those
// each end is allowed to prepare once the handshake is confirmed.
impl MultipathConnectionIdFactory for common::TestConnectionIdFactory {
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId {
        if confirmed {
            peer_max.min(local_max)
        } else {
            PathId::ZERO
        }
    }
}

impl MultipathLocalConnectionIdStrategy<()> for common::TestLocalConnectionIds {
    fn next_sequence_number(&self) -> Option<VarInt> {
        common::TestLocalConnectionIds::next_sequence_number(self)
    }
}

#[path = "combinations/datagram.rs"]
mod datagram;
#[path = "combinations/reset_stream_at.rs"]
mod reset_stream_at;
