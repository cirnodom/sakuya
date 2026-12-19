//! The host's connection IDs for the paths multipath asks for, for the test
//! targets that run a real client and a real server beside multipath.

use sakuya_connection_multipath::{
    blocked::MultipathLocalConnectionIdStrategy, paths::MultipathConnectionIdFactory,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::path_id::PathId;

use crate::common;

// Those each end is allowed to prepare once the handshake is confirmed.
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
