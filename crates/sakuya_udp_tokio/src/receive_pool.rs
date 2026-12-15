//! The blocks the reader reads the socket into, reused once no datagram cut
//! from them is left.

#[cfg(not(test))]
use nitori_buffer::reclaimable::block::ReclaimableBlock;
use nitori_buffer::reclaimable::{ReclaimableBuffer, retiring::RetiringPool};

use crate::sys;

#[cfg(test)]
mod counted;

/// The bytes of a block: several receives share one.
pub(crate) const BLOCK_SIZE: usize = 4 * sys::RECEIVE_SIZE;

/// How many used-up blocks the pool keeps to reuse; when one more is used
/// up, the oldest is let go, and freed with its last datagram.
const MAX_RETIRED_BLOCKS: usize = 4;

/// The blocks the reader reads into.
///
/// Each receive reads into the front of the current block, and the
/// datagrams read are split off it: a datagram queued for a link is a slice
/// of the block. When the block has less than a receive's room
/// ([`sys::RECEIVE_SIZE`]) left, the pool moves on to a block none of whose
/// slices is left, reclaimed whole, or else allocates one; of the blocks
/// used up, it keeps at most [`MAX_RETIRED_BLOCKS`] to reuse. A test pool
/// also counts the blocks it allocates and reuses.
#[cfg(not(test))]
pub(crate) type ReceivePool = RetiringPool<ReclaimableBlock>;
#[cfg(test)]
pub(crate) type ReceivePool = counted::CountedPool;

/// A pool with no block yet: the first receive allocates one.
pub(crate) fn new_receive_pool() -> ReceivePool {
    #[cfg(not(test))]
    return retiring_pool();
    #[cfg(test)]
    return counted::CountedPool::new();
}

/// A pool of blocks of [`BLOCK_SIZE`] bytes that has room for a receive in
/// each block it reads into and keeps [`MAX_RETIRED_BLOCKS`] used-up ones.
fn retiring_pool<B: ReclaimableBuffer>() -> RetiringPool<B> {
    RetiringPool::new(BLOCK_SIZE, sys::RECEIVE_SIZE, MAX_RETIRED_BLOCKS)
        // The room of a receive is a quarter of a block: `new` fails only
        // when the room exceeds the block.
        .expect("a block holds the room of a receive")
}

#[cfg(test)]
mod tests;
