//! A pool that counts the blocks it allocates and reuses, observed through
//! [`ReclaimableBuffer`], since the counts of a [`RetiringPool`] are not
//! public.

use core::{
    cell::Cell,
    ops::{Deref, DerefMut},
};

use nitori_buffer::reclaimable::{
    ReclaimableBuffer, ReclaimableBufferPool,
    block::{ReclaimableBlock, ReclaimableSlice},
    retiring::RetiringPool,
};
use nitori_bytes::SplitToError;

use super::retiring_pool;

thread_local! {
    /// How many [`CountingBlock`]s of this thread exist, in a pool or not.
    static LIVE_BLOCKS: Cell<usize> = const { Cell::new(0) };
}

/// How many blocks the pools of this thread hold: the current and the
/// retired ones, not the slices cut from them.
pub(crate) fn live_blocks() -> usize {
    LIVE_BLOCKS.get()
}

/// What last happened to a block that the pool has not seen yet.
#[derive(Clone, Copy)]
enum Event {
    Allocated,
    Reclaimed,
}

/// A block that records that it was allocated, or reclaimed, until the pool
/// takes the record.
pub(crate) struct CountingBlock {
    block: ReclaimableBlock,
    event: Option<Event>,
}

impl ReclaimableBuffer for CountingBlock {
    type Slice = ReclaimableSlice;

    fn zeroed(size: usize) -> Self {
        LIVE_BLOCKS.set(LIVE_BLOCKS.get() + 1);
        Self {
            block: ReclaimableBlock::zeroed(size),
            event: Some(Event::Allocated),
        }
    }

    fn size(&self) -> usize {
        self.block.size()
    }

    fn split_to(&mut self, at: usize) -> Result<ReclaimableSlice, SplitToError> {
        self.block.split_to(at)
    }

    fn try_reclaim(&mut self) -> bool {
        let reclaimed = self.block.try_reclaim();
        if reclaimed {
            self.event = Some(Event::Reclaimed);
        }
        reclaimed
    }
}

impl Drop for CountingBlock {
    fn drop(&mut self) {
        LIVE_BLOCKS.set(LIVE_BLOCKS.get() - 1);
    }
}

impl Deref for CountingBlock {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.block
    }
}

impl DerefMut for CountingBlock {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.block
    }
}

/// The receive pool, counting how many blocks it has allocated and how
/// many times it has reused one.
pub(crate) struct CountedPool {
    pool: RetiringPool<CountingBlock>,
    pub(crate) allocated: usize,
    pub(crate) reclaimed: usize,
}

impl CountedPool {
    pub(crate) fn new() -> Self {
        Self {
            pool: retiring_pool(),
            allocated: 0,
            reclaimed: 0,
        }
    }
}

impl ReclaimableBufferPool for CountedPool {
    type Buffer = CountingBlock;

    fn room(&mut self) -> &mut CountingBlock {
        let block = self.pool.room();
        // A block is allocated or reclaimed only as the pool moves on to
        // it, and then it is returned at once: its event is the one just
        // now.
        match block.event.take() {
            Some(Event::Allocated) => self.allocated += 1,
            Some(Event::Reclaimed) => self.reclaimed += 1,
            None => {}
        }
        block
    }
}
