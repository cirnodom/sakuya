//! Byte limits shared across a routing domain. Queue counts and send
//! outcomes belong to the host's receiver and reply tasks.

/// Cumulative refusals at each receive limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DroppedInputCounts {
    /// The byte budget of registered inputs could not hold another datagram.
    pub incoming_queue_bytes_full: u64,
    /// The unclaimed byte budget could not hold another copy.
    pub unclaimed_bytes_full: u64,
    /// The destination connection's receive area could not hold a datagram.
    pub connection_receive_area_full: u64,
}
