//! Whether a socket may have dropped messages without saying so.

/// How much room the messages of a socket take in its receive buffer.
#[derive(Clone, Copy, Debug)]
pub(super) struct MessageRoom {
    /// The most bytes one message has.
    pub(super) largest: usize,
    /// The bytes that each takes besides its own.
    pub(super) besides: usize,
    /// The least room one takes. The kernel also limits the memory that holds the
    /// messages, to eight times the size of the buffer, and a short message takes
    /// more of that than its bytes.
    pub(super) least: usize,
}

/// How much of a socket's receive buffer has been in use since it was last empty,
/// at most. The kernel drops a message that has no room there and tells nobody,
/// so this is the only sign of it.
///
/// It counts everything read from one time the socket was empty to the next, as
/// if it had all been there at once. That can suspect a loss that was none, where
/// more came while the socket was read, but it misses none.
#[derive(Debug)]
pub(super) struct Backlog {
    capacity: usize,
    messages: MessageRoom,
    taken: usize,
}

impl Backlog {
    /// For a socket whose receive buffer has `capacity` bytes.
    pub(super) fn new(capacity: usize, messages: MessageRoom) -> Self {
        Self {
            capacity,
            messages,
            taken: 0,
        }
    }

    /// A message of `length` bytes was read.
    pub(super) fn took(&mut self, length: usize) {
        let MessageRoom { besides, least, .. } = self.messages;
        self.taken = self.taken.saturating_add((length + besides).max(least));
    }

    /// The socket is empty. Whether a message may have found no room since it last
    /// was.
    pub(super) fn emptied(&mut self) -> bool {
        let taken = core::mem::take(&mut self.taken);
        let largest = self.messages.largest + self.messages.besides;
        taken.saturating_add(largest) > self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::macos::{network_events, routing_socket};

    const MESSAGES: MessageRoom = MessageRoom {
        largest: 90,
        besides: 10,
        least: 0,
    };

    #[test]
    fn messages_may_be_lost_once_the_largest_has_no_room_beside_those_read() {
        let mut backlog = Backlog::new(1000, MESSAGES);
        backlog.took(490);
        backlog.took(390);
        assert!(!backlog.emptied());
        backlog.took(490);
        backlog.took(391);
        assert!(backlog.emptied());
    }

    #[test]
    fn a_short_message_takes_the_least_room() {
        let messages = MessageRoom {
            least: 300,
            ..MESSAGES
        };
        let mut backlog = Backlog::new(1000, messages);
        for _ in 0..3 {
            backlog.took(1);
        }
        assert!(!backlog.emptied());
        for _ in 0..4 {
            backlog.took(1);
        }
        assert!(backlog.emptied());
    }

    #[test]
    fn what_was_read_before_the_socket_was_empty_no_longer_counts() {
        let mut backlog = Backlog::new(1000, MESSAGES);
        for _ in 0..3 {
            backlog.took(800);
            assert!(!backlog.emptied());
        }
    }

    #[test]
    fn a_buffer_smaller_than_the_largest_message_may_always_lose_one() {
        assert!(Backlog::new(99, MESSAGES).emptied());
        assert!(!Backlog::new(100, MESSAGES).emptied());
    }

    /// How many messages of `length` bytes a buffer of `capacity` holds without
    /// any doubt.
    fn holds(capacity: usize, messages: MessageRoom, length: usize) -> usize {
        let fits = |count: &usize| {
            let mut backlog = Backlog::new(capacity, messages);
            for _ in 0..*count {
                backlog.took(length);
            }
            !backlog.emptied()
        };
        (1..).take_while(fits).count()
    }

    #[test]
    fn the_buffer_the_routing_socket_starts_with_holds_few_messages() {
        // A message about an interface has 112 bytes, and one about an address
        // fewer.
        assert_eq!(holds(8 << 10, routing_socket::ROOM, 112), 15);
        assert_eq!(holds(1 << 20, routing_socket::ROOM, 112), 2725);
        assert_eq!(holds(1 << 20, network_events::ROOM, 48), 16_376);
    }
}
