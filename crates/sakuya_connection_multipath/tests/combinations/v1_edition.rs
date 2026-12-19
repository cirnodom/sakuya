//! Version 1 alone as the version a combination runs: what
//! [`fixture`](crate::datagram) asks of the version's edition, as it is for
//! the arguments, the routing and the long headers of version 1.

use sakuya_connection::{share::LogicalPathKeys, v1};
use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};

use crate::{Routing, TestReceiver};

/// The version of the packet protection.
pub(crate) type Version = V1;

/// What recognizes the versions of long headers.
pub(crate) type Recognizer = V1;

/// A routing domain for `ids`, over connection IDs of the `lengths`, that
/// matches the long headers of version 1.
pub(crate) fn routing(ids: &[ConnectionId], lengths: &[usize]) -> (Routing, TestReceiver) {
    Routing::with_id_lengths(ids, lengths)
}

/// The first of the client's argument lists: the arguments of version 1.
pub(crate) fn client_head<T: v1::Choices, P: LogicalPathKeys>(
    base: v1::ConnectionArgs<T, P>,
) -> v1::ConnectionArgs<T, P> {
    base
}

/// The first of the server's argument lists: the arguments of version 1.
pub(crate) fn server_head<T: v1::Choices, P: LogicalPathKeys>(
    base: v1::ConnectionArgs<T, P>,
) -> v1::ConnectionArgs<T, P> {
    base
}
