use core::cell::RefCell;

use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorsOf,
    prelude::*,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        ApplicationErrorOf, Choices,
        application_handles::connection::{ConnectionAccess, ConnectionHandle},
    },
};

use super::ended::BorrowedConnection;

/// Ask the connection of `driver` to close with `error`, as the
/// application's connection handle does: the reason is written at once,
/// and the rest of the close goes on in the driver's next poll.
pub fn close<Q, T, L>(driver: &mut ConnectionDriver<Q>, error: ApplicationErrorOf<T>)
where
    Q: ConnectionAccess<T, L> + ConnectionComposition<Choices = T, Protocol = L>,
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    let cell = RefCell::new(driver);
    ConnectionHandle::<T, L, _>::new(BorrowedConnection(&cell)).close(error);
}
