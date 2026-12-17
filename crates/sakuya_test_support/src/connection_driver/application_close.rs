use core::cell::RefCell;

use sakuya_connection::{
    connection_driver::ConnectionDriver,
    prelude::*,
    v1::{
        ApplicationErrorOf,
        application_handles::connection::{ConnectionAccess, ConnectionHandle},
    },
};

use super::ended::BorrowedConnection;

/// Ask the connection of `driver` to close with `error`, as the
/// application's connection handle does: the reason is written at once,
/// and the rest of the close goes on in the driver's next poll.
pub fn close<C>(driver: &mut ConnectionDriver<C>, error: ApplicationErrorOf<C::Choices>)
where
    C: ConnectionAccess,
{
    let cell = RefCell::new(driver);
    ConnectionHandle::new(BorrowedConnection(&cell)).close(error);
}
