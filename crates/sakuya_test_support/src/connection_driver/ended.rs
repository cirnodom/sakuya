use core::cell::RefCell;

use nitori_driver::{driver::Lend, nitori_hetero::List};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandle, ConnectionHandleRemainsOf},
            entry::{ConnectionEnded, ConnectionLoan},
        },
    },
};
use sakuya_stream_v1::connection::CloseReason;

/// A connection driver a test holds itself, borrowed for one entry
/// (`BorrowedConnection`).
pub(super) struct BorrowedConnection<'c, 'd, D>(pub(super) &'c RefCell<&'d mut D>);

impl<D> Clone for BorrowedConnection<'_, '_, D> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<D> SharedConnection for BorrowedConnection<'_, '_, D> {
    type Driver = D;

    fn with<R>(&self, op: impl FnOnce(&mut D) -> R) -> R {
        op(&mut self.0.borrow_mut())
    }
}

/// How the connection of `driver` ended, and what its handle's state kept,
/// read through the connection's entry by `read` once its tree ended;
/// `None` while the tree runs.
pub fn once_ended<Q, T, L, R>(
    driver: &mut ConnectionDriver<Q>,
    read: impl FnOnce(ConnectionEnded<'_, CloseCauseOf<T, L>, ConnectionHandleRemainsOf<T, L>>) -> R,
) -> Option<R>
where
    Q: ConnectionAccess<T, L>
        + ConnectionComposition<Choices = T, Protocol = L>
        + Lend<kind::Connection<T, L>, List![]>,
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    let cell = RefCell::new(driver);
    ConnectionHandle::<T, L, _>::new(BorrowedConnection(&cell))
        .lend_connection::<List![], ConnectionHandleRemainsOf<T, L>, _>(|loan| match loan {
            ConnectionLoan::Live(_) => None,
            ConnectionLoan::Ended(ended) => Some(read(ended)),
        })
}

/// The reason the connection of `driver` closed for, read through the
/// connection's entry once its tree ended; `None` while the tree runs.
pub fn closed<Q, T, L>(driver: &mut ConnectionDriver<Q>) -> Option<CloseReason<CloseCauseOf<T, L>>>
where
    Q: ConnectionAccess<T, L>
        + ConnectionComposition<Choices = T, Protocol = L>
        + Lend<kind::Connection<T, L>, List![]>,
    T: Choices,
    L: LogicalPathKeys + PartStarts<T, L> + ConnectionErrorsOf + 'static,
{
    once_ended(driver, |ended| ended.reason)
}
