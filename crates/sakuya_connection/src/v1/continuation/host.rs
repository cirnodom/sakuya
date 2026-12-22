//! The task that owns the transport may hold it directly or through a
//! shared driver. Either way the borrow ends before the application waits.

use crate::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    shared::{SharedConnection, SharedConnectionDriver, borrow},
};

mod sealed {
    pub trait Owner {}
}

/// A direct or shared driver that can be moved across a layer boundary.
pub trait DriverOwner: sealed::Owner {
    /// The protocol composition that stays fixed through each handoff.
    type Composition: ConnectionComposition;
    /// Borrow this driver's connection for the duration of one operation.
    fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> O,
    ) -> O;
}

impl<C: ConnectionComposition> sealed::Owner for ConnectionDriver<C> {}
impl<C: ConnectionComposition> DriverOwner for ConnectionDriver<C> {
    type Composition = C;
    fn with_driver<O>(&mut self, op: impl FnOnce(&mut ConnectionDriver<C>) -> O) -> O {
        op(self)
    }
}

impl<S: SharedConnection> sealed::Owner for SharedConnectionDriver<S> {}
impl<S: SharedConnection> DriverOwner for SharedConnectionDriver<S> {
    type Composition = S::Composition;
    fn with_driver<O>(&mut self, op: impl FnOnce(&mut ConnectionDriver<S::Composition>) -> O) -> O {
        borrow(self.connection(), op)
    }
}
