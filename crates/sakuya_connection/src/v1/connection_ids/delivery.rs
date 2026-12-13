//! Bind a path's weak posting handle to the connection-wide ID issuer.

use crate::connection_id::local::{
    ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
};
use crate::v1::Choices;

/// The endpoint's weak handle for issuing connection IDs on a logical path.
/// A receiver and all its queue storage stay owned by the receiving component.
pub trait PathDelivery<R, C: ConnectionIdIssuer>: Sized + 'static {
    /// Make a fresh receive area while building an admitted additional path.
    /// A maker supporting only the initial path provides none.
    fn new_receiver(issuer: &C) -> Option<R>;

    /// Bind a weak posting handle to this path's receiver.
    fn for_receiver(receiver: &R) -> Self;

    /// Generate and register a new ID with this path's posting handle.
    ///
    /// # Errors
    ///
    /// The connection's generator permanently stopped issuing IDs.
    fn issue(
        &self,
        issuer: &mut C,
    ) -> Result<IssuedConnectionId<C::Registration>, ConnectionIdGenerationError>;
}

/// The initial path always uses the issuer's original destination. A maker
/// with no additional receivers cannot construct a second posting handle.
impl<R, C: ConnectionIdIssuer> PathDelivery<R, C> for () {
    fn new_receiver(_: &C) -> Option<R> {
        None
    }

    fn for_receiver(_: &R) -> Self {}

    fn issue(
        &self,
        issuer: &mut C,
    ) -> Result<IssuedConnectionId<C::Registration>, ConnectionIdGenerationError> {
        issuer.issue()
    }
}

pub(super) enum Destination<D> {
    Initial,
    AwaitingReceiver,
    Additional(D),
}

/// An event may borrow the connection's generator, but cannot redirect it.
#[doc(hidden)]
pub struct BoundIssuer<'a, T: Choices> {
    issuer: &'a mut T::ConnectionIdIssuer,
    delivery: Option<&'a T::PathDelivery>,
}

impl<D> Destination<D> {
    pub(super) fn bind<'a, T: Choices<PathDelivery = D>>(
        &'a self,
        issuer: &'a mut T::ConnectionIdIssuer,
    ) -> Option<BoundIssuer<'a, T>> {
        let delivery = match self {
            Self::Initial => None,
            Self::Additional(delivery) => Some(delivery),
            Self::AwaitingReceiver => return None,
        };
        Some(BoundIssuer { issuer, delivery })
    }
}

impl<T: Choices> ConnectionIdIssuer for BoundIssuer<'_, T> {
    type Registration = super::LocalConnectionIdRegistrationOf<T>;

    fn issue(
        &mut self,
    ) -> Result<IssuedConnectionId<Self::Registration>, ConnectionIdGenerationError> {
        match self.delivery {
            None => self.issuer.issue(),
            Some(delivery) => delivery.issue(self.issuer),
        }
    }
}
