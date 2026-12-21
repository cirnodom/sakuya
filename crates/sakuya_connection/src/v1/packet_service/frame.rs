//! Route a frame to a selected implementation with just the contribution's
//! declared view. The decoded frame stays borrowed from the input packet.

use crate::dispatch::FrameReceivers;
use core::marker::PhantomData;
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Pos, View},
};

/// Process an individual frame at its existing contribution's position.
#[doc(hidden)]
pub trait ApplicationFrameReceiver<C, Item, Arg, R>
where
    C: Contribute<FrameReceivers>,
{
    fn receive<I: Pos>(&mut self, fields: View<'_, C::Needs, I>, item: Item, arg: Arg) -> R;
}

/// Reuse the ordinary dispatch plan while passing a short application
/// borrow to the one contribution selected by the frame.
#[doc(hidden)]
pub struct WithApplication<C>(PhantomData<fn() -> C>);

impl<C: Contribute<FrameReceivers>> Contribute<FrameReceivers> for WithApplication<C> {
    type Needs = C::Needs;
}

impl<C, Item, Arg, R, X> DispatchRun<FrameReceivers, Item, (Arg, &mut X), R> for WithApplication<C>
where
    C: Contribute<FrameReceivers>,
    X: ApplicationFrameReceiver<C, Item, Arg, R>,
{
    fn dispatch_run<I: Pos>(
        fields: View<'_, Self::Needs, I>,
        item: Item,
        (arg, application): (Arg, &mut X),
    ) -> R {
        application.receive::<I>(fields, item, arg)
    }
}

/// A protocol contribution that can also receive a frame with application
/// state selected by the current owner.
#[doc(hidden)]
pub trait ReceiveWith<X, Item, Arg, R>: Contribute<FrameReceivers> {
    fn receive_with<I: Pos>(
        view: View<'_, Self::Needs, I>,
        application: &mut X,
        item: Item,
        arg: Arg,
    ) -> R;
}

impl<C, S, D, Item, Arg, R> ApplicationFrameReceiver<C, Item, Arg, R> for super::Application<S, D>
where
    C: ReceiveWith<Self, Item, Arg, R>,
{
    fn receive<I: Pos>(&mut self, fields: View<'_, C::Needs, I>, item: Item, arg: Arg) -> R {
        C::receive_with::<I>(fields, self, item, arg)
    }
}

/// The frame writer borrows the same slot, paths and packet as its ordinary
/// branch. The application is available only to this invocation.
#[doc(hidden)]
pub trait WriteWith<X, Loan, Item, Packet, Output> {
    fn write_with(loan: &mut Loan, application: &mut X, item: Item, packet: Packet) -> Output;
}
