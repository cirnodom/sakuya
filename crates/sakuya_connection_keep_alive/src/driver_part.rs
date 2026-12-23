//! The part's place in the connection's driver, where it adds nothing.

use core::marker::PhantomData;

use nitori_driver::{component::Part as DriverPart, id::Numbered, nitori_hetero::List};
use sakuya_connection::{
    error::ConnectionErrorsOf, share::LogicalPathKeys, start::PartStarts, v1::Choices,
};

use crate::Part;

/// The part in a driver composition.
#[doc(hidden)]
pub struct KeepAliveDriverPart<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for KeepAliveDriverPart<T, P> {
    type Number = <Part as Numbered>::Number;
}

nitori_driver::part! {
    pub impl<T, P, L> DriverPart<L> for KeepAliveDriverPart<T, P>
    where
        T: Choices,
        P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    {
        type Args = ();
        type Contributions = List![];
        components [];
    }
}

/// What `sakuya_connection::composition!` writes for the part: a driver part
/// that writes no frames and keeps nothing of the packets sent. The hidden
/// macro of [`Part`].
#[doc(hidden)]
#[macro_export]
macro_rules! __keep_alive_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {
            use $crate::driver_declarations::*;
        } [KeepAliveDriverPart<Choices, Protocol>] [empty] []] }
    };
}
