//! Process the parts of a connection and the slots of its transport parameters.

use nitori_hetero::{
    list::{FullList, NonEmpty},
    sum::Sum0,
};
use sakuya_wire::parts::for_list_sum_shapes;

use crate::error::{ConnectionErrorPart, ConnectionErrorsIn, ErrorPrependMode, PrependPartError};

use super::{AcceptedZeroRttParametersIn, AcceptedZeroRttParametersPart, OverlaySlots};

type First<L> = <L as NonEmpty>::Head;
type Rest<L> = <L as NonEmpty>::Tail;

macro_rules! parameter_parts {
    (empty $empty_list:path, $empty_sum:path) => {
        impl<Full, Space> AcceptedZeroRttParametersIn<Full, Space, $empty_list> for $empty_list {
            fn check_accepted(_: &Space, _: &Space) -> Result<(), Sum0> {
                Ok(())
            }
        }

        impl OverlaySlots for $empty_list {
            fn overlay(&mut self, _: &Self) {}
        }
    };
    (segment $klist:ident::list::$list:ident, $ksum:ident::sum::$sum:ident;
        $r:ident $tail:ident, $s:ident $next:ident;
        $(($part:ident $pos:ident $slot:ident $variant:ident $idx:tt))+
    ) => {
        impl<$($part: Clone,)+ $r: FullList + OverlaySlots> OverlaySlots
            for $klist::list::$list<$(Option<$part>,)+ $r>
        {
            fn overlay(&mut self, over: &Self) {
                let $klist::list::$list($($slot,)+ $tail) = self;
                $(overlay_slot($slot, &over.$idx);)+
                let $klist::list::$list(.., over_tail) = over;
                $tail.overlay(over_tail);
            }
        }

        impl<Full, Space, $($part, $pos,)+ $r: FullList, $s: FullList>
            AcceptedZeroRttParametersIn<Full, Space, $klist::list::$list<$($pos,)+ $s>>
            for $klist::list::$list<$($part,)+ $r>
        where
            $klist::list::$list<$($pos,)+ $s>: NonEmpty,
            Self: NonEmpty<
                    Head: AcceptedZeroRttParametersPart<
                        Full,
                        Space,
                        First<$klist::list::$list<$($pos,)+ $s>>,
                    > + ConnectionErrorPart<Full>,
                    Tail: AcceptedZeroRttParametersIn<
                        Full,
                        Space,
                        Rest<$klist::list::$list<$($pos,)+ $s>>,
                    >,
                > + ConnectionErrorsIn<
                    Full,
                    ConnectionErrors = PrependPartError<
                        First<Self>,
                        Full,
                        <Rest<Self> as ConnectionErrorsIn<Full>>::ConnectionErrors,
                    >,
                >,
        {
            fn check_accepted(
                remembered: &Space,
                received: &Space,
            ) -> Result<(), Self::ConnectionErrors> {
                if let Err(error) = First::<Self>::check_accepted(remembered, received) {
                    return Err(
                        <<First<Self> as ConnectionErrorPart<Full>>::ErrorPrepend as ErrorPrependMode<_>>::inject_own::<
                            <Rest<Self> as ConnectionErrorsIn<Full>>::ConnectionErrors,
                        >(error),
                    );
                }
                <Rest<Self> as AcceptedZeroRttParametersIn<
                    Full,
                    Space,
                    Rest<$klist::list::$list<$($pos,)+ $s>>,
                >>::check_accepted(remembered, received)
                .map_err(
                    <<First<Self> as ConnectionErrorPart<Full>>::ErrorPrepend as ErrorPrependMode<_>>::inject_rest,
                )
            }
        }
    };
}

for_list_sum_shapes!(parameter_parts);

fn overlay_slot<T: Clone>(slot: &mut Option<T>, over: &Option<T>) {
    if let Some(parameter) = over {
        *slot = Some(parameter.clone());
    }
}
