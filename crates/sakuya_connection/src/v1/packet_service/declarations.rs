//! Name the two precise loans used for synchronous packet operations.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_packet_operations {
    (@packet_operations []; $($rest:tt)*) => {};
    (
        @packet_operations [[host]]; [$q:ty] [[$($g_decl_trail:tt)*] [$($g_args:tt)*]];
        [$choices:ident, $protocol:ident];
        parts [$([$($driver:tt)+] [$part:ty]),+ $(,)?];
        own [$($own:tt)+]; tokens [$($tokens:tt)+]; early [$($early:tt)+];
    ) => {
        $crate::__v1_native_calls! { @compat_marker [[$($g_decl_trail)*]] PacketOperations [$q]; }
        impl<$($g_decl_trail)*> $crate::v1::packet_service::PacketOperations for PacketOperations $($g_args)* {
            type Receive = $crate::v1::driver_declarations::V1ReceiveCapability<
                $choices, $protocol, $($own)+, $($tokens)+, $($early)+,
                FrameDispatchCapability $($g_args)*, FrameFeedbackCapability $($g_args)*,
            >;
            type Send = SendPathCapability $($g_args)*;
            type ReceivePosition = $crate::composition::__private::nitori_driver::call::CallPosition<
                $q, kind::LogicalPath<$choices,$protocol>,
                $crate::v1::input::driver::ReceiveLogicalPathWithNeeds<
                    $choices,$protocol,BasePartIndex,BasePartIndex,Self::Receive
                >,
            >;
            type SendPosition = $crate::composition::__private::nitori_driver::call::CallPosition<
                $q, kind::LinkPath<$choices,$protocol>,
                $crate::v1::sending::send_path::SendLinkPathWithNeeds<
                    $choices,$protocol,SentStateOf<$choices,$protocol>,BasePartIndex,Self::Send
                >,
            >;
            type Input = $crate::v1::input::driver::ReceiveExchange<$choices, $protocol>;
            type Output = $crate::v1::sending::send_path::SendExchange<
                $choices,$protocol,SentStateOf<$choices,$protocol>,
            >;

            fn execute(
                operation: $crate::v1::packet_service::PacketWork<'_, '_, Self>,
            ) {
                use $crate::v1::packet_service::PacketWork;
                match operation {
                    PacketWork::Receive(view,input) => input.process::<BasePartIndex,BasePartIndex>(view),
                    PacketWork::Send(view,output) => output.process::<BasePartIndex>(view),
                }
            }
        }

        impl<X: 'static, $($g_decl_trail)*> $crate::v1::packet_service::ExecuteWith<X>
            for PacketOperations $($g_args)*
        where
            for<'a> $crate::v1::packet_service::ReceiveLoan<'a, Self>:
                $crate::v1::input::driver::ReceivePathPhases<$choices, $protocol>
                + $crate::v1::receive::process_driver::DispatchWith<
                    $choices,$protocol,$crate::v1::packet_service::Attached<X>>,
            for<'a> $crate::v1::packet_service::SendLoan<'a, Self>:
                $crate::v1::sending::send_path::FillWith<
                    $choices,$protocol,SentStateOf<$choices,$protocol>,
                    $crate::v1::packet_service::Attached<X>>,
        {
            fn execute_with(
                work:$crate::v1::packet_service::PacketWork<'_, '_, Self>,
                application:&mut $crate::v1::packet_service::Attached<X>,
            ){
                use $crate::v1::packet_service::PacketWork;
                match work {
                    PacketWork::Receive(view,input) =>
                        input.process_with::<BasePartIndex,BasePartIndex,_>(view,application),
                    PacketWork::Send(view,output) =>
                        output.process_with::<BasePartIndex,_>(view,application),
                }
            }
        }

        impl<X, $($g_decl_trail)*> $crate::v1::receive::process_driver::DispatchFramesWith<$choices,$protocol,X>
            for FrameDispatchCapability $($g_args)*
        where
            $(
                for<'f, 'd> X: $crate::v1::packet_service::frame::ApplicationFrameReceiver<
                    $crate::composition::__private::nitori_driver::capability::ContributionOf<
                        $($driver)+,FrameReceivers,$q>,
                    <$part as ::sakuya_wire_v1::frame::set::FrameSetPart>::Run<&'f [u8]>,
                    (&'d $crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices,$protocol>,
                    >, bool),
                    ::core::result::Result<(), $crate::error::ConnectionErrorOf<$protocol>>,
                >,
            )+
        {
            fn dispatch_with<I: $crate::composition::__private::nitori_driver::need::Pos>(
                loan:&mut Self::Object<'_, I>,
                application:&mut X,
                frame: <$protocol as ::sakuya_wire_v1::frame::set::FrameSet>::Run<&[u8]>,
                facts:(
                    &$crate::dispatch::DispatchFacts<
                        $crate::clock::InstantOf<$choices>,
                        $crate::share::LinkPathIdentifierOf<$choices,$protocol>,
                    >, bool,
                ),
            )->::core::result::Result<(), $crate::error::ConnectionErrorOf<$protocol>> {
                use $crate::composition::__private::nitori_driver::capability::ContributionOf;
                <$crate::composition::__private::nitori_driver::need::Sequential<'_,_,_,_>
                    as $crate::v1::driver_declarations::DispatchParts<
                        $crate::composition::__private::nitori_driver::nitori_hetero::List![
                            $($crate::v1::packet_service::frame::WithApplication<
                                ContributionOf<$($driver)+, FrameReceivers, $q>
                            >),+
                        ],
                        FrameReceivers,
                        _, _, _,
                    >
                >::dispatch_parts(loan.steps.reborrow(), frame, (facts,application))
            }
        }
    };
}
