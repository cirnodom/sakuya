//! Borrow the selected extension slot just as for the ordinary writer.

use super::{Application, frame::WriteWith};
use crate::{
    error::ConnectionErrorsOf,
    protocol::StreamResetsOf,
    share::PathKey,
    v1::{
        Choices, SendParametersOf, StreamSetFamilyOf,
        send::{
            SendTypes,
            writer_driver::{
                ExtensionFrameWriterBranch, ExtensionWriterLoan, SendPaths, V1FrameWriterLoan,
            },
        },
        send_planning::{ComponentPublishing, HostSendStrategyTypes, PublisherOf},
        sending::send_path::ApplicationFrameWriter,
        streams::{StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};
use nitori_driver::capability::DispatchBranch;

impl<'loan, T, P, E, B, Index, Slot, Item, Packet, Output, A, D>
    ApplicationFrameWriter<
        ExtensionFrameWriterBranch<B, Index>,
        V1FrameWriterLoan<'loan, T, P, E>,
        Item,
        Packet,
        Output,
    > for Application<A, D>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    E: nitori_hetero::list::At<Index, Item = Slot>,
    B: for<'a> WriteWith<
            Self,
            ExtensionWriterLoan<'a, PublisherOf<T, P>, Slot, SendPaths<'a, T, P>, PathKey<P>>,
            Item,
            Packet,
            Output,
        >,
    ExtensionFrameWriterBranch<B, Index>:
        DispatchBranch<V1FrameWriterLoan<'loan, T, P, E>, Item, Packet, Output>,
{
    fn write(
        &mut self,
        loan: &mut V1FrameWriterLoan<'loan, T, P, E>,
        item: Item,
        packet: Packet,
    ) -> Output {
        let mut extension = loan.lend_extension(|slots| slots.at_mut());
        B::write_with(&mut extension, self, item, packet)
    }
}
