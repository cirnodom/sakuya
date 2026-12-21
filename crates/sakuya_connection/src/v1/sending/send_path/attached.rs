//! Attach a short application borrow to the composition's existing writer
//! loan. Keep the same list of branches, packet positions and summaries.

use crate::{
    frame_source::driver::FrameWritePlans,
    v1::{
        packet_service::Attached,
        send::writer_driver::{ExtensionFrameWriterBranch, FormalWriteV1Frames},
    },
};
use core::marker::PhantomData;
use nitori_driver::capability::DispatchBranch;

/// A single selected frame source. Forward unhandled items to
/// `Branch::run(loan, item, packet)` with the same writer and recorder.
#[doc(hidden)]
pub trait ApplicationFrameWriter<Branch, Loan, Item, Packet, Output>
where
    Branch: DispatchBranch<Loan, Item, Packet, Output>,
{
    fn write(&mut self, loan: &mut Loan, item: Item, packet: Packet) -> Output;
}

pub(super) trait Attach<Q: FrameWritePlans<P>, P> {
    type Plans: FrameWritePlans<P>;

    fn attach<'a>(
        &'a mut self,
        writer: Q::Loan<'a>,
    ) -> <Self::Plans as FrameWritePlans<P>>::Loan<'a>;

    fn writer<'b, 'a: 'b>(
        loan: &'b mut <Self::Plans as FrameWritePlans<P>>::Loan<'a>,
    ) -> &'b mut Q::Loan<'a>;
}

impl<Q: FrameWritePlans<P>, P> Attach<Q, P> for () {
    type Plans = Q;

    fn attach<'a>(&'a mut self, writer: Q::Loan<'a>) -> Q::Loan<'a> {
        writer
    }

    fn writer<'b, 'a: 'b>(loan: &'b mut Q::Loan<'a>) -> &'b mut Q::Loan<'a> {
        loan
    }
}

pub(super) struct Plans<Q, X>(PhantomData<fn() -> (Q, X)>);

pub(super) struct WithApplication<'a, L, X> {
    writer: L,
    application: &'a mut X,
}

impl<P, Q: FrameWritePlans<P>, X: 'static> FrameWritePlans<P> for Plans<Q, X> {
    type Branches = Q::Branches;
    type Loan<'a> = WithApplication<'a, Q::Loan<'a>, X>;
}

impl<P, Q: FrameWritePlans<P>, X: 'static> Attach<Q, P> for Attached<X> {
    type Plans = Plans<Q, X>;

    fn attach<'a>(&'a mut self, writer: Q::Loan<'a>) -> WithApplication<'a, Q::Loan<'a>, X> {
        WithApplication {
            writer,
            application: &mut self.0,
        }
    }

    fn writer<'b, 'a: 'b>(
        loan: &'b mut WithApplication<'a, Q::Loan<'a>, X>,
    ) -> &'b mut Q::Loan<'a> {
        &mut loan.writer
    }
}

// BaseFrameWriterBranch already forwards to the formal contribution.
// Empty branches are uninhabited and need no application operation.
macro_rules! attach_branch {
    ($branch:ident<$($parameter:ident),+>) => {
        impl<$($parameter,)+ L, X, Item, Packet, Output>
            DispatchBranch<WithApplication<'_, L, X>, Item, Packet, Output>
            for $branch<$($parameter),+>
        where
            Self: DispatchBranch<L, Item, Packet, Output>,
            X: ApplicationFrameWriter<Self, L, Item, Packet, Output>,
        {
            fn run(
                loan: &mut WithApplication<'_, L, X>,
                item: Item,
                packet: Packet,
            ) -> Output {
                <X as ApplicationFrameWriter<Self, L, Item, Packet, Output>>::write(
                    loan.application, &mut loan.writer, item, packet,
                )
            }
        }
    };
}

attach_branch!(FormalWriteV1Frames<T, P, O, N>);
attach_branch!(ExtensionFrameWriterBranch<B, Index>);
