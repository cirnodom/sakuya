//! The application's close request and whether the link accepted a datagram.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Cap, Mut, Pos, SequentialNeeds, View, WakerOf},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::{List, list::List0, list_pat};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part, close::roles_driver::CloseConnection,
        common_choices::ApplicationErrorOf,
    },
};

use super::{
    ApplicationCloseRequest, CloseRequestCell, DatagramAcceptance, begin_closing_in_driver,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ApplicationCloseRequest;
    #[derive(nitori_driver::id::Numbered)]
    pub struct CloseRequestCell;
    #[derive(nitori_driver::id::Numbered)]
    pub struct DatagramAcceptance;
}

impl Numbered for ApplicationCloseRequest {
    type Number = <number::ApplicationCloseRequest as Numbered>::Number;
}

impl<A> Numbered for CloseRequestCell<A> {
    type Number = <number::CloseRequestCell as Numbered>::Number;
}

impl Numbered for DatagramAcceptance {
    type Number = <number::DatagramAcceptance as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        args.common.close_request.clone()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CloseRequestCell<ApplicationErrorOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NoneAccepted
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for DatagramAcceptance
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ApplicationCloseRequest
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

/// Its wake, once the connection handle marked it: tell the reactions of
/// the reason the handle wrote, and begin closing.
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ApplicationCloseRequest
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<List![Mut<Self>, Cap<CloseConnection<T, P>>]>;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        let (begin, steps) = steps.next(|request| request.take_begin());
        if begin {
            steps.next(|closing| begin_closing_in_driver::<T, P>(closing));
        }
    }
}

/// Keep the waker of the application's close request in it as the
/// connection starts: a lend from outside the tree cannot take it.
#[doc(hidden)]
pub struct KeepApplicationCloseWaker<T, P>(core::marker::PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for KeepApplicationCloseWaker<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Mut<ApplicationCloseRequest>,
        WakerOf<ApplicationCloseRequest>
    ];

    fn run<I: Pos>(list_pat![request, waker]: View<'_, Self::Needs, I>, _: ()) {
        request.keep_waker(waker);
    }
}
