//! Keep and release the driver's connection exporter.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Members, Mut, Pos, Under, View},
    react::Reaction,
};
use nitori_hetero::list::List0;
use nitori_hetero::list::{List, list_pat};

use crate::{
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{OpenStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part, close_request::DatagramAcceptance,
        component_events::CloseReasonWritten,
    },
};

use super::ConnectionExporter;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionExporter;
}

impl<X> Numbered for ConnectionExporter<X> {
    type Number = <number::ConnectionExporter as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, X, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionExporter<X>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    X: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::NotYet
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, X, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionExporter<X>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    X: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Releases the TLS exporter when the connection records its close.
pub struct ReleaseExporter<X>(PhantomData<fn() -> X>);

#[nitori_driver::export_needs(export)]
impl<X: 'static> Reaction<CloseReasonWritten> for ReleaseExporter<X> {
    type Needs = List![Under<DatagramAcceptance, Mut<ConnectionExporter<X>>>];

    fn run<I: Pos>(list_pat![mut exporters]: View<'_, Self::Needs, I>, _: ()) {
        if let Some((_, exporter)) = exporters.iter_mut().next() {
            **exporter = ConnectionExporter::Released;
        }
    }
}
