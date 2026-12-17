//! Construct the driver state specific to a client or a server.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;

use sakuya_packet_protection_v1::version::VersionProtection;

use crate::{
    kind,
    part::DriverPart,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        BaseConnectionStart, Choices, Client, DriverConnectionArgs, Part, Side,
        component_events::HandshakeDonePendingChanged,
    },
};

use super::{ClientOnlyStart, ClientOnlyState, HandshakeDoneSource};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ClientOnlyState;
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeDoneSource;
    #[derive(nitori_driver::id::Numbered)]
    pub struct HandshakeDonePendingChanged;
}

impl Numbered for HandshakeDonePendingChanged {
    type Number = <number::HandshakeDonePendingChanged as Numbered>::Number;
}

impl ReactionPoint for HandshakeDonePendingChanged {
    type Payload<'a> = ();
}

impl<Tk, Rp> Numbered for ClientOnlyState<Tk, Rp> {
    type Number = <number::ClientOnlyState as Numbered>::Number;
}

impl Numbered for HandshakeDoneSource {
    type Number = <number::HandshakeDoneSource as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Tls, Tk, Rp, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ClientOnlyState<Tk, Rp>
where
    T: Choices<Side = Client<Tls, Tk, Rp>>,
    Client<Tls, Tk, Rp>: Side<Start = ClientOnlyStart<Tk, Rp>>,
    Tk: 'static,
    Rp: 'static,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::take_start(&mut P::root_start_mut(start).side)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Tk, Rp, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ClientOnlyState<Tk, Rp>
where
    T: Choices,
    Tk: 'static,
    Rp: 'static,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeDoneSource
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
        Self::NotDue
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for HandshakeDoneSource
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
