//! Take the socket link connector when building the connection node.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
};
use nitori_hetero::list::List0;

use sakuya_packet_protection_v1::version::VersionProtection;

use crate::{
    kind,
    part::DriverPart,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{BaseConnectionStart, Choices, DriverConnectionArgs, Part},
};

use super::ConnectionSocketLinkConnector;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionSocketLinkConnector;
}

impl<Lc> Numbered for ConnectionSocketLinkConnector<Lc> {
    type Number = <number::ConnectionSocketLinkConnector as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionSocketLinkConnector<T::SocketLinkConnector>
where
    T: Choices,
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
        // The root declares exactly one connector component.
        Self(
            P::root_start_mut(start)
                .socket_link_connector
                .take()
                .expect("the connection node is built once"),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionSocketLinkConnector<T::SocketLinkConnector>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
