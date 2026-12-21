//! Cancel the native handshake after the connection records why it closed.

use futures_util::future::{AbortHandle, AbortRegistration};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    need::{Members, Pos, Ref, Under, View},
    react::Reaction,
};
use nitori_hetero::list::{List, list_pat};

use sakuya_packet_protection_v1::version::VersionProtection;

use crate::{
    kind,
    part::DriverPart,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::OpenStartOf,
    v1::{
        BaseConnectionStart, Choices, DriverConnectionArgs, Part,
        close_request::DatagramAcceptance, component_events::CloseReasonWritten,
    },
};

pub(crate) struct HandshakeCancellationStart {
    handle: Option<AbortHandle>,
    registration: Option<AbortRegistration>,
}

impl HandshakeCancellationStart {
    pub(in crate::v1) fn new() -> Self {
        let (handle, registration) = AbortHandle::new_pair();
        Self {
            handle: Some(handle),
            registration: Some(registration),
        }
    }

    pub(crate) fn handle(&self) -> &AbortHandle {
        // The driver is constructed before the Open node can run.
        self.handle.as_ref().expect("Open has not been built yet")
    }

    pub(crate) fn take_registration(&mut self) -> AbortRegistration {
        self.registration
            .take()
            .expect("the constructor takes this connection’s unique cancellation registration")
    }
}

/// The connection's handle for notifying the external handshake of closure.
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeCancellation(AbortHandle);

impl HandshakeCancellation {
    test_util_pub! {
        /// Notify the external handshake driver that the connection is closing.
        pub fn cancel(&self) {
            self.0.abort();
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut OpenStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let start = P::open_start_mut(start);
        Self(
            start
                .handshake_cancellation
                .handle
                .take()
                .expect("the open node is built once"),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for HandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Stop advancing the handshake when the connection closes.
pub struct CancelHandshake;

#[nitori_driver::export_needs(export)]
impl Reaction<CloseReasonWritten> for CancelHandshake {
    type Needs = List![Under<DatagramAcceptance, Ref<HandshakeCancellation>>];

    fn run<I: Pos>(list_pat![cancellations]: View<'_, Self::Needs, I>, _: ()) {
        if let Some((_, cancellation)) = cancellations.iter().next() {
            cancellation.cancel();
        }
    }
}
