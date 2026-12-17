//! Validate and deliver DATAGRAM frames received by the driver.

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{List, list_pat};
use nitori_driver::{
    capability::Contribute,
    need::{Members, Mut, Ref, Under},
};
use sakuya_connection::{
    dispatch::FrameReceivers,
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, close_request::DatagramAcceptance,
        parameters::LocalTransportParameters, send::SendTypes,
    },
};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_datagram::DatagramFrame;

use crate::{
    ConnectionError, DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf,
    DatagramSide, Urgency, check_announced, deliver_received_datagram,
};

use super::{DriverDatagramQueuesOf, Queues};
use sakuya_connection::v1::send_planning::{ComponentPublishing, HostSendStrategyTypes};

/// The DATAGRAM contribution to [`FrameReceivers`]. `I` is the inferred
/// place of the extension's error in the connection's error sum.
///
/// A queue choice cannot supply a missing protocol part.
///
/// ```compile_fail,E0277
/// use sakuya_connection::{part::PartPosition, v1};
/// use sakuya_wire::parts::List;
/// fn needs_datagrams<P: PartPosition<sakuya_connection_datagram::Part>>() {}
/// needs_datagrams::<List![v1::Part]>();
/// ```
#[allow(clippy::type_complexity)]
pub struct ReceiveDatagram<T, P, I>(PhantomData<fn() -> (T, P, I)>);

/// Infer the error position of the DATAGRAM frame receiver in a composition.
pub const fn infer_datagram_receiver<T, P, I>() -> ReceiveDatagram<T, P, I>
where
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>,
{
    ReceiveDatagram(PhantomData)
}

sakuya_connection::__native_composition! {
    @frame_receiver
    impl<T, P, I> for ReceiveDatagram<T, P, I>
    where [
        T: Choices<Side: DatagramSide, Host: DatagramChoices>,
        P: ConnectionErrorsOf + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
        Queues<T, P>: 'static,
    ]
    needs {
        List![
            Under<DatagramAcceptance, Ref<LocalTransportParameters<sakuya_connection_datagram::Part>>>,
            Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>,
        ]
    }

    receive<'f> (DatagramFrame<&'f [u8]>)
    where [
        P: LogicalPathKeys + ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>,
        Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
    ]
    |list_pat![announced, mut queues], frame, packet, closing| {
        let put_error = |error| PartsError(P::ConnectionErrors::inject(error));
        let Some((_, announced)) = announced.iter().next() else {
            // The queues end with the open node. Only closing tolerates
            // a missing established layer.
            return deliver_received_datagram::<_, SendTypes<T, P>, Queues<T, P>>(
                None, closing, packet.level(), frame,
            ).map_err(put_error);
        };
        check_announced(announced, &frame).map_err(put_error)?;
        let queues = queues.iter_mut().next().map(|(_, queues)| &mut queues.0);
        deliver_received_datagram::<_, SendTypes<T, P>, _>(queues, closing, packet.level(), frame)
            .map_err(put_error)
    }
}
