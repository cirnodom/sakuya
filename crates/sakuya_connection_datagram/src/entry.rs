//! How the layer's entry finds what the queues of the layers that ended
//! left ([`DatagramQueuesRemains`]): in the part's cell outside the tree, as
//! the DATAGRAM part's record ([`RemainsOfPart`]).

use sakuya_connection::{
    connection_driver::ConnectionComposition,
    v1::application_handles::{
        connection::LayerId,
        entry::{KeptOutside, LayerRemains, RemainsOfPart},
    },
};

use super::{DatagramQueuesRemains, Part};

/// Kept outside the tree in the DATAGRAM part's cell.
impl<X> RemainsOfPart for DatagramQueuesRemains<X> {
    type Part = Part;
}

/// Kept by layer.
impl<C, X> LayerRemains<C> for DatagramQueuesRemains<X>
where
    C: ConnectionComposition,
    Self: KeptOutside<C::Choices, C::Protocol, Authority = super::DatagramAuth>,
    X: 'static,
{
    type Layer = X;

    fn layer(&self, id: LayerId) -> Option<&X> {
        self.layer_ref(id)
    }

    fn layer_mut(&mut self, id: LayerId) -> Option<&mut X> {
        self.layer(id)
    }
}
