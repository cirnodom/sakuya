//! How the layer's entry finds what the queues of the layers that ended
//! left ([`DatagramQueuesRemains`]): at the connection node while the tree
//! runs, and in the part's cell outside it once it ended, where it is kept
//! as the same type, the DATAGRAM part's record ([`RemainsOfPart`]).

use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::{Mut, Ref},
    nitori_hetero::List,
};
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

/// Kept by layer: a component of the connection node while the tree runs.
impl<C, X> LayerRemains<C> for DatagramQueuesRemains<X>
where
    C: ConnectionComposition,
    C::Driver:
        Lend<RootOf<C::Driver>, List![Ref<Self>]> + Lend<RootOf<C::Driver>, List![Mut<Self>]>,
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
