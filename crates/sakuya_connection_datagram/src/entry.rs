//! How the layer's entry finds what the queues of the layers that ended
//! left ([`DatagramQueuesRemains`]): at the connection node while the tree
//! runs, and in the part's cell outside it once it ended, where it is kept
//! as the same type, the DATAGRAM part's record ([`RemainsOfPart`]).

use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::Mut,
    nitori_hetero::{List, list_pat},
    structure::KeyAddress,
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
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
impl<Q, X> LayerRemains<Q> for DatagramQueuesRemains<X>
where
    Q: ConnectionComposition + Lend<RootOf<Q>, List![Mut<Self>]>,
    Self: KeptOutside<Q::Choices, Q::Protocol>,
    X: 'static,
{
    type Layer = X;

    fn layer_mut(&mut self, id: LayerId) -> Option<&mut X> {
        self.layer(id)
    }

    fn lend_at_connection<R>(
        driver: &mut ConnectionDriver<Q>,
        op: impl FnOnce(&mut Self) -> R,
    ) -> Option<R> {
        driver
            .lend::<_, List![Mut<Self>], _>(&KeyAddress::here(), |list_pat![kept]| op(kept))
            .ok()
            .flatten()
    }
}
