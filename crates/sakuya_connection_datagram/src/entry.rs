//! How the layer's entry finds what the queues of the layers that ended
//! left ([`DatagramQueuesRemains`]): at the connection node while the tree
//! runs, and in the part's slot outside it once it ended
//! ([`RetainedDatagramRemains`]), where it is kept as the same type.

use nitori_driver::{
    call::RootOf,
    driver::Lend,
    need::Mut,
    nitori_hetero::{List, list_pat},
    structure::KeyAddress,
};
use sakuya_connection::{
    connection_driver::{
        ConnectionComposition, ConnectionDriver, FindPartKept, PartKeeps, part_kept,
    },
    v1::{
        Choices,
        application_handles::{
            connection::LayerId,
            entry::{KeptOutside, LayerRemains},
        },
    },
};

use super::{DatagramChoices, DatagramQueuesRemains, DatagramSide, Part, RetainedDatagramRemains};

/// Kept outside the tree in the DATAGRAM part's slot.
impl<T, P, X> KeptOutside<T, P> for DatagramQueuesRemains<X>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: FindPartKept<Part, T, P>,
    Part: PartKeeps<T, P, Kept = RetainedDatagramRemains<X>>,
    X: 'static,
{
    fn lend_kept<Q, R>(driver: &ConnectionDriver<Q>, op: impl FnOnce(Option<&mut Self>) -> R) -> R
    where
        Q: ConnectionComposition<Choices = T, Protocol = P>,
    {
        part_kept::<Part, T, P>(driver.parts_kept()).lend(op)
    }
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
