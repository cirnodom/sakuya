//! Borrow a recovery's congestion state alongside the other recoveries.

use sakuya_recovery_v1::{
    congestion::CongestionController,
    factory::LendCongestion,
    rtt::{RttEstimate, RttEstimator},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    layer::NodeKey,
    share::{LogicalPathKeys, PathKey},
    v1::Choices,
};

use super::{
    CongestionPartOf, EachCongestionPart, EachPart, OtherCongestionParts, OthersOf,
    RecoveryFactoryOf, RttOf,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
};

type Factory<T, P> = ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>;
type Congestion<T, P> = RecoveryCongestion<CongestionPartOf<T, P>>;
type Rtt<T, P> = RecoveryRtt<RttOf<T, P>>;

struct Peer<'a, K, Id, C> {
    key: NodeKey<K, Id>,
    part: &'a C,
    rtt: RttEstimate,
}

struct CongestionPeers<'a, K, Id, C>(Vec<Peer<'a, K, Id, C>>);

impl<K, Id, C> EachCongestionPart<K, Id, C> for CongestionPeers<'_, K, Id, C> {
    fn each(&self, each: &mut EachPart<'_, K, Id, C>) {
        for peer in &self.0 {
            each(&peer.key, peer.part, peer.rtt);
        }
    }
}

/// A peer recovery whose congestion state can be observed during a loan.
#[doc(hidden)]
pub struct CongestionPeer<'a, T: Choices, P: LogicalPathKeys> {
    /// The peer recovery's logical path.
    pub path: PathKey<P>,
    /// The peer recovery's link.
    pub link: LinkIdOf<T>,
    /// The peer's congestion state.
    pub part: &'a Congestion<T, P>,
    /// The peer's RTT estimator.
    pub rtt: &'a Rtt<T, P>,
}

/// The current recovery's mutable congestion state and its shared peers.
#[doc(hidden)]
pub struct SelectedCongestion<'a, T: Choices, P: LogicalPathKeys> {
    /// The factory that lends access to the congestion controller.
    pub factory: &'a mut Factory<T, P>,
    /// The state of the recovery the operation is running on.
    pub current: &'a mut Congestion<T, P>,
    /// The other recovery states in tree order.
    pub peers: Vec<CongestionPeer<'a, T, P>>,
}

impl<T, P> SelectedCongestion<'_, T, P>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    pub(super) fn next_deadline(&self) -> Option<InstantOf<T>> {
        self.factory.0.next_deadline(&self.current.0)
    }

    /// Lend access to the selected controller with the other recoveries as observations.
    pub fn lend<R>(
        &mut self,
        use_access: impl for<'a> FnOnce(
            <RecoveryFactoryOf<T, P> as LendCongestion<InstantOf<T>, OthersOf<'a, T, P>>>::Access<
                'a,
            >,
        ) -> R,
    ) -> R {
        let peers = CongestionPeers(
            self.peers
                .iter()
                .map(|peer| Peer {
                    key: NodeKey::Recovery(peer.path.clone(), peer.link.clone()),
                    part: &peer.part.0,
                    rtt: peer.rtt.0.estimate(),
                })
                .collect(),
        );
        let others = OtherCongestionParts { each: &peers };
        use_access(self.factory.0.lend(&mut self.current.0, &others))
    }
}

/// Partition `members` into the current recovery selected by `(own_path, own_link)`
/// and the remaining peer observations in tree order.
pub(in crate::v1) fn select_congestion<'a, T, P, K, M, Own>(
    factory: &'a mut Factory<T, P>,
    own_path: &PathKey<P>,
    own_link: &LinkIdOf<T>,
    members: impl IntoIterator<Item = (K, M)>,
    identify: impl Fn(&M) -> (&PathKey<P>, &LinkIdOf<T>),
    mut own_fields: impl FnMut(M) -> (&'a mut Congestion<T, P>, Own),
    mut peer_fields: impl FnMut(M) -> (&'a Congestion<T, P>, &'a Rtt<T, P>),
) -> Option<(SelectedCongestion<'a, T, P>, Own)>
where
    T: Choices,
    P: LogicalPathKeys,
{
    let mut own = None;
    let mut peers = Vec::new();
    for (_, member) in members {
        let (path, link) = identify(&member);
        if path == own_path && link == own_link {
            own = Some(own_fields(member));
        } else {
            let (path, link) = (path.clone(), link.clone());
            let (part, rtt) = peer_fields(member);
            peers.push(CongestionPeer {
                path,
                link,
                part,
                rtt,
            });
        }
    }
    let (current, rest) = own?;
    Some((
        SelectedCongestion {
            factory,
            current,
            peers,
        },
        rest,
    ))
}

/// A recovery whose congestion window is read, with its link path's key.
#[doc(hidden)]
pub struct WindowMember<'a, T: Choices, P: LogicalPathKeys> {
    /// The recovery's logical path.
    pub path: &'a PathKey<P>,
    /// The recovery's link.
    pub link: &'a LinkIdOf<T>,
    /// The recovery's congestion state.
    pub part: &'a mut Congestion<T, P>,
    /// The recovery's RTT estimator.
    pub rtt: &'a Rtt<T, P>,
}

/// The congestion window of each of `members`, in their order, read from
/// its own controller, lent with the other members as observations in tree
/// order, as when an ACK or a send uses it.
pub(in crate::v1) fn congestion_windows<T, P>(
    factory: &mut Factory<T, P>,
    members: &mut [WindowMember<'_, T, P>],
) -> Vec<usize>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    (0..members.len())
        .map(|index| {
            let (before, rest) = members.split_at_mut(index);
            let (this, after) = rest
                .split_first_mut()
                .expect("the index is below the length");
            let peers = before
                .iter()
                .chain(after.iter())
                .map(|peer| CongestionPeer::<T, P> {
                    path: peer.path.clone(),
                    link: peer.link.clone(),
                    part: &*peer.part,
                    rtt: peer.rtt,
                })
                .collect();
            SelectedCongestion::<T, P> {
                factory: &mut *factory,
                current: &mut *this.part,
                peers,
            }
            .lend(|access| CongestionController::<InstantOf<T>>::window(&access))
        })
        .collect()
}
