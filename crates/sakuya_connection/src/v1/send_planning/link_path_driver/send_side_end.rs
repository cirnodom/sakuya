//! Update a path's surviving link path planners when its send side ends during closing.

use core::marker::PhantomData;

use nitori_driver::{
    need::{At, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
    react::{NodeEnding, Reaction},
};

use super::{DriverLinkPathPlannerOf, Intents, close_wait_mode, update_entry_planners};
use crate::{
    error::ConnectionErrorsOf,
    kind::{self, PathEntryKey, entry_key},
    send_strategy::LinkPathRoleKind,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        advancing::cancel_driver::HandshakeCancellation,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        operations::SendIntentsUnfulfilled,
        send::{PendingProbePings, SendTypes},
        send_planning::{
            HostSendStrategyTypes, LinkPathSendPlannerOf, PublisherOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher,
        },
        sending::LinkPathSendingLimits,
        spaces::driver::PacketNumbers,
    },
};

/// Update every surviving link path planner of a path entry to `Draining` when
/// its `SendSide` ends after `Open` has ended and before `BeforeDraining` ends.
pub struct UpdatePlannersOnSendSideEnd<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::SendSide<T, P>>> for UpdatePlannersOnSendSideEnd<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    Intents<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Ref<DatagramAcceptance>,
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                Under<DatagramAcceptance, Ref<LinkPathSendingLimits>>,
            ],
            EachChild<
                DatagramAcceptance,
                PathEntryKey<P>,
                EachChild<
                    PathEntryKey<P>,
                    PacketNumbers,
                    EachChild<
                        PacketNumbers,
                        PendingProbePings,
                        SequentialNeeds<
                            List![
                                List![
                                    Mut<DriverLinkPathPlannerOf<T, P>>,
                                    Mut<PendingProbePings>,
                                    Under<
                                        DatagramAcceptance,
                                        List![
                                            Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
                                            Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
                                        ],
                                    >,
                                ],
                                Fire<SendIntentsUnfulfilled<T, P>>,
                            ],
                        >,
                    >,
                >,
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let ((waiting, path), next) =
            steps.next(|list_pat![record, acceptance, path, open, sending]| {
                let open_alive = !open.is_empty();
                let before_draining_alive = !sending.is_empty();
                let waiting = !open_alive
                    && before_draining_alive
                    && close_wait_mode::<T, P>(record, *acceptance).is_some();
                (waiting, path)
            });
        if !waiting {
            return;
        }
        next.next(|mut entries| {
            entries.with_key(entry_key::<P, _>(&path), |children| {
                update_entry_planners::<T, P, _>(children, LinkPathRoleKind::Draining);
            });
        });
    }
}
