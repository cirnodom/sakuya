//! Seal a link path’s close packet from the declared send batch.

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, StreamResetsOfParts, VersionOf};
use nitori_driver::{
    call::Composition,
    need::{EmptyPos, Members as _, OwnSplit},
};
use nitori_hetero::{list_pat, sum::Alternative};
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind::ConnectionPriority,
    part::BasePartIndex,
    role::derive_link_path_role,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, SendParametersOf, Side, StreamSetFamilyOf,
        close_packet::seal_driver::{
            CloseSealFacts, CloseSealState, CloseSealStore, SealClosePhases,
        },
        events::ConnectionEventSink,
        feedback::FeedbackSummary,
        keys::OneRttProtection,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            feedback_driver::AdditionalRetainedFeedback,
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            StrategyPublisherFor,
        },
        state_choices::StateSide,
        streams::{StreamSet, StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
};

use super::{DeclaredSendPathLoan, SendExtraWriter, with_send_path_pos};

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls] [SealClosePhases<T, P>
        for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
            >,
        P: ProtocolList
            + LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + 'static,
        VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
        OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        Own: 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        crate::v1::send_planning::SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn close_facts<R>(&mut self, run: impl FnOnce(CloseSealFacts<'_, T, P>) -> R) -> Option<R> {
        self.seal_facts(
            |list_pat![
                mut links,
                entries,
                record,
                sides,
                peer,
                link,
                open,
                sending,
                expiry,
                recovery
            ]| {
                let side = sides.iter().next();
                let ids = side.map(|(_, list_pat![ids, _])| *ids);
                let active_link = side.and_then(|(_, list_pat![_, active])| active.link());
                let role = derive_link_path_role(
                    &link,
                    active_link,
                    side.is_some(),
                    !recovery.is_empty(),
                    expiry.is_settling(),
                    !open.is_empty(),
                    !sending.is_empty(),
                );
                let OwnSplit { own, others: other } = links.split_own();
                let (_, packet) = own
                    .iter()
                    .next()
                    .expect("the closing link must be present in the close sweep");
                let list_pat![entry, facts, amplification] = entries
                    .get(&link)
                    .expect("the closing link must have the corresponding link entry");
                let packets = core::iter::once(*packet)
                    .chain(other.iter().map(|(_, packet)| *packet))
                    .collect();
                Some(run(CloseSealFacts {
                    packet,
                    role,
                    record,
                    link,
                    ids,
                    peer,
                    packets,
                    entry,
                    facts,
                    amplification,
                }))
            },
        )
    }

    fn close_keys<R>(
        &mut self,
        run: impl FnOnce(nitori_driver::need::View<'_, CloseSealState<T, P>, EmptyPos>) -> R,
    ) -> Option<R> {
        Some(self.seal_keys(run))
    }

    fn close_events<R>(
        &mut self,
        run: impl FnOnce(&mut ConnectionEventSink<EventsOf<T, P>>) -> R,
    ) -> Option<R> {
        Some(self.reports(run))
    }

    fn close_store<R>(&mut self, run: impl FnOnce(CloseSealStore<'_, T>) -> R) -> Option<R> {
        Some(self.seal_store(|list_pat![packet, mut sides, registrar]| {
            run(CloseSealStore {
                packet,
                ids: sides.iter_mut().next().map(|(_, ids)| &mut **ids),
                registrar,
            })
        }))
    }

    fn close_destination_changed(&mut self) {
        self.destination_connection_ids_changed(|firing| firing.defer());
    }

    fn close_packet_changed(&mut self) {
        self.close_packet_changed(|mut firing| firing.fire(()));
    }
    }
}
