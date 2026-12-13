//! Settle control frames at their connection table, independently of the carrier.

use core::marker::PhantomData;
use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Defer, Deferring, Members, Mut, Pos, Requests, Under, View},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind::{self, ConnectionRequest},
    part::PartPosition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, confirmation::HandshakeConfirmation,
        driver_declarations::AdditionalRetainedFeedback,
    },
};
use sakuya_wire::parts::{Alternative, Sum1};

use crate::{
    MultipathChoices, Part,
    abandonment::{AbandonMembers, LocalAbandonFrame},
    frames::control::PathControlSummary,
    preparation::{PathTable, PathTableOf},
    sending::PathControlPending,
};

type Summaries = Sum1<PathControlSummary>;

// Return the path whose local abandonment ends with the acknowledgment.
fn settle<'t, T: Choices<Host: MultipathChoices>>(
    table: &mut PathTableOf<T>,
    pending: &Deferring<'_, PathControlPending>,
    abandons: &mut impl Members<&'t mut LocalAbandonFrame>,
    feedback: SummaryFeedback<'_, Summaries>,
) -> Option<sakuya_wire_multipath::path_id::PathId> {
    let PathTable::Negotiated { paths, .. } = table else {
        return None;
    };
    let mut abandons = AbandonMembers(abandons);
    match feedback {
        SummaryFeedback::Delivered(summary) => {
            let summary = summary.extract();
            match summary {
                PathControlSummary::Abandon(path) => {
                    summary.delivered(paths, &mut abandons).then_some(path)
                }
                _ => {
                    summary.delivered(paths, &mut abandons);
                    None
                }
            }
        }
        SummaryFeedback::Lost(Sum1::V0(summary)) => {
            if summary.lost(paths, &mut abandons) {
                pending.defer();
            }
            None
        }
        SummaryFeedback::Lost(Sum1::Next(none)) => match *none {},
    }
}

/// Return acknowledgments and losses to the connection that advertised the
/// limit, or to the path entry that abandons its path.
pub struct ReturnPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for ReturnPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![
        Mut<PathTableOf<T>>,
        At<HandshakeConfirmation, Defer<PathControlPending>>,
        Under<HandshakeConfirmation, Mut<LocalAbandonFrame>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Summaries>, A, ()>
    for ReturnPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = sakuya_wire_multipath::path_id::PathId> + PartStarts<T, P> + 'static,
{
    fn dispatch_run<J: Pos>(
        list_pat![table, pending, mut abandons, requests]: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Summaries>,
        _: A,
    ) {
        // The acknowledged PATH_ABANDON ends its local abandonment.
        if let Some(path) = settle::<T>(table, &pending, &mut abandons, feedback) {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndLocalAbandon(path),
            ));
        }
    }
}

/// Report loss while the send journal keeps the summary for a late acknowledgment.
pub struct RetainedPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Host: MultipathChoices>, P: 'static> Capability for RetainedPathControl<T, P> {
    type Needs = List![
        Mut<PathTableOf<T>>,
        At<HandshakeConfirmation, Defer<PathControlPending>>,
        Under<HandshakeConfirmation, Mut<LocalAbandonFrame>>,
    ];
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(fields: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        fields
    }
}

impl<T, P> AdditionalRetainedFeedback<T, P> for RetainedPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: Alternative<
                Summaries,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
{
    fn report<I: Pos>(
        list_pat![table, pending, abandons]: &mut Self::Object<'_, I>,
        summary: &FeedbackSummaryOf<T, P>,
    ) {
        if let Some(summary) = Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary) {
            settle::<T>(table, pending, abandons, SummaryFeedback::Lost(summary));
        }
    }
}
