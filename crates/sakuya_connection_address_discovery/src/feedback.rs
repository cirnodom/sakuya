//! What became of the OBSERVED_ADDRESS frames sent.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Defer, Mut, Pos, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::PartPosition,
    share::LogicalPathKeys,
    v1::{
        Choices, close_request::DatagramAcceptance, driver_declarations::AdditionalRetainedFeedback,
    },
};
use sakuya_wire::parts::{Alternative, Sum1};

use crate::{
    Part, driver_state::AddressDiscoveryStateOf, link_paths::ReportsDue, reactions::ReportsPending,
    sending::ObservedAddressSummary,
};

/// Settle the reports that arrived, and send the lost ones again.
pub struct ReturnReports<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for ReturnReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = List![
        Mut<AddressDiscoveryStateOf<T, P>>,
        At<DatagramAcceptance, Defer<ReportsPending>>,
    ];
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum1<ObservedAddressSummary>>, A, ()>
    for ReturnReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    fn dispatch_run<I: Pos>(
        list_pat![state, pending]: View<'_, Self::Needs, I>,
        feedback: SummaryFeedback<'_, Sum1<ObservedAddressSummary>>,
        _: A,
    ) {
        match feedback {
            SummaryFeedback::Delivered(summary) => {
                let summary: ObservedAddressSummary = summary.extract();
                if state.link_paths.delivered(summary.sequence_number()) == ReportsDue::Due {
                    pending.defer();
                }
            }
            SummaryFeedback::Lost(Sum1::V0(summary)) => {
                if state.link_paths.lost(summary.sequence_number()) == ReportsDue::Due {
                    pending.defer();
                }
            }
            SummaryFeedback::Lost(Sum1::Next(never)) => match *never {},
        }
    }
}

/// Send the reports again that loss detection finds lost, on a path in use
/// and in the packets kept of one that ended.
pub struct RetainedReports<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for RetainedReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = List![
        Mut<AddressDiscoveryStateOf<T, P>>,
        At<DatagramAcceptance, Defer<ReportsPending>>,
    ];
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(fields: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        fields
    }
}

impl<T, P> AdditionalRetainedFeedback<T, P> for RetainedReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: Alternative<
                Sum1<ObservedAddressSummary>,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
{
    fn report<I: Pos>(
        list_pat![state, pending]: &mut Self::Object<'_, I>,
        summary: &FeedbackSummaryOf<T, P>,
    ) {
        let Some(Sum1::V0(summary)) =
            Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary)
        else {
            return;
        };
        if state.link_paths.lost(summary.sequence_number()) == ReportsDue::Due {
            pending.defer();
        }
    }
}
