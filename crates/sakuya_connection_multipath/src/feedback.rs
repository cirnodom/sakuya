//! Settle control frames at their connection table, independently of the carrier.

use core::marker::PhantomData;
use nitori_driver::{
    capability::{Capability, Contribute, DispatchRun},
    need::{At, Defer, Deferring, Mut, Pos, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::PartPosition,
    v1::{
        Choices, confirmation::HandshakeConfirmation,
        driver_declarations::AdditionalRetainedFeedback,
    },
};
use sakuya_wire::parts::{Alternative, Sum1};

use crate::{
    MultipathChoices, Part,
    frames::control::PathControlSummary,
    preparation::{PathTable, PathTableOf},
    sending::PathControlPending,
};

type Summaries = Sum1<PathControlSummary>;

fn settle<T: Choices<Host: MultipathChoices>>(
    table: &mut PathTableOf<T>,
    pending: &Deferring<'_, PathControlPending>,
    feedback: SummaryFeedback<'_, Summaries>,
) {
    let PathTable::Negotiated { paths, .. } = table else {
        return;
    };
    match feedback {
        SummaryFeedback::Delivered(summary) => summary.extract().delivered(paths),
        SummaryFeedback::Lost(Sum1::V0(summary)) => {
            if summary.lost(paths) {
                pending.defer();
            }
        }
        SummaryFeedback::Lost(Sum1::Next(none)) => match *none {},
    }
}

/// Return acknowledgments and losses to the connection that advertised the limit.
pub struct ReturnPathControl<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Host: MultipathChoices>> Contribute<FrameFeedback> for ReturnPathControl<T> {
    type Needs = List![Mut<PathTableOf<T>>, At<HandshakeConfirmation, Defer<PathControlPending>>];
}

impl<T: Choices<Host: MultipathChoices>, A>
    DispatchRun<FrameFeedback, SummaryFeedback<'_, Summaries>, A, ()> for ReturnPathControl<T>
{
    fn dispatch_run<J: Pos>(
        list_pat![table, pending]: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Summaries>,
        _: A,
    ) {
        settle::<T>(table, &pending, feedback);
    }
}

/// Report loss while the send journal keeps the summary for a late acknowledgment.
pub struct RetainedPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Host: MultipathChoices>, P: 'static> Capability for RetainedPathControl<T, P> {
    type Needs = List![Mut<PathTableOf<T>>, At<HandshakeConfirmation, Defer<PathControlPending>>];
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
        list_pat![table, pending]: &mut Self::Object<'_, I>,
        summary: &FeedbackSummaryOf<T, P>,
    ) {
        if let Some(summary) = Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary) {
            settle::<T>(table, pending, SummaryFeedback::Lost(summary));
        }
    }
}
