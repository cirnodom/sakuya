//! Construct the connection's send strategy and publisher as a group.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Fire, Members, Mut, Pos, SequentialNeeds, Under, View},
};

use nitori_hetero::{List, list, list_pat};

use crate::{
    kind,
    part::DriverPart,
    send_strategy::{LinkPathSendPlanner, SendStrategyTypes},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{Choices, DriverConnectionArgs, Part, SendTypes, close_request::DatagramAcceptance},
};

use super::{
    HostSendStrategyTypes, LinkPathSendPlannerOf, PublisherOf, SendStrategyCore, SendStrategyOf,
    SendStrategyPublisher, StrategyComponents,
    link_path_driver::{DriverLinkPathPlannerOf, SendIntentsUnfulfilled},
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendStrategyCore;
    #[derive(nitori_driver::id::Numbered)]
    pub struct SendStrategyPublisher;
}

impl<S> Numbered for SendStrategyCore<S> {
    type Number = <number::SendStrategyCore as Numbered>::Number;
}

impl<R> Numbered for SendStrategyPublisher<R> {
    type Number = <number::SendStrategyPublisher as Numbered>::Number;
}

/// Constructs the send strategy and publisher together.
pub struct BuildSendStrategy<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::BeforeDraining<T, P>>
    for BuildSendStrategy<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    PublisherOf<T, P>: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Output = List![
        SendStrategyCore<SendStrategyOf<T, P>>,
        SendStrategyPublisher<PublisherOf<T, P>>,
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        let StrategyComponents {
            strategy,
            publisher,
        } = super::make_strategy::<T, P>();
        list![strategy, publisher]
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::BeforeDraining<T, P>>
    for SendStrategyCore<SendStrategyOf<T, P>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    LinkPathSendPlannerOf<T, P>: 'static,
    <SendTypes<T, P> as SendStrategyTypes>::SendIntents: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Self>,
                Under<DatagramAcceptance, Mut<DriverLinkPathPlannerOf<T, P>>>,
            ],
            Fire<SendIntentsUnfulfilled<T, P>>,
        ],
    >;

    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, cause: EndCause<'_, ()>) {
        if !matches!(cause, EndCause::Above | EndCause::Dropped) {
            return;
        }
        let (batches, notify) = needs.next(|list_pat![core, mut planners]| {
            let mut batches = Vec::new();
            for (_, planner) in planners.iter_mut() {
                if let Some(planner) = planner.take_for_end() {
                    let mut unfulfilled = Vec::new();
                    planner.planner.ended(core.strategy_mut(), &mut unfulfilled);
                    if !unfulfilled.is_empty() {
                        batches.push(unfulfilled);
                    }
                }
            }
            batches
        });
        if !batches.is_empty() {
            notify.next(|mut firing| {
                for unfulfilled in &batches {
                    firing.fire(unfulfilled);
                }
            });
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, R, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::BeforeDraining<T, P>>
    for SendStrategyPublisher<R>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    R: 'static,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
