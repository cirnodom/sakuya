//! Update a logical link's credit and the recovery timers that depend on it,
//! and add to it the prepayment of a link path over a link already in use.

use crate::kind::PathEntryKey;
use core::marker::PhantomData;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        amplification::{AntiAmplification, PendingPrepayment},
        component_events::AmplificationCreditChanged,
        confirmation::HandshakeConfirmation,
        link::LinkClone,
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{RttOf, driver::RecoveryRtt},
        spaces::driver::PacketNumbers,
    },
};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, Defer, EachChild, Fire, Mut, OwnKey, Pos, SequentialNeeds, View},
    nitori_hetero::{List, list::List0},
    react::{NodeStarted, Reaction, ReactionPoint},
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct AmplificationCreditChanged;
}

impl Numbered for AmplificationCreditChanged {
    type Number = <number::AmplificationCreditChanged as Numbered>::Number;
}

impl ReactionPoint for AmplificationCreditChanged {
    type Payload<'a> = ();
}

/// Refresh the probe timeout of each live recovery using this link.
#[doc(hidden)]
pub struct RefreshCreditPtoWithNeeds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<AmplificationCreditChanged> for RefreshCreditPtoWithNeeds<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            OwnKey<LinkIdOf<T>>,
            EachChild<HandshakeConfirmation, PathEntryKey<P>, EachChild<PathEntryKey<P>, PacketNumbers, EachChild<
                PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                    OwnKey<LinkIdOf<T>>,
                    EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>, Defer<ProbeTimeoutInputsChanged>>,
                ]>,
            >>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (key, paths) = steps.next(|key| key);
        paths.next(|mut paths| {
            paths.for_each_mut(|_, mut children| {
                children.for_each_mut(|_, mut links| {
                    links.for_each_mut(|_, steps| {
                        let (matching, recovery) = steps.next(|link| link == key);
                        if matching {
                            recovery.next(|mut recovery| {
                                recovery.for_each_mut(|_, firing| firing.defer());
                            });
                        }
                    });
                })
            });
        });
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PendingPrepayment
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(start.prepayment_for_existing_entry())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for PendingPrepayment
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Add the prepayment a new link path was asked for to the credit of its
/// logical link, whose entry was already there, and tell what depends on
/// the credit.
#[doc(hidden)]
pub struct AddPendingPrepayment<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for AddPendingPrepayment<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Mut<PendingPrepayment>,
            At<LinkClone<<T as ConnectionChoices>::Link>, Mut<AntiAmplification>>,
            At<LinkClone<<T as ConnectionChoices>::Link>, Fire<AmplificationCreditChanged>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (bytes, steps) = steps.next(PendingPrepayment::take);
        if bytes == 0 {
            return;
        }
        let ((), notice) = steps.next(|limit| limit.add_prepayment(bytes));
        notice.next(|mut firing| firing.fire(()));
    }
}
