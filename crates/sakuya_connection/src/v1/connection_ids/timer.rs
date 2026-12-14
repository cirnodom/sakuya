//! Schedule the two connection ID strategies' deadlines at the path's send side.
//!
//! The timer borrows the local strategy from the logical path beside it.
//! When the send side ends, its timer ends with it: neither strategy of
//! the path has a deadline any more.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{
        Clock, Defer, EachChild, EmptyPos, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under,
        View, WakerOf,
    },
    react::{Point, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list, list::List0, list_pat};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, local::LocalConnectionIdStrategy},
    kind::{self, ConnectionPriority, PathEntryKey},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{DestinationConnectionIdsChanged, LocalConnectionIdsChanged},
    },
};

use super::{
    LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf, PathDestinationConnectionIdsOf,
    PathLocalConnectionIdsOf, ResetTokenRegistrarOf,
};

/// The earlier of the destination deadline and the local deadline.
/// A send side without a logical path beside it has only the former.
pub struct ConnectionIdTimer<I> {
    deadline: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionIdTimer;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionIdDeadlinesChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct DestinationConnectionIdsChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct LocalConnectionIdsChanged;
}

impl<I> Numbered for ConnectionIdTimer<I> {
    type Number = <number::ConnectionIdTimer as Numbered>::Number;
}

/// A connection ID strategy changed its next deadline.
pub struct ConnectionIdDeadlinesChanged;

impl Numbered for ConnectionIdDeadlinesChanged {
    type Number = <number::ConnectionIdDeadlinesChanged as Numbered>::Number;
}
impl ReactionPoint for ConnectionIdDeadlinesChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

impl Numbered for DestinationConnectionIdsChanged {
    type Number = <number::DestinationConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for DestinationConnectionIdsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

impl Numbered for LocalConnectionIdsChanged {
    type Number = <number::LocalConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for LocalConnectionIdsChanged {
    type Payload<'a> = ();
}

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<ConnectionIdTimer<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];
type Issuer<T> =
    LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>;
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
    for ConnectionIdTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { deadline: None }
    }
}

macro_rules! connection_id_timer_branches {
    ($($name:ident => [$($needs:tt)+];)+) => {
        type ConnectionIdTimerNeeds<T, P> = SequentialNeeds<nitori_hetero::List![$($($needs)+),+]>;

        struct ConnectionIdTimerWake<'a, T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static, I: Pos> {
            steps: View<'a, ConnectionIdTimerNeeds<T, P>, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T: Choices<Clock: 'static>, P: LogicalPathKeys + 'static, I: Pos> ConnectionIdTimerWake<'_, T, P, I>]
                [<I as Pos>::Inner] [];
            $($name => [$($needs)+];)+
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
            for ConnectionIdTimer<InstantOf<T>>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + 'static,
            L: PartList<L>
                + DriverComposition<Composition: Composition<Clock = T::Clock, Priority = ConnectionPriority>>,
            DriverPart<Part, T, P, Layout>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
            type Needs = SequentialNeeds<nitori_hetero::List![$($($needs)+),+]>;

            fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
                let mut wake = ConnectionIdTimerWake::<T, P, I> { steps };
                let (destination, local) = wake.timer_and_ids(
                    |list_pat![timer, table, waker, clock, ids, issuer, mut children]| {
                        let local = children.iter_mut().next().map(|(_, state)| &mut **state);
                        expire_connection_ids::<T>(timer, list![table, waker, clock], ids, local, issuer)
                    },
                );
                if destination {
                    wake.destination_ids_changed(|firing| firing.defer());
                }
                if local {
                    wake.local_ids_changed(|mut children| children.for_each_mut(|_, mut firing| firing.fire(())));
                }
            }

            fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
                ConnectionIdTimerWake::<T, P, I> { steps }
                    .timer_and_ids(|list_pat![_, table, waker, _, _, _, _]| table.clear(&waker));
            }
        }
    };
}

connection_id_timer_branches! {
    timer_and_ids => [nitori_hetero::List![
        Mut<ConnectionIdTimer<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<ConnectionIdTimer<InstantOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Mut<PathDestinationConnectionIdsOf<T>>,
        Mut<LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>>,
        // The logical path is a sibling: reach it from the entry.
        Under<PathEntryKey<P>, Mut<PathLocalConnectionIdsOf<T>>>,
    ]];
    destination_ids_changed => [Defer<DestinationConnectionIdsChanged>];
    local_ids_changed => [EachChild<PathEntryKey<P>, PathLocalConnectionIdsOf<T>, Fire<LocalConnectionIdsChanged>>];
}

fn expire_connection_ids<T: Choices<Clock: 'static>>(
    timer: &mut ConnectionIdTimer<InstantOf<T>>,
    list_pat![table, waker, clock]: View<'_, TimerNeeds<T>, EmptyPos>,
    ids: &mut PathDestinationConnectionIdsOf<T>,
    mut child: Option<&mut PathLocalConnectionIdsOf<T>>,
    issuer: &mut Issuer<T>,
) -> (bool, bool) {
    let Some(armed) = timer.deadline else {
        return (false, false);
    };
    if table.get(&waker).is_some() {
        return (false, false);
    }
    let now = clock.now().max(armed);
    let deadlines = deadlines::<T>(ids, child.as_deref());
    let destination = deadlines.destination.is_some_and(|at| at <= now)
        && DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_deadline(
            &mut ids.destination, now,
        );
    let local = deadlines.local.is_some_and(|at| at <= now)
        && child.as_deref_mut().is_some_and(|child| {
            child
                .delivery
                .bind::<T>(issuer.issuer_mut())
                .is_some_and(|mut bound| {
                    LocalConnectionIdStrategy::<
                        LinkIdOf<T>,
                        InstantOf<T>,
                        LocalConnectionIdRegistrationOf<T>,
                    >::on_deadline(&mut child.local_strategy, &mut bound, now)
                })
        });
    update::<T>(timer, list![table, waker, clock], ids, child.as_deref());
    (destination, local)
}

struct Deadlines<I> {
    destination: Option<I>,
    local: Option<I>,
}

fn deadlines<T: Choices>(
    ids: &PathDestinationConnectionIdsOf<T>,
    child: Option<&PathLocalConnectionIdsOf<T>>,
) -> Deadlines<InstantOf<T>> {
    Deadlines {
        destination: DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::next_deadline(&ids.destination),
        local: child.and_then(|child| {
            LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::next_deadline(&child.local_strategy)
        }),
    }
}

fn update<T: Choices<Clock: 'static>>(
    timer: &mut ConnectionIdTimer<InstantOf<T>>,
    list_pat![table, waker, _]: View<'_, TimerNeeds<T>, EmptyPos>,
    ids: &PathDestinationConnectionIdsOf<T>,
    child: Option<&PathLocalConnectionIdsOf<T>>,
) {
    let Deadlines { destination, local } = deadlines::<T>(ids, child);
    timer.deadline = destination.into_iter().chain(local).min();
    if let Some(at) = timer.deadline {
        table.set(at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

/// Schedules the next deadline from either connection ID strategy.
///
/// It runs anywhere in the path entry's subtree and reaches the send side
/// and the logical path from the entry. Without a send side there is no
/// timer to schedule.
pub struct RefreshConnectionIdTimer<T, P, E, Q>(PhantomData<IdTimerReactionTypes<T, P, E, Q>>);

type IdTimerReactionTypes<T, P, E, Q> = fn() -> (T, P, E, Q);

#[nitori_driver::export_needs(export)]
impl<T, P, E, Q> Reaction<E> for RefreshConnectionIdTimer<T, P, E, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    E: for<'a> Point<Payload<'a> = ()>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        Clock<nitori_driver::call::ClockOf<Q>>,
        Under<PathEntryKey<P>, ::nitori_driver::nitori_hetero::List![
            Mut<ConnectionIdTimer<InstantOf<T>>>,
            WakerOf<ConnectionIdTimer<InstantOf<T>>>,
            Ref<PathDestinationConnectionIdsOf<T>>,
        ]>,
        Under<PathEntryKey<P>, Ref<PathLocalConnectionIdsOf<T>>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![table, clock, mut sides, children]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        let Some((_, list_pat![timer, waker, ids])) = sides.iter_mut().next() else {
            return;
        };
        let child = children.iter().next().map(|(_, state)| *state);
        update::<T>(timer, list![table, *waker, clock], ids, child);
    }
}
