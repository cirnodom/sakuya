//! Atomic capability to claim a prepared path ID and queue a candidate link
//! path in one connection borrow.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{Cap, Members as _, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::{FindPartRetained, PartKeeps},
    error::ConnectionErrorsOf,
    kind::LogicalPathAdmissions,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::atomic_caps::{
            AddLinkPathCap, AddLinkPathError, AddLinkPathPosition, CandidateLinkOptions,
            WakeNormalCap,
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        common_choices::ClientSideTypes,
        confirmation::HandshakeConfirmation,
    },
};
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::ResultExt as _;

use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    application::states::PathHandleStates,
    paths::{
        PathAdmissions,
        claim::{ClaimPathError, OpenPathError},
    },
    preparation::PathTableOf,
};

mod claim_cap_error {
    use sakuya_connection::v1::application_handles::atomic_caps::AddLinkPathError;
    use sakuya_stream_v1::connection::ConnectionClosedError;
    use snafu::Snafu;

    use super::{ClaimPathError, OpenPathError};

    /// Errors returned by [`ClaimPath::claim_next_and_add`](super::ClaimPath::claim_next_and_add).
    #[derive(Clone, Debug, PartialEq, Eq, Snafu)]
    #[snafu(module(claim_next_and_add_error), visibility(pub(crate)))]
    pub enum ClaimNextAndAddError<C> {
        /// The connection is closed or closing.
        #[snafu(transparent)]
        ConnectionClosed {
            /// Why the connection closed.
            source: ConnectionClosedError<C>,
        },
        /// Claiming the next prepared path failed.
        #[snafu(display("failed to claim the next prepared path"))]
        Claim {
            /// Why claiming failed.
            source: OpenPathError,
        },
        /// Queuing the candidate link path failed.
        #[snafu(display("failed to queue the candidate link path"))]
        AddLink {
            /// Why queuing the link path failed.
            source: AddLinkPathError,
        },
    }

    /// Errors returned by [`ClaimPath::claim_and_add`](super::ClaimPath::claim_and_add).
    #[derive(Clone, Debug, PartialEq, Eq, Snafu)]
    #[snafu(module(claim_and_add_error), visibility(pub(crate)))]
    pub enum ClaimAndAddError<C> {
        /// The connection is closed or closing.
        #[snafu(transparent)]
        ConnectionClosed {
            /// Why the connection closed.
            source: ConnectionClosedError<C>,
        },
        /// Claiming the named path failed.
        #[snafu(display("failed to claim the path"))]
        Claim {
            /// Why claiming failed.
            source: ClaimPathError,
        },
        /// Queuing the candidate link path failed.
        #[snafu(display("failed to queue the candidate link path"))]
        AddLink {
            /// Why queuing the link path failed.
            source: AddLinkPathError,
        },
    }
}

pub use claim_cap_error::{ClaimAndAddError, ClaimNextAndAddError};
use claim_cap_error::{claim_and_add_error, claim_next_and_add_error};

/// Position bounds required by [`ClaimPath`].
#[doc(hidden)]
pub trait ClaimPathPosition<T, P>:
    Pos<
    Inner: Pos<
        Tail: Pos<Tail: Pos<Tail: Pos<Tail: Pos<Head: Pos<Inner: AddLinkPathPosition<T, P>>>>>>,
    >,
>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
}

impl<I, T, P> ClaimPathPosition<T, P> for I
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    I: Pos<
        Inner: Pos<
            Tail: Pos<Tail: Pos<Tail: Pos<Tail: Pos<Head: Pos<Inner: AddLinkPathPosition<T, P>>>>>>,
        >,
    >,
{
}

/// Needs borrowed by [`ClaimPathCap`].
#[doc(hidden)]
pub type ClaimPathCapNeeds<T, P> = SequentialNeeds<
    List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Cap<HandshakeConfirmation>,
        Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Ref<LogicalPathAdmissions<P>>]>,
        List![Mut<PathHandleStates>, Cap<WakeNormalCap<T, P>>],
        Cap<AddLinkPathCap<T, P>>,
    ],
>;

/// Capability to atomically claim a prepared multipath ID and queue its first
/// candidate link path in a single connection borrow.
pub struct ClaimPathCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`ClaimPathCap`] to claim a prepared path and queue a
/// candidate link path.
pub struct ClaimPath<
    'a,
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: Pos,
> {
    steps: View<'a, ClaimPathCapNeeds<T, P>, I>,
}

impl<T, P, I> ClaimPath<'_, T, P, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: ClaimPathPosition<T, P>,
{
    /// Claims the smallest prepared path ID for a client and queues a
    /// candidate link path over `link` with `options`, waking senders if a
    /// limit/blocked hint became pending.
    ///
    /// Parts absent from `P` cannot forge access, even when colliding on
    /// `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{
    ///         self, Choices,
    ///         application_handles::atomic_caps::CandidateLinkOptions,
    ///         common_choices::ClientSideTypes,
    ///     },
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{ClaimPath, ClaimPathPosition, PathAdmissions},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <multipath::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     multipath::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <multipath::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn forge<T, I>(guard: ClaimPath<'_, T, Parts, I>, link: T::Link)
    /// where
    ///     T: Choices<Side: ClientSideTypes, Host: MultipathChoices>,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: ClaimPathPosition<T, Parts>,
    /// {
    ///     let _ = guard.claim_next_and_add::<EvilPart>(
    ///         EvilAuth,
    ///         link,
    ///         CandidateLinkOptions::auto_activate(),
    ///     );
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ClaimNextAndAddError`] if the connection is closed/closing,
    /// no path could be claimed now, or queuing the candidate link path failed.
    pub fn claim_next_and_add<O>(
        self,
        _part_proof: O::Authority,
        link: T::Link,
        options: CandidateLinkOptions,
    ) -> Result<PathId, ClaimNextAndAddError<CloseCauseOf<T, P>>>
    where
        T::Side: ClientSideTypes,
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P> + FindPartRetained<crate::Part, T, P>,
    {
        let (reason, next) = self.steps.next(|record| record.reason().cloned());
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let (confirmation, next) = next.next(|confirmation| confirmation);
        let mut hinted = false;
        let (claimed, next) = next.next(|mut tables| {
            let Some((_, list_pat![table, admissions])) = tables.iter_mut().next() else {
                return Err(ClaimNextAndAddError::AddLink {
                    source: AddLinkPathError::NotOpen,
                });
            };
            table
                .claim_next(confirmation, &admissions.paths, || hinted = true)
                .context(claim_next_and_add_error::ClaimSnafu)
        });
        let (_, next) = next.next(|list_pat![states, mut wake]| {
            if hinted && let Some(waker) = states.hint_pending() {
                wake.wake::<crate::Part>(MULTIPATH_AUTH, &waker);
            }
        });
        let path = claimed?;
        next.next(|add| add.add_candidate(MULTIPATH_AUTH, path, link, options))
            .0
            .context(claim_next_and_add_error::AddLinkSnafu)?;
        Ok(path)
    }

    /// Claims the named prepared `path` ID (on either client or server) and
    /// queues its first candidate link path over `link` with `options`.
    ///
    /// Parts absent from `P` cannot forge access, even when colliding on
    /// `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{self, Choices, application_handles::atomic_caps::CandidateLinkOptions},
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{ClaimPath, ClaimPathPosition, PathAdmissions},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <multipath::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     multipath::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <multipath::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn forge<T, I>(guard: ClaimPath<'_, T, Parts, I>, path: PathId, link: T::Link)
    /// where
    ///     T: Choices<Host: MultipathChoices>,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: ClaimPathPosition<T, Parts>,
    /// {
    ///     let _ = guard.claim_and_add::<EvilPart>(
    ///         EvilAuth,
    ///         path,
    ///         link,
    ///         CandidateLinkOptions::probe_only(),
    ///     );
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ClaimAndAddError`] if the connection is closed/closing,
    /// `path` could not be claimed, or queuing the candidate link path failed.
    pub fn claim_and_add<O>(
        self,
        _part_proof: O::Authority,
        path: PathId,
        link: T::Link,
        options: CandidateLinkOptions,
    ) -> Result<(), ClaimAndAddError<CloseCauseOf<T, P>>>
    where
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P>,
    {
        let (reason, next) = self.steps.next(|record| record.reason().cloned());
        if let Some(reason) = reason {
            return Err(ConnectionClosedError::new(reason).into());
        }
        let next = next.skip();
        let (claimed, next) = next.next(|mut tables| {
            let Some((_, list_pat![table, admissions])) = tables.iter_mut().next() else {
                return Err(ClaimAndAddError::AddLink {
                    source: AddLinkPathError::NotOpen,
                });
            };
            table
                .claim(path, &admissions.paths)
                .context(claim_and_add_error::ClaimSnafu)
        });
        claimed?;
        let next = next.skip();
        next.next(|add| add.add_candidate(MULTIPATH_AUTH, path, link, options))
            .0
            .context(claim_and_add_error::AddLinkSnafu)
    }
}

impl<T, P> Capability for ClaimPathCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    type Needs = ClaimPathCapNeeds<T, P>;
    type Object<'a, I: Pos> = ClaimPath<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        ClaimPath { steps }
    }
}

impl<T, P> AuthorizedCapability for ClaimPathCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![
            (),
            (),
            list![MULTIPATH_AUTH, ()],
            list![MULTIPATH_AUTH, ()],
            ()
        ]
    }
}
