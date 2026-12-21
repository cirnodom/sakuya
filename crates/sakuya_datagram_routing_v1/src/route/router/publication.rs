//! Scope one attempt to publish without running delivery in the caller's loan.

use super::*;
use crate::route::{
    acceptance::PreparedReceiver,
    index::{Recheck, recheck_initial},
};

type Decision<Local, Index, Receiver> = Recheck<
    <Index as RouteIndex<Local>>::Target,
    Local,
    Receiver,
    <Index as RouteIndex<Local>>::Registration,
>;

/// The one opportunity to register this Initial's prepared receiver.
/// Dropping it declines publication, but existing entries retain priority.
pub struct InitialPublication<'a, Local, Index: RouteIndex<Local>, Receiver> {
    index: &'a Index,
    initial: &'a RecognizedInitial<Local>,
    offered: &'a mut OfferedRouteHistory,
    prepared: &'a mut Option<PreparedReceiver<Index::Target, Receiver>>,
    decision: &'a mut Option<Decision<Local, Index, Receiver>>,
}

impl<Local: Clone, Index: RouteIndex<Local>, Receiver>
    InitialPublication<'_, Local, Index, Receiver>
{
    /// Recheck the key and publish only if no fresh candidate applies and
    /// preparation succeeded without a stop. Returns true only for a new
    /// registration. It is visible immediately, before first delivery.
    /// This operation takes the index access but never delivers a packet.
    pub fn try_publish(self) -> bool {
        let decision = recheck_initial(self.index, self.initial, self.offered, self.prepared);
        let published = matches!(decision, Recheck::Published { .. });
        *self.decision = Some(decision);
        published
    }
}

type Outcome<Payload, Link, Index, Factory, Provider> = ResumeOutcome<
    <<Factory as InitialReceiverFactory<Payload, Link, Index>>::Receiver as InitialDatagramReceiver<
        Payload, Link, Index,
    >>::Output,
    UnclaimedWork<Payload, Link, <Provider as ReflowProvider<Payload, Link>>::Ticket>,
>;

impl<Payload, Link, Index, Recognizer, Reset, Versions, Factory, Provider, ResetService, R>
    DatagramRouter<
        Payload,
        Link,
        Index,
        Recognizer,
        Reset,
        Versions,
        InitialAcceptance<Factory, Provider>,
        ResetService,
        R,
    >
where
    Payload: AsRef<[u8]> + for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
    Index: RouteIndex<Link::Local>,
    Index::Target: ErasedDatagramDeliverer<
            ReceivedDatagram<Payload, Link>,
            Link,
            ReflowHandoff<Provider, Link::Local, Provider::Ticket>,
        >,
    Factory: InitialReceiverFactory<Payload, Link, Index>,
    Provider: ReflowProvider<Payload, Link>,
{
    /// Resume after handoff, giving the caller a single publication decision.
    ///
    /// After preparation, even if no receiver was available, `decide` runs
    /// outside the index. It can synchronize [`InitialPublication::try_publish`]
    /// with its own admission record. Release that guard before returning.
    /// Delivery, first input and unused preparation cleanup follow the callback.
    ///
    /// If the callback declines publication, the router still offers the
    /// datagram to fresh candidates. When none apply, the same datagram,
    /// history and ticket come back in [`ResumeOutcome::Unpublished`].
    pub fn try_resume_with(
        &self,
        work: UnclaimedWork<Payload, Link, Provider::Ticket>,
        decide: impl FnOnce(InitialPublication<'_, Link::Local, Index, Factory::Receiver>),
    ) -> Outcome<Payload, Link, Index, Factory, Provider> {
        resume_with(&self.acceptance, &self.index, work, decide)
    }
}

pub(super) fn resume_with<Payload, Link, Index, Factory, Provider>(
    acceptance: &InitialAcceptance<Factory, Provider>,
    index: &Index,
    work: UnclaimedWork<Payload, Link, Provider::Ticket>,
    decide: impl FnOnce(InitialPublication<'_, Link::Local, Index, Factory::Receiver>),
) -> Outcome<Payload, Link, Index, Factory, Provider>
where
    Payload: AsRef<[u8]> + for<'b> From<&'b [u8]>,
    Link: sakuya_link::Link,
    Index: RouteIndex<Link::Local>,
    Index::Target: ErasedDatagramDeliverer<
            ReceivedDatagram<Payload, Link>,
            Link,
            ReflowHandoff<Provider, Link::Local, Provider::Ticket>,
        >,
    Factory: InitialReceiverFactory<Payload, Link, Index>,
    Provider: ReflowProvider<Payload, Link>,
{
    let (datagram, mut offered, initial, ticket) = work.into_parts();
    let mut prepared = acceptance
        .factory()
        .prepare_for_datagram(&initial, &datagram);
    let mut decision = None;
    decide(InitialPublication {
        index,
        initial: &initial,
        offered: &mut offered,
        prepared: &mut prepared,
        decision: &mut decision,
    });
    let decision = decision.unwrap_or_else(|| {
        let fresh = fresh_initial_entries(index, &initial, &mut offered);
        if fresh.is_empty() {
            Recheck::Unpublished
        } else {
            Recheck::Offer(fresh)
        }
    });
    drop(prepared);
    match decision {
        Recheck::Offer(fresh) => {
            // The copy this round makes takes the place of the one in
            // hand, which is dropped when this returns, and keeps its
            // ticket.
            let handoff = ReflowHandoff::new(acceptance.provider(), offered, initial, ticket);
            dispatch(
                &lent(&datagram),
                DatagramFinishPolicy::OnUnclaimed(handoff),
                fresh,
            );
            ResumeOutcome::Offered
        }
        Recheck::Published {
            registration,
            receiver,
        } => {
            // The ticket goes with the work: what receives the
            // datagram accounts for it itself.
            drop(ticket);
            ResumeOutcome::Published(receiver.receive_first(registration, datagram, initial))
        }
        Recheck::Unpublished => ResumeOutcome::Unpublished(UnclaimedWork::from_parts(
            datagram, offered, initial, ticket,
        )),
    }
}
