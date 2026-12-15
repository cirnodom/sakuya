//! Passing the first flight from the start to the root and initial path.

use crate::kind::PathEntryKey;
use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
};
use sakuya_link::Link;
use sakuya_packet_protection_v1::version::VersionProtection;

use crate::{
    kind,
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::{ConnectionStartOf, PartStarts},
    v1::{
        BaseConnectionStart, Choices, DriverConnectionArgs, MakerChoices, Part,
        amplification::{AntiAmplification, AntiAmplificationFactor},
        crypto::CryptoReceiver,
        input::{
            InitialPathReceiver, LogicalPathDatagramReceiver, LogicalPathInput,
            LogicalPathReceivingLimits, initial_path_input,
        },
        keys::InitialKeySlot,
        link::{FirstLinkStart, LinkFacts},
        state_choices::{CryptoReceiveBufferOf, StateSide},
    },
};

use super::FirstFlightStart;

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct InitialKeys;
    #[derive(Numbered)]
    pub struct CryptoReceiver;
    #[derive(Numbered)]
    pub struct InitialPathReceiver;
    #[derive(Numbered)]
    pub struct FirstFlightStart;
    #[derive(Numbered)]
    pub struct LogicalPathInput;
}

// The choices fix one type of each of these components in the composition.
impl<K> Numbered for InitialKeySlot<K> {
    type Number = <number::InitialKeys as Numbered>::Number;
}
impl<B> Numbered for CryptoReceiver<B> {
    type Number = <number::CryptoReceiver as Numbered>::Number;
}
impl<R> Numbered for InitialPathReceiver<R> {
    type Number = <number::InitialPathReceiver as Numbered>::Number;
}
impl<T: Choices, V: VersionProtection<T::Crypto>> Numbered for FirstFlightStart<T, V> {
    type Number = <number::FirstFlightStart as Numbered>::Number;
}
impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V> Numbered for LogicalPathInput<Lk, R, V> {
    type Number = <number::LogicalPathInput as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialKeySlot<InitialKeysOf<T::Crypto, P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        InitialKeySlot(P::build_initial_keys(start, own))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialKeySlot<InitialKeysOf<T::Crypto, P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CryptoReceiver<CryptoReceiveBufferOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        P::base_start_mut(start)
            .state
            .crypto_receiver
            .take()
            .unwrap_or_else(|| Self::new(&own.state.crypto_receive))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for CryptoReceiver<CryptoReceiveBufferOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialPathReceiver<T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        P::base_start_mut(start).initial_receiver.moved()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialPathReceiver<T::Receiver>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstFlightStart<T, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        P::base_start_mut(start)
            .first_flight
            .take()
            .expect("the connection root takes the first flight once")
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstFlightStart<T, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LogicalPathReceivingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            max_datagrams_per_poll: own.max_datagrams_per_poll,
            max_held_inputs: own.max_held_inputs,
            max_held_input_bytes: own.max_held_input_bytes,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LogicalPathReceivingLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for LogicalPathInput<T::Link, T::Receiver, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Ref<
            crate::v1::connection_ids::LocalConnectionIdIssuer<
                <T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer,
            >,
        >,
        Mut<InitialPathReceiver<<T as MakerChoices>::Receiver>>,
        Ref<LogicalPathReceivingLimits>,
        Mut<FirstFlightStart<T, VersionOf<P>>>
    ];
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, issuer, receiver, limits, first_flight]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        if key.0 == P::initial_key() {
            initial_path_input::<T, _>(receiver.take(), *limits, first_flight)
        } else {
            use crate::v1::connection_ids::delivery::PathDelivery;
            let receiver = T::PathDelivery::new_receiver(issuer.issuer());
            LogicalPathInput::new(receiver, *limits)
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for LogicalPathInput<T::Link, T::Receiver, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstLinkStart
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(own.common.first_link)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstLinkStart
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LinkEntry<T, P>>
    for LinkFacts
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![Mut<FirstLinkStart>];
    fn build<I: Pos>(
        start: &mut kind::LinkEntryStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![first_link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        // The first link keeps what the connection was made with; a later
        // one takes what its link path was asked for, or the side's default.
        first_link.take_facts().unwrap_or_else(|| Self {
            validation: start
                .validation
                .unwrap_or_else(T::Side::later_link_validation),
        })
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkEntry<T, P>>
    for LinkFacts
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LinkEntry<T, P>>
    for AntiAmplification
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<AntiAmplificationFactor>,
        Mut<FirstFlightStart<T, VersionOf<P>>>
    ];
    fn build<I: Pos>(
        start: &mut kind::LinkEntryStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![factor, first_flight]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        let mut limit = Self::with_received(*factor, first_flight.take_received_bytes());
        limit.add_prepayment(start.amplification_prepayment);
        limit
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkEntry<T, P>>
    for AntiAmplification
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
