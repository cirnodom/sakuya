//! Building each node from its share of the first flight.

use crate::kind::PathEntryKey;
use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Members, Pos, Ref, Under, View},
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
        BaseConnectionStart, Choices, DriverConnectionArgs, Part,
        amplification::{AntiAmplification, AntiAmplificationFactor},
        close_request::DatagramAcceptance,
        connection_ids::LocalConnectionIdIssuer,
        crypto::CryptoReceiver,
        input::{
            LogicalPathDatagramReceiver, LogicalPathInput, LogicalPathReceivingLimits,
            PathReceiveSettings, initial_path_input,
        },
        keys::InitialKeySlot,
        link::LinkFacts,
        state_choices::{CryptoReceiveBufferOf, StateMakerChoices, StateSide},
    },
};

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct InitialKeys;
    #[derive(Numbered)]
    pub struct CryptoReceiver;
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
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
        start: &mut P::OpenStarts,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        P::open_start_mut(start)
            .crypto_receiver
            .take()
            .unwrap_or_else(|| Self::new(&own.state.crypto_receive))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for PathReceiveSettings
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut P::OpenStarts,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::new(LogicalPathReceivingLimits {
            max_datagrams_per_poll: own.max_datagrams_per_poll,
            max_held_inputs: own.max_held_inputs,
            max_held_input_bytes: own.max_held_input_bytes,
        })
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for PathReceiveSettings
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
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, ::nitori_driver::nitori_hetero::List![
            Ref<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
            Ref<PathReceiveSettings>,
        ]>,
    ];
    fn build<I: Pos>(
        start: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, open]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        // Admission is checked in this edit, before building the path.
        let (_, &::nitori_driver::nitori_hetero::list_pat![issuer, settings]) = open
            .iter()
            .next()
            .expect("an admitted path has an open connection");
        if let Some(inputs) = start {
            let first = P::initial_path_start_mut(inputs);
            initial_path_input::<T, _>(
                first.initial_receiver.take(),
                settings.limits,
                &mut first.first_flight,
            )
        } else if key.0 == P::initial_key() {
            // Rebuilding the initial key cannot reclaim the receiver.
            LogicalPathInput::new(None, settings.limits)
        } else {
            use crate::v1::connection_ids::delivery::PathDelivery;
            let mut receiver = T::PathDelivery::new_receiver(issuer.issuer());
            if let Some(queue) = &mut receiver {
                settings.apply_to::<T::Link, _>(queue);
            }
            LogicalPathInput::new(receiver, settings.limits)
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for LogicalPathInput<T::Link, T::Receiver, VersionOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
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
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut kind::LinkEntryStart<T::Link, P::InitialLinkStarts>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        // The first link keeps what the connection was made with; a later
        // one takes what its link path was asked for, or the side's default.
        start
            .initial
            .as_mut()
            .and_then(|first| P::initial_link_start_mut(first).take_facts())
            .unwrap_or_else(|| Self {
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
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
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
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = Under<DatagramAcceptance, Ref<AntiAmplificationFactor>>;
    fn build<I: Pos>(
        start: &mut kind::LinkEntryStart<T::Link, P::InitialLinkStarts>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        factors: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        // The link entry and its first link path are built in the same open edit.
        let (_, factor) = factors
            .iter()
            .next()
            .expect("link creation requires an open connection");
        let received = start
            .initial
            .as_mut()
            .map_or(0, |first| P::initial_link_start_mut(first).received_bytes);
        let mut limit = Self::with_received(**factor, received);
        limit.add_prepayment(start.amplification_prepayment);
        limit
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkEntry<T, P>>
    for AntiAmplification
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
