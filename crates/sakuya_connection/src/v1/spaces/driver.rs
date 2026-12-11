//! Construct the packet-number state used by the driver.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_recovery_v1::packet_number_space::{
    PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces,
};

use crate::{
    kind,
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeySlot, InitialKeyStore},
        state_choices::StateMakerChoices,
    },
};

/// The packet number state of a logical path.
#[derive(Numbered)]
pub struct PacketNumbers(pub PacketNumberSpaces<PacketNumberSpaceState>);

/// A value for each space whose keys have not been discarded.
pub(in crate::v1) fn live_spaces<B, V, IK, S>(
    initial: &IK,
    handshake: &HandshakeKeys<B, V>,
    mut make: impl FnMut(PacketNumberSpaceKind) -> S,
) -> PacketNumberSpaces<S>
where
    B: CryptoBackend,
    V: VersionProtection<B>,
    IK: InitialKeyStore<B, V>,
{
    let initial_live = initial.send_keys().is_some() || initial.has_receive_keys();
    PacketNumberSpaces {
        initial: initial_live.then(|| make(PacketNumberSpaceKind::Initial)),
        handshake: (!matches!(handshake, HandshakeKeys::Discarded))
            .then(|| make(PacketNumberSpaceKind::Handshake)),
        application_data: make(PacketNumberSpaceKind::ApplicationData),
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumbers
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self(live_spaces(initial, handshake, |_| {
            PacketNumberSpaceState::new()
        }))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PacketNumbers
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
