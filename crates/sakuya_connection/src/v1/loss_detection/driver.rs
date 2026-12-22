//! The recovery component that keeps loss detection state.

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, Ref, View},
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{factory::LendCongestion, loss_detection::LossDetectionState};

use crate::{
    clock::{InstantOf, LinkIdOf},
    kind::{self, PathEntryKey},
    part::DriverPart,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    v1::{
        Choices, DriverConnectionArgs, Part,
        keys::{HandshakeKeys, InitialKeySlot},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, SentStateOf, held_charges::HeldCharges,
        },
        spaces::driver::live_spaces,
        state_choices::StateMakerChoices,
    },
};

use super::LossDetectionOf;

/// The live loss detection spaces of one recovery layer, and the in-flight
/// charges of the datagrams sealed under it that no link has accepted yet.
pub struct RecoveryLossDetection<T, P>(
    pub LossDetectionOf<T, P>,
    pub(in crate::v1) HeldCharges<LinkIdOf<T>, SentStateOf<T, P>>,
)
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RecoveryLossDetection;
}

impl<T, P> Numbered for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Number = <number::RecoveryLossDetection as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
        Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>
    ];

    fn build<I: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, initial, handshake]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self(
            live_spaces(key.0 == P::initial_key(), &initial.0, handshake, |_| {
                LossDetectionState::new()
            }),
            HeldCharges::new(),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for RecoveryLossDetection<T, P>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
}
