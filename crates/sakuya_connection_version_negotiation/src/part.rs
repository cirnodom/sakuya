//! Parallel root protocol part [`Part<VS>`] and its `composition!` integration.

use core::{fmt, marker::PhantomData};

use bytes::Buf;
use futures_util::future::{AbortHandle, AbortRegistration};
use nitori_bytes::SplitTo;
use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::{Driver, Lend},
    id::Numbered,
    need::{Pos, Ref, View},
    nitori_hetero::{
        List, list,
        list::Concat,
        list_pat,
        sum::{Sum0, Sum3, Sum4, Sum7},
    },
    react::Reaction,
};
use nitori_io::error::IncompleteError;
use sakuya_connection::{
    connection_driver::{PartKeeps, RetainPart, Retained},
    connection_id::Rfc9000ConnectionIdFrames,
    dispatch::FrameFieldsErrorPart,
    error::{
        ConnectionErrorPart, ConnectionErrorsOf, ErrorPrependMode, ShiftErrorWithinSegment,
        SumErrorSlotShift, TransportParameterValueErrorPart,
    },
    frame_source::{FrameSourceItemsOf, FrameSourcePart, PacketKind},
    kind,
    protocol::{
        Empty, InitialKeysOf, PacketVersionSpec, Protocol, ProtocolList, ProtocolOf, ProtocolStep,
        StreamResetsOf, VersionOf,
    },
    send_strategy::SendIntentPart,
    share::{LogicalPathKeys, SingleLogicalPath},
    start::{
        ConnectionStartOf, FindPartStart, IntoDriverInputs, PartStart, PartStarts, part_start,
    },
    v1::{
        self, BaseConnectionStart, Choices, ConnectionArgs, ConnectionStart, DriverConnectionArgs,
        HasBaseStart,
        application_handles::connection::{
            ConnectionHandleRemainsOf, RetainHandleNeeds, retain_handle_records,
        },
        common_choices::{ClientSideTypes, CommonSide, ServerSideTypes},
        component_events::CloseReasonWritten,
        error::{ConnectionError as V1ConnectionError, V1ConnectionErrorOf},
        events::SharedEventsPart,
        keys::{InitialKeys, SingleSpaceOneRttSpec},
        parameters::{
            AcceptedZeroRttParametersPart, BaseParametersPart, PartSlots, ZeroRttLimitSlots,
        },
        send::Rfc9000ApplicationAck,
    },
};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, Next, PartsError, Sum, Uninject};
use sakuya_wire_v1::{
    frame::set::FrameSetPart,
    parameters::{ParameterOffset, ParametersPart, ReadValueError, codec::ReadParametersError},
    role::Role,
    transport_parameters::{TransportParameterSpace, TransportParameterValueErrors},
};
use sakuya_wire_version_negotiation::{ReadVersionInformationError, VersionInformation};

use crate::{initial_keys::NegotiatedInitialKeys, suite::VersionSuite};

mod part_number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct VersionNegotiationPart;

    #[derive(nitori_driver::id::Numbered)]
    pub struct VnCancelDriverPart;

    #[derive(nitori_driver::id::Numbered)]
    pub struct VnHandshakeCancellation;
}

/// Parallel root protocol part implementing RFC 9368 Compatible Version
/// Negotiation for the [`VersionSuite`] `VS`.
///
/// Must appear as the first (root) part of a composition instead of
/// [`sakuya_connection::v1::Part`].
pub struct Part<VS>(PhantomData<fn() -> VS>);

impl<VS> Clone for Part<VS> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<VS> Copy for Part<VS> {}

impl<VS> Default for Part<VS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<VS> fmt::Debug for Part<VS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Part").finish_non_exhaustive()
    }
}

impl<VS> PartialEq for Part<VS> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<VS> Eq for Part<VS> {}

impl<VS> Numbered for Part<VS> {
    type Number = <part_number::VersionNegotiationPart as Numbered>::Number;
}

/// What `sakuya_connection::composition!` expands for [`Part<VS>`].
#[doc(hidden)]
#[macro_export]
macro_rules! __vn_part_entry {
    ([$vs:ty] [$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! {
            $($state)*
            [base {
                use $crate::driver_declarations::*;
            }
                [$crate::handshake::VnServerHandshakeCall<Choices, Protocol, $vs>]
                [$crate::handshake::VnClientHandshakeCall<Choices, Protocol, $vs, ClientZeroRttCheck>]
                [VnCancelDriverPart<Choices, Protocol, $vs>]
                [(|args| (args, ::nitori_hetero::list![()]))]
            ]
        }
    };
}

/// What `sakuya_connection::composition!` writes for [`Part<VS>`].
#[doc(hidden)]
pub use crate::__vn_part_entry as Part;

/// Version specification for [`Part<VS>`] in a [`Protocol`].
pub struct VnVersionSpec<VS>(PhantomData<fn() -> VS>);

impl<VS: VersionSuite> PacketVersionSpec for VnVersionSpec<VS> {
    type Version = VS::Version;
    type Recognizer = VS::Recognizer;
    type InitialKeys<B: CryptoBackend + 'static>
        = NegotiatedInitialKeys<B, VS>
    where
        Self::Version: VersionProtection<B>;
}

/// Folded [`Protocol`] produced by [`Part<VS>`] at the root of a composition.
pub struct VnProtocol<VS>(PhantomData<fn() -> VS>);

impl<VS: VersionSuite> Protocol for VnProtocol<VS> {
    type Version = VnVersionSpec<VS>;
    type StreamResets = Rfc9000StreamResets;
    type LogicalPath = SingleLogicalPath;
    type OneRttProtection = SingleSpaceOneRttSpec;
    type ApplicationAck = Rfc9000ApplicationAck;
    type ConnectionIdFrames = Rfc9000ConnectionIdFrames;
}

/// [`Part<VS>`] may only step out of [`Empty`] as the parallel root part.
impl<VS: VersionSuite> ProtocolStep<Empty> for Part<VS> {
    type Output = VnProtocol<VS>;
}

impl<VS> SharedEventsPart for Part<VS> {
    type SharedEvent = <v1::Part as SharedEventsPart>::SharedEvent;
}

type V1Parameters = <v1::Part as ParametersPart<TransportParameterSpace>>::Parameters;
type VnParameters =
    <sakuya_wire_version_negotiation::Part as ParametersPart<TransportParameterSpace>>::Parameters;

impl<VS> ParametersPart<TransportParameterSpace> for Part<VS> {
    type Parameters = <V1Parameters as Concat<VnParameters>>::Output;
}

impl<VS> BaseParametersPart for Part<VS> {
    fn lift_base_slots(base: PartSlots<v1::Part>) -> PartSlots<Self> {
        base.concat(list![None::<VersionInformation>])
    }
}

impl<VS> ParameterOffset<TransportParameterSpace, VersionInformation> for Part<VS> {
    type Offset = V1Parameters;
    type LocalIndex = Next<Next<In<6>>>;
}

/// Two-slot error prepending placing `Own` (`V1ConnectionErrorOf<L>`) at index 0
/// (`BasePartIndex`) and `Second` (`VS::Error`) at
/// [`SecondConnectionErrorIndex<L>`](sakuya_connection::error::SecondConnectionErrorIndex).
pub struct TwoSlotErrorPrepend<Second>(PhantomData<fn() -> Second>);

impl<Own, Second> ErrorPrependMode<Own> for TwoSlotErrorPrepend<Second> {
    type Prepend<Rest: Sum> = <Rest::Prepended<Second> as Sum>::Prepended<Own>;
    type ShiftIndex<Rest: SumErrorSlotShift, I: ShiftErrorWithinSegment + 'static> =
        Rest::ShiftTwo<I>;

    fn inject_own<Rest: Sum>(own: Own) -> Self::Prepend<Rest> {
        <Rest::Prepended<Second>>::inject_head(own)
    }

    fn inject_rest<Rest: Sum>(rest: Rest) -> Self::Prepend<Rest> {
        rest.inject_tail().inject_tail()
    }
}

impl<VS: VersionSuite, L: StreamResetsOf> ConnectionErrorPart<L> for Part<VS> {
    type ConnectionError = V1ConnectionErrorOf<L>;
    type ErrorPrepend = TwoSlotErrorPrepend<VS::Error>;
}

impl<VS, L, E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16>
    TransportParameterValueErrorPart<
        Sum4<
            E0,
            E1,
            E2,
            E3,
            Sum7<
                E4,
                E5,
                E6,
                E7,
                E8,
                E9,
                E10,
                Sum7<
                    E11,
                    E12,
                    E13,
                    E14,
                    E15,
                    E16,
                    ReadValueError<ReadVersionInformationError>,
                    Sum0,
                >,
            >,
        >,
        L,
    > for Part<VS>
where
    VS: VersionSuite,
    L: StreamResetsOf,
    PartsError<
        Sum3<
            E0,
            E1,
            E2,
            Sum7<E3, E4, E5, E6, E7, E8, E9, Sum7<E10, E11, E12, E13, E14, E15, E16, Sum0>>,
        >,
    >: Into<PartsError<TransportParameterValueErrors>>,
{
    fn value_error(
        id: VarInt,
        source: PartsError<
            Sum4<
                E0,
                E1,
                E2,
                E3,
                Sum7<
                    E4,
                    E5,
                    E6,
                    E7,
                    E8,
                    E9,
                    E10,
                    Sum7<
                        E11,
                        E12,
                        E13,
                        E14,
                        E15,
                        E16,
                        ReadValueError<ReadVersionInformationError>,
                        Sum0,
                    >,
                >,
            >,
        >,
    ) -> V1ConnectionErrorOf<L> {
        match Uninject::<ReadValueError<ReadVersionInformationError>, Next<Next<In<6>>>>::uninject(
            source.0,
        ) {
            Err(v1_err) => V1ConnectionError::ReadTransportParameters {
                source: ReadParametersError::InvalidValue {
                    id,
                    source: PartsError(v1_err).into(),
                },
            },
            // V1ConnectionErrorOf<L> cannot carry ReadVersionInformationError directly;
            // map to ReadParametersError::Value so the connection closes with
            // TRANSPORT_PARAMETER_ERROR (0x08) per RFC 9368 §3.
            Ok(vi_err) => {
                let incomplete = match vi_err {
                    ReadValueError::Content {
                        source: ReadVersionInformationError::ChosenVersion { source },
                    } => source,
                    ReadValueError::Content {
                        source:
                            ReadVersionInformationError::UnalignedLength { .. }
                            | ReadVersionInformationError::InvalidVersion { .. },
                    }
                    | ReadValueError::Trailing { .. } => IncompleteError::new(1, 0).expect("1 > 0"),
                };
                V1ConnectionError::ReadTransportParameters {
                    source: ReadParametersError::Value {
                        id,
                        source: incomplete,
                    },
                }
            }
        }
    }
}

impl<VS: VersionSuite, L, S, Is> AcceptedZeroRttParametersPart<L, S, (Is,)> for Part<VS>
where
    L: StreamResetsOf,
    S: ZeroRttLimitSlots<Is>,
{
    fn check_accepted(remembered: &S, received: &S) -> Result<(), V1ConnectionErrorOf<L>> {
        <v1::Part as AcceptedZeroRttParametersPart<L, S, (Is,)>>::check_accepted(
            remembered, received,
        )
    }
}

impl<VS> FrameSetPart for Part<VS> {
    type Run<D> = <v1::Part as FrameSetPart>::Run<D>;
    type Kind = <v1::Part as FrameSetPart>::Kind;
    type TypeValue = <v1::Part as FrameSetPart>::TypeValue;
    type FieldsError = <v1::Part as FrameSetPart>::FieldsError;

    const FRAME_TYPE_VALUES: &'static sakuya_wire_v1::frame::set::FrameTypeValues =
        <v1::Part as FrameSetPart>::FRAME_TYPE_VALUES;

    fn type_value_of(value: VarInt) -> Option<Self::TypeValue> {
        <v1::Part as FrameSetPart>::type_value_of(value)
    }

    fn kind_of(type_value: Self::TypeValue) -> Self::Kind {
        <v1::Part as FrameSetPart>::kind_of(type_value)
    }

    fn run_kind<D>(run: &Self::Run<D>) -> Self::Kind {
        <v1::Part as FrameSetPart>::run_kind(run)
    }

    fn read_run<S: Buf + SplitTo>(
        source: &mut S,
        type_value: Self::TypeValue,
    ) -> Result<Self::Run<S>, Self::FieldsError> {
        <v1::Part as FrameSetPart>::read_run(source, type_value)
    }
}

impl<VS: VersionSuite, L: StreamResetsOf> FrameFieldsErrorPart<L> for Part<VS> {
    fn fields_error(error: Self::FieldsError) -> V1ConnectionErrorOf<L> {
        <v1::Part as FrameFieldsErrorPart<L>>::fields_error(error)
    }
}

impl<VS> SendIntentPart for Part<VS> {
    type SendIntents = <v1::Part as SendIntentPart>::SendIntents;
    type FrameSources = <v1::Part as SendIntentPart>::FrameSources;

    fn intent_item(intent: &Self::SendIntents) -> FrameSourceItemsOf<'static, Self> {
        <v1::Part as SendIntentPart>::intent_item(intent)
    }
}

impl<VS, K: PacketKind> FrameSourcePart<K> for Part<VS> {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'static, Self>> {
        <v1::Part as FrameSourcePart<K>>::item(intent)
    }
}

/// Side-specific version negotiation parameters for [`VnConnectionArgs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VnNegotiationArgs<VS: VersionSuite> {
    /// Client-side version negotiation configuration.
    Client(VS::ClientArgs),
    /// Server-side version negotiation configuration and the client's first
    /// Initial packet version.
    Server {
        /// Version of the client's first Initial packet.
        original: VS::Version,
        /// Server version negotiation policy arguments.
        args: VS::ServerArgs,
    },
}

/// Connection construction inputs for [`Part<VS>`].
///
/// Use [`VnConnectionArgs::client`] or [`VnConnectionArgs::server`] to enforce
/// at compile time that the negotiation arguments match the connection side.
pub struct VnConnectionArgs<T: Choices, P: LogicalPathKeys, VS: VersionSuite>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    base: ConnectionArgs<T, P, VS::Version>,
    negotiation: VnNegotiationArgs<VS>,
}

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite> VnConnectionArgs<T, P, VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    /// Constructs client connection arguments for [`Part<VS>`].
    pub fn client(base: ConnectionArgs<T, P, VS::Version>, args: VS::ClientArgs) -> Self
    where
        T::Side: ClientSideTypes,
    {
        Self {
            base,
            negotiation: VnNegotiationArgs::Client(args),
        }
    }

    /// Constructs server connection arguments for [`Part<VS>`].
    pub fn server(
        base: ConnectionArgs<T, P, VS::Version>,
        original: VS::Version,
        args: VS::ServerArgs,
    ) -> Self
    where
        T::Side: ServerSideTypes,
    {
        Self {
            base,
            negotiation: VnNegotiationArgs::Server { original, args },
        }
    }
}

/// One-time start state for [`Part<VS>`].
pub struct VnConnectionStart<T: Choices, VS: VersionSuite>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    base: ConnectionStart<T, VS::Version>,
    pub(crate) negotiation: Option<VnNegotiationArgs<VS>>,
    cancel_handle: Option<AbortHandle>,
    pub(crate) cancel_registration: Option<AbortRegistration>,
}

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite>
    IntoDriverInputs<VnConnectionStart<T, VS>, DriverConnectionArgs<T, P>>
    for VnConnectionArgs<T, P, VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    fn into_driver_inputs(self) -> (VnConnectionStart<T, VS>, DriverConnectionArgs<T, P>) {
        let (base_start, driver_args) = self.base.into_driver_inputs();
        let (cancel_handle, cancel_registration) = AbortHandle::new_pair();
        (
            VnConnectionStart {
                base: base_start,
                negotiation: Some(self.negotiation),
                cancel_handle: Some(cancel_handle),
                cancel_registration: Some(cancel_registration),
            },
            driver_args,
        )
    }
}

impl<T: Choices, P: LogicalPathKeys, VS: VersionSuite> PartStart<T, P> for Part<VS>
where
    VS::Version: VersionProtection<T::Crypto>,
{
    type Input = VnConnectionArgs<T, P, VS>;
    type Start = VnConnectionStart<T, VS>;
    type DriverArgs = DriverConnectionArgs<T, P>;
}

/// The part stands in for version 1 as the connection's base part, and so
/// keeps the connection handle's records outside the tree.
impl<T, P, VS> PartKeeps<T, P> for Part<VS>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
{
    type Remains = ConnectionHandleRemainsOf<T, P>;
}

impl<T, P, VS, Q> RetainPart<T, P, Q> for Part<VS>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    Q: Composition<Root = kind::Connection<T, P>>
        + Lend<kind::Connection<T, P>, RetainHandleNeeds<T, P>>,
{
    fn retain(driver: &mut Driver<Q>) -> Retained<ConnectionHandleRemainsOf<T, P>> {
        retain_handle_records(driver)
    }
}

impl<T, P, VS> HasBaseStart<T, P> for Part<VS>
where
    T: Choices,
    P: ProtocolList,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    InitialKeysOf<T::Crypto, P>: From<NegotiatedInitialKeys<T::Crypto, VS>>,
    ProtocolOf<P>: Protocol<Version = VnVersionSpec<VS>>,
{
    fn base_start_mut(
        start: &mut VnConnectionStart<T, VS>,
    ) -> &mut ConnectionStart<T, VS::Version> {
        &mut start.base
    }

    fn build_initial_keys(
        start: &mut VnConnectionStart<T, VS>,
        own: &DriverConnectionArgs<T, P>,
    ) -> InitialKeysOf<T::Crypto, P> {
        let prederived: Option<InitialKeys<T::Crypto, VS::Version>> =
            start.base.state.initial_keys.take();
        match &start.negotiation {
            Some(VnNegotiationArgs::Client(client_args)) => {
                debug_assert_eq!(<T::Side as CommonSide>::ROLE, Role::Client);
                let original = VS::original_version(client_args);
                let targets = VS::compatible_targets(original, client_args);
                let reacted = VS::reacted_to_vn(client_args);
                NegotiatedInitialKeys::new_client(
                    &own.state.crypto,
                    &own.common.client_dcid,
                    original,
                    &targets,
                    reacted,
                )
            }
            Some(VnNegotiationArgs::Server { original, .. }) => {
                debug_assert_eq!(<T::Side as CommonSide>::ROLE, Role::Server);
                match prederived {
                    Some(keys) => NegotiatedInitialKeys::from_server_initial_keys(*original, keys),
                    None => NegotiatedInitialKeys::new_server(
                        &own.state.crypto,
                        &own.common.client_dcid,
                        *original,
                    ),
                }
            }
            None => unreachable!("negotiation arguments are only taken when the handshake starts"),
        }
    }
}

/// Cancellation handle for the parallel root handshake call, triggered on
/// [`CloseReasonWritten`].
#[doc(hidden)]
pub struct VnHandshakeCancellation(AbortHandle);

impl Numbered for VnHandshakeCancellation {
    type Number = <part_number::VnHandshakeCancellation as Numbered>::Number;
}

/// Companion driver part installing [`VnHandshakeCancellation`] and cancelling
/// the VN handshake call when the connection records a close reason.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct VnCancelDriverPart<T, P, VS>(PhantomData<fn() -> (T, P, VS)>);

impl<T, P, VS> Numbered for VnCancelDriverPart<T, P, VS> {
    type Number = <part_number::VnCancelDriverPart as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, VS, L> Build<VnCancelDriverPart<T, P, VS>, L, kind::Connection<T, P>>
    for VnHandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + FindPartStart<Part<VS>, T, P> + 'static,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    L: PartList<L>,
    VnCancelDriverPart<T, P, VS>: DriverPart<L, Args = ()>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let vn_start = part_start::<Part<VS>, T, P>(start);
        Self(
            vn_start
                .cancel_handle
                .take()
                .expect("the root cancellation handle is built once"),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, VS, L> Component<VnCancelDriverPart<T, P, VS>, L, kind::Connection<T, P>>
    for VnHandshakeCancellation
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + FindPartStart<Part<VS>, T, P> + 'static,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    L: PartList<L>,
    VnCancelDriverPart<T, P, VS>: DriverPart<L, Args = ()>,
{
}

/// Reaction cancelling the VN handshake call when the connection closes.
#[doc(hidden)]
pub struct CancelVnHandshake;

#[nitori_driver::export_needs(export)]
impl Reaction<CloseReasonWritten> for CancelVnHandshake {
    type Needs = List![Ref<VnHandshakeCancellation>];

    fn run<I: Pos>(list_pat![cancellation]: View<'_, Self::Needs, I>, _: ()) {
        cancellation.0.abort();
    }
}

nitori_driver::part! {
    pub impl<T, P, VS, L> DriverPart<L> for VnCancelDriverPart<T, P, VS>
    where
        T: Choices,
        P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + FindPartStart<Part<VS>, T, P> + 'static,
        VS: VersionSuite,
        VS::Version: VersionProtection<T::Crypto>,
        VersionOf<P>: VersionProtection<T::Crypto>,
    {
        type Args = ();
        constructors [
            kind::Connection<T, P>: [One<VnHandshakeCancellation>],
        ];
        reactions [
            kind::Connection<T, P>: [CloseReasonWritten => CancelVnHandshake],
        ];
    }
}
