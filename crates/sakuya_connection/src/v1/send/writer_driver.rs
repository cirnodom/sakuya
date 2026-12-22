//! Version 1's contribution to writing planned frames.

use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::{cell::Cell, marker::PhantomData};

use crate::protocol::StreamResetsOf;
use nitori_crypto::Random;
use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch, DispatchRun},
    need::{
        Clock, EmptyPos, Members, Mut, Optional, OwnKey, Pos, Ref, TreePosition, Under, View,
        WakerOf,
    },
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{
    list::{List, list, list_pat},
    position::{In, Next},
    sum::{Sum6, Sum7},
};
use sakuya_wire_v1::frame::PATH_DATA_LEN;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::local::NewConnectionIdSummary,
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::{
        FrameSourceItemsOf,
        driver::{FrameWriteEvent, FrameWriters, PacketForFrameSource},
    },
    kind::ConnectionPriority,
    part::BasePartIndex,
    role::ActiveLinkPath,
    send_strategy::LinkPathRoleKind,
    share::PathKey,
    v1::{
        Choices, Part, SendParametersOf, Side, StreamSetFamilyOf,
        close_request::DatagramAcceptance,
        connection_ids::PathDestinationConnectionIdsOf,
        crypto::send::CryptoSender,
        feedback::{AckSummary, CryptoSummary, HandshakeDoneSummary, ProbePingSummary},
        key_phase::KeyPhaseNumbers,
        keys::PacketProtectionBackend,
        new_token::NewTokenSummary,
        packet_service::Application,
        path_response::{PathResponseSource, PathResponseSummary, PendingPathResponse},
        path_validation::{PathChallengeSource, PathChallengeSummary, PathValidationOf},
        pmtu_probe::{PendingPmtuProbe, PmtuProbeSummary},
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        sending::send_path::ApplicationFrameWriter,
        spaces::{
            ack_driver::{PathAckObligationsOf, WriteAckNeeds, supply_ack},
            receive_journals_driver::PathReceiveJournals,
        },
        state_choices::StateMakerChoices,
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            PlacementOf, StreamsOf,
            access::{Access, InDriver},
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::{
                DataBlockedFrames, DataBlockedSummary, MaxDataFrames, MaxDataSummary,
                MaxStreamDataFrames, MaxStreamDataSummary, MaxStreamsFrames, MaxStreamsSummary,
                ResetStreamFrames, ResetStreamSummary, StopSendingFrames, StopSendingSummary,
                StreamDataBlockedFrames, StreamDataBlockedSummary, StreamFrames, StreamIntent,
                StreamSummary, StreamsBlockedFrames, StreamsBlockedSummary,
            },
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{PendingProbePings, RetireConnectionIdSummary, SendTypes};

/// The v1 frame writer for one planned item at a time.
struct WriteV1Frames<T, P>(PhantomData<fn() -> (T, P)>);

/// The path whose datagrams a writer fills, under its key `K`, and whether
/// a frame written for it has ended its sending: the datagram being filled
/// is then the last one this loan fills for the path.
#[doc(hidden)]
pub struct SendingPath<'a, K> {
    path: &'a K,
    ended: &'a Cell<bool>,
}

impl<K> Clone for SendingPath<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for SendingPath<'_, K> {}

impl<'a, K: PartialEq> SendingPath<'a, K> {
    /// The path key of the datagrams, and the flag the sender reads after
    /// each datagram.
    pub fn new(path: &'a K, ended: &'a Cell<bool>) -> Self {
        Self { path, ended }
    }

    /// A written frame ends the sending of the path kept under `path`.
    /// Only the path being filled stops; another path is not this loan's.
    pub fn end(&self, path: &K) {
        if self.is(path) {
            self.ended.set(true);
        }
    }

    /// Whether a written frame has ended the sending of the path.
    pub fn ended(&self) -> bool {
        self.ended.get()
    }

    /// Whether `path` is the key of the path being filled.
    pub fn is(&self, path: &K) -> bool {
        self.path == path
    }
}

mod paths;
#[doc(hidden)]
pub use paths::{
    GatherPaths, LogicalPathColumns, LogicalPathReading, OtherLogicalPaths, OtherPaths,
    OtherSendSides, PathAckState, PathReading, SendPaths, WantedAck, settle_retirement,
};

/// The extension's borrowed writer slot and shared send-strategy publisher.
/// `K` is the key of a logical path.
#[doc(hidden)]
pub struct ExtensionWriterLoan<'a, Pub, Slot, Paths, K> {
    pub slot: &'a mut Slot,
    pub publisher: &'a mut SendStrategyPublisher<Pub>,
    /// The path of the datagram being filled.
    pub sending: SendingPath<'a, K>,
    /// Every path's columns that the fill loan holds ([`SendPaths`]): a
    /// frame for another path writes into that path's.
    pub paths: Paths,
}

/// Dispatches an extension's frame writer from its slot in [`V1FrameWriterLoan::extension`].
#[doc(hidden)]
pub struct ExtensionFrameWriterBranch<B, Index>(PhantomData<fn() -> (B, Index)>);

impl<B: BranchOwner, Index> BranchOwner for ExtensionFrameWriterBranch<B, Index> {
    type Part = B::Part;
}

/// Adapts v1's frame writer branch to the composition's base protocol part.
#[doc(hidden)]
pub struct BaseFrameWriterBranch<B, Root>(PhantomData<fn() -> (B, Root)>);

impl<B, Root> BranchOwner for BaseFrameWriterBranch<B, Root> {
    type Part = Root;
}

impl<Loan, Item, Packet, Output, B, Root> DispatchBranch<Loan, Item, Packet, Output>
    for BaseFrameWriterBranch<B, Root>
where
    B: DispatchBranch<Loan, Item, Packet, Output>,
{
    fn run(loan: &mut Loan, item: Item, packet: Packet) -> Output {
        B::run(loan, item, packet)
    }
}

impl<'loan, T, P, E, B, Index, Slot, Item, Packet, Output>
    DispatchBranch<V1FrameWriterLoan<'loan, T, P, E>, Item, Packet, Output>
    for ExtensionFrameWriterBranch<B, Index>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    E: nitori_hetero::list::At<Index, Item = Slot>,
    B: for<'a> DispatchBranch<
            ExtensionWriterLoan<'a, PublisherOf<T, P>, Slot, SendPaths<'a, T, P>, PathKey<P>>,
            Item,
            Packet,
            Output,
        >,
{
    fn run(loan: &mut V1FrameWriterLoan<'loan, T, P, E>, item: Item, packet: Packet) -> Output {
        let mut extension_loan = loan.lend_extension(|slots| slots.at_mut());
        B::run(&mut extension_loan, item, packet)
    }
}

/// The version 1 columns shared by the packet writers on one link path.
#[doc(hidden)]
pub struct V1FrameWriterLoan<'a, T, P, E = ()>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    pub streams: Option<&'a mut DriverStreamSetOf<T, P>>,
    pub publisher: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
    pub ack: View<'a, WriteAckNeeds<T>, EmptyPos>,
    pub crypto: &'a mut CryptoSender<CryptoSendBufferOf<T>>,
    pub role: LinkPathRoleKind,
    pub link: LinkIdOf<T>,
    pub active_link: &'a ActiveLinkPath<LinkIdOf<T>>,
    pub response: &'a mut PendingPathResponse,
    pub probe_pings: &'a mut PendingProbePings,
    pub pmtu_probe: &'a mut PendingPmtuProbe,
    pub protection: &'a PacketProtectionBackend<T::Crypto>,
    pub validation: Option<&'a mut PathValidationOf<T>>,
    pub ids: &'a mut PathDestinationConnectionIdsOf<T>,
    pub local_ids: &'a mut PathLocalConnectionIdsOf<T>,
    pub own: &'a mut <T::Side as Side>::Own,
    pub tokens: &'a mut <T::Side as StateSide>::NewTokens,
    /// The columns of the paths other than the filled one.
    pub others: OtherPaths<'a, T, P>,
    pub extension: E,
    /// The path of the datagram being filled.
    pub sending: SendingPath<'a, PathKey<P>>,
}

type V1WriterPosition = List![
    TreePosition<Optional, EmptyPos>,
    TreePosition<Optional, EmptyPos>,
    EmptyPos,
    TreePosition<Optional, EmptyPos>,
    EmptyPos,
    EmptyPos,
    EmptyPos,
    EmptyPos,
    TreePosition<Optional, EmptyPos>,
];

impl<T, P, E> V1FrameWriterLoan<'_, T, P, E>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    /// The loan of the extension writer whose slot `slot` picks among the
    /// extensions' slots: with the filled path's logical-path columns and
    /// the other paths'.
    pub fn lend_extension<'s, Slot>(
        &'s mut self,
        slot: impl FnOnce(&'s mut E) -> &'s mut Slot,
    ) -> ExtensionWriterLoan<'s, PublisherOf<T, P>, Slot, SendPaths<'s, T, P>, PathKey<P>> {
        let list_pat![
            journals,
            obligations,
            key_phase,
            list_pat![timers, ack_waker],
            clock
        ] = &mut self.ack;
        ExtensionWriterLoan {
            slot: slot(&mut self.extension),
            publisher: self.publisher,
            sending: self.sending,
            paths: SendPaths {
                own: LogicalPathColumns {
                    local_ids: self.local_ids,
                    journals,
                    obligations,
                    key_phase,
                    ack_waker: *ack_waker,
                    ids: Some(self.ids),
                },
                others: self.others.reborrow(),
                timers,
                now: clock.now(),
            },
        }
    }
}

impl<T, P, E> V1FrameWriterLoan<'_, T, P, E>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    fn reborrow(
        &mut self,
    ) -> View<'_, <WriteV1Frames<T, P> as Contribute<FrameWriters>>::Needs, V1WriterPosition> {
        let list_pat![
            journals,
            obligations,
            generation,
            list_pat![timers, waker],
            clock
        ] = &mut self.ack;
        list![
            self.streams.as_deref_mut(),
            Some(&mut *self.publisher),
            list![
                &mut **journals,
                &mut **obligations,
                &mut **generation,
                list![&mut **timers, *waker],
                *clock,
            ],
            Some(list![&mut *self.crypto, self.protection]),
            list![self.link.clone(), self.active_link],
            self.response,
            self.probe_pings,
            self.pmtu_probe,
            self.validation.as_deref_mut(),
            self.ids,
            self.local_ids,
            self.own,
            self.tokens,
        ]
    }
}

impl<T, P> Contribute<FrameWriters> for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = <FormalWriteV1Frames<
        T,
        P,
        <T::Side as Side>::Own,
        <T::Side as StateSide>::NewTokens,
    > as Contribute<FrameWriters>>::Needs;
}

#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct FormalWriteV1Frames<T, P, O, N>(PhantomData<fn() -> (T, P, O, N)>);

#[nitori_driver::export_needs(export)]
impl<T, P, O, N> Contribute<FrameWriters> for FormalWriteV1Frames<T, P, O, N>
where
    O: 'static,
    N: 'static,
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
{
    type Needs = List![
        Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
        Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
        List![
            Mut<PathReceiveJournals<InstantOf<T>>>,
            Mut<PathAckObligationsOf<T>>,
            Mut<KeyPhaseNumbers>,
            List![
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<PathAckObligationsOf<T>>,
            ],
            Clock<<T as ConnectionChoices>::Clock>,
        ],
        Under<DatagramAcceptance, List![Mut<CryptoSender<CryptoSendBufferOf<T>>>, Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>]>,
        List![OwnKey<LinkIdOf<T>>, Ref<ActiveLinkPath<LinkIdOf<T>>>],
        Mut<PendingPathResponse>,
        Mut<PendingProbePings>,
        Mut<PendingPmtuProbe>,
        Under<PendingProbePings, Mut<PathValidationOf<T>>>,
        Mut<PathDestinationConnectionIdsOf<T>>, Mut<PathLocalConnectionIdsOf<T>>,
        Mut<O>,
        Mut<N>,
    ];
}

impl<'a, 'packet, T, P, W, Position, O, N>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for FormalWriteV1Frames<T, P, O, N>
where
    O: 'static,
    N: 'static,
    T::Side: Side<Own = O> + StateSide<NewTokens = N>,
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    W: PacketWriting,
    Position: PacketPosition,
    WriteV1Frames<T, P>: Contribute<FrameWriters, Needs = Self::Needs>
        + WriteWith<
            InDriver,
            FrameSourceItemsOf<'a, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    fn dispatch_run<I: Pos>(
        view: View<'_, Self::Needs, I>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        WriteV1Frames::<T, P>::write_with::<I>(&mut InDriver, view, item, packet)
    }
}

// The frame slots follow the order and segments of FrameSources.
type Ack = In<1>;
type ProbePing = In<2>;
type RetireConnectionId = In<3>;
type HandshakeDone = In<4>;
type CryptoFrame = In<5>;
type Stream = Next<In<0>>;
type ResetStream = Next<In<1>>;
type StopSending = Next<In<2>>;
type MaxData = Next<In<3>>;
type MaxStreamData = Next<In<4>>;
type MaxStreams = Next<In<5>>;
type DataBlocked = Next<In<6>>;
type StreamDataBlocked = Next<Next<In<0>>>;
type StreamsBlocked = Next<Next<In<1>>>;
type NewConnectionId = Next<Next<In<2>>>;
type Response = Next<Next<In<3>>>;
type PmtuProbe = Next<Next<In<4>>>;
type Challenge = Next<Next<In<5>>>;
type NewToken = Next<Next<In<6>>>;

type Slot<F> = (BasePartIndex, F);

// Both the original contribution and the owner's short loan dispatch
// the same items. Only the stream branches need the selected access.
trait WriteWith<A, Item, Packet, Output>: Contribute<FrameWriters> {
    fn write_with<I: Pos>(
        access: &mut A,
        view: View<'_, Self::Needs, I>,
        item: Item,
        packet: Packet,
    ) -> Output;
}

impl<'a, T, P, W, Position, A>
    WriteWith<
        A,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteV1Frames<T, P>
where
    T: Choices<Clock: 'static, Crypto: Random>,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: 'static,
    A: Access<T, P, PlacementOf<T>>,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<AckSummary<InstantOf<T>>, Slot<Ack>>
        + InjectSummary<ProbePingSummary, Slot<ProbePing>>
        + InjectSummary<RetireConnectionIdSummary, Slot<RetireConnectionId>>
        + InjectSummary<HandshakeDoneSummary, Slot<HandshakeDone>>
        + InjectSummary<CryptoSummary, Slot<CryptoFrame>>
        + InjectSummary<StreamSummary, Slot<Stream>>
        + InjectSummary<ResetStreamSummary, Slot<ResetStream>>
        + InjectSummary<StopSendingSummary, Slot<StopSending>>
        + InjectSummary<MaxDataSummary, Slot<MaxData>>
        + InjectSummary<MaxStreamDataSummary, Slot<MaxStreamData>>
        + InjectSummary<MaxStreamsSummary, Slot<MaxStreams>>
        + InjectSummary<DataBlockedSummary, Slot<DataBlocked>>
        + InjectSummary<StreamDataBlockedSummary, Slot<StreamDataBlocked>>
        + InjectSummary<StreamsBlockedSummary, Slot<StreamsBlocked>>
        + InjectSummary<NewConnectionIdSummary, Slot<NewConnectionId>>
        + InjectSummary<PathResponseSummary, Slot<Response>>
        + InjectSummary<PmtuProbeSummary, Slot<PmtuProbe>>
        + InjectSummary<PathChallengeSummary, Slot<Challenge>>
        + InjectSummary<NewTokenSummary, Slot<NewToken>>,
{
    fn write_with<I: Pos>(
        access: &mut A,
        list_pat![
            mut streams,
            mut publishers,
            ack,
            mut open,
            list_pat![over, active_link],
            response,
            probe_pings,
            pmtu_probe,
            mut validation,
            ids,
            local_ids,
            own,
            tokens,
        ]: View<'_, Self::Needs, I>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        macro_rules! stream {
            ($kind:ty, $frame:ty, $item:expr) => {{
                match streams.iter_mut().next().zip(publishers.iter_mut().next()) {
                    Some(((_, set), (_, publisher))) => access
                        .supply::<$kind, W, Position, Slot<$frame>>(
                            set,
                            publisher.publisher_mut(),
                            $item,
                            packet,
                        ),
                    None => packet.unchanged(),
                }
            }};
        }
        match item {
            Sum6::V0(never) => match never {},
            Sum6::V1(space) => supply_ack::<T, W, Position, Slot<Ack>>(ack, space, packet),
            Sum6::V2(space) if packet.recording_one_rtt() => packet
                .supply_reporting::<_, Slot<ProbePing>>(
                    probe_pings,
                    space,
                    FrameWriteEvent::OneRttPing,
                ),
            Sum6::V2(space) => packet.supply::<_, Slot<ProbePing>>(probe_pings, space),
            Sum6::V3(sequence) => packet.supply_reporting::<_, Slot<RetireConnectionId>>(
                ids.destination_mut(),
                sequence,
                FrameWriteEvent::RetireConnectionId,
            ),
            Sum6::V4(()) => packet.supply_reporting::<_, Slot<HandshakeDone>>(
                own,
                (),
                FrameWriteEvent::HandshakeDone,
            ),
            Sum6::V5(level) => match open.iter_mut().next() {
                Some((_, list_pat![sender, _])) => {
                    packet.supply::<_, Slot<CryptoFrame>>(*sender, level)
                }
                None => packet.unchanged(),
            },
            Sum6::Next(Sum7::V0(item)) => stream!(StreamFrames, Stream, item),
            Sum6::Next(Sum7::V1(item)) => stream!(ResetStreamFrames, ResetStream, item),
            Sum6::Next(Sum7::V2(item)) => stream!(StopSendingFrames, StopSending, item),
            Sum6::Next(Sum7::V3(item)) => stream!(MaxDataFrames, MaxData, item),
            Sum6::Next(Sum7::V4(item)) => {
                stream!(MaxStreamDataFrames, MaxStreamData, item)
            }
            Sum6::Next(Sum7::V5(item)) => {
                stream!(MaxStreamsFrames, MaxStreams, item)
            }
            Sum6::Next(Sum7::V6(item)) => {
                stream!(DataBlockedFrames, DataBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V0(item))) => {
                stream!(StreamDataBlockedFrames, StreamDataBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V1(item))) => {
                stream!(StreamsBlockedFrames, StreamsBlocked, item)
            }
            Sum6::Next(Sum7::Next(Sum7::V2(sequence))) => packet
                .supply_reporting::<_, Slot<NewConnectionId>>(
                    local_ids.local_strategy_mut(),
                    sequence,
                    FrameWriteEvent::NewConnectionId,
                ),
            Sum6::Next(Sum7::Next(Sum7::V3(data))) => {
                // a datagram has one 1-RTT packet at most, and one PING is
                // enough for the responses in it
                let ping = active_link.is_active(&over)
                    && !packet.has_recorded(FrameWriteEvent::PathResponse);
                packet.supply_reporting::<_, Slot<Response>>(
                    &mut PathResponseSource::new(response, ping),
                    data,
                    FrameWriteEvent::PathResponse,
                )
            }
            Sum6::Next(Sum7::Next(Sum7::V4(size))) => {
                packet.supply::<_, Slot<PmtuProbe>>(pmtu_probe, size)
            }
            Sum6::Next(Sum7::Next(Sum7::V5(()))) => match validation.iter_mut().next() {
                Some((_, validation)) => {
                    let data = open
                        .iter()
                        .next()
                        .and_then(|(_, list_pat![_, protection])| {
                            protection.0.random::<PATH_DATA_LEN>().ok()
                        });
                    packet.supply_reporting::<_, Slot<Challenge>>(
                        &mut PathChallengeSource::new(validation, data),
                        (),
                        FrameWriteEvent::PathChallenge,
                    )
                }
                None => packet.unchanged(),
            },
            Sum6::Next(Sum7::Next(Sum7::V6(()))) => {
                packet.supply_reporting::<_, Slot<NewToken>>(tokens, (), FrameWriteEvent::NewToken)
            }
            Sum6::Next(Sum7::Next(Sum7::Next(never))) => match never {},
        }
    }
}

impl<T, P, O, N> BranchOwner for FormalWriteV1Frames<T, P, O, N> {
    type Part = Part;
}

impl<'loan, 'item, 'packet, T, P, W, Position, O, N, E>
    DispatchBranch<
        V1FrameWriterLoan<'loan, T, P, E>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for FormalWriteV1Frames<T, P, O, N>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = O> + StateSide<NewTokens = N>,
    O: 'static,
    N: 'static,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: 'static,
    StreamsOf<T, P>: 'static,
    W: PacketWriting,
    Position: PacketPosition,
    Self: DispatchRun<
            FrameWriters,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    fn run(
        loan: &mut V1FrameWriterLoan<'loan, T, P, E>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::dispatch_run::<V1WriterPosition>(loan.reborrow(), item, packet)
    }
}

impl<'loan, 'item, 'packet, T, P, W, Position, O, N, E, A, D>
    ApplicationFrameWriter<
        FormalWriteV1Frames<T, P, O, N>,
        V1FrameWriterLoan<'loan, T, P, E>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for Application<A, D>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = O> + StateSide<NewTokens = N>,
    O: 'static,
    N: 'static,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: 'static,
    A: Access<T, P, PlacementOf<T>>,
    W: PacketWriting,
    Position: PacketPosition,
    FormalWriteV1Frames<T, P, O, N>: DispatchBranch<
            V1FrameWriterLoan<'loan, T, P, E>,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
    WriteV1Frames<T, P>: WriteWith<
            A,
            FrameSourceItemsOf<'item, Part>,
            PacketForFrameSource<'packet, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    fn write(
        &mut self,
        loan: &mut V1FrameWriterLoan<'loan, T, P, E>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        WriteV1Frames::<T, P>::write_with::<V1WriterPosition>(
            self.streams_mut(),
            loan.reborrow(),
            item,
            packet,
        )
    }
}
