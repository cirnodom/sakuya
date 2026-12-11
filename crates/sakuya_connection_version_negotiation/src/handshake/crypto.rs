//! Engine CRYPTO stream projection for [`crate::Part<VS>`] handshakes.

use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use std::sync::Arc;

use bytes::{Buf, BufMut};
use kasen_handshake::engine::{CryptoInput, CryptoLevel, CryptoOutput};
use nitori_call::{
    AccessPlan, Lent, LentAccess, ProvideAccess, ReceiverAccess, ReceiverFamily, ViewLoan,
    ViewProjection, project_access,
};
use nitori_driver::call::{CallFamily, LoanNeeds};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_connection::{
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    kind,
    part::BasePartIndex,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices,
        advancing::{HandshakeCallView, HandshakeInputs},
        error::{ConnectionError as V1ConnectionError, V1ConnectionErrorOf},
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::{parameters::ParametersOf, transport_parameters::TransportParameterSpace};

use super::v1_error;

/// Engine access projection bundling the driver's [`HandshakeCallView`] with
/// shared version negotiation arguments `Args`.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct VnHandshakeCrypto<W, T, P, VS, Transport, Args>(
    PhantomData<fn() -> (W, T, P, VS, Transport, Args)>,
);

impl<W: CallFamily, T, P, VS, Transport, Args> VnHandshakeCrypto<W, T, P, VS, Transport, Args> {
    pub(super) fn access(
        host: &mut impl LentAccess<Family = W>,
        args: &Arc<Args>,
    ) -> impl LentAccess<Family = Self>
    where
        Self: ViewProjection<Lent<W>, Family = Self, State = Arc<Args>>,
    {
        ProjectedAccess::<_, Self> {
            host,
            state: Arc::clone(args),
            projection: PhantomData,
        }
    }
}

struct ProjectedAccess<A, C: ViewProjection<Lent<A::Family>>>
where
    A: ReceiverAccess,
{
    host: A,
    state: C::State,
    projection: PhantomData<fn() -> C>,
}

impl<A, C> ProvideAccess for ProjectedAccess<A, C>
where
    A: ReceiverAccess,
    C: ViewProjection<Lent<A::Family>>,
{
    type AccessFamily = C::Family;
    type Lentness = A::Lentness;

    fn access_plan(
        &mut self,
    ) -> impl AccessPlan<'_, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, C>(&mut self.host, &mut self.state)
    }
}

#[doc(hidden)]
pub struct VnHandshakeView<'v, W: CallFamily, Args> {
    pub(super) driver: ViewLoan<'v, W>,
    pub(super) args: &'v Args,
}

impl<W: CallFamily, T, P, VS, Transport, Args: 'static> ReceiverFamily
    for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
{
    type ReceiverView<'v>
        = VnHandshakeView<'v, W, Args>
    where
        Self: 'v;
}

impl<W: CallFamily, T, P, VS, Transport, Args: 'static> ViewProjection<Lent<W>>
    for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
{
    type Family = Self;
    type State = Arc<Args>;

    fn project<'v>(
        parent: ViewLoan<'v, W>,
        state: &'v mut Self::State,
    ) -> VnHandshakeView<'v, W, Args>
    where
        Lent<W>: 'v,
        Self::Family: 'v,
    {
        VnHandshakeView {
            driver: parent,
            args: state,
        }
    }
}

impl<W, T, P, VS, Transport, Args> Read for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
where
    T: Choices,
    P: ProtocolList
        + ConnectionErrorsOf
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P>,
    Args: 'static,
{
    type Error = ConnectionErrorOf<P>;
    type Metadata = ();

    fn poll_read<'v, BufOut: BufMut + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        destination: &mut BufOut,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        view.get_mut().driver.with(|mut driver| {
            driver
                .needs()
                .with_crypto_input(|receiver| receiver.poll_read(cx, destination))
                .map(|count| {
                    Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                        count,
                        metadata: (),
                    }))
                })
        })
    }
}

impl<W, T, P, VS, Transport, Args> CryptoInput for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
where
    T: Choices,
    P: ProtocolList
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P>,
    Args: 'static,
{
    type LevelError = ConnectionErrorOf<P>;

    fn move_input_to<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        level: CryptoLevel,
    ) -> Result<(), Self::LevelError>
    where
        Self: 'v,
    {
        view.get_mut().driver.with(|mut driver| {
            driver
                .needs()
                .with_crypto_input(|receiver| receiver.move_input_to(level))
                .map_err(|source| v1_error::<P>(V1ConnectionError::CryptoLevelMove { source }))
        })
    }
}

impl<W, T, P, VS, Transport, Args> Write<()> for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
where
    T: Choices,
    P: ProtocolList
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P>,
    Args: 'static,
{
    type Error = ConnectionErrorOf<P>;
    type Report = ();

    fn poll_write<'v, BufIn: Buf + ?Sized>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut BufIn,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        Poll::Ready(view.get_mut().driver.with(|mut driver| {
            let needs = driver.needs();
            let (len, _) = needs
                .with_crypto_output(|sender| sender.write_from(input))
                .map_err(|source| v1_error::<P>(V1ConnectionError::CryptoDataEnd { source }))?;
            needs.notify_crypto_output();
            Ok(NonZeroUsize::new(len).map(|count| WriteSegment { count, report: () }))
        }))
    }
}

impl<W, T, P, VS, Transport, Args> CryptoOutput for VnHandshakeCrypto<W, T, P, VS, Transport, Args>
where
    T: Choices,
    P: ProtocolList
        + ConnectionErrorsOf<ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, BasePartIndex>>
        + LogicalPathKeys
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P>,
    Args: 'static,
{
    fn move_output_to<'v>(view: Pin<&mut Self::ReceiverView<'v>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        view.get_mut().driver.with(|mut driver| {
            driver
                .needs()
                .with_crypto_output(|sender| sender.move_output_to(level));
        });
    }
}
