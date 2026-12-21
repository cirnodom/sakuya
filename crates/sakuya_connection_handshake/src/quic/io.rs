//! Only the current operation borrows the connection. In particular,
//! neither a signing future nor a suspended decoder keeps a driver loan.

use super::*;
use bytes::{Buf, BufMut};
use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use kasen_handshake::engine::{CryptoInput, CryptoLevel, CryptoOutput};
use nitori_call::ReceiverFamily;
use nitori_io::{Read, ReadSegment, Write, WriteSegment};

pub(super) struct Host<C, S, D> {
    connection: PhantomData<fn() -> C>,
    sharing: PhantomData<fn() -> S>,
    data: PhantomData<fn() -> D>,
}

pub(super) struct View<'v, C: HandshakeConnection, S, D> {
    pub(super) handshake: &'v mut Handshake<C>,
    pub(super) target: Target<'v, C, S>,
    pub(super) data: &'v D,
    // CryptoOutput cannot return an error. Stop at the next interaction
    // or as soon as the current kasen poll returns, even on Pending.
    pub(super) deferred: &'v mut Option<HandshakeAccessError>,
}

impl<C: HandshakeConnection, S, D> ReceiverFamily for Host<C, S, D> {
    type ReceiverView<'v>
        = View<'v, C, S, D>
    where
        Self: 'v;
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>, D> View<'_, C, S, D> {
    pub(super) fn apply<R>(
        &mut self,
        op: impl for<'a, 'v> FnOnce(
            &mut C::Interaction<'a, 'v>,
        ) -> Result<R, HandshakeOperationError<ProtocolError<C>>>,
    ) -> Result<R, Failure<C>> {
        if let Some(source) = *self.deferred {
            return Err(HandshakeRunError::Access { source });
        }
        self.target
            .interact(self.handshake, op)
            .context(run_error::AccessSnafu)?
            .context(run_error::OperationSnafu)
    }
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>, D> Read for Host<C, S, D> {
    type Error = Failure<C>;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut View<'v, C, S, D>>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, Failure<C>>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| Ok(transport.poll_read(cx, output)))?
            .map(|n| {
                Ok(NonZeroUsize::new(n).map(|count| ReadSegment {
                    count,
                    metadata: (),
                }))
            })
    }
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>, D> CryptoInput
    for Host<C, S, D>
{
    type LevelError = Failure<C>;

    fn move_input_to<'v>(
        view: Pin<&mut View<'v, C, S, D>>,
        level: CryptoLevel,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            transport
                .move_input_to(level)
                .map_err(|source| HandshakeOperationError::Protocol { source })
        })
    }
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>, D> Write<()> for Host<C, S, D> {
    type Error = Failure<C>;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        view: Pin<&mut View<'v, C, S, D>>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Failure<C>>>
    where
        Self: 'v,
    {
        let n = view.get_mut().apply(|transport| {
            transport
                .write(input)
                .map_err(|source| HandshakeOperationError::Protocol { source })
        })?;
        Poll::Ready(Ok(
            NonZeroUsize::new(n).map(|count| WriteSegment { count, report: () })
        ))
    }
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>, D> CryptoOutput
    for Host<C, S, D>
{
    fn move_output_to<'v>(view: Pin<&mut View<'v, C, S, D>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        let view = view.get_mut();
        if view.deferred.is_none() {
            *view.deferred = view
                .target
                .interact(view.handshake, |transport| {
                    transport.move_output_to(level);
                })
                .err();
        }
    }
}
