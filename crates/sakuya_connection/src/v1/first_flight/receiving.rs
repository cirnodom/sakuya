//! Receive complete datagrams between short reads of the ordered Initial input.

use core::{
    future::poll_fn,
    task::{Context, Poll},
};

use super::{
    Alternative, Choices, ConnectionErrorOf, ConnectionErrorsOf, CryptoReceiveBufferOf,
    CryptoReceiver, DatagramOf, FirstFlightReadState, FrameFieldsErrors, FrameRun, FrameSet,
    InitialKeys, LogicalPathDatagramReceiver, PutBackOnDrop, ReadFirstFlightError, Server,
    StreamResetsOf, TakenDatagramDeliveries, V1ConnectionErrorOf, VersionProtection,
    VersionRecognizer, of_attempt, receive_datagram,
};
use crate::v1::input::short_dcid_len;

/// Finish the datagrams already handed over before starting the reader.
pub(super) fn receive_taken<T, L, Ie, Iv, Tls, Ti, V, R>(
    state: &mut FirstFlightReadState<T, V>,
    recognizer: R,
    taken: impl IntoIterator<Item = DatagramOf<T::Link>>,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side = Server<Tls, Ti>>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
    R: VersionRecognizer<Version = V> + Copy,
{
    for datagram in taken {
        let dcid_len = state.start.dcid_len;
        let (mut payload, arrival) = datagram.into_parts();
        receive_datagram::<T, L, Ie, Iv, Tls, Ti, V, R>(
            state,
            recognizer,
            &mut payload,
            &arrival,
            dcid_len,
        )?;
    }
    Ok(())
}

/// Give the reader only the ordered CRYPTO input, with the receive area
/// unlocked. Pending means it needs more bytes. The datagram queue is
/// responsible for waking the task between reads.
pub(super) async fn receive_until<T, L, Ie, Iv, Tls, Ti, V, R, O>(
    state: &mut FirstFlightReadState<T, V>,
    recognizer: R,
    receiver: &mut T::Receiver,
    mut read: impl FnMut(&mut CryptoReceiver<CryptoReceiveBufferOf<T>>, &mut Context<'_>) -> Poll<O>,
) -> Result<O, ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side = Server<Tls, Ti>>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
    R: VersionRecognizer<Version = V> + Copy,
{
    // the records taken out of the receive area, read oldest first without
    // holding it; any unread records go back on drop (including cancellation)
    let mut records = PutBackOnDrop::<T::Link, T::Receiver> {
        receiver,
        taken: None,
    };
    let result = poll_fn(|cx| {
        loop {
            if let Poll::Ready(output) = state.crypto.with_reader(|input| read(input, cx)) {
                return Poll::Ready(Ok(output));
            }
            let taken = match &mut records.taken {
                Some(taken) if !TakenDatagramDeliveries::is_empty(taken) => taken,
                _ => {
                    let mut area = records.receiver.lock();
                    if area.poll_ready(cx).is_pending() {
                        return Poll::Pending;
                    }
                    // the area is held only while its records are taken out
                    let taken = area.take_all();
                    drop(area);
                    records.taken.insert(taken)
                }
            };
            // invariant: the records taken out are not all read, or were
            // just taken out of a ready receive area, which holds one
            let delivery = taken.front().expect("a record taken out is there");
            let expected_version = match state.keys.as_ref() {
                Some(InitialKeys::Live(keys)) => keys.receive.version(),
                _ => unreachable!("the Initial keys are live until the connection is made"),
            };
            let ours = of_attempt::<T, _>(
                &state.attempt,
                expected_version,
                delivery.bytes(),
                delivery.arrival().link(),
                &recognizer,
            );
            // a datagram of the attempt is claimed and read in its record,
            // in place
            let received = if ours {
                let dcid_len = short_dcid_len(delivery.route_match());
                let arrival = delivery.arrival().clone();
                receive_datagram::<T, L, Ie, Iv, Tls, Ti, V, R>(
                    state,
                    recognizer,
                    delivery.claim(),
                    &arrival,
                    dcid_len,
                )
            } else {
                Ok(())
            };
            // a candidate not claimed says, as it drops, that the datagram is
            // not wanted
            drop(taken.discard_front());
            if let Err(error) = received {
                return Poll::Ready(Err(error));
            }
        }
    })
    .await;
    drop(records);
    result
}
