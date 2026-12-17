//! Receive 1-RTT frames through the same routed path as the Initial.

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::receive::{
    count_confirmations, saw_complete_stream, take_confirmation_count, take_watched_stream,
    watch_close_before_stream,
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    frame::{
        connection_close::{
            CloseErrorCode, ConnectionCloseFrame, codec::write_connection_close_frame,
        },
        handshake_done::{HandshakeDoneFrame, codec::write_handshake_done_frame},
        stream::{StreamFrame, codec::write_stream_frame},
    },
    packet_number::PacketNumber,
    stream_id::StreamId,
};

use super::*;

fn established_connection() -> (
    Driver<ReceiveChoices>,
    Routing,
    TestLink,
    DirectionKeys<AwsLcBackend>,
) {
    let (mut driver, routing, link) = receiving_connection();
    let root = KeyAddress::<Root, Root>::here();
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let wire_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &receive);
    driver
        .operate(&root, |mut view| {
            let keys =
                ViewField::<v1::keys::OneRttKeys<AwsLcBackend, std::time::Duration>>::field_mut(
                    &mut view,
                );
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, send, receive);
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::test_add_established(),
            ));
        })
        .unwrap()
        .unwrap();
    (driver, routing, link, wire_keys)
}

fn protect(payload: &[u8], keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    protect_numbered(payload, keys, PacketNumber::ZERO)
}

fn protect_numbered(
    payload: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
    number: PacketNumber,
) -> Bytes {
    let mut wire = vec![0b0100_0011]; // short header and four packet-number bytes
    wire.extend_from_slice(&CLIENT_CID);
    let number_at = wire.len();
    wire.extend_from_slice(&u32::try_from(number.get()).unwrap().to_be_bytes());
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + 16, 0);
    keys.packet().seal(number, &mut wire, payload_at).unwrap();
    keys.header().apply(&mut wire, number_at).unwrap();
    Bytes::from(wire)
}

fn stream(payload: &mut Vec<u8>) -> StreamId {
    let id = StreamId::from(VarInt::from_u32(1)); // the server's first bidirectional stream
    let frame = StreamFrame::new(VarIntField::shortest(id), None, &b"stream"[..], true)
        .unwrap()
        .into_without_length();
    write_stream_frame(payload, frame.into());
    id
}

fn assert_confirmation(driver: &mut Driver<ReceiveChoices>) {
    assert_eq!(take_confirmation_count(), Some(1));
    assert_eq!(
        driver.lend::<Root, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state),
        Ok(Some(
            sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed
        ))
    );
}

#[test]
fn handshake_done_notifies_before_ending_the_handshake() {
    let (mut driver, routing, link, keys) = established_connection();
    count_confirmations();
    let mut payload = Vec::new();
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_confirmation(&mut driver);
}

#[test]
fn two_handshake_done_frames_in_one_packet_confirm_only_once() {
    let (mut driver, routing, link, keys) = established_connection();
    count_confirmations();
    let mut payload = Vec::new();
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_confirmation(&mut driver);
    count_confirmations();
    let id = stream(&mut payload);
    routing.deliver(
        protect_numbered(&payload, &keys, PacketNumber::new(1).unwrap()),
        link.id(),
    );
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(saw_complete_stream(id));
    assert_eq!(take_confirmation_count(), Some(0));
    let confirmed = events::Recorded::State(v1::events::ConnectionState::HandshakeConfirmed);
    assert_eq!(
        events::recorded(Role::Client)
            .iter()
            .filter(|event| **event == confirmed)
            .count(),
        1
    );
}

#[test]
fn the_stream_frame_reaches_the_established_stream_set() {
    let (mut driver, routing, link, keys) = established_connection();
    let mut payload = Vec::new();
    let id = stream(&mut payload);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(saw_complete_stream(id));
}

#[test]
fn a_stream_frame_without_an_established_layer_is_only_ignored_when_closing() {
    use core::marker::PhantomData;

    use sakuya_connection::{
        dispatch::{DispatchFacts, ReceivedProtection},
        kind::{Established, LogicalPath},
        v1::error::V1ConnectionErrorOf,
    };
    use sakuya_test_support::connection_driver::ReceiveBatch;
    use sakuya_wire::parts::uninject;
    use sakuya_wire_v1::frame::{FrameType, set::Frames};
    use v1::receive::process_driver::ReceivePacketPhases as _;

    type Path = LogicalPath<ReceiveClient, Parts>;
    type Layer = Established<ReceiveClient, Parts>;

    let (mut driver, _routing, link) = receiving_connection();
    let path = Path::at(SoleLogicalPath);
    let layer = Layer::at();
    assert_eq!(driver.operate(&layer, |_| ()).unwrap(), None);

    let mut payload = Vec::new();
    stream(&mut payload);
    let payload = Bytes::from(payload);
    let packet = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&CLIENT_CID),
        ms(0),
        link.id().clone(),
    );
    let mut dispatch = |closing| {
        let mut frames = Frames::new(&payload[..], PhantomData::<Parts>);
        let frame = frames.next().expect("one STREAM frame").unwrap();
        assert!(frames.next().is_none());
        driver
            .run_scoped::<Path, ReceiveBatch, _>(&path, |mut loan| {
                loan.dispatch_frame(link.id(), frame, &packet, closing)
            })
            .unwrap()
            .expect("the logical path is live")
    };

    let error = dispatch(false).unwrap_err();
    assert!(matches!(
        uninject::<V1ConnectionErrorOf<Parts>, _, _>(error.0),
        Ok(v1::error::ConnectionError::NoEstablishedLayer { frame_type })
            if frame_type.kind() == FrameType::Stream
    ));
    dispatch(true).unwrap();
}

fn peer_close(payload: &mut Vec<u8>) {
    let close = ConnectionCloseFrame::new(
        CloseErrorCode::Application {
            code: VarIntField::shortest(VarInt::from_u32(7).into()),
        },
        VarIntWidth::One,
        &b"peer closed"[..],
    )
    .unwrap();
    write_connection_close_frame(payload, close);
}

#[test]
fn a_peer_close_and_confirmation_in_one_packet_preserve_both_notifications() {
    use nitori_driver::need::Cap;
    use sakuya_connection::v1::confirmation::HandshakeConfirmation;
    for close_first in [true, false] {
        let (mut driver, routing, link, keys) = established_connection();
        count_confirmations();
        let mut payload = Vec::new();
        if close_first {
            peer_close(&mut payload);
        }
        write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
        if !close_first {
            peer_close(&mut payload);
        }
        write_handshake_done_frame(&mut payload, HandshakeDoneFrame);
        routing.deliver(protect(&payload, &keys), link.id());
        assert!(Outer::new().poll(&mut driver).is_pending());
        assert_eq!(take_confirmation_count(), Some(1));
        assert_eq!(
            driver.lend::<Root, Cap<HandshakeConfirmation>, _>(&KeyAddress::here(), |value| value),
            Ok(Some(HandshakeConfirmation::NotConfirmed))
        );
        let open = sakuya_connection::kind::Open::<ReceiveClient, Parts>::at();
        assert_eq!(driver.operate(&open, |_| ()), Ok(None));
        assert_eq!(
            driver.operate(&KeyAddress::here(), |view| {
                let record = ViewField::<
                    v1::close::CloseReasonRecord<v1::CloseCauseOf<ReceiveClient, Parts>>,
                >::field(&view);
                matches!(record.reason(), Some(CloseReason::Peer(_)))
            }),
            Ok(Some(true))
        );
    }
}

#[test]
fn a_stream_frame_after_the_peer_close_reaches_the_still_present_stream_set() {
    let (mut driver, routing, link, keys) = established_connection();
    let mut payload = Vec::new();
    peer_close(&mut payload);
    let id = stream(&mut payload);
    watch_close_before_stream(id);
    routing.deliver(protect(&payload, &keys), link.id());
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert!(take_watched_stream().is_none());
    assert_eq!(
        driver.operate(&KeyAddress::here(), |view| {
            let close_reason = ViewField::<
                v1::close::CloseReasonRecord<v1::CloseCauseOf<ReceiveClient, Parts>>,
            >::field(&view);
            matches!(close_reason.reason(), Some(CloseReason::Peer(_)))
        }),
        Ok(Some(true))
    );
    assert!(saw_complete_stream(id));
}
