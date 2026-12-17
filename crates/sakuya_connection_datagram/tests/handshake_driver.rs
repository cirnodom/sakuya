//! DATAGRAM driver observations, locked queue tickets and detached writers.
#![recursion_limit = "1024"]

include!("handshake/pair.rs");

use datagram::locked::{LockedDatagramQueuesConfig, LockedDatagramQueuesFamily};
type QueueConfig = LockedDatagramQueuesConfig;
type QueueFamily = LockedDatagramQueuesFamily;
type ClientStrategy<I> = common::ending::IntentEndingSendStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; role_change);

#[path = "handshake/locked_cases.rs"]
mod cases;

#[path = "handshake/client_role.rs"]
mod client_role;

use bytes::Bytes;
use common::{Outer, advance_to, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use sakuya_connection::v1::{
    advancing::HandshakeStart,
    amplification::AddressValidation,
    first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
    handshake_done::ClientOnlyStart,
    new_token::ServerOnlyStart,
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{role::Role, transport_parameters::TransportParameters};
use std::task::Poll;

choices!(pub OwnedServerChoices, v1::Server<ServerEngine, common::TestNewTokenIssuer>, DatagramEventSink);
sakuya_connection_defaults_v1::extension_choices!(impl for OwnedServerChoices {});

macro_rules! empty_server_args {
    ($parts:ty) => {{
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        args::<ServerChoices, $parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        )
    }};
}

// Only the first flight is needed. No intent is marked and the client
// does not change roles before the server reads it.
fn preread_server_args() -> v1::ConnectionArgs<ServerChoices, Parts> {
    common::reset_links();
    advance_to(ms(0));
    let clock = tls_clock();
    let dcid = cid(&CLIENT_DCID);
    let (client_routing, client_receiver) = Routing::new(&[dcid]);
    let client_args = args::<ClientChoices, Parts>(
        HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let mut client = new_client(client_args, datagram_args(), TestLink(link()));
    assert!(Outer::new().poll(&mut client).is_pending());
    let sent = common::take_sent();
    assert!(!sent.is_empty(), "the client sends its first flight");

    let server_link = link();
    let (routing, mut receiver) = Routing::new(&[dcid, cid(&SERVER_CID)]);
    let mut read = FirstFlightReadState::<ServerChoices>::new(
        &AwsLcBackend,
        &dcid,
        &server_capacities(),
        MaxAckRanges::DEFAULT,
        16,
        64 << 10,
    );
    let datagrams = sent
        .into_iter()
        .map(|(_, payload)| arrived(payload, &server_link));
    assert!(matches!(
        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
            &mut read,
            datagrams,
            &mut receiver,
            MessageLimits::default(),
        )),
        Poll::Ready(Ok(()))
    ));
    args::<ServerChoices, Parts>(
        HandshakeStart::new(server_engine(&clock), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Read(read),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

#[macro_use]
#[path = "handshake/native_composition.rs"]
mod native_composition;
#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the constructors and concrete loan types"
)]
#[path = "handshake/native_feedback.rs"]
mod native_feedback;
#[path = "handshake/native_queues.rs"]
mod native_queues;
#[path = "handshake/native_receive.rs"]
mod native_receive;
#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "the composition generates the constructors and concrete loan types"
)]
#[path = "handshake/native_sending.rs"]
mod native_sending;

fn datagram_args() -> DatagramConnectionArgs<LockedDatagramQueuesConfig> {
    DatagramConnectionArgs::default()
}

macro_rules! assert_datagram_handshake_limit {
    ($driver:expr, $initial:ident, $root:ty, $parts:ty, $maximum:expr) => {{
        use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
        use sakuya_connection::v1::{
            close::CloseReasonRecord, parameters::LocalTransportParameters,
        };

        let root = KeyAddress::<$root, $root>::here();
        let open = sakuya_connection::kind::Open::<ServerChoices, $parts>::at();
        $driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    $initial
                        .path
                        .request(sakuya_connection::share::SoleLogicalPath),
                ));
            })
            .unwrap()
            .unwrap();
        $driver
            .operate(&open, |view| {
                assert!(
                    ViewField::<LocalTransportParameters<datagram::Part>>::into_field(view)
                        .sent()
                        .is_none()
                );
            })
            .unwrap()
            .unwrap();
        assert!(Outer::new().poll(&mut $driver).is_pending());
        $driver
            .operate(&open, |view| {
                let nitori_driver::nitori_hetero::list_pat![local, closed] = view
                    .into_fields::<List![
                        LocalTransportParameters<datagram::Part>,
                        CloseReasonRecord<v1::CloseCauseOf<ServerChoices, $parts>>,
                    ]>();
                assert!(!closed.is_written(), "server closed: {:?}", closed.reason());
                assert_eq!(local.sent(), Some(&list![Some($maximum)]));
            })
            .unwrap()
            .unwrap();
    }};
}
use assert_datagram_handshake_limit;
