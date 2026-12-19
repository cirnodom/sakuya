//! Test fixture with an external protocol part and per-path routed CID delivery.

use std::{cell::RefCell, rc::Rc};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::ViewField, need::Cap, nitori_hetero::list, structure::KeyAddress};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    v1::{
        self, advancing::HandshakeStart, amplification::AddressValidation,
        close::CloseReasonRecord, confirmation::HandshakeConfirmation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, new_token::ServerOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as multipath, MultipathConnectionArgs};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_wire_multipath::path_id::PathId;

pub use crate::ext_fixture::{ExtChoices, RoutedIssuer, ext_args, mock_ext};

use super::super::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, TestClock, TestLink, TestLinkId, advance_to,
    arrived, cid, common, first_local,
    fixtures::{
        ClientEngine, ServerEngine, client_capacities, client_engine, link, server_capacities,
        server_engine, tls_clock,
    },
    ms, native_link,
};

pub type ExtClientChoices =
    ExtChoices<v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry>>;
pub type ExtServerChoices = ExtChoices<v1::Server<ServerEngine, common::TestNewTokenIssuer>>;

pub type ExtParts = sakuya_wire::parts::List![v1::Part, multipath::Part, mock_ext::Part];

pub struct ExtClientComp;
sakuya_connection::composition!(
    impl for ExtClientComp: client ExtClientChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

pub struct ExtServerComp;
sakuya_connection::composition!(
    impl for ExtServerComp: server ExtServerChoices, [v1::Part, multipath::Part, mock_ext::Part]
);

pub struct ExtConnected {
    pub client: Rc<RefCell<ConnectionDriver<ExtClientComp>>>,
    pub server: Rc<RefCell<ConnectionDriver<ExtServerComp>>>,
    pub client_routing: Routing,
    pub server_routing: Routing,
    pub client_link: TestLinkId,
    pub server_link: TestLinkId,
    pub client_outer: common::Outer,
    pub server_outer: common::Outer,
}

pub fn connect_with_ext(
    client_mp: MultipathConnectionArgs,
    server_mp: MultipathConnectionArgs,
) -> ExtConnected {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_issuer = RoutedIssuer::new(&client_routing, client_receiver.poster(), 0xc0);
    let mut client = <ExtClientComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ExtClientChoices, ExtParts, _>(
                HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_receiver,
                &client_routing,
                client_issuer,
                first_local(&CLIENT_CID, 0xc1),
            ),
            client_mp,
            (),
        ],
        PathId::ZERO,
        TestLink(client_link.clone()),
    );
    let client_outer = common::Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_issuer = RoutedIssuer::new(&server_routing, server_receiver.poster(), 0x50);
    let server = <ExtServerComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ExtServerChoices, ExtParts, _>(
                HandshakeStart::new(server_engine(&clock), MessageLimits::default()),
                ServerOnlyStart::new(common::TestNewTokenIssuer),
                AddressValidation::NotValidated,
                server_capacities(),
                FirstFlight::Datagrams(first_flight),
                server_receiver,
                &server_routing,
                server_issuer,
                first_local(&SERVER_CID, 0x5e),
            ),
            server_mp,
            (),
        ],
        PathId::ZERO,
        TestLink(server_link.clone()),
    );
    let server_outer = common::Outer::new();

    let client = Rc::new(RefCell::new(client));
    let server = Rc::new(RefCell::new(server));

    for tick in 0..3000 {
        advance_to(ms(tick));
        {
            let mut s = server.borrow_mut();
            native_link::poll_and_deliver(&server_outer, &mut *s, &client_routing, &client_link);
        }
        {
            let mut c = client.borrow_mut();
            native_link::poll_and_deliver(&client_outer, &mut *c, &server_routing, &server_link);
        }
        let c_done = {
            let mut c = client.borrow_mut();
            c.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtClientChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            c.lend::<
                sakuya_connection::kind::Connection<ExtClientChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        let s_done = {
            let mut s = server.borrow_mut();
            s.operate(
                &KeyAddress::<sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<
                            CloseReasonRecord<v1::CloseCauseOf<ExtServerChoices, ExtParts>>,
                        >::field(&view)
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
            s.lend::<
                sakuya_connection::kind::Connection<ExtServerChoices, ExtParts>,
                Cap<HandshakeConfirmation>,
                _,
            >(&KeyAddress::here(), |conf| conf)
            .unwrap()
                == Some(HandshakeConfirmation::Confirmed)
        };
        if c_done && s_done {
            common::take_sent();
            common::take_sent_markings();
            return ExtConnected {
                client,
                server,
                client_routing,
                server_routing,
                client_link,
                server_link,
                client_outer,
                server_outer,
            };
        }
    }
    panic!("ext handshake did not confirm");
}
