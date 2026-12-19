//! A client and a server of the parts the including module declares, over
//! routed in-memory links, with a second path open and a network between
//! them that the tests cut by path and that keeps what the client sent.
//!
//! The including module (one combination of extensions) gives the fixture,
//! as items of its own: `Parts`, the choices `ClientChoices` and
//! `ServerChoices`, the compositions `ClientComp` and `ServerComp`, the
//! arguments of its extension `extension(role)`, `Seen`, the frames of the
//! tests' interest, and `seen(payload)`, which reads them from a packet's
//! payload. The parts end with the external part the claims of paths need
//! ([`mock_ext`](crate::ext_fixture::mock_ext)), which stands for the host.

use core::{pin::pin, task::Poll};
use std::{cell::RefCell, rc::Rc};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::ViewField, need::Cap, nitori_hetero::list, structure::KeyAddress};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::Connection,
    shared::SharedConnection as _,
    v1::{
        self,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        application_handles::{
            atomic_caps::CandidateLinkOptions, connection::ConnectionHandle, entry::ConnectionLoan,
        },
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{
    MultipathConnectionArgs,
    application::AwaitPathValidation as _,
    paths::{
        ClaimPathCap,
        budget::{OnePathAtATime, PathBudget},
    },
};
use sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue as _;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use super::{ClientChoices, ClientComp, Parts, Seen, ServerChoices, ServerComp, extension, seen};
use crate::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, TestClock, TestLink, TestLinkId, advance_to, cid,
    common,
    ext_fixture::{RoutedIssuer, ext_args, mock_ext},
    fixtures::{
        arrived, client_capacities, client_engine, first_local, link, server_capacities,
        server_engine, tls_clock,
    },
    ms, native_link,
};

/// The path both ends open beside path zero.
pub(super) const PATH_ONE: PathId = PathId::new(1);

/// The connection handle of an end.
pub(super) type Handle<C> = ConnectionHandle<Rc<RefCell<ConnectionDriver<C>>>>;

/// The multipath arguments of an end that takes path IDs up to path one.
fn multipath_args() -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: Some(
            PathBudget::new(core::num::NonZeroU64::new(2).expect("not zero"), None)
                .expect("the budget supports the initial limit"),
        ),
        policy: OnePathAtATime,
    }
}

/// The two ends once the handshake is confirmed, with their first links.
pub(super) struct Connected {
    pub(super) client: Rc<RefCell<ConnectionDriver<ClientComp>>>,
    pub(super) server: Rc<RefCell<ConnectionDriver<ServerComp>>>,
    pub(super) client_routing: Routing,
    pub(super) server_routing: Routing,
    pub(super) client_link: TestLinkId,
    pub(super) server_link: TestLinkId,
    pub(super) client_outer: common::Outer,
    pub(super) server_outer: common::Outer,
}

macro_rules! confirmed {
    ($driver:expr, $choices:ty) => {{
        let mut driver = $driver.borrow_mut();
        driver
            .operate(
                &KeyAddress::<Connection<$choices, Parts>, _>::here(),
                |view| {
                    assert!(
                        !ViewField::<CloseReasonRecord<v1::CloseCauseOf<$choices, Parts>>>::field(
                            &view
                        )
                        .is_written()
                    );
                },
            )
            .unwrap()
            .unwrap();
        driver
            .lend::<Connection<$choices, Parts>, Cap<HandshakeConfirmation>, _>(
                &KeyAddress::here(),
                |confirmation| confirmation,
            )
            .unwrap()
            == Some(HandshakeConfirmation::Confirmed)
    }};
}

/// Run the handshake of the two ends, which negotiate multipath with room
/// for path one, and the extension as `extension` has it. The connection
/// IDs the server gives for the paths after path zero are `path_cid_length`
/// bytes long.
pub(super) fn connect(path_cid_length: usize) -> Connected {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_issuer = RoutedIssuer::new(&client_routing, client_receiver.poster(), 0xc0);
    let mut client = <ClientComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ClientChoices, Parts>(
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
            multipath_args(),
            extension(Role::Client),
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

    let (server_routing, server_receiver) = Routing::with_id_lengths(
        &[cid(&CLIENT_DCID), cid(&SERVER_CID)],
        &[8, path_cid_length],
    );
    let server_issuer = RoutedIssuer::with_delivered_length(
        &server_routing,
        server_receiver.poster(),
        0x50,
        path_cid_length,
    );
    let server = <ServerComp as ConnectionComposition>::connection(
        TestClock,
        list![
            ext_args::<ServerChoices, Parts>(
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
            multipath_args(),
            extension(Role::Server),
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
        native_link::poll_and_deliver(
            &server_outer,
            &mut *server.borrow_mut(),
            &client_routing,
            &client_link,
        );
        native_link::poll_and_deliver(
            &client_outer,
            &mut *client.borrow_mut(),
            &server_routing,
            &server_link,
        );
        if confirmed!(client, ClientChoices) && confirmed!(server, ServerChoices) {
            common::take_sent();
            common::take_sent_markings();
            return Connected {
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
    panic!("the handshake did not confirm by 3s");
}

/// A datagram an end sent, and where the network takes it.
pub(super) struct Sent {
    pub(super) datagram: Bytes,
    pub(super) target: TestLinkId,
    pub(super) on_path_one: bool,
}

/// The two ends with path one open and validated over links of its own.
pub(super) struct Net {
    pub(super) pair: Connected,
    pub(super) client: Handle<ClientComp>,
    pub(super) server: Handle<ServerComp>,
    /// Path one's links, at the client and at the server.
    pub(super) one: (TestLinkId, TestLinkId),
}

impl Net {
    /// The connection with path one open at both ends.
    pub(super) fn open(path_cid_length: usize) -> Self {
        let pair = connect(path_cid_length);
        let client: Handle<ClientComp> = ConnectionHandle::new(Rc::clone(&pair.client));
        let server: Handle<ServerComp> = ConnectionHandle::new(Rc::clone(&pair.server));
        let (client_one, server_one) = (link(), link());
        let mut net = Self {
            pair,
            client,
            server,
            one: (client_one.clone(), server_one.clone()),
        };
        // Both ends prepare path one and disclose its connection IDs.
        net.run_plain(230);
        let options = |peer_address_may_change| CandidateLinkOptions {
            amplification_prepayment: 2400,
            validation: Some(AddressValidation::NotValidated),
            peer_address_may_change,
            peer_switched_local_id: false,
            activate_on_validation: true,
        };
        let claimed = net
            .client
            .lend_connection::<Cap<ClaimPathCap<ClientChoices, Parts>>, (), _>(|loan| match loan {
                ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    TestLink(client_one),
                    options(true),
                ),
                ConnectionLoan::Ended(_) => panic!("the client is live"),
            });
        assert!(matches!(claimed, Ok(PATH_ONE)), "{claimed:?}");
        let claimed = net
            .server
            .lend_connection::<Cap<ClaimPathCap<ServerChoices, Parts>>, (), _>(|loan| match loan {
                ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    PATH_ONE,
                    TestLink(server_one),
                    options(false),
                ),
                ConnectionLoan::Ended(_) => panic!("the server is live"),
            });
        assert!(matches!(claimed, Ok(())), "{claimed:?}");
        assert!(
            net.until_validated(),
            "path one was not validated at both ends"
        );
        net.run_plain(20);
        net
    }

    /// Run until both ends validated path one; false if it takes more than
    /// 200 milliseconds.
    fn until_validated(&self) -> bool {
        let probe = common::Outer::new();
        let mut at_client = pin!(self.client.path_validated(PATH_ONE));
        let mut at_server = pin!(self.server.path_validated(PATH_ONE));
        for _ in 0..200 {
            self.step_plain();
            let client_done = probe.poll(&mut at_client);
            let server_done = probe.poll(&mut at_server);
            if matches!(client_done, Poll::Ready(Ok(())))
                && matches!(server_done, Poll::Ready(Ok(())))
            {
                return true;
            }
        }
        false
    }

    /// The datagrams the client sent in its last poll.
    pub(super) fn poll_client(&self) -> Vec<Sent> {
        assert!(
            self.pair
                .client
                .with(|driver| self.pair.client_outer.poll(driver))
                .is_pending()
        );
        collect(|link| {
            if link == self.one.0 {
                (self.one.1.clone(), true)
            } else {
                (self.pair.server_link.clone(), false)
            }
        })
    }

    /// The datagrams the server sent in its last poll.
    pub(super) fn poll_server(&self) -> Vec<Sent> {
        assert!(
            self.pair
                .server
                .with(|driver| self.pair.server_outer.poll(driver))
                .is_pending()
        );
        collect(|link| {
            if link == self.one.1 {
                (self.one.0.clone(), true)
            } else {
                (self.pair.client_link.clone(), false)
            }
        })
    }

    /// One millisecond with nothing lost.
    fn step_plain(&self) {
        advance_to(common::now() + ms(1));
        for sent in self.poll_client() {
            self.pair
                .server_routing
                .deliver(sent.datagram, &sent.target);
        }
        for sent in self.poll_server() {
            self.pair
                .client_routing
                .deliver(sent.datagram, &sent.target);
        }
    }

    fn run_plain(&mut self, milliseconds: u32) {
        for _ in 0..milliseconds {
            self.step_plain();
        }
    }
}

/// The datagrams the last poll sent, each with where `route` says it goes:
/// the link of the peer, and whether it went over one of path one's links.
fn collect(route: impl Fn(TestLinkId) -> (TestLinkId, bool)) -> Vec<Sent> {
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    sent.into_iter()
        .zip(markings)
        .map(|((_, datagram), (link, _))| {
            let (target, on_path_one) = route(link);
            Sent {
                datagram,
                target,
                on_path_one,
            }
        })
        .collect()
}

/// One datagram the client sent.
#[derive(Debug)]
pub(super) struct Flight {
    pub(super) on_path_one: bool,
    /// Whether the network took it to the server.
    pub(super) delivered: bool,
    /// The frames of interest in its packet.
    pub(super) seen: Vec<Seen>,
}

/// The network between the two ends: what it drops on path one, in each
/// direction, and what the client sent.
pub(super) struct Wire {
    pub(super) net: Net,
    /// Path one drops what the client sends.
    pub(super) cut_to_server: bool,
    /// Path one drops what the server sends.
    pub(super) cut_to_client: bool,
    pub(super) log: Vec<Flight>,
}

impl Wire {
    /// The connection with path one open and nothing sent yet, the
    /// connection IDs the server gave for path one `path_cid_length` bytes
    /// long.
    pub(super) fn open(path_cid_length: usize) -> Self {
        Self {
            net: Net::open(path_cid_length),
            cut_to_server: false,
            cut_to_client: false,
            log: Vec::new(),
        }
    }

    /// One millisecond: each end handles what it received and sends what it
    /// has, and the network delivers what the cuts spare.
    pub(super) fn step(&mut self) {
        advance_to(common::now() + ms(1));
        let before = common::events::sent_details(Role::Client).len();
        let sent = self.net.poll_client();
        let details = common::events::sent_details(Role::Client);
        assert_eq!(details.len() - before, sent.len(), "a packet a datagram");
        for (sent, detail) in sent.into_iter().zip(&details[before..]) {
            let delivered = !(sent.on_path_one && self.cut_to_server);
            self.log.push(Flight {
                on_path_one: sent.on_path_one,
                delivered,
                seen: if detail.0 == EncryptionLevel::OneRtt {
                    seen(&detail.3)
                } else {
                    Vec::new()
                },
            });
            if delivered {
                self.net
                    .pair
                    .server_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
        for sent in self.net.poll_server() {
            if !(sent.on_path_one && self.cut_to_client) {
                self.net
                    .pair
                    .client_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
    }

    pub(super) fn run(&mut self, milliseconds: u64) {
        for _ in 0..milliseconds {
            self.step();
        }
    }
}
