//! A server's preferred address when its connection ID cannot be had: a
//! required one ends the incoming connection and releases what it
//! registered, a best-effort one is left out of the transport parameters,
//! and a connection with zero-length IDs cannot offer one (RFC 9000 §5.1.1,
//! §18.2).

use std::cell::RefCell;

use sakuya_connection::v1::{
    common_choices::CommonHostChoices,
    events::{
        ConnectionClosed, ConnectionEvents, ConnectionState, EventInitiator, EventsStart,
        KeyChange, LostPacket, NoPartEvents, PacketEvents, PlainPacket, RecoveryMetrics,
        SharedEvents, StreamDataMoved, StreamStateChange,
    },
    receive::DropReason,
    state_choices::{StateHostChoices, StateMakerChoices},
};
use sakuya_endpoint_v1::incoming::AcceptIncomingError;
use sakuya_wire::{parts::Lookup, version::Version};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    stream_id::StreamId,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, preferred_address::PreferredAddress,
    },
};

use super::*;

// ---- the client's view of the server's transport parameters ----

thread_local! {
    // Whether each set of the peer's transport parameters a client
    // connection on this thread learned had a preferred address.
    static PEER_OFFERS: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
}

/// Records, of the client's events, only whether the server's transport
/// parameters offered a preferred address.
struct OfferEvents;

#[derive(Clone)]
struct NoSharedEvents;

impl SharedEvents for NoSharedEvents {
    const ENABLED: bool = false;
    fn enabled(&self) -> bool {
        false
    }
    fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}
    fn stream_data_moved(&self, _: &StreamDataMoved) {}
    type PartEvents = NoPartEvents;
    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

impl<I> ConnectionEvents<I> for OfferEvents {
    const ENABLED: bool = true;
    type Config = ();
    type Shared = NoSharedEvents;

    fn new((): &(), _: &EventsStart) -> Self {
        Self
    }
    fn enabled(&self) -> bool {
        true
    }
    fn shared(&self) -> NoSharedEvents {
        NoSharedEvents
    }
    fn connection_started(&mut self, _: I) {}
    fn packet_dropped(&mut self, _: I, _: Option<EncryptionLevel>, _: &DropReason) {}
    fn packet_lost(&mut self, _: I, _: &LostPacket) {}
    fn recovery_metrics(&mut self, _: I, _: &RecoveryMetrics) {}
    fn connection_closed(&mut self, _: I, _: &ConnectionClosed) {}
    fn connection_state(&mut self, _: I, _: ConnectionState) {}
    fn key_updated(&mut self, _: I, _: KeyChange) {}
    fn key_discarded(&mut self, _: I, _: KeyChange) {}
    fn version_information(&mut self, _: I, _: &[Version], _: Version) {}
    fn alpn_information(&mut self, _: I, _: Option<&[u8]>) {}
    fn preferred_address_connect_failed(&mut self, _: I, _: SocketAddr, _: &dyn fmt::Display) {}
    fn session_ticket_issue_failed(&mut self, _: I, _: &(dyn core::error::Error + 'static)) {}
}

impl<I> PacketEvents<I, Parts> for OfferEvents {
    fn packet_sent(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn packet_received(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn parameters_set(
        &mut self,
        _: I,
        initiator: EventInitiator,
        parameters: &TransportParameterSlots<Parts>,
    ) where
        Parts: ParametersOf<TransportParameterSpace>,
    {
        if initiator == EventInitiator::Remote {
            let offered = Lookup::<Option<PreferredAddress>, _>::get(parameters).is_some();
            PEER_OFFERS.with(|offers| offers.borrow_mut().push(offered));
        }
    }
}

/// What the observing client's connections choose: as [`Mine`], with
/// [`OfferEvents`].
struct Observing;

impl<T: StateMakerChoices> CommonHostChoices<T> for Observing {
    type ApplicationError = AppClose;
    type Events<L> = OfferEvents;
}
impl<T: StateMakerChoices> StateHostChoices<T> for Observing {}

type ObservingClientChoices =
    ClientConnectionChoices<Udp, Observing, ClientStarts, ClientTokens, ContinueOnRetry>;
sakuya_connection::composition!(impl Send for Observing: ObservingClientChoices => sakuya_v1_test_client);
type ObservingClient =
    ConnectingClient<Observing, Parts, ClientStarts, ClientTokens, ContinueOnRetry>;

fn observing_client_config(
    labels: &Arc<RecordedLabels>,
) -> ClientConfig<ObservingClientChoices, Parts, ClientStarts, ClientTokens, ContinueOnRetry> {
    ClientConfig::new(
        ClientStarts::new(labels),
        ClientCryptoReceiveCapacities {
            initial: 16 * 1024 + 4,
            handshake: 64 * 1024 + 4,
            one_rtt: 16 * 1024 + 4,
        },
        thresholds(),
        list![v1_config!(ObservingClientChoices)],
        ClientTokens::new(),
        ContinueOnRetry,
    )
    .unwrap()
}

// ---- the server ----

fn with_one_server_id() -> EndpointConfig<Udp, Server, NoClient> {
    use core::num::NonZeroUsize;
    use sakuya_endpoint_v1::issuer::generator::{
        ConnectionIdLimits, DeduplicatingConnectionIdGenerator,
    };

    let mut config = endpoint_config::<Server, NoClient>(server_config(), ());
    config.connection_ids = DeduplicatingConnectionIdGenerator::new(
        CountingConnectionIds(Arc::new(AtomicU64::new(0x5e5e_0000_0000_0000))),
        ConnectionIdLimits {
            total: NonZeroUsize::MIN,
            attempts: NonZeroUsize::MIN,
        },
    );
    config
}

fn preferred_addresses()
-> sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies {
    use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;
    PreferredAddressFamilies::Ipv4("127.0.0.1:4433".parse().unwrap())
}

#[test]
fn required_address_failure_releases_the_handshake_id() {
    use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
    use sakuya_endpoint_v1::config::PreferredAddressConfig;
    run(async {
        let mut config = with_one_server_id();
        config.server.connection.preferred_address =
            Some(PreferredAddressConfig::Required(preferred_addresses()));
        let server = server_with_endpoint_config(config);
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
                .unwrap();
        let reflow = tokio::task::spawn_local(reflow);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(handle, server.address);
        let half = next_incoming!(incoming);
        assert!(matches!(
            half.accept(),
            Err(AcceptIncomingError::PreferredAddressConnectionId {
                source: ConnectionIdGenerationError::Exhausted
            })
        ));
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 0);
        // The incoming connection's registration went with it: the
        // client's next Initial, to the same connection ID, starts another
        // incoming connection instead of reaching the one that ended.
        drop(next_incoming!(incoming));
        connection.close(AppClose(7));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("all endpoint drivers end", async {
            server.drivers.0.await.unwrap();
            server.drivers.1.await.unwrap();
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

// A best-effort address whose connection ID cannot be had is left out of
// the server's transport parameters; the handshake completes without it.
#[test]
fn best_effort_address_failure_still_allows_the_handshake() {
    handshake_with_best_effort_address(with_one_server_id(), false);
}

// The same address is offered when its connection ID is issued: what the
// test above observes is the server's choice, not the client's view.
#[test]
fn a_best_effort_address_is_offered_with_its_id() {
    handshake_with_best_effort_address(
        endpoint_config::<Server, NoClient>(server_config(), ()),
        true,
    );
}

fn handshake_with_best_effort_address(
    mut config: EndpointConfig<Udp, Server, NoClient>,
    offered: bool,
) {
    use sakuya_endpoint_v1::config::PreferredAddressConfig;
    run(async {
        config.server.connection.preferred_address =
            Some(PreferredAddressConfig::BestEffort(preferred_addresses()));
        let server = server_with_endpoint_config(config);
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, reflow) = Endpoint::<Udp, NoServer, ObservingClient>::new(endpoint_config(
            (),
            observing_client_config(&labels),
        ))
        .unwrap();
        let reflow = tokio::task::spawn_local(reflow);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        PEER_OFFERS.take();
        let (connection, task) = connect!(handle, server.address);
        let half = next_incoming!(incoming);
        let (peer, server_task) = accept!(half);
        within(
            "client completes handshake",
            connection.handshake_completed(),
        )
        .await
        .unwrap();
        within("server completes handshake", peer.handshake_completed())
            .await
            .unwrap();
        assert_eq!(
            PEER_OFFERS.take(),
            [offered],
            "the client learned the server's parameters once"
        );
        connection.close(AppClose(7));
        within("both connections end", async {
            task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("all endpoint drivers end", async {
            server.drivers.0.await.unwrap();
            server.drivers.1.await.unwrap();
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

// A connection with zero-length local connection IDs cannot offer a
// preferred address (RFC 9000 §18.2): a required one hands the incoming
// connection back before anything is generated or registered.
#[test]
fn a_required_address_with_zero_length_ids_hands_the_connection_back() {
    use sakuya_endpoint_v1::config::PreferredAddressConfig;
    run(async {
        let mut config = endpoint_config::<Server, NoClient>(server_config(), ());
        config.server.connection.preferred_address =
            Some(PreferredAddressConfig::Required(preferred_addresses()));
        let server = server_with_endpoint_config(config);
        let mut incoming = server.endpoint.incoming();
        let labels = Arc::new(RecordedLabels::default());
        let (client, reflow) =
            Endpoint::<Udp, NoServer, Client>::new(endpoint_config((), client_config(&labels)))
                .unwrap();
        let reflow = tokio::task::spawn_local(reflow);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let (connection, task) = connect!(handle, server.address);
        let mut half = next_incoming!(incoming);
        half.use_zero_length_local_cid().unwrap();
        let Err(AcceptIncomingError::RequiredAddressWithZeroLength { half, .. }) = half.accept()
        else {
            panic!("a required address with zero-length IDs is accepted");
        };
        drop(half);
        connection.close(AppClose(7));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("all endpoint drivers end", async {
            server.drivers.0.await.unwrap();
            server.drivers.1.await.unwrap();
            reflow.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}
