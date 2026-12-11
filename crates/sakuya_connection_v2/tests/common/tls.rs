#![allow(dead_code)]

use std::{
    hash::RandomState,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        engine::{ClientHandshake, ClientHandshakeSettings},
        identity::NoClientCertificate,
        offering::PreferenceOffering,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::ManualClock,
    engine::ResumptionScope,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        engine::{ServerHandshake, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::{
        AnchorStore, NoRevocationCheck, SpkiDistrustList, WebPkiVerifier,
        transparency::{EmbeddedSctPolicy, LogList, StaleLogListAction},
    },
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_sync::MutexSynchronization;
use sakuya_test_support::pki::{key as pki_key, leaf as pki_leaf, root as pki_root};
use time::UtcDateTime;

pub type TlsSynchronization = MutexSynchronization;
pub type TlsClock = Arc<ManualClock<TlsSynchronization>>;

pub type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    TlsClock,
>;

pub type InnerClientTickets = TakeOnceTicketMap<TlsClock, TlsSynchronization, RandomState>;
pub type ServerTickets =
    ZeroRttOnceTicketTable<&'static str, AwsLcBackend, TlsClock, TlsSynchronization, RandomState>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOp {
    Store,
    Take,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketAccess {
    pub op: TicketOp,
    pub target: ServerTarget,
    pub scope: ResumptionScope,
    pub hit: bool,
}

pub struct ObservedTicketStore {
    inner: InnerClientTickets,
    events: Mutex<Vec<TicketAccess>>,
}

impl ObservedTicketStore {
    pub fn new(clock: &TlsClock) -> Arc<Self> {
        Arc::new(Self {
            inner: TakeOnceTicketMap::new(Arc::clone(clock), Duration::from_secs(86_400), 8),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn events(&self) -> Vec<TicketAccess> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    pub fn take_raw(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        self.inner.take(target, scope)
    }

    pub fn store_raw(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.inner.store(target, scope, ticket);
    }
}

impl ClientTicketStore for ObservedTicketStore {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        let ticket = self.inner.take(target, scope);
        self.events.lock().unwrap().push(TicketAccess {
            op: TicketOp::Take,
            target: target.clone(),
            scope: scope.clone(),
            hit: ticket.is_some(),
        });
        ticket
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.events.lock().unwrap().push(TicketAccess {
            op: TicketOp::Store,
            target: target.clone(),
            scope: scope.clone(),
            hit: true,
        });
        self.inner.store(target, scope, ticket);
    }
}

pub type ClientTickets = Arc<ObservedTicketStore>;

pub type ClientEngine = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    ClientTickets,
    Verifier,
    NoClientCertificate,
    TlsClock,
    (),
>;

pub type ServerEngine = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    NoCertificateRequest,
    TlsClock,
    (),
>;

pub fn tls_clock() -> TlsClock {
    Arc::new(ManualClock::new(
        UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_793_750_400),
    ))
}

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

pub fn server_tickets(clock: &TlsClock) -> ServerTickets {
    ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(clock),
        2,
        TicketLifetime::new(3600).unwrap(),
        true,
        16,
    )
}

pub fn client_tickets(clock: &TlsClock) -> ClientTickets {
    ObservedTicketStore::new(clock)
}

pub fn server_engine_with_tickets(clock: &TlsClock, tickets: ServerTickets) -> ServerEngine {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    let leaf = pki_leaf(2, 1, "example.com");
    ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        tickets,
        PassThroughLayers,
        targets,
        CertifiedKey::new(vec![Bytes::from(leaf)], pki_key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(clock),
        (),
        ServerHandshakeSettings::default(),
    )
}

pub fn client_engine_with_tickets(clock: &TlsClock, tickets: ClientTickets) -> ClientEngine {
    let transparency = EmbeddedSctPolicy::with_list_age(
        LogList::new(Vec::new(), UtcDateTime::UNIX_EPOCH),
        Duration::ZERO,
        StaleLogListAction::SkipCheck,
    );
    let verifier = WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::from_certificates([pki_root(1).as_slice()]).unwrap(),
        SpkiDistrustList::default(),
        NoRevocationCheck,
        transparency,
        Arc::clone(clock),
    );
    ClientHandshake::new(
        AwsLcBackend,
        PreferenceOffering::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap(),
        tickets,
        verifier,
        NoClientCertificate,
        Arc::clone(clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        ClientHandshakeSettings::default(),
    )
}

pub fn client_engine(clock: &TlsClock) -> ClientEngine {
    client_engine_with_tickets(clock, client_tickets(clock))
}

pub fn server_engine(clock: &TlsClock) -> ServerEngine {
    server_engine_with_tickets(clock, server_tickets(clock))
}
