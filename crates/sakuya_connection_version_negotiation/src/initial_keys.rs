//! Version-negotiation Initial key store ([`NegotiatedInitialKeys`]).
//!
//! Implements [`InitialKeyStore`] according to [RFC 9368 §2.3] (client
//! pre-derived candidate receive keys and automatic switch on the first server
//! Initial packet of a compatible target version) and [RFC 9369 §4.1]
//! (client lock on the first server Initial CRYPTO frame and server dual
//! Initial receive keys holding both `original` and `negotiated` until discarded).
//!
//! [RFC 9368 §2.3]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.3
//! [RFC 9369 §4.1]: https://www.rfc-editor.org/rfc/rfc9369.html#section-4.1

use core::{fmt, marker::PhantomData};

use nitori_driver::id::Numbered;
use sakuya_connection::{
    component_event::Happened,
    v1::{
        component_events::{KeysDiscarded, level::Initial},
        keys::{DirectionKeys, InitialKeyStore, InitialKeys, LevelKeys},
    },
};
use sakuya_packet_protection_v1::{
    backend::CryptoBackend, initial::INITIAL_AEAD, version::VersionProtection,
};
use sakuya_wire_v1::{connection_id::ConnectionId, role::Role};
use smallvec::{SmallVec, smallvec};

use crate::suite::VersionSuite;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct NegotiatedInitialKeys;
}

/// Initial key store supporting RFC 9368 compatible version negotiation.
pub struct NegotiatedInitialKeys<B: CryptoBackend, VS: VersionSuite>
where
    VS::Version: VersionProtection<B>,
{
    original: VS::Version,
    negotiated: Option<VS::Version>,
    state: RoleKeys<B, VS::Version>,
    _suite: PhantomData<fn() -> VS>,
}

enum RoleKeys<B: CryptoBackend, V: VersionProtection<B>> {
    Client {
        reacted_to_vn: bool,
        keys: ClientKeys<B, V>,
    },
    Server {
        keys: ServerKeys<B, V>,
    },
}

enum ClientKeys<B: CryptoBackend, V: VersionProtection<B>> {
    /// Pre-derived keys for `original` and all `compatible_targets`; `send_index`
    /// identifies the `original` entry used for outgoing Initial packets.
    Negotiating {
        send_index: usize,
        candidates: SmallVec<[LevelKeys<B, V>; 4]>,
    },
    /// Locked to a single negotiated version.
    Locked(Box<LevelKeys<B, V>>),
    /// Sending keys dropped while closing; receives any remaining candidate(s).
    ReceiveOnly(SmallVec<[DirectionKeys<B, V>; 4]>),
    /// Initial keys discarded.
    Discarded,
}

enum ServerKeys<B: CryptoBackend, V: VersionProtection<B>> {
    /// Before negotiation: both directions use `original`.
    Initial(Box<LevelKeys<B, V>>),
    /// Negotiated to `negotiated != original`: sends with `negotiated`, while
    /// accepting Initial packets in both `original` and `negotiated` until
    /// `discard()` (RFC 9369 §4.1).
    NegotiatedDual {
        original_receive: Box<DirectionKeys<B, V>>,
        negotiated: Box<LevelKeys<B, V>>,
    },
    /// Sending keys dropped while closing; retains one or both receive keys.
    ReceiveOnly {
        first: Box<DirectionKeys<B, V>>,
        second: Option<Box<DirectionKeys<B, V>>>,
    },
    /// Initial keys discarded.
    Discarded,
}

impl<B: CryptoBackend, VS: VersionSuite> Numbered for NegotiatedInitialKeys<B, VS>
where
    VS::Version: VersionProtection<B>,
{
    type Number = <number::NegotiatedInitialKeys as Numbered>::Number;
}

impl<B: CryptoBackend, VS: VersionSuite> fmt::Debug for NegotiatedInitialKeys<B, VS>
where
    VS::Version: VersionProtection<B>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegotiatedInitialKeys")
            .field("original", &self.original)
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

fn derive_level_keys<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    client_dcid: &ConnectionId,
    role: Role,
) -> LevelKeys<B, V> {
    // invariant: QUIC Initial cipher suite (SHA-256 + AES-128-GCM) is required by QUIC.
    let secrets = version
        .initial_secrets(backend, client_dcid)
        .expect("QUIC Initial cipher suite is supported by the crypto backend");
    let (send, receive) = match role {
        Role::Client => (secrets.client, secrets.server),
        Role::Server => (secrets.server, secrets.client),
    };
    LevelKeys {
        send: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &send),
        receive: DirectionKeys::derive_for(version, backend, INITIAL_AEAD, &receive),
    }
}

fn build_client_candidates<B: CryptoBackend, V: VersionProtection<B>>(
    backend: &B,
    client_dcid: &ConnectionId,
    original: V,
    compatible_targets: &[V],
) -> (usize, SmallVec<[LevelKeys<B, V>; 4]>) {
    let mut versions: SmallVec<[V; 4]> = SmallVec::new();
    for &target in compatible_targets {
        if !versions.contains(&target) {
            versions.push(target);
        }
    }
    if !versions.contains(&original) {
        versions.insert(0, original);
    }
    let send_index = versions
        .iter()
        .position(|&v| v == original)
        .expect("original version was ensured in candidate list");
    let candidates = versions
        .into_iter()
        .map(|v| derive_level_keys(v, backend, client_dcid, Role::Client))
        .collect();
    (send_index, candidates)
}

impl<B: CryptoBackend, VS: VersionSuite> NegotiatedInitialKeys<B, VS>
where
    VS::Version: VersionProtection<B>,
{
    /// Creates a client Initial key store with pre-derived keys for `original`
    /// and every version in `compatible_targets`.
    pub fn new_client(
        backend: &B,
        client_dcid: &ConnectionId,
        original: VS::Version,
        compatible_targets: &[VS::Version],
        reacted_to_vn: bool,
    ) -> Self {
        let (send_index, candidates) =
            build_client_candidates(backend, client_dcid, original, compatible_targets);
        Self {
            original,
            negotiated: None,
            state: RoleKeys::Client {
                reacted_to_vn,
                keys: ClientKeys::Negotiating {
                    send_index,
                    candidates,
                },
            },
            _suite: PhantomData,
        }
    }

    /// Creates a server Initial key store initialized for `original`.
    pub fn new_server(backend: &B, client_dcid: &ConnectionId, original: VS::Version) -> Self {
        let keys = derive_level_keys(original, backend, client_dcid, Role::Server);
        Self {
            original,
            negotiated: None,
            state: RoleKeys::Server {
                keys: ServerKeys::Initial(Box::new(keys)),
            },
            _suite: PhantomData,
        }
    }

    /// Adopts pre-constructed server [`InitialKeys`] (e.g., from reading the
    /// first flight prior to connection creation) without discarding them.
    pub fn from_server_initial_keys(
        original: VS::Version,
        initial: InitialKeys<B, VS::Version>,
    ) -> Self {
        let keys = match initial {
            InitialKeys::Live(level) => ServerKeys::Initial(level),
            InitialKeys::ReceiveOnly(dir) => ServerKeys::ReceiveOnly {
                first: dir,
                second: None,
            },
            InitialKeys::Discarded => ServerKeys::Discarded,
        };
        Self {
            original,
            negotiated: None,
            state: RoleKeys::Server { keys },
            _suite: PhantomData,
        }
    }

    /// Returns the negotiated version once locked/selected, or `original` before
    /// negotiation settles.
    pub fn negotiated_version(&self) -> VS::Version {
        self.negotiated.unwrap_or(self.original)
    }

    /// Locks the client store to `version`, releasing unused candidate
    /// receive keys. The peer transport parameters still require validation.
    pub fn lock_negotiated(&mut self, version: VS::Version) {
        self.negotiated = Some(version);
        let RoleKeys::Client { keys, .. } = &mut self.state else {
            return;
        };
        let prev = core::mem::replace(keys, ClientKeys::Discarded);
        *keys = match prev {
            ClientKeys::Negotiating { mut candidates, .. } => {
                if let Some(pos) = candidates.iter().position(|k| k.send.version() == version) {
                    ClientKeys::Locked(Box::new(candidates.swap_remove(pos)))
                } else {
                    ClientKeys::Discarded
                }
            }
            ClientKeys::Locked(level) => ClientKeys::Locked(level),
            ClientKeys::ReceiveOnly(mut dirs) => {
                dirs.retain(|d| d.version() == version);
                if dirs.is_empty() {
                    ClientKeys::Discarded
                } else {
                    ClientKeys::ReceiveOnly(dirs)
                }
            }
            ClientKeys::Discarded => ClientKeys::Discarded,
        };
    }

    /// Records the server's negotiated version, switching outgoing Initial keys
    /// to `negotiated` while retaining `original` receive keys alongside
    /// `negotiated` receive keys when `negotiated != original` ([RFC 9369 §4.1]).
    ///
    /// Returns `true` when outgoing Initial sending keys changed.
    pub fn on_server_negotiated(
        &mut self,
        backend: &B,
        client_dcid: &ConnectionId,
        negotiated: VS::Version,
    ) -> bool {
        self.negotiated = Some(negotiated);
        let RoleKeys::Server { keys } = &mut self.state else {
            return false;
        };
        if negotiated == self.original {
            return false;
        }
        let prev = core::mem::replace(keys, ServerKeys::Discarded);
        match prev {
            ServerKeys::Initial(orig) => {
                let neg = derive_level_keys(negotiated, backend, client_dcid, Role::Server);
                *keys = ServerKeys::NegotiatedDual {
                    original_receive: Box::new(orig.receive),
                    negotiated: Box::new(neg),
                };
                true
            }
            ServerKeys::NegotiatedDual {
                original_receive,
                negotiated: existing,
            } => {
                let changed = existing.send.version() != negotiated;
                if changed {
                    let neg = derive_level_keys(negotiated, backend, client_dcid, Role::Server);
                    *keys = ServerKeys::NegotiatedDual {
                        original_receive,
                        negotiated: Box::new(neg),
                    };
                } else {
                    *keys = ServerKeys::NegotiatedDual {
                        original_receive,
                        negotiated: existing,
                    };
                }
                changed
            }
            other => {
                *keys = other;
                false
            }
        }
    }
}

impl<B: CryptoBackend, VS: VersionSuite> InitialKeyStore<B, VS::Version>
    for NegotiatedInitialKeys<B, VS>
where
    VS::Version: VersionProtection<B>,
{
    fn original_version(&self) -> VS::Version {
        self.original
    }

    fn active_version(&self) -> VS::Version {
        self.negotiated_version()
    }

    fn send_keys(&self) -> Option<&DirectionKeys<B, VS::Version>> {
        match &self.state {
            RoleKeys::Client { keys, .. } => match keys {
                ClientKeys::Negotiating {
                    send_index,
                    candidates,
                } => Some(&candidates[*send_index].send),
                ClientKeys::Locked(level) => Some(&level.send),
                ClientKeys::ReceiveOnly(_) | ClientKeys::Discarded => None,
            },
            RoleKeys::Server { keys } => match keys {
                ServerKeys::Initial(level) => Some(&level.send),
                ServerKeys::NegotiatedDual { negotiated, .. } => Some(&negotiated.send),
                ServerKeys::ReceiveOnly { .. } | ServerKeys::Discarded => None,
            },
        }
    }

    fn receive_keys_for(&self, version: VS::Version) -> Option<&DirectionKeys<B, VS::Version>> {
        match &self.state {
            RoleKeys::Client { keys, .. } => match keys {
                ClientKeys::Negotiating { candidates, .. } => candidates
                    .iter()
                    .find(|k| k.receive.version() == version)
                    .map(|k| &k.receive),
                ClientKeys::Locked(level) => {
                    (level.receive.version() == version).then_some(&level.receive)
                }
                ClientKeys::ReceiveOnly(dirs) => dirs.iter().find(|d| d.version() == version),
                ClientKeys::Discarded => None,
            },
            RoleKeys::Server { keys } => match keys {
                ServerKeys::Initial(level) => {
                    (level.receive.version() == version).then_some(&level.receive)
                }
                ServerKeys::NegotiatedDual {
                    original_receive,
                    negotiated,
                } => {
                    if negotiated.receive.version() == version {
                        Some(&negotiated.receive)
                    } else if original_receive.version() == version {
                        Some(original_receive)
                    } else {
                        None
                    }
                }
                ServerKeys::ReceiveOnly { first, second } => {
                    if first.version() == version {
                        Some(first)
                    } else {
                        second.as_deref().filter(|dir| dir.version() == version)
                    }
                }
                ServerKeys::Discarded => None,
            },
        }
    }

    fn has_receive_keys(&self) -> bool {
        match &self.state {
            RoleKeys::Client { keys, .. } => match keys {
                ClientKeys::Negotiating { candidates, .. } => !candidates.is_empty(),
                ClientKeys::Locked(_) => true,
                ClientKeys::ReceiveOnly(dirs) => !dirs.is_empty(),
                ClientKeys::Discarded => false,
            },
            RoleKeys::Server { keys } => match keys {
                ServerKeys::Initial(_)
                | ServerKeys::NegotiatedDual { .. }
                | ServerKeys::ReceiveOnly { .. } => true,
                ServerKeys::Discarded => false,
            },
        }
    }

    fn on_retry(&mut self, backend: &B, new_dcid: &ConnectionId, role: Role) {
        self.negotiated = None;
        match &mut self.state {
            RoleKeys::Client { keys, .. } => {
                let target_versions: SmallVec<[VS::Version; 4]> = match keys {
                    ClientKeys::Negotiating { candidates, .. } => {
                        candidates.iter().map(|c| c.receive.version()).collect()
                    }
                    ClientKeys::Locked(level) => smallvec![self.original, level.receive.version()],
                    ClientKeys::ReceiveOnly(dirs) => {
                        let mut vs: SmallVec<[VS::Version; 4]> =
                            dirs.iter().map(DirectionKeys::version).collect();
                        if !vs.contains(&self.original) {
                            vs.insert(0, self.original);
                        }
                        vs
                    }
                    ClientKeys::Discarded => smallvec![self.original],
                };
                let (send_index, candidates) =
                    build_client_candidates(backend, new_dcid, self.original, &target_versions);
                *keys = ClientKeys::Negotiating {
                    send_index,
                    candidates,
                };
            }
            RoleKeys::Server { keys } => {
                *keys = ServerKeys::Initial(Box::new(derive_level_keys(
                    self.original,
                    backend,
                    new_dcid,
                    role,
                )));
            }
        }
    }

    fn on_server_initial_opened(&mut self, version: VS::Version) -> bool {
        let RoleKeys::Client { keys, .. } = &mut self.state else {
            return false;
        };
        if !matches!(keys, ClientKeys::Negotiating { .. }) {
            return false;
        }
        // RFC 9368 §2.3: a server may send an ACK-only Initial with `original`
        // before sending its `negotiated` Initial; keep candidate receive keys.
        if version == self.original {
            return false;
        }
        let ClientKeys::Negotiating { candidates, .. } = keys else {
            return false;
        };
        let Some(pos) = candidates
            .iter()
            .position(|k| k.receive.version() == version)
        else {
            return false;
        };
        let ClientKeys::Negotiating { mut candidates, .. } =
            core::mem::replace(keys, ClientKeys::Discarded)
        else {
            unreachable!()
        };
        *keys = ClientKeys::Locked(Box::new(candidates.swap_remove(pos)));
        self.negotiated = Some(version);
        true
    }

    fn on_server_initial_crypto(&mut self) {
        // Opening an Initial of another version would already have selected
        // it. If still negotiating, this frame establishes the original
        // version without switching sending keys (RFC 9369 §4.1).
        if matches!(
            &self.state,
            RoleKeys::Client {
                keys: ClientKeys::Negotiating { .. },
                ..
            }
        ) {
            self.lock_negotiated(self.original);
        }
    }

    fn accepts_version_negotiation(&self) -> bool {
        match &self.state {
            RoleKeys::Client {
                reacted_to_vn,
                keys,
            } => !*reacted_to_vn && matches!(keys, ClientKeys::Negotiating { .. }),
            RoleKeys::Server { .. } => false,
        }
    }

    fn keep_receive_only(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        match &mut self.state {
            RoleKeys::Client { keys, .. } => {
                match core::mem::replace(keys, ClientKeys::Discarded) {
                    ClientKeys::Negotiating { candidates, .. } => {
                        let dirs = candidates.into_iter().map(|c| c.receive).collect();
                        *keys = ClientKeys::ReceiveOnly(dirs);
                        Some(Happened::new())
                    }
                    ClientKeys::Locked(level) => {
                        *keys = ClientKeys::ReceiveOnly(smallvec![level.receive]);
                        Some(Happened::new())
                    }
                    prev @ (ClientKeys::ReceiveOnly(_) | ClientKeys::Discarded) => {
                        *keys = prev;
                        None
                    }
                }
            }
            RoleKeys::Server { keys } => match core::mem::replace(keys, ServerKeys::Discarded) {
                ServerKeys::Initial(level) => {
                    *keys = ServerKeys::ReceiveOnly {
                        first: Box::new(level.receive),
                        second: None,
                    };
                    Some(Happened::new())
                }
                ServerKeys::NegotiatedDual {
                    original_receive,
                    negotiated,
                } => {
                    *keys = ServerKeys::ReceiveOnly {
                        first: original_receive,
                        second: Some(Box::new(negotiated.receive)),
                    };
                    Some(Happened::new())
                }
                prev @ (ServerKeys::ReceiveOnly { .. } | ServerKeys::Discarded) => {
                    *keys = prev;
                    None
                }
            },
        }
    }

    fn discard(&mut self) -> Option<Happened<KeysDiscarded<Initial>>> {
        let was_live = match &mut self.state {
            RoleKeys::Client { keys, .. } => {
                let was = !matches!(keys, ClientKeys::Discarded);
                *keys = ClientKeys::Discarded;
                was
            }
            RoleKeys::Server { keys } => {
                let was = !matches!(keys, ServerKeys::Discarded);
                *keys = ServerKeys::Discarded;
                was
            }
        };
        was_live.then(Happened::new)
    }
}

#[cfg(test)]
mod tests;
