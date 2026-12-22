//! Where a client keeps the address validation tokens servers gave it.
//!
//! A server sends a client tokens in NEW_TOKEN frames; the client returns one
//! when it next connects to the same server, so that the server can count
//! its address as validated before the handshake ([RFC 9000 §8.1.3]). A
//! client keeps them in an [`AddressTokenStore`], per server name: a token
//! applies to any server the connection it came on was authenticated for,
//! whatever the server's address.
//!
//! A token taken out is not handed out again, since reusing one in another
//! attempt would let observers link the attempts. Tokens from Retry packets
//! are never kept. A client that wants to break continuity with servers
//! uses `()`, which keeps nothing.
//!
//! [RFC 9000 §8.1.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3

use alloc::{collections::VecDeque, sync::Arc};
use core::{fmt, hash::Hash, num::NonZeroUsize};

use bytes::Bytes;
use hashbrown::{Equivalent, HashMap};
use nitori_sync::SharedState as _;
use sakuya_connection::v1::address_token::AddressTokenSink;
use sakuya_wire::version::Version;

use crate::synchronization::EndpointSynchronization;

/// Where a client keeps tokens, per server name and QUIC version.
pub trait AddressTokenStore {
    /// The key tokens are kept under: the name of the server a connection
    /// is made to, which the application gives each time it connects. The
    /// endpoint uses it for nothing else.
    type ServerName: Clone + 'static;

    /// Keeps `token`, received from `server_name` under `version`.
    fn insert(&self, server_name: Self::ServerName, version: Version, token: Bytes);

    /// Takes a token for `(server_name, version)` out of the store, or `None`
    /// when it has none. The store does not hand the same token out again.
    fn take(&self, server_name: &Self::ServerName, version: Version) -> Option<Bytes>;
}

/// Keeps nothing, so it needs no name to tell servers apart:
/// [`take`](AddressTokenStore::take) is always `None`.
impl AddressTokenStore for () {
    type ServerName = ();

    fn insert(&self, (): (), _version: Version, _token: Bytes) {}

    fn take(&self, (): &(), _version: Version) -> Option<Bytes> {
        None
    }
}

impl<S: AddressTokenStore + ?Sized> AddressTokenStore for &S {
    type ServerName = S::ServerName;

    fn insert(&self, server_name: S::ServerName, version: Version, token: Bytes) {
        (**self).insert(server_name, version, token);
    }

    fn take(&self, server_name: &S::ServerName, version: Version) -> Option<Bytes> {
        (**self).take(server_name, version)
    }
}

impl<S: AddressTokenStore + ?Sized> AddressTokenStore for Arc<S> {
    type ServerName = S::ServerName;

    fn insert(&self, server_name: S::ServerName, version: Version, token: Bytes) {
        (**self).insert(server_name, version, token);
    }

    fn take(&self, server_name: &S::ServerName, version: Version) -> Option<Bytes> {
        (**self).take(server_name, version)
    }
}

/// Tokens in memory, a bounded queue per server name, each handed out once.
///
/// `take` hands out the newest token of the server name: the most recently
/// received one is the most likely to be valid still. Each server name keeps
/// at most a fixed number of tokens, the oldest going first, and a token
/// equal to one kept is not kept twice. The store keeps tokens for at most a
/// fixed number of server names, a new one replacing an arbitrary one past
/// it. Tokens do not expire here: the client does not know how long a server
/// accepts them, and an expired one only makes the server treat the address
/// as not validated.
///
/// Clones share the same tokens, which are kept in the wrapper of the
/// synchronization `Y` the host chose for its endpoint.
pub struct BoundedAddressTokenStore<K, Y: EndpointSynchronization> {
    tokens_per_server: NonZeroUsize,
    server_capacity: NonZeroUsize,
    tokens: Y::SharedState<ServerTokens<K, Y>>,
}

/// The tokens of a [`BoundedAddressTokenStore`], by server name and QUIC version.
type ServerTokens<K, Y> =
    HashMap<(K, Version), VecDeque<Bytes>, <Y as EndpointSynchronization>::HashBuilder>;

#[derive(Hash, PartialEq, Eq)]
struct StoreKeyRef<'a, K>(&'a K, Version);

impl<K: Eq> Equivalent<(K, Version)> for StoreKeyRef<'_, K> {
    fn equivalent(&self, key: &(K, Version)) -> bool {
        *self.0 == key.0 && self.1 == key.1
    }
}

impl<K, Y: EndpointSynchronization> BoundedAddressTokenStore<K, Y> {
    /// The most tokens [`new`](Self::new) keeps for each server name: 2.
    pub const DEFAULT_TOKENS_PER_SERVER: NonZeroUsize = NonZeroUsize::new(2).unwrap();

    /// The most server names [`new`](Self::new) keeps tokens for: 1024.
    pub const DEFAULT_SERVER_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

    /// An empty store with [`DEFAULT_TOKENS_PER_SERVER`] and
    /// [`DEFAULT_SERVER_CAPACITY`].
    ///
    /// [`DEFAULT_TOKENS_PER_SERVER`]: Self::DEFAULT_TOKENS_PER_SERVER
    /// [`DEFAULT_SERVER_CAPACITY`]: Self::DEFAULT_SERVER_CAPACITY
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            Self::DEFAULT_TOKENS_PER_SERVER,
            Self::DEFAULT_SERVER_CAPACITY,
        )
    }

    /// An empty store that keeps at most `tokens_per_server` tokens for each
    /// server name and tokens for at most `server_capacity` server names.
    #[must_use]
    pub fn with_limits(tokens_per_server: NonZeroUsize, server_capacity: NonZeroUsize) -> Self {
        Self {
            tokens_per_server,
            server_capacity,
            tokens: Y::share(HashMap::with_hasher(Y::HashBuilder::default())),
        }
    }

    /// The most tokens the store keeps for each server name.
    #[must_use]
    pub fn tokens_per_server(&self) -> NonZeroUsize {
        self.tokens_per_server
    }

    /// The most server names the store keeps tokens for.
    #[must_use]
    pub fn server_capacity(&self) -> NonZeroUsize {
        self.server_capacity
    }
}

impl<K, Y: EndpointSynchronization> Default for BoundedAddressTokenStore<K, Y> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, Y: EndpointSynchronization> Clone for BoundedAddressTokenStore<K, Y> {
    fn clone(&self) -> Self {
        Self {
            tokens_per_server: self.tokens_per_server,
            server_capacity: self.server_capacity,
            tokens: self.tokens.clone(),
        }
    }
}

impl<K, Y: EndpointSynchronization> fmt::Debug for BoundedAddressTokenStore<K, Y> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedAddressTokenStore")
            .field("tokens_per_server", &self.tokens_per_server)
            .field("server_capacity", &self.server_capacity)
            .finish_non_exhaustive()
    }
}

/// The tokens are borrowed for one insertion or one taking at a time; the
/// tokens dropped meanwhile are bytes, whose dropping runs no other code.
impl<K: Clone + Eq + Hash + 'static, Y: EndpointSynchronization> AddressTokenStore
    for BoundedAddressTokenStore<K, Y>
{
    type ServerName = K;

    fn insert(&self, server_name: K, version: Version, token: Bytes) {
        self.tokens.with(|tokens| {
            let lookup = StoreKeyRef(&server_name, version);
            if tokens.len() >= self.server_capacity.get()
                && !tokens.contains_key(&lookup)
                && let Some(evicted) = tokens.keys().next().cloned()
            {
                tokens.remove(&evicted);
            }
            let queue = tokens.entry((server_name, version)).or_default();
            if queue.contains(&token) {
                return;
            }
            if queue.len() >= self.tokens_per_server.get() {
                queue.pop_front();
            }
            queue.push_back(token);
        });
    }

    fn take(&self, server_name: &K, version: Version) -> Option<Bytes> {
        self.tokens.with(|tokens| {
            let lookup = StoreKeyRef(server_name, version);
            let queue = tokens.get_mut(&lookup)?;
            let token = queue.pop_back();
            if queue.is_empty() {
                tokens.remove(&lookup);
            }
            token
        })
    }
}

/// The store `S` bound to the server name of one connection: where the
/// connection puts the tokens its server gives it.
///
/// It is made when a client connection starts, with a clone of the store
/// in the configuration then and the server name the connection was made
/// for, which is also the name the token it starts with was taken for.
pub struct KeyedAddressTokenSink<S: AddressTokenStore> {
    store: S,
    server_name: S::ServerName,
}

impl<S: AddressTokenStore + Clone> Clone for KeyedAddressTokenSink<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            server_name: self.server_name.clone(),
        }
    }
}

impl<S> fmt::Debug for KeyedAddressTokenSink<S>
where
    S: AddressTokenStore<ServerName: fmt::Debug> + fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedAddressTokenSink")
            .field("store", &self.store)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl<S: AddressTokenStore> KeyedAddressTokenSink<S> {
    /// `store`, keeping tokens for `server_name`.
    pub fn new(store: S, server_name: S::ServerName) -> Self {
        Self { store, server_name }
    }

    /// The server name tokens are kept for.
    pub fn server_name(&self) -> &S::ServerName {
        &self.server_name
    }
}

impl<S: AddressTokenStore> AddressTokenSink for KeyedAddressTokenSink<S> {
    fn keep(&self, token: Bytes, version: Version) {
        self.store.insert(self.server_name.clone(), version, token);
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressTokenStore, BoundedAddressTokenStore, KeyedAddressTokenSink};
    use crate::synchronization::RefCellEndpointSynchronization;
    use bytes::Bytes;
    use nitori_sync::SharedState as _;
    use sakuya_connection::v1::address_token::AddressTokenSink as _;
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::header::VERSION;
    use std::{num::NonZeroUsize, sync::Arc};

    const V2: Version = Version::new(0x6b33_43cf);

    /// The store of the tests, on one thread.
    type Store = BoundedAddressTokenStore<
        &'static str,
        RefCellEndpointSynchronization<std::hash::RandomState>,
    >;

    fn token(byte: u8) -> Bytes {
        Bytes::from(vec![byte; 4])
    }

    #[test]
    fn take_hands_out_the_newest_token_once() {
        let store = Store::new();
        store.insert("example.com", VERSION, token(1));
        store.insert("example.com", VERSION, token(2));
        assert_eq!(store.take(&"example.net", VERSION), None);
        assert_eq!(store.take(&"example.com", VERSION), Some(token(2)));
        assert_eq!(store.take(&"example.com", VERSION), Some(token(1)));
        assert_eq!(store.take(&"example.com", VERSION), None);
    }

    #[test]
    fn each_server_keeps_its_newest_tokens() {
        let store = Store::new();
        assert_eq!(store.tokens_per_server().get(), 2);
        for byte in 1..=3 {
            store.insert("example.com", VERSION, token(byte));
        }
        assert_eq!(store.take(&"example.com", VERSION), Some(token(3)));
        assert_eq!(store.take(&"example.com", VERSION), Some(token(2)));
        assert_eq!(store.take(&"example.com", VERSION), None);
    }

    #[test]
    fn an_equal_token_is_kept_once() {
        let store = Store::new();
        store.insert("example.com", VERSION, token(1));
        store.insert("example.com", VERSION, token(2));
        store.insert("example.com", VERSION, token(1));
        // The repeat neither pushed token 1 out nor took a place.
        assert_eq!(store.take(&"example.com", VERSION), Some(token(2)));
        assert_eq!(store.take(&"example.com", VERSION), Some(token(1)));
        assert_eq!(store.take(&"example.com", VERSION), None);
    }

    #[test]
    fn a_new_server_replaces_one_past_the_capacity() {
        let store =
            Store::with_limits(NonZeroUsize::new(2).unwrap(), NonZeroUsize::new(2).unwrap());
        store.insert("a.example", VERSION, token(1));
        store.insert("b.example", VERSION, token(2));
        // A server already kept is not a new one.
        store.insert("a.example", VERSION, token(3));
        assert_eq!(store.tokens.with(|tokens| tokens.len()), 2);
        store.insert("c.example", VERSION, token(4));
        assert_eq!(store.tokens.with(|tokens| tokens.len()), 2);
        let kept = [
            store.take(&"a.example", VERSION),
            store.take(&"b.example", VERSION),
        ];
        assert_eq!(kept.iter().filter(|kept| kept.is_none()).count(), 1);
        assert_eq!(store.take(&"c.example", VERSION), Some(token(4)));
        assert_eq!(Store::DEFAULT_SERVER_CAPACITY.get(), 1024);
    }

    #[test]
    fn clones_share_the_tokens() {
        let store = Store::new();
        let clone = store.clone();
        store.insert("example.com", VERSION, token(1));
        assert_eq!(clone.take(&"example.com", VERSION), Some(token(1)));
        assert_eq!(store.take(&"example.com", VERSION), None);
    }

    #[test]
    fn unit_keeps_nothing() {
        let store = ();
        store.insert((), VERSION, token(1));
        assert_eq!(store.take(&(), VERSION), None);
    }

    #[test]
    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the forwarding of `Arc` is tested with the store of one thread"
    )]
    fn references_and_arcs_forward() {
        fn round_trip(store: impl AddressTokenStore<ServerName = &'static str>) -> Option<Bytes> {
            store.insert("example.com", VERSION, token(1));
            store.take(&"example.com", VERSION)
        }
        let store = Store::new();
        assert_eq!(round_trip(&store), Some(token(1)));
        assert_eq!(round_trip(Arc::new(store)), Some(token(1)));
    }

    #[test]
    fn a_keyed_sink_keeps_tokens_for_its_server_name() {
        let store = Store::new();
        let sink = KeyedAddressTokenSink::new(store.clone(), "example.com");
        sink.keep(token(1), VERSION);
        assert_eq!(store.take(&"example.com", VERSION), Some(token(1)));
        assert_eq!(store.take(&"example.org", VERSION), None);
    }

    #[test]
    fn tokens_for_same_server_name_are_isolated_by_version() {
        let store = Store::new();
        let sink = KeyedAddressTokenSink::new(store.clone(), "example.com");
        sink.keep(token(1), VERSION);
        sink.keep(token(2), V2);

        assert_eq!(store.take(&"example.com", VERSION), Some(token(1)));
        assert_eq!(store.take(&"example.com", VERSION), None);
        assert_eq!(store.take(&"example.com", V2), Some(token(2)));
        assert_eq!(store.take(&"example.com", V2), None);
    }
}
