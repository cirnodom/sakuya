//! Construction of the two connection ID strategies of each logical path.
//!
//! The connection node owns one factory. Its configuration can be cloned
//! without having to clone the state of a running factory.

use core::{ops::Add, time::Duration};
use std::collections::{BTreeMap, btree_map::Entry};

use sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit;

use super::{
    DestinationConnectionIdStrategy, NewConnectionId,
    local::{
        IssuedConnectionId, LocalConnectionIdStrategy, NewConnectionIdSummary,
        SequenceMapLocalConnectionIdStrategy,
    },
    reset_token::ResetTokenRegistrar,
    sequence_map::{
        SequenceMapDestinationConnectionIdStrategy,
        SequenceMapDestinationConnectionIdStrategyConfig,
    },
    violation::NewConnectionIdViolationError,
};
use crate::{frame_source::FrameSource, v1::send::RetireConnectionIdSummary};

/// Makes one factory per connection, before constructing any logical path.
pub trait ConnectionIdFactory: Sized + 'static {
    /// Settings kept by the endpoint.
    type Config: Clone + 'static;

    /// Start a new connection's factory.
    fn new(config: &Self::Config) -> Self;
}

/// Registrations already disclosed when local strategy construction starts.
#[derive(Debug)]
pub enum LocalConnectionIdStart<R> {
    /// No local IDs can be issued, including when the handshake used an empty ID.
    Disabled,
    /// The initial path owns the handshake ID and any preferred address ID.
    Initial {
        /// The ID numbered zero, with its registration.
        first: IssuedConnectionId<R>,
        /// The ID numbered one when the server advertised a preferred address.
        preferred: Option<IssuedConnectionId<R>>,
    },
    /// A new path starts with no disclosed IDs. Its first issuance is numbered zero.
    Additional,
}

/// Creates the strategy controlling local issuance on each logical path.
pub trait LocalConnectionIdFactory<Id, I, R> {
    /// The strategy that retains registrations and discloses new IDs.
    type Local: LocalConnectionIdStrategy<Id, I, R>
        + for<'a> FrameSource<Item<'a> = u64, Summary = NewConnectionIdSummary>
        + 'static;

    /// Transfer this path's initial registrations to its strategy.
    fn create_local(&mut self, start: LocalConnectionIdStart<R>) -> Self::Local;
}

/// Creates the strategy tracking the peer's IDs on each logical path.
pub trait DestinationConnectionIdFactory<Id, I, R: ResetTokenRegistrar> {
    /// The strategy that chooses destination IDs and retires them.
    type Destination: DestinationConnectionIdStrategy<Id, I, R>
        + for<'a> FrameSource<Item<'a> = u64, Summary = RetireConnectionIdSummary>
        + 'static;

    /// The limit is the one this endpoint advertises to the peer.
    fn create_destination(&mut self, active_limit: ActiveConnectionIdLimit) -> Self::Destination;
}

/// Destination strategies created in the current driver loan for path
/// entries not yet in the tree. The connection owns the instances until
/// the driver applies the queued edits, before the next call can run.
///
/// Only admitted, non-abandoned path keys enter this table. No frame or
/// reference to a packet is retained.
pub struct PendingDestinationStrategies<K, D> {
    entries: BTreeMap<K, D>,
}

impl<K, D> Default for PendingDestinationStrategies<K, D> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<K: crate::layer::LogicalPathKey, D> PendingDestinationStrategies<K, D> {
    /// Process an ID for a checked path that lacks an installed destination.
    /// Only the first successful frame for this key requests installation.
    /// Later frames in the loan see its effects immediately, including
    /// retirements. The driver transfers the strategy itself at build time.
    ///
    /// # Errors
    ///
    /// The strategy rejects this ID. The connection error cancels all
    /// outstanding installs, including those queued by earlier frames.
    pub fn receive<Id, I, R: ResetTokenRegistrar>(
        &mut self,
        key: K,
        issued: NewConnectionId,
        factory: &mut impl DestinationConnectionIdFactory<Id, I, R, Destination = D>,
        limit: ActiveConnectionIdLimit,
        request_install: impl FnOnce(K),
    ) -> Result<bool, NewConnectionIdViolationError>
    where
        D: DestinationConnectionIdStrategy<Id, I, R>,
    {
        let result = match self.entries.entry(key) {
            Entry::Occupied(mut entry) => entry.get_mut().on_new_connection_id(issued),
            Entry::Vacant(entry) => {
                let mut strategy = factory.create_destination(limit);
                strategy.on_new_connection_id(issued).inspect(|_| {
                    let key = entry.key().clone();
                    entry.insert(strategy);
                    request_install(key);
                })
            }
        };
        if result.is_err() {
            self.cancel_all();
        }
        result
    }

    /// An abandonment or close can overtake a queued install.
    pub fn contains(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    /// Move the initialized strategy into its path entry, once.
    pub fn take(&mut self, key: &K) -> Option<D> {
        self.entries.remove(key)
    }

    /// Revoke a path's queued installation when it is abandoned.
    pub fn cancel(&mut self, key: &K) {
        self.entries.remove(key);
    }

    /// Revoke every queued installation when closing the connection.
    pub fn cancel_all(&mut self) {
        self.entries.clear();
    }
}

/// Constructs strategies which both store IDs in sequence number order.
#[derive(Debug)]
pub struct SequenceMapConnectionIdFactory(SequenceMapDestinationConnectionIdStrategyConfig);

impl ConnectionIdFactory for SequenceMapConnectionIdFactory {
    type Config = SequenceMapDestinationConnectionIdStrategyConfig;

    fn new(config: &Self::Config) -> Self {
        Self(*config)
    }
}

impl<Id, I, R> LocalConnectionIdFactory<Id, I, R> for SequenceMapConnectionIdFactory
where
    I: Ord + Copy + Add<Duration, Output = I> + 'static,
    R: 'static,
{
    type Local = SequenceMapLocalConnectionIdStrategy<R, I>;
    fn create_local(&mut self, start: LocalConnectionIdStart<R>) -> Self::Local {
        Self::Local::new(start)
    }
}

impl<Id, I, R> DestinationConnectionIdFactory<Id, I, R> for SequenceMapConnectionIdFactory
where
    Id: Clone + PartialEq + 'static,
    R: ResetTokenRegistrar + 'static,
{
    type Destination = SequenceMapDestinationConnectionIdStrategy<Id, R>;
    fn create_destination(&mut self, active_limit: ActiveConnectionIdLimit) -> Self::Destination {
        Self::Destination::new(&self.0, active_limit)
    }
}
