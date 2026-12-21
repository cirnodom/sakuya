//! Keep a published receiver and its first flight before choosing a connection.

use core::fmt;
use std::sync::Arc;

use sakuya_datagram_routing_v1::claim::queue::QueueByteCapacityError;
use sakuya_link::{Link as _, LinkId, byte_quota::ByteCharge};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionId;

use super::{
    IncomingFacts, IncomingFlight, InitialArrivedError, TakenDatagram, TerminableIncoming,
    initial_arrival::InitialArrival,
};
use crate::{
    address_token::{AddressTokens, UsedNewTokens},
    choices::{
        ConnectionDatagramReceiver, EndpointChoices, LinkOf, LocalOf, PeerOf, SharedStateOf,
    },
    config::{BindingDeclarations, ServerConnectionConfig},
    domain::{Born, Domain},
    role::AcceptingServerRole,
    stateless_check::AdmittedDatagram,
};

/// A registered attempt whose first datagram can be either 0-RTT or Initial.
/// The receiver owns the route registration. Each retained datagram keeps
/// its existing byte charge until it is consumed or dropped.
pub struct RegisteredInput<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> {
    domain: Arc<Domain<E>>,
    receiver: ConnectionDatagramReceiver<E>,
    link: LinkOf<E>,
    facts: IncomingFacts<PeerOf<E>>,
    client_dcid: ConnectionId,
    client_scid: ConnectionId,
    declarations: Option<Arc<BindingDeclarations>>,
    datagrams: Vec<TakenDatagram<E>>,
    has_initial: bool,
    tokens: Arc<Tk>,
    used_new_tokens: SharedStateOf<E, UsedNewTokens>,
}

/// An attempt with an admitted Initial, ready for the caller to select
/// the server connection configuration.
pub struct ReadyInput<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> {
    input: RegisteredInput<E, Tk>,
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> RegisteredInput<E, Tk> {
    pub(crate) fn new(
        domain: Arc<Domain<E>>,
        born: Born<E>,
        admitted: AdmittedDatagram,
        charge: ByteCharge,
        tokens: Arc<Tk>,
        used_new_tokens: SharedStateOf<E, UsedNewTokens>,
    ) -> Self {
        let link = born.datagram.link().clone();
        let facts = IncomingFacts {
            peer: link.id().peer.clone(),
            version: born.initial.version(),
            token: admitted.token,
            born_from_zero_rtt: admitted.born_from_zero_rtt,
        };
        Self {
            declarations: born.declarations,
            domain,
            receiver: born.receiver,
            client_dcid: *born.initial.dcid(),
            client_scid: *born.initial.scid(),
            link,
            facts,
            datagrams: vec![TakenDatagram {
                datagram: born.datagram,
                _charge: charge,
            }],
            has_initial: !admitted.born_from_zero_rtt,
            tokens,
            used_new_tokens,
        }
    }

    /// The facts established so far for this attempt.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.facts
    }

    /// The identity of the link that delivered the first datagram.
    pub fn first_link_id(&self) -> &LinkId<LocalOf<E>, PeerOf<E>> {
        self.link.id()
    }

    /// Returns immediately for an admitted Initial. An attempt that began
    /// with 0-RTT uses the same receiver and token record to await its Initial.
    ///
    /// Only a matching link, client source connection ID and version can
    /// extend this flight. A stopped binding still supplies its queued input.
    /// Closing the endpoint interrupts a pending wait. Dropping the future
    /// releases the registration and the input it owns.
    ///
    /// # Errors
    ///
    /// Returns the input on endpoint closure, when the original binding
    /// stops before enough input arrives, or with a response to an invalid
    /// Retry token. The response can be sent independently.
    #[expect(
        clippy::result_large_err,
        reason = "the caller regains the complete input"
    )]
    pub async fn initial_arrived(
        mut self,
    ) -> Result<ReadyInput<E, Tk>, InitialArrivedError<Self, LinkOf<E>>> {
        if !self.has_initial {
            let arrival = InitialArrival::<E, Tk> {
                domain: &self.domain,
                receiver: &mut self.receiver,
                binding: self.link.registration(),
                link_id: self.link.id().clone(),
                client_scid: self.client_scid,
                version: self.facts.version,
                datagrams: &mut self.datagrams,
                tokens: self.tokens.as_ref(),
                used_new_tokens: &self.used_new_tokens,
            };
            match arrival.wait().await {
                Ok(token) => {
                    self.facts.token = token;
                    self.has_initial = true;
                }
                Err(source) => return Err(InitialArrivedError { half: self, source }),
            }
        }
        Ok(ReadyInput { input: self })
    }

    // The existing incoming stream also configures attempts born from
    // 0-RTT before waiting for their Initial. Only that path and ReadyInput
    // can attach a configuration.
    pub(super) fn into_incoming<S: AcceptingServerRole<E, Tokens = Tk>>(
        self,
        config: ServerConnectionConfig<S::Choices, S::Parts, S::Handshake>,
    ) -> TerminableIncoming<E, S> {
        TerminableIncoming {
            domain: self.domain,
            config,
            receiver: self.receiver,
            link: self.link,
            facts: self.facts,
            client_dcid: self.client_dcid,
            client_scid: self.client_scid,
            declarations: self.declarations,
            zero_length: None,
            connection_ids: None,
            flight: IncomingFlight::Taken(self.datagrams),
            has_initial: self.has_initial,
            tokens: self.tokens,
            used_new_tokens: self.used_new_tokens,
        }
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReadyInput<E, Tk> {
    /// The attempt facts, including the outcome of the Initial token check.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        self.input.facts()
    }

    /// The identity of the link that delivered the first datagram.
    pub fn first_link_id(&self) -> &LinkId<LocalOf<E>, PeerOf<E>> {
        self.input.first_link_id()
    }

    /// Versions offered on the original binding, with the server fallback.
    pub fn offered_versions(&self) -> &[Version] {
        self.input
            .domain
            .births
            .offered_versions(self.input.declarations.as_deref())
    }

    /// The original binding's effective fully deployed versions.
    pub fn fully_deployed_versions(&self) -> &[Version] {
        self.input
            .domain
            .births
            .fully_deployed_versions(self.input.declarations.as_deref())
    }

    /// Raises the first path's datagram receive area to at least `byte_capacity`
    /// bytes. Returns whether the limit increased. Further paths start with
    /// the resulting limit. Queued datagrams, the registration and the
    /// endpoint's shared incoming quota stay in place.
    ///
    /// # Errors
    ///
    /// [`QueueByteCapacityError`] if the requested capacity exceeds the
    /// supported maximum. The original limit then remains in effect.
    pub fn ensure_receive_queue_byte_capacity(
        &mut self,
        byte_capacity: usize,
    ) -> Result<bool, QueueByteCapacityError> {
        self.input.receiver.ensure_byte_capacity(byte_capacity)
    }

    /// Attaches the chosen configuration to the existing receiver and flight.
    /// This keeps the original binding declaration and does not start I/O.
    pub fn configure<S: AcceptingServerRole<E, Tokens = Tk>>(
        self,
        config: ServerConnectionConfig<S::Choices, S::Parts, S::Handshake>,
    ) -> TerminableIncoming<E, S> {
        self.input.into_incoming::<S>(config)
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> fmt::Debug for RegisteredInput<E, Tk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredInput")
            .field("version", &self.facts.version)
            .field("born_from_zero_rtt", &self.facts.born_from_zero_rtt)
            .field("has_initial", &self.has_initial)
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> fmt::Debug for ReadyInput<E, Tk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyInput")
            .field("input", &self.input)
            .finish()
    }
}
