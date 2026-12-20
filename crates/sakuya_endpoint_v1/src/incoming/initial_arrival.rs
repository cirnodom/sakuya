//! Checking the Initial of an incoming connection born from 0-RTT.

use core::fmt;
use kasen_handshake::clock::Clock as _;
use nitori_sync::SharedState as _;
use sakuya_link::Link as _;
use snafu::Snafu;

use super::TerminableIncoming;
use crate::{
    address_token::AddressTokens as _,
    choices::{DatagramOf, EndpointChoices, LinkOf},
    domain::InputProgress,
    endpoint::{BindingStoppedError, EndpointClosedError},
    role::AcceptingServerRole,
    stateless_check::{CheckedDatagram, LateInitialOutcome, StatelessResponse, TokenCheck},
};

impl<E: EndpointChoices, S: AcceptingServerRole<E>> TerminableIncoming<E, S> {
    /// No receive area or token record is borrowed while checking the
    /// peer, issuing a response, or consulting the clock.
    pub(super) fn check_initial(
        &mut self,
        datagram: DatagramOf<E>,
    ) -> Option<StatelessResponse<LinkOf<E>>> {
        let peer = &datagram.link().id().peer;
        let peer = self.tokens.binds(peer).then_some(peer);
        let now = self.domain.wall_clock.now();
        let check = TokenCheck::<_, _, E::ConnectionIds, _>::new(
            self.tokens.as_ref(),
            &self.domain.crypto,
            &self.domain.connection_ids,
            E::VersionRecognizer::default(),
        );
        let CheckedDatagram { outcome, new_token } =
            check.late_initial_unrecorded(datagram.payload().as_ref(), peer, now, |valid| {
                self.used_new_tokens
                    .with(|used| used.was_accepted(valid, now))
            });
        match outcome {
            LateInitialOutcome::Admit(mut token) => {
                // Only an admitted datagram is retained in the first flight.
                // A response needs no additional room in that flight.
                let quota = self.domain.births.accounts().incoming();
                let Some(charge) = quota.charge(datagram.payload().len()) else {
                    quota.count_refused();
                    return None;
                };
                // We have space now. Recheck expiry and competing admissions
                // immediately before storing the datagram, without yielding.
                if let Some(new_token) = new_token {
                    let now = self.domain.wall_clock.now();
                    token = self
                        .used_new_tokens
                        .with(|used| new_token.record(used, now));
                }
                self.facts.token = token;
                self.flight.take(datagram, charge);
                self.has_initial = true;
                None
            }
            LateInitialOutcome::Release(_) => None,
            LateInitialOutcome::SendInvalidTokenClose(packet) => Some(StatelessResponse {
                link: datagram.link().clone(),
                payload: packet,
            }),
        }
    }
}

/// What interrupted the first Initial or the first flight of an incoming
/// connection on a link of type `L`.
#[derive(Snafu)]
#[snafu(module)]
pub enum InitialInputError<L> {
    /// The endpoint closed while the application was waiting.
    #[snafu(display("the endpoint closed during initial input"))]
    EndpointClosed {
        /// The endpoint's reason.
        source: EndpointClosedError,
    },
    /// The original binding driver stopped and more input is needed.
    #[snafu(display("the binding driver stopped during initial input"))]
    BindingStopped {
        /// Why the original link no longer receives.
        source: BindingStoppedError,
    },
    /// The client returned an invalid Retry token. This Initial was not
    /// admitted. The application can send the response independently of
    /// keeping the incoming connection to wait for a different Initial.
    #[snafu(display("the Initial returned an invalid Retry token"))]
    InvalidRetryToken {
        /// The INVALID_TOKEN close on the arrival link.
        response: StatelessResponse<L>,
    },
}

impl<L> InitialInputError<L> {
    pub(super) fn resolve_wait<T>(
        wait: Result<InputProgress<T>, EndpointClosedError>,
    ) -> Result<T, Self> {
        match wait {
            Ok(InputProgress::Ready(value)) => Ok(value),
            Ok(InputProgress::BindingStopped) => Err(Self::BindingStopped {
                source: BindingStoppedError,
            }),
            Err(source) => Err(Self::EndpointClosed { source }),
        }
    }
}

impl<L> fmt::Debug for InitialInputError<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointClosed { source } => {
                f.debug_tuple("EndpointClosed").field(source).finish()
            }
            Self::BindingStopped { source } => {
                f.debug_tuple("BindingStopped").field(source).finish()
            }
            Self::InvalidRetryToken { .. } => {
                f.debug_struct("InvalidRetryToken").finish_non_exhaustive()
            }
        }
    }
}

/// Waiting for the Initial stopped. The application regains ownership of
/// the incoming connection, including its registration and earlier 0-RTT.
#[derive(Snafu)]
#[snafu(display("waiting for the Initial was interrupted"))]
pub struct InitialArrivedError<H, L: 'static> {
    /// The incoming connection, without its Initial.
    pub half: H,
    /// What interrupted the wait.
    pub source: InitialInputError<L>,
}

impl<H, L> fmt::Debug for InitialArrivedError<H, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialArrivedError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
