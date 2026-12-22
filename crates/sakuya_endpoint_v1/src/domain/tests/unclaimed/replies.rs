//! A reply given to the link uses the incoming attempt up, whatever became of
//! the reply; one that never reached the link gives the attempt back.

use super::*;
use crate::{
    address_token::{
        AddressTokenKey, AddressTokenLifetimes, AddressTokens, AeadAddressTokens,
        ExactTokenAddressPolicy, TokenOutcome,
    },
    choices::PeerOf,
    incoming::{RefuseError, RetryError, registered::ReadyInput},
    retry::LoadStatelessRetryPolicy,
    unmatched::admission::{Admission, InitialDisposition, ServerLoad},
};
use alloc::rc::Rc;
use core::cell::Cell;
use nitori_crypto::RandomError;
use sakuya_stream_v1::connection::TransportImmediateClose;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use time::UtcDateTime;

/// Counts the Retry tokens `inner` issues.
struct CountedTokens<Tk> {
    inner: Tk,
    issued: Rc<Cell<usize>>,
}

impl<Peer, Tk: AddressTokens<Peer>> AddressTokens<Peer> for CountedTokens<Tk> {
    type NewTokenIssuer = Tk::NewTokenIssuer;

    fn new_token_issuer(&self) -> Self::NewTokenIssuer {
        self.inner.new_token_issuer()
    }

    fn binds(&self, peer: &Peer) -> bool {
        self.inner.binds(peer)
    }

    fn issue_retry(
        &self,
        peer: &Peer,
        original_dcid: &ConnectionId,
        version: Version,
        now: UtcDateTime,
    ) -> Result<Bytes, RandomError> {
        self.issued.set(self.issued.get() + 1);
        self.inner.issue_retry(peer, original_dcid, version, now)
    }

    fn validate(
        &self,
        token: &[u8],
        peer: &Peer,
        version: Version,
        now: UtcDateTime,
    ) -> TokenOutcome {
        self.inner.validate(token, peer, version, now)
    }
}

/// An attempt with its Initial, and how many Retry tokens were issued.
fn ready(
    routing: &Routing,
    queue: &mut Queue,
) -> (
    ReadyInput<RoutingChoices, impl AddressTokens<PeerOf<RoutingChoices>> + use<>>,
    Rc<Cell<usize>>,
) {
    let issued = Rc::new(Cell::new(0));
    let tokens = CountedTokens {
        inner: AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::from_bytes(&[3; AddressTokenKey::LEN]),
            AddressTokenLifetimes::default(),
            ExactTokenAddressPolicy,
        )
        .unwrap(),
        issued: Rc::clone(&issued),
    };
    let admission = Admission::<RoutingChoices, _>::new(tokens, NonZeroUsize::MIN);
    routing.route(&initial(1200));
    let checked = admission
        .check(
            routing.current(queue).take(),
            &LoadStatelessRetryPolicy::default(),
            ServerLoad {
                waiting: 0,
                capacity: NonZeroUsize::MIN,
            },
        )
        .unwrap();
    let InitialDisposition::Continue(checked) = checked else {
        panic!("the first datagram must pass admission");
    };
    let registered = checked.register().unwrap().expect("the attempt is new");
    let Poll::Ready(Ok(ready)) = poll_once(registered.initial_arrived()) else {
        panic!("the Initial is there");
    };
    assert_eq!(routing.domain.router.index().registration_count(), 1);
    (ready, issued)
}

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn refusal() -> TransportImmediateClose {
    TransportImmediateClose {
        code: TransportErrorCode::CONNECTION_REFUSED,
        frame_type: None,
        reason_phrase: Bytes::new(),
    }
}

// The link may have sent what it reports as failed. A second reply could go
// past three times what the client sent (RFC 9000 §8.1), or be a second
// Retry for one Initial.
#[test]
fn a_reply_the_link_failed_to_send_uses_the_attempt_up() {
    let (routing, mut queue) = Routing::new();
    let (input, _) = ready(&routing, &mut queue);
    routing.far.end();
    let retried = poll_once(input.retry());
    assert!(matches!(retried, Poll::Ready(Err(RetryError::Send { .. }))));
    // The error is still there and holds no registration.
    assert_eq!(routing.domain.router.index().registration_count(), 0);
    assert_eq!(routing.far.sends(), 1);
    drop(retried);

    let (routing, mut queue) = Routing::new();
    let (input, _) = ready(&routing, &mut queue);
    routing.far.end();
    let refused = poll_once(input.refuse(refusal()));
    assert!(matches!(
        refused,
        Poll::Ready(Err(RefuseError::Send { .. }))
    ));
    assert_eq!(routing.domain.router.index().registration_count(), 0);
    assert_eq!(routing.far.sends(), 1);
    drop(refused);
}

#[test]
fn no_retry_token_is_issued_once_the_endpoint_closed() {
    let (routing, mut queue) = Routing::new();
    let (input, issued) = ready(&routing, &mut queue);
    routing.domain.close();
    let Poll::Ready(Err(RetryError::EndpointClosed { input, .. })) = poll_once(input.retry())
    else {
        panic!("a closed endpoint sends no Retry");
    };
    assert_eq!(issued.get(), 0);
    assert_eq!(routing.far.sends(), 0);
    // The attempt is still there, and can be refused.
    assert_eq!(routing.domain.router.index().registration_count(), 1);
    assert!(poll_once(input.refuse(refusal())).is_pending());
    assert_eq!(routing.far.sends(), 1);
}
