use std::{net::SocketAddr, time::Duration};

use bytes::{Buf, BufMut};
use nitori_bytes::SplitTo;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::sum::Sum2;
use sakuya_link::{PeerAddress, PeerAddressCodec, PeerAddressReadError};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{connection_id::ConnectionId, header::VERSION};
use time::UtcDateTime;

use super::{
    AddressTokenKey, AddressTokenLifetimes, AeadAddressTokens, AeadNewTokenIssuer, PREFIX_LEN,
};
use nitori_crypto::RandomError;
use sakuya_connection::v1::address_token::ConnectionNewTokenIssuer;

use crate::address_token::{
    AddressTokens, DatedNewTokenIssuer, ExactTokenAddressPolicy, NewTokenAddress, NewTokenIssuer,
    TokenAddressPolicy, TokenKind, TokenOutcome,
};

const V2: Version = Version::new(0x6b33_43cf);

fn start() -> UtcDateTime {
    UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn tokens() -> AeadAddressTokens<AwsLcBackend> {
    tokens_with(ExactTokenAddressPolicy)
}

fn tokens_with<P: TokenAddressPolicy<SocketAddr>>(policy: P) -> AeadAddressTokens<AwsLcBackend, P> {
    AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::from_bytes(&[7; AddressTokenKey::LEN]),
        AddressTokenLifetimes::default(),
        policy,
    )
    .unwrap()
}

fn issuer(
    tokens: &AeadAddressTokens<AwsLcBackend, impl TokenAddressPolicy<SocketAddr>>,
) -> AeadNewTokenIssuer<AwsLcBackend> {
    AddressTokens::<SocketAddr>::new_token_issuer(tokens)
}

fn peer() -> SocketAddr {
    "192.0.2.1:4433".parse().unwrap()
}

fn odcid() -> ConnectionId {
    ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap()
}

#[test]
fn a_retry_token_returns_the_original_dcid() {
    let tokens = tokens();
    let token = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    let later = start() + Duration::from_secs(14);
    assert_eq!(
        tokens.validate(&token, &peer(), VERSION, later),
        TokenOutcome::Retry {
            original_dcid: odcid()
        }
    );
}

#[test]
fn a_retry_token_expires() {
    let tokens = tokens();
    let token = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    let later = start() + Duration::from_secs(15);
    assert_eq!(
        tokens.validate(&token, &peer(), VERSION, later),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn a_retry_token_checks_ip_and_port() {
    let tokens = tokens();
    let token = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    let other_port: SocketAddr = "192.0.2.1:4434".parse().unwrap();
    assert_eq!(
        tokens.validate(&token, &other_port, VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn a_changed_retry_token_is_invalid() {
    let tokens = tokens();
    let token = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    for index in 1..token.len() {
        let mut changed = token.to_vec();
        changed[index] ^= 1;
        assert_eq!(
            tokens.validate(&changed, &peer(), VERSION, start()),
            TokenOutcome::InvalidRetry,
            "byte {index}"
        );
    }
    assert_eq!(
        tokens.validate(&token[..PREFIX_LEN + 3], &peer(), VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn another_key_does_not_open_a_token() {
    let token = tokens()
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    let other: AeadAddressTokens<_> = AeadAddressTokens::new(
        AwsLcBackend,
        AddressTokenKey::from_bytes(&[8; AddressTokenKey::LEN]),
        AddressTokenLifetimes::default(),
        ExactTokenAddressPolicy,
    )
    .unwrap();
    assert_eq!(
        other.validate(&token, &peer(), VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn a_new_token_from_the_same_ip_validates_the_address() {
    let tokens = tokens();
    let token = issuer(&tokens).issue(&peer(), VERSION, start()).unwrap();
    let new_port: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    let later = start() + Duration::from_secs(13 * 24 * 60 * 60);
    let TokenOutcome::NewToken(valid) = tokens.validate(&token, &new_port, VERSION, later) else {
        panic!("not a valid NEW_TOKEN token");
    };
    assert_eq!(valid.address, NewTokenAddress::Validated);
    assert_eq!(
        valid.expires_at,
        start() + Duration::from_secs(14 * 24 * 60 * 60)
    );
    assert_eq!(valid.id.0, token[1..PREFIX_LEN]);
}

#[test]
fn a_new_token_from_another_ip_is_invalid_by_default() {
    let tokens = tokens();
    let token = issuer(&tokens).issue(&peer(), VERSION, start()).unwrap();
    let other: SocketAddr = "192.0.2.2:4433".parse().unwrap();
    assert_eq!(
        tokens.validate(&token, &other, VERSION, start()),
        TokenOutcome::InvalidNewToken
    );
}

/// Accepts any address of the same /24.
struct SameSubnet;

impl TokenAddressPolicy<SocketAddr> for SameSubnet {
    fn matches(&self, _: TokenKind, issued: &SocketAddr, current: &SocketAddr) -> bool {
        match (issued, current) {
            (SocketAddr::V4(issued), SocketAddr::V4(current)) => {
                issued.ip().octets()[..3] == current.ip().octets()[..3]
            }
            _ => false,
        }
    }
}

#[test]
fn a_looser_policy_never_validates_another_ip() {
    let tokens = tokens_with(SameSubnet);
    let token = issuer(&tokens).issue(&peer(), VERSION, start()).unwrap();
    let other: SocketAddr = "192.0.2.2:4433".parse().unwrap();
    let TokenOutcome::NewToken(valid) = tokens.validate(&token, &other, VERSION, start()) else {
        panic!("not a valid NEW_TOKEN token");
    };
    assert_eq!(valid.address, NewTokenAddress::LooselyMatched);
}

#[test]
fn tokens_differ_and_are_told_apart_by_their_first_byte() {
    let tokens = tokens();
    let issuer = issuer(&tokens);
    let first = issuer.issue(&peer(), VERSION, start()).unwrap();
    let second = issuer.issue(&peer(), VERSION, start()).unwrap();
    assert_ne!(first, second);
    let retry = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    assert_ne!(first[0], retry[0]);
    let mut changed = first.to_vec();
    changed[3] ^= 1;
    assert_eq!(
        tokens.validate(&changed, &peer(), VERSION, start()),
        TokenOutcome::InvalidNewToken
    );
}

#[test]
fn an_unknown_first_byte_is_an_invalid_new_token() {
    let tokens = tokens();
    assert_eq!(
        tokens.validate(&[0; 40], &peer(), VERSION, start()),
        TokenOutcome::InvalidNewToken
    );
    assert_eq!(
        tokens.validate(&[1], &peer(), VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn an_ipv6_address_round_trips() {
    let tokens = tokens();
    let peer: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let token = tokens
        .issue_retry(&peer, &odcid(), VERSION, start())
        .unwrap();
    assert!(matches!(
        tokens.validate(&token, &peer, VERSION, start()),
        TokenOutcome::Retry { .. }
    ));
}

/// A peer address sum of two socket-address transports.
type Two = Sum2<SocketAddr, SocketAddr>;

fn first(text: &str) -> Two {
    Sum2::V0(text.parse().unwrap())
}

fn second(text: &str) -> Two {
    Sum2::V1(text.parse().unwrap())
}

#[test]
fn a_retry_token_for_a_member_of_a_sum_checks_the_whole_peer() {
    let tokens = tokens();
    let token = tokens
        .issue_retry(&second("192.0.2.1:4433"), &odcid(), VERSION, start())
        .unwrap();
    assert!(matches!(
        tokens.validate(&token, &second("192.0.2.1:4433"), VERSION, start()),
        TokenOutcome::Retry { .. }
    ));
    // Another port, and another member with the same socket address.
    assert_eq!(
        tokens.validate(&token, &second("192.0.2.1:4434"), VERSION, start()),
        TokenOutcome::InvalidRetry
    );
    assert_eq!(
        tokens.validate(&token, &first("192.0.2.1:4433"), VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn a_new_token_for_a_member_of_a_sum_validates_only_its_own_network_address() {
    let tokens = tokens();
    let token = issuer(&tokens)
        .issue(&first("192.0.2.1:4433"), VERSION, start())
        .unwrap();
    let TokenOutcome::NewToken(valid) =
        tokens.validate(&token, &first("192.0.2.1:5000"), VERSION, start())
    else {
        panic!("not a valid NEW_TOKEN token");
    };
    assert_eq!(valid.address, NewTokenAddress::Validated);
    for other in [first("192.0.2.2:4433"), second("192.0.2.1:4433")] {
        assert_eq!(
            tokens.validate(&token, &other, VERSION, start()),
            TokenOutcome::InvalidNewToken
        );
    }
}

/// A peer reached through a relay: it has no network address, and its bytes
/// are never written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Relayed(u64);

impl PeerAddress for Relayed {
    type NetworkAddress = std::convert::Infallible;

    fn network_address(&self) -> Option<Self::NetworkAddress> {
        None
    }
}

impl PeerAddressCodec for Relayed {
    fn write_peer(&self, _: &mut impl BufMut) {}

    fn read_peer<S: Buf + SplitTo>(_: &mut S) -> Result<Self, PeerAddressReadError> {
        Err(PeerAddressReadError::UnknownMember)
    }
}

#[test]
fn a_mixed_endpoint_binds_its_udp_member_and_not_its_relayed_one() {
    type Mixed = Sum2<SocketAddr, Relayed>;
    let tokens = tokens();
    let udp: Mixed = Sum2::V0(peer());
    let relayed: Mixed = Sum2::V1(Relayed(7));
    assert!(AddressTokens::<Mixed>::binds(&tokens, &udp));
    assert!(!AddressTokens::<Mixed>::binds(&tokens, &relayed));
    let token = tokens
        .issue_retry(&udp, &odcid(), VERSION, start())
        .unwrap();
    assert!(matches!(
        tokens.validate(&token, &udp, VERSION, start()),
        TokenOutcome::Retry { .. }
    ));
    assert_eq!(
        tokens.validate(&token, &relayed, VERSION, start()),
        TokenOutcome::InvalidRetry
    );
}

#[test]
fn the_new_token_issuer_binds_the_peers_the_tokens_do() {
    type Mixed = Sum2<SocketAddr, Relayed>;
    let tokens = tokens();
    let issuer = AddressTokens::<Mixed>::new_token_issuer(&tokens);
    let udp: Mixed = Sum2::V0(peer());
    let relayed: Mixed = Sum2::V1(Relayed(7));
    for each in [udp, relayed] {
        assert_eq!(
            NewTokenIssuer::<Mixed>::binds(&issuer, &each),
            AddressTokens::<Mixed>::binds(&tokens, &each),
        );
    }
}

/// A calendar clock that always says the same instant.
struct At(UtcDateTime);

impl kasen_handshake::clock::Clock for At {
    fn now(&self) -> UtcDateTime {
        self.0
    }
}

#[test]
fn a_dated_issuer_issues_a_token_of_its_clock_to_a_peer_it_binds() {
    type Mixed = Sum2<SocketAddr, Relayed>;
    let tokens = tokens();
    let dated = DatedNewTokenIssuer::new(
        AddressTokens::<Mixed>::new_token_issuer(&tokens),
        At(start()),
    );
    let udp: Mixed = Sum2::V0(peer());
    let token = ConnectionNewTokenIssuer::issue(&dated, &udp, VERSION).expect("a token for UDP");
    let TokenOutcome::NewToken(valid) = tokens.validate(&token, &udp, VERSION, start()) else {
        panic!("not a valid NEW_TOKEN token");
    };
    assert_eq!(
        valid.expires_at,
        start() + AddressTokenLifetimes::default().new_token,
        "dated by the issuer's clock"
    );
    let relayed: Mixed = Sum2::V1(Relayed(7));
    assert_eq!(
        ConnectionNewTokenIssuer::issue(&dated, &relayed, VERSION),
        None
    );
}

/// Binds every peer, and never makes a token.
struct Failing;

impl NewTokenIssuer<SocketAddr> for Failing {
    fn binds(&self, _: &SocketAddr) -> bool {
        true
    }

    fn issue(
        &self,
        _: &SocketAddr,
        _: Version,
        _: UtcDateTime,
    ) -> Result<bytes::Bytes, RandomError> {
        Err(RandomError)
    }
}

#[test]
fn a_dated_issuer_whose_issuer_fails_issues_nothing() {
    let dated = DatedNewTokenIssuer::new(Failing, At(start()));
    assert_eq!(
        ConnectionNewTokenIssuer::issue(&dated, &peer(), VERSION),
        None
    );
}

#[test]
fn retry_and_new_tokens_are_isolated_across_versions() {
    let tokens = tokens();
    let retry_v1 = tokens
        .issue_retry(&peer(), &odcid(), VERSION, start())
        .unwrap();
    let retry_v2 = tokens.issue_retry(&peer(), &odcid(), V2, start()).unwrap();
    assert!(matches!(
        tokens.validate(&retry_v1, &peer(), VERSION, start()),
        TokenOutcome::Retry { .. }
    ));
    assert_eq!(
        tokens.validate(&retry_v1, &peer(), V2, start()),
        TokenOutcome::InvalidRetry
    );
    assert!(matches!(
        tokens.validate(&retry_v2, &peer(), V2, start()),
        TokenOutcome::Retry { .. }
    ));
    assert_eq!(
        tokens.validate(&retry_v2, &peer(), VERSION, start()),
        TokenOutcome::InvalidRetry
    );

    let issuer = issuer(&tokens);
    let new_v1 = issuer.issue(&peer(), VERSION, start()).unwrap();
    let new_v2 = issuer.issue(&peer(), V2, start()).unwrap();
    assert!(matches!(
        tokens.validate(&new_v1, &peer(), VERSION, start()),
        TokenOutcome::NewToken(_)
    ));
    assert_eq!(
        tokens.validate(&new_v1, &peer(), V2, start()),
        TokenOutcome::InvalidNewToken
    );
    assert!(matches!(
        tokens.validate(&new_v2, &peer(), V2, start()),
        TokenOutcome::NewToken(_)
    ));
    assert_eq!(
        tokens.validate(&new_v2, &peer(), VERSION, start()),
        TokenOutcome::InvalidNewToken
    );
}
