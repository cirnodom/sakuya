use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken as Token},
    transport_parameters::{
        integer::ActiveConnectionIdLimit, preferred_address::PreferredAddressFamilies,
    },
};

use super::*;
use crate::connection_id::sequence_map::{SequenceMapDestinationConnectionIdStrategy, started};

#[derive(Default)]
struct Registrar(Vec<Token>);

impl ResetTokenRegistrar for Registrar {
    type Registration = ();

    fn register(&mut self, token: Token) {
        self.0.push(token);
    }
}

type Strategy = SequenceMapDestinationConnectionIdStrategy<(), Registrar>;

#[test]
fn handshake_token_and_preferred_address_are_learned_only_on_the_initial_key() {
    let handshake_id = ConnectionId::new(b"handshake").unwrap();
    let preferred_id = ConnectionId::new(b"preferred").unwrap();
    let handshake_token = Token::new([0x80; 16]);
    let preferred_token = Token::new([0x81; 16]);
    let peer = PeerIds {
        preferred: Some(PreferredAddress {
            addresses: PreferredAddressFamilies::Ipv4("192.0.2.1:4433".parse().unwrap()),
            connection_id: NonEmptyCid::new(preferred_id).unwrap(),
            stateless_reset_token: preferred_token,
        }),
        handshake_token: Some(StatelessResetToken::new(handshake_token)),
    };
    let initial = 7;

    for (key, change, expected_ids, expected_tokens) in [
        (0, None, &[(0, handshake_id)][..], &[][..]),
        (
            initial,
            Some(true),
            &[(0, handshake_id), (1, preferred_id)][..],
            &[handshake_token, preferred_token][..],
        ),
    ] {
        let mut strategy: Strategy = started(
            handshake_id,
            None,
            ActiveConnectionIdLimit::new(VarInt::from_u32(2)).unwrap(),
            4,
        );
        assert_eq!(
            learn_ids::<(), u64, Registrar, _>(&key, &initial, &mut strategy, &peer),
            change,
        );
        let offered: Vec<_> =
            DestinationConnectionIdStrategy::<(), u64, Registrar>::offer(&strategy, &())
                .map(|entry| (entry.sequence, entry.id))
                .collect();
        assert_eq!(offered, expected_ids);

        let mut registrar = Registrar::default();
        for (sequence, _) in offered {
            DestinationConnectionIdStrategy::<(), u64, Registrar>::on_used(
                &mut strategy,
                &mut registrar,
                sequence,
                &(),
                0,
            );
        }
        assert_eq!(registrar.0, expected_tokens);
    }
}
