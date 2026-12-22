//! The peer retires connection IDs faster than their registrations end.

use sakuya_connection::connection_id::local::SequenceMapLocalConnectionIdStrategy;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::frame::{
    Frame,
    retire_connection_id::{RetireConnectionIdFrame, codec::write_retire_connection_id_frame},
};

use super::{
    connection::{Peer, Sent},
    moved_recovery::Acknowledging,
};
use crate::common::{self, advance_to, ms};

type Strategy = SequenceMapLocalConnectionIdStrategy<(), std::time::Duration>;

/// The largest sequence number of the connection IDs `sent` gives.
fn largest_issued(sent: &[Sent]) -> Option<u64> {
    sent.iter()
        .flat_map(|packet| &packet.frames)
        .filter_map(|frame| match frame {
            Frame::NewConnectionId(new) => Some(new.sequence_number().get().get()),
            _ => None,
        })
        .max()
}

/// At the limit of registrations the server issues nothing in answer to a
/// retirement. Its timer ends the registrations, and the connection ID it
/// put off reaches the peer although nothing else happens: every packet is
/// acknowledged, so that no probe timeout sends either.
#[test]
fn a_connection_id_put_off_at_the_limit_is_sent_once_a_registration_ends() {
    let mut peer = Peer::connected();
    let link = peer.original.clone();
    let limit = Strategy::REGISTERED_LIMIT as u64;
    let active = Strategy::DEFAULT_ACTIVE_LIMIT;
    let mut client = Acknowledging::default();
    // the packets keep going to connection ID 0, which stays
    for sequence in 1..=limit - active {
        let mut payload = Vec::new();
        write_retire_connection_id_frame(
            &mut payload,
            RetireConnectionIdFrame::new(VarIntField::shortest(
                VarInt::try_from(sequence).unwrap(),
            )),
        );
        peer.receive(&link, &payload);
        let sent = peer.sent();
        client.arrived(&sent);
        assert_eq!(
            largest_issued(&sent),
            Some(active - 1 + sequence),
            "each retirement is answered with another connection ID"
        );
    }
    let mut payload = Vec::new();
    write_retire_connection_id_frame(
        &mut payload,
        RetireConnectionIdFrame::new(VarIntField::shortest(
            VarInt::try_from(limit - active + 1).unwrap(),
        )),
    );
    peer.receive(&link, &payload);
    let sent = peer.sent();
    client.arrived(&sent);
    assert_eq!(largest_issued(&sent), None, "the limit is reached");
    client.acknowledge(&mut peer, &link);
    client.settle(&mut peer, &link);

    let start = common::now();
    // step past three probe timeouts
    let put_off = (1..=200).find_map(|step| {
        advance_to(start + ms(step * 25));
        peer.pending();
        largest_issued(&peer.sent()).filter(|largest| *largest >= limit)
    });
    assert_eq!(put_off, Some(limit));
}
