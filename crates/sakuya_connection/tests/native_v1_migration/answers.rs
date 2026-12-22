//! How the PATH_CHALLENGE frames of the peer are answered (RFC 9000 §8.2.2).

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire_v1::frame::{
    Frame,
    path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
};

use super::connection::{ObservedLinkPathRole, Peer, Sent};
use crate::fixtures::link;

/// The payload of a packet that challenges with each of `challenges`.
fn challenges(challenges: impl IntoIterator<Item = [u8; 8]>) -> Vec<u8> {
    let mut payload = Vec::new();
    for data in challenges {
        write_path_challenge_frame(&mut payload, PathChallengeFrame::new(data));
    }
    payload
}

/// The data of the responses in each packet that carries any.
fn answers(sent: &[Sent]) -> Vec<Vec<[u8; 8]>> {
    sent.iter()
        .map(|packet| {
            packet
                .frames
                .iter()
                .filter_map(|frame| match frame {
                    Frame::PathResponse(response) => Some(response.data()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .filter(|answers| !answers.is_empty())
        .collect()
}

#[test]
fn challenges_that_arrive_in_a_row_are_each_answered() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let [first, second] = [[1; 8], [2; 8]];
    for (number, data) in [(20, first), (21, second)] {
        let datagram = peer.packet(number, &challenges([data]));
        peer.deliver(datagram, &original);
    }
    peer.pending();

    let sent = peer.sent();
    assert_eq!(answers(&sent).concat(), [first, second]);
    assert!(sent.iter().all(|packet| packet.link == original));
}

#[test]
fn the_answers_that_fit_share_one_packet_and_one_ping() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let data = [[1; 8], [2; 8], [3; 8]];
    peer.receive(&original, &challenges(data));

    let sent = peer.sent();
    assert_eq!(answers(&sent), [data.to_vec()]);
    let packet = sent
        .iter()
        .find(|packet| {
            packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathResponse(_)))
        })
        .unwrap();
    assert!(packet.size >= MIN_DATAGRAM_SIZE, "{}", packet.size);
    let pings = packet
        .frames
        .iter()
        .filter(|frame| matches!(frame, Frame::Ping(_)))
        .count();
    assert_eq!(pings, 1);
}

#[test]
fn a_candidate_answers_each_challenge_in_its_probe() {
    let mut peer = Peer::with_live_initial_keys();
    let candidate = link();
    let data = [[1; 8], [2; 8], [3; 8]];
    peer.receive(&candidate, &challenges(data));

    let sent = peer.sent();
    assert_eq!(peer.role(&candidate), Some(ObservedLinkPathRole::Candidate));
    assert_eq!(answers(&sent), [data.to_vec()]);
    let probe = sent
        .iter()
        .find(|packet| packet.link == candidate)
        .expect("the candidate probes");
    assert_eq!(answers(core::slice::from_ref(probe)), [data.to_vec()]);
    assert!(
        probe
            .frames
            .iter()
            .all(|frame| !matches!(frame, Frame::Ping(_)))
    );
}

#[test]
fn a_ninth_challenge_waiting_drops_the_oldest_only() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let data: Vec<_> = (1..=9).map(|n| [n; 8]).collect();
    peer.receive(&original, &challenges(data.iter().copied()));

    assert_eq!(answers(&peer.sent()).concat(), data[1..]);
}

#[test]
fn challenges_with_the_same_data_are_each_answered_once() {
    let mut peer = Peer::with_live_initial_keys();
    let original = peer.original.clone();
    let data = [5; 8];
    peer.receive(&original, &challenges([data, data]));

    assert_eq!(answers(&peer.sent()).concat(), [data, data]);
    // nothing is left to answer
    peer.pending();
    assert_eq!(answers(&peer.sent()).concat(), <[[u8; 8]; 0]>::default());
}
