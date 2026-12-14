//! Once a datagram carries a path's PATH_ABANDON, the rest of the loan
//! writes none of the path's connection ID frames: the peer's IDs for it
//! are retired at once (RFC 10069 §3.4), though its send side ends only
//! after the loan.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathFrame {
    Abandon,
    NewId,
    RetireId,
}

// The frames naming path one in the client's 1-RTT packets from its
// `from`th sent packet on, in the order they were sent.
fn path_one_frames(from: usize) -> Vec<PathFrame> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_multipath::frame::Frame;
    use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames};

    let mut frames = Vec::new();
    for (level, _, _, payload) in common::events::sent_details(Role::Client)
        .into_iter()
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            let (path, kind) = match frame.unwrap() {
                Sum2::V1(Frame::PathAbandon(frame)) => (frame.path_id().get(), PathFrame::Abandon),
                Sum2::V1(Frame::PathNewConnectionId(frame)) => {
                    (frame.path_id().get(), PathFrame::NewId)
                }
                Sum2::V1(Frame::PathRetireConnectionId(frame)) => {
                    (frame.path_id().get(), PathFrame::RetireId)
                }
                _ => continue,
            };
            if path == ADDITIONAL_PATH {
                frames.push(kind);
            }
        }
    }
    frames
}

// Path one is prepared without a link path, so path zero carries its
// frames. In one poll the client abandons it and learns that the server
// retired its first two IDs: path zero writes the PATH_ABANDON, and no
// PATH_RETIRE_CONNECTION_ID for path one follows it in that loan or later.
#[test]
fn an_abandonment_stops_the_paths_id_frames_in_the_same_loan() {
    let mut links = TwoLinks::prepared();
    let from = sent_count();
    let mut payload = Vec::new();
    disclose_retiring_before(&mut payload, 2, 0x53, 2);
    let packet = server_packet(&mut links.server, 1002, &payload);
    links.routing.deliver(packet, &links.path_zero);
    links.abandon_path_one();
    links.poll();
    assert!(!links.has_send_side());
    let start = common::now();
    for tick in 1..=100 {
        advance_to(start + ms(tick));
        links.poll();
    }
    let frames = path_one_frames(from);
    let abandon = frames
        .iter()
        .position(|frame| *frame == PathFrame::Abandon)
        .expect("path zero carried path one's abandonment");
    // A lost PATH_ABANDON is sent again (§4.2), nothing else.
    assert!(
        frames[abandon..]
            .iter()
            .all(|frame| *frame == PathFrame::Abandon),
        "{frames:?}"
    );
}
