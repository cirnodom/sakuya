//! The client opens a path through its connection handle: over a link it
//! names, with the path ID the connection chooses, at once or once the
//! server allows another path (RFC 10069 §3.1).

use super::*;
use core::task::Poll;
use sakuya_connection_multipath::paths::budget::PathBudget;
use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;

// The client challenges the server's address on the new path with a
// datagram expanded to 1200 bytes; the server's response validates both
// the address and the minimum (RFC 9000 §8.2, §14; RFC 10069 §3.1). With
// path zero abandoned, a request and its answer can only go over path one.
#[test]
fn a_path_the_client_opens_is_validated_and_carries_data_both_ways() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, relay) = ends.relayed_link().await;
        let path = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        assert_eq!(path.id(), EXTRA);
        within("path one is validated", path.validated())
            .await
            .expect("path one is validated");

        let up = read_up(&ends.server_state, &relay.up());
        let first = up.first().expect("the client sent on path one");
        assert_eq!(first.path, EXTRA);
        assert!(first.frames.contains(&Seen::PathChallenge), "{first:?}");
        assert!(first.len >= 1200, "the challenge was expanded: {first:?}");
        let down = read_down(&ends.client_state, &relay.down());
        assert!(
            down.iter().any(|(read, via)| *via == Via::Near
                && read.path == EXTRA
                && read.frames.contains(&Seen::PathResponse)),
            "{down:?}"
        );
        assert_eq!(
            client_links(&ends.client_state, EXTRA)
                .iter()
                .map(|link| (link.peer, link.role, link.validation))
                .collect::<Vec<_>>(),
            [(
                relay.near,
                LinkPathRoleKind::Active,
                AddressValidation::Validated
            )]
        );

        ends.client_conn
            .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
        within(
            "the client stops sending on path zero",
            ends.client_conn.path_sending_stopped(PathId::ZERO),
        )
        .await;
        ends.exchange().await;
        let up = read_up(&ends.server_state, &relay.up());
        assert!(has(&up, EXTRA, Seen::Stream), "{up:?}");
        let down = read_down(&ends.client_state, &relay.down())
            .into_iter()
            .map(|(read, _)| read)
            .collect::<Vec<_>>();
        assert!(has(&down, EXTRA, Seen::Stream), "{down:?}");
    });
}

// The server allows the client paths zero and one only: an open of a
// further path waits, the client tells the server it is blocked, and the
// server allows one more path, which the open then takes.
#[test]
fn an_open_waits_until_the_server_allows_another_path() {
    run(async {
        let limited = MultipathConnectionArgs {
            budget: Some(
                PathBudget::new(
                    NonZeroU64::new(3).unwrap(),
                    Some(InitialMaxPathId::new(EXTRA)),
                )
                .unwrap(),
            ),
            policy: OnePathAtATime,
        };
        let ends = Ends::start(limited).await;
        let (link, _relay) = ends.relayed_link().await;
        let first = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        assert_eq!(first.id(), EXTRA);

        let (link, _second_relay) = ends.relayed_link().await;
        let mut open = pin!(ends.client_conn.open_path(link));
        let waited = core::future::poll_fn(|cx| Poll::Ready(open.as_mut().poll(cx))).await;
        assert!(waited.is_pending(), "the server allows no third path yet");
        let second = within("the server allows a third path", open)
            .await
            .expect("the open takes the path the server allowed");
        assert_eq!(second.id(), CARRIER);
    });
}

// Once path one is validated beside path zero, both of the client's link
// paths are active: the room of a datagram's frames for any active link
// path is the larger of their rooms, each read from its own components.
#[test]
fn two_active_link_paths_answer_with_the_larger_room() {
    use sakuya_connection::{
        kind::Established,
        send_strategy::{AnyActiveLinkPath, LinkPathRoleKind, datagram_room::LinkPathDatagramRoom},
        v1::datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
    };
    type Composition = ClientComposition;
    type Needs = DatagramRoomNeeds<ClientChoices, Parts, List![]>;
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, _relay) = ends.relayed_link().await;
        let path = ends
            .client_conn
            .try_open_path(link)
            .expect("path one opens at once");
        within("path one is validated", path.validated())
            .await
            .expect("path one is validated");

        let lent = ends.client_state.borrow_mut().lend::<_, Needs, _>(
            &Established::<ClientChoices, Parts>::at(),
            |view| {
                <Composition as LendDatagramRoom<ClientChoices, Parts, List![]>>::lend_datagram_rooms(
                    view,
                    |_| (),
                    |_, rooms| rooms.to_vec(),
                )
            },
        );
        let Ok(Some(((), rooms))) = lent else {
            panic!("the established layer is lent: {lent:?}");
        };
        let lent_answer = ends.client_state.borrow_mut().lend::<_, Needs, _>(
            &Established::<ClientChoices, Parts>::at(),
            |view| {
                <Composition as LendDatagramRoom<ClientChoices, Parts, List![]>>::answer_datagram_room(
                    view,
                    |_| (),
                    &AnyActiveLinkPath,
                )
            },
        );
        let Ok(Some(((), answer))) = lent_answer else {
            panic!("the established layer is lent: {lent_answer:?}");
        };
        let mut active = rooms
            .iter()
            .filter(|room| room.role == LinkPathRoleKind::Active)
            .map(|LinkPathDatagramRoom { link_path, .. }| link_path.path)
            .collect::<Vec<_>>();
        active.sort();
        assert_eq!(active, [PathId::ZERO, EXTRA], "{rooms:?}");
        assert!(
            rooms.iter().all(|room| room.frame_room >= 1171),
            "{rooms:?}"
        );
        assert_eq!(
            answer,
            rooms.iter().map(|room| room.frame_room).max(),
            "{rooms:?}"
        );
    });
}
