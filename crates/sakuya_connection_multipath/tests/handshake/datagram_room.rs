//! The room of each link path a datagram's frames are read with, under
//! multipath: path 1 is prepared after the handshake but has no link path
//! yet, so only path 0's link path is read, by its multipath identifier.

use sakuya_connection::{
    kind::Established,
    send_strategy::{LinkPathRoleKind, datagram_room::LinkPathDatagramRoom},
    v1::datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
};
use sakuya_connection_multipath::LinkPathId;

use super::*;

/// The caller's own branch is empty here.
type Needs<T> = DatagramRoomNeeds<T, Parts, List![]>;

#[test]
fn only_path_zero_has_a_link_path_to_read() {
    let Connected {
        mut client,
        mut server,
        client_link,
        server_link,
        ..
    } = connect(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    type ClientRoot = Connection<ClientChoices, Parts>;
    type ServerRoot = Connection<ServerChoices, Parts>;
    let client_rooms = client.lend::<_, Needs<ClientChoices>, _>(
        &KeyAddress::<ClientRoot, ClientRoot>::child::<Established<ClientChoices, Parts>, _>(()),
        |view| {
            <client::ClientDriver as LendDatagramRoom<ClientChoices, Parts, List![]>>::lend_datagram_rooms(
                view,
                |_| (),
                |_, rooms| rooms.to_vec(),
            )
        },
    );
    let server_rooms = server.lend::<_, Needs<ServerChoices>, _>(
        &KeyAddress::<ServerRoot, ServerRoot>::child::<Established<ServerChoices, Parts>, _>(()),
        |view| {
            <ServerDriver as LendDatagramRoom<ServerChoices, Parts, List![]>>::lend_datagram_rooms(
                view,
                |_| (),
                |_, rooms| rooms.to_vec(),
            )
        },
    );
    let only_path_zero = |link| {
        vec![LinkPathDatagramRoom {
            link_path: LinkPathId {
                path: PathId::ZERO,
                link,
            },
            role: LinkPathRoleKind::Active,
            // 1200 - (1 + 8 + 4 + 16)
            frame_room: 1171,
        }]
    };
    assert_eq!(client_rooms, Ok(Some(((), only_path_zero(client_link)))));
    assert_eq!(server_rooms, Ok(Some(((), only_path_zero(server_link)))));
}
