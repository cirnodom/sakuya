//! The room a datagram's frames have, read at the established layer after
//! the handshake: the ranked strategy answers with the one active link
//! path's room, 1200 bytes less the header of a 1-RTT packet with an
//! 8-byte connection ID and the AEAD tag.

use sakuya_connection::{
    send_strategy::AnyActiveLinkPath,
    v1::datagram_room::{DatagramRoomNeeds, LendDatagramRoom},
};

use super::*;

/// The caller's own branch is empty here.
type Needs<T> = DatagramRoomNeeds<T, Parts, List![]>;

#[test]
fn the_active_link_path_gives_a_datagrams_frames_its_room() {
    with_native_handshake_drivers(|client, _, _, _, server, _, _, _| {
        let client_room = client.lend::<_, Needs<ClientChoices>, _>(
            &KeyAddress::<ClientRoot, ClientRoot>::child::<Established<ClientChoices, Parts>, _>(()),
            |view| {
                <ClientDriver as LendDatagramRoom<ClientChoices, Parts, List![]>>::answer_datagram_room(
                    view,
                    |_| (),
                    &AnyActiveLinkPath,
                )
            },
        );
        let server_room = server.lend::<_, Needs<ServerChoices>, _>(
            &KeyAddress::<ServerRoot, ServerRoot>::child::<Established<ServerChoices, Parts>, _>(()),
            |view| {
                <ServerDriver as LendDatagramRoom<ServerChoices, Parts, List![]>>::answer_datagram_room(
                    view,
                    |_| (),
                    &AnyActiveLinkPath,
                )
            },
        );
        // 1200 - (1 + 8 + 4 + 16)
        assert_eq!(client_room, Ok(Some(((), Some(1171)))));
        assert_eq!(server_room, Ok(Some(((), Some(1171)))));
    });
}
