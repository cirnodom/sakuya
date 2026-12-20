use std::time::Duration;

use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    v1::connection_ids::PathDestinationConnectionIdsOf,
};

use super::*;

#[test]
fn confirmed_connections_exchange_new_connection_ids_up_to_the_peers_limit() {
    macro_rules! count_connection_ids {
        ($driver:expr, $choices:ty, $link:expr) => {{
            let path = LogicalPath::<$choices, Parts>::at(SoleLogicalPath);
            let local = $driver
                .operate(&path, |view| {
                    ViewField::<
                        sakuya_connection::v1::connection_ids::PathLocalConnectionIdsOf<$choices>,
                    >::field(&view)
                    .local_strategy()
                    .inner()
                    .active()
                    .count()
                })
                .unwrap()
                .expect("the confirmed connection has a logical path");
            let side = sakuya_connection::kind::SendSide::<$choices, Parts>::at(SoleLogicalPath);
            let peer = $driver
                .operate(&side, |view| {
                    let ids =
                        ViewField::<PathDestinationConnectionIdsOf<$choices>>::into_field(view);
                    <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), $link)
                    .count()
                })
                .unwrap()
                .expect("the confirmed connection's path sends");
            (local, peer)
        }};
    }

    with_native_handshake_drivers(
        |client,
         client_outer,
         client_routing,
         client_link,
         server,
         server_routing,
         server_link,
         server_outer| {
            // Each peer advertises four active IDs, including its handshake ID.
            const EXPECTED: (usize, usize) = (4, 4);
            let deadline = common::now() + ms(100);
            loop {
                poll_and_deliver(server_outer, server, client_routing, client_link);
                poll_and_deliver(client_outer, client, server_routing, server_link);

                let client_ids = count_connection_ids!(client, ClientChoices, client_link);
                let server_ids = count_connection_ids!(server, ServerChoices, server_link);
                if client_ids == EXPECTED && server_ids == EXPECTED {
                    return;
                }
                assert!(
                    common::now() < deadline,
                    "by {deadline:?}, client (local, offered) {client_ids:?}; server {server_ids:?}"
                );
                advance_to(common::now() + ms(1));
            }
        },
    );
}

#[test]
fn the_handshake_reset_token_is_registered_without_a_preferred_address() {
    use sakuya_datagram_routing_v1::route::reset::StatelessResetTokens;
    use sakuya_wire_v1::connection_id::StatelessResetToken;

    with_native_handshake_drivers(|_, _, routing, _, _, _, _, _| {
        // The server's initial source CID carries this token in its transport parameters.
        let token = StatelessResetToken::new([0x5e; StatelessResetToken::LEN]);
        assert!(
            routing
                .reset_tokens
                .detect_from(&token, &common::no_address())
                .is_some()
        );
    });
}
