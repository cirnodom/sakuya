//! Either end abandons a path through its connection handle: its
//! PATH_ABANDON carries the error code the host gave, both ends stop
//! sending on the path, and a validation still waited for ends (RFC 10069
//! §3.4).

use super::*;
use sakuya_connection_multipath::application::PathValidationError;

/// Every short-header packet relayed both ways, on both of the client's
/// links: `up` as the server read it, `down` as the client did.
fn all_read(ends: &Ends, relay: &Relay) -> (Vec<Read>, Vec<Read>) {
    let mut up = read_up(&ends.server_state, &ends.initial.up());
    up.extend(read_up(&ends.server_state, &relay.up()));
    let mut down = Vec::new();
    for relayed in [&ends.initial, relay] {
        down.extend(
            read_down(&ends.client_state, &relayed.down())
                .into_iter()
                .map(|(read, _)| read),
        );
    }
    (up, down)
}

fn abandons(reads: &[Read], path: PathId) -> Vec<TransportErrorCode> {
    reads
        .iter()
        .flat_map(|read| &read.frames)
        .filter_map(|frame| match *frame {
            Seen::PathAbandon {
                path: abandoned,
                error,
            } if abandoned == path => Some(error),
            _ => None,
        })
        .collect()
}

// The client abandons a validated path with the code an application gives:
// it stops sending on it once its PATH_ABANDON is sent, the server stops
// once it received it, and answers with its own.
#[test]
fn the_client_abandons_a_path_and_both_ends_stop_sending_on_it() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, relay) = ends.relayed_link().await;
        let path = ends.client_conn.try_open_path(link).unwrap();
        within("path one is validated", path.validated())
            .await
            .unwrap();

        path.abandon(APPLICATION_ABANDON_PATH);
        within(
            "the client stops sending on path one",
            path.sending_stopped(),
        )
        .await;
        within(
            "the server stops sending on path one",
            ends.server_conn.path_sending_stopped(EXTRA),
        )
        .await;
        let (up, _) = all_read(&ends, &relay);
        let codes = abandons(&up, EXTRA);
        assert!(!codes.is_empty(), "{up:?}");
        assert!(
            codes.iter().all(|&code| code == APPLICATION_ABANDON_PATH),
            "{codes:?}"
        );
        until("the server answers the abandonment", || {
            !abandons(&all_read(&ends, &relay).1, EXTRA).is_empty()
        })
        .await;
        assert!(
            matches!(ends.server_conn.path_validated(PathId::ZERO).await, Ok(())),
            "the connection goes on"
        );
        ends.exchange().await;
    });
}

// The server abandons the path the client opened before the client could
// validate it: the client's wait for the validation ends.
#[test]
fn the_server_abandons_a_path_whose_validation_the_client_waits_for() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, relay) = ends.relayed_link().await;
        relay.hold(true);
        let path = ends.client_conn.try_open_path(link).unwrap();
        until("the server has a link path on path one", || {
            !links(&ends.server_state, EXTRA).is_empty()
        })
        .await;

        ends.server_conn
            .abandon_path(EXTRA, APPLICATION_ABANDON_PATH);
        let validated = within("the client's wait ends", path.validated()).await;
        assert!(
            matches!(validated, Err(PathValidationError::PathAbandoned)),
            "{validated:?}"
        );
        within(
            "the client stops sending on path one",
            path.sending_stopped(),
        )
        .await;
        let (_, down) = all_read(&ends, &relay);
        // Held on path one or not, each copy carries the code.
        let codes = abandons(&down, EXTRA);
        assert!(!codes.is_empty(), "{down:?}");
        assert!(
            codes.iter().all(|&code| code == APPLICATION_ABANDON_PATH),
            "{codes:?}"
        );
        ends.exchange().await;
    });
}
