//! A connection that lost its last usable path while a candidate is being
//! validated waits, by default, until the candidate gives up; the
//! candidate's validation ends the wait, and the connection goes on over
//! it.

use super::*;

// The server's challenge on path one is held, so its candidate there is
// still being validated when it abandons path zero, its last usable path.
// Once the challenge goes through, the candidate is validated and taken,
// and the server stops waiting.
#[test]
fn the_server_stops_waiting_once_its_candidate_is_validated() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (link, relay) = ends.relayed_link().await;
        relay.hold(true);
        let _path = ends.client_conn.try_open_path(link).unwrap();
        until("the server has a candidate on path one", || {
            links(&ends.server_state, EXTRA)
                .iter()
                .any(|link| link.role == LinkPathRoleKind::Candidate)
        })
        .await;

        ends.server_conn
            .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
        until("the server waits for a usable path", || {
            server_waits_until(&ends.server_state).is_some()
        })
        .await;
        relay.hold(false);
        until("the server stops waiting", || {
            server_waits_until(&ends.server_state).is_none()
        })
        .await;
        assert!(
            links(&ends.server_state, EXTRA)
                .iter()
                .any(|link| link.role == LinkPathRoleKind::Active
                    && link.validation == AddressValidation::Validated),
            "{:?}",
            links(&ends.server_state, EXTRA)
        );
        ends.exchange().await;
    });
}
