//! A component of the server asks for a candidate link path, toward an
//! address of the client's, on a path the client prepared, with an
//! allowance of anti-amplification it pays in advance: the server
//! challenges the address before it received anything there, within the
//! prepayment (RFC 9000 §8.1, §8.2).

use super::*;

/// Less than the 1200 bytes a challenge is expanded to.
const PREPAYMENT: u64 = 600;

// The relay forwards what the server sends to a link of the client's on
// which the client has no link path: the client drops it, and sends nothing
// there. All the server sends on the candidate is within the prepayment,
// its challenge too, which is not expanded to 1200 bytes.
#[test]
fn a_prepaid_candidate_of_the_server_challenges_within_its_prepayment() {
    run(async {
        let ends = Ends::start(paths()).await;
        let (_client_link, relay) = ends.relayed_link().await;
        let outgoing = within(
            "the server takes a link to the relay",
            ends.server_binding.connect(
                relay.far,
                ServerTarget::from_host_name("example.com").unwrap(),
            ),
        )
        .await
        .unwrap();
        let link = outgoing.link().clone();
        drop(outgoing);

        claim_with_link_path!(
            ends.server_state, ServerChoices, EXTRA, link,
            role: LinkPathInitialRole::Candidate {
                activate_on_validation: false,
            },
            prepayment: PREPAYMENT,
            validation: Some(AddressValidation::NotValidated),
            follows_peer: false,
            recovery: false,
        );
        let challenged = || {
            read_down(&ends.client_state, &relay.down())
                .iter()
                .any(|(read, _)| read.path == EXTRA && read.frames.contains(&Seen::PathChallenge))
        };
        until("the server challenges the client's address", challenged).await;
        let within_prepayment = || {
            assert!(relay.up().is_empty(), "the client sent nothing on path one");
            let down = relay.down();
            let lens = down
                .iter()
                .map(|(datagram, _)| datagram.len())
                .collect::<Vec<_>>();
            assert!(
                lens.iter().sum::<usize>() <= usize::try_from(PREPAYMENT).unwrap(),
                "{lens:?}"
            );
            assert!(lens.iter().all(|&len| len < 1200), "{lens:?}");
        };
        within_prepayment();
        assert_eq!(
            links(&ends.server_state, EXTRA)
                .iter()
                .map(|link| (link.peer, link.role, link.validation))
                .collect::<Vec<_>>(),
            [(
                relay.far,
                LinkPathRoleKind::Candidate,
                AddressValidation::NotValidated
            )]
        );
        // The validation goes on, with nothing received to spend.
        tokio::time::sleep(Duration::from_millis(200)).await;
        within_prepayment();
    });
}
