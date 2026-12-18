//! Edge-case regression tests for `active_path_validated` across `Progress::Address`
//! switches (`F-M1`) and `assign_auto_activate_epoch` when no validated active link
//! exists (`F-M2`).

use nitori_driver::{need::Requests, request::NodeRequest};
use sakuya_connection::{
    kind::{Connection, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath, PathValidation},
    role::LinkPathInitialRole,
    v1::{
        application_handles::atomic_caps::ProbeLinkPathCap, driver_declarations::PathValidationOf,
    },
};
use sakuya_wire_v1::frame::{
    path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    ping::{PingFrame, codec::write_ping_frame},
};

use super::may_await::{
    active_link_of_additional_path, awaits_validation, deliver_path_response, link_validation,
    open_following_additional_path, prepare_additional_path, seal_server_packet,
    take_challenge_on_link,
};
use super::*;

fn path_validation_is_validating(
    pair: &fixture::ExtConnected,
    link_id: &TestLinkId,
) -> Option<bool> {
    let at = LogicalPath::<ClientChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, ExtParts>, _, _>(
            link_id.clone(),
            KeyAddress::child::<PathValidation<ClientChoices, ExtParts>, _>(()),
        ),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).is_validating()
        })
        .ok()
        .flatten()
}

#[test]
fn switch_during_progress_address_keeps_active_path_validated_after_minimum_supported() {
    let (mut pair, initial_client_link, client_path1_cid) = open_following_additional_path();
    assert_eq!(
        link_validation(&pair, &initial_client_link),
        Some(AddressValidation::Validated)
    );

    // 1) Receive a short pure probing packet (< 400B so 3x anti-amplification < 1200B)
    //    to build candidate B with an unexpanded PATH_CHALLENGE.
    let b_link = link();
    let mut probe_payload = Vec::new();
    write_path_challenge_frame(&mut probe_payload, PathChallengeFrame::new(*b"b_probe_"));
    let pkt1 = seal_server_packet(&mut pair, client_path1_cid, 1000, &probe_payload);
    assert!(
        pkt1.len() * 3 < 1200,
        "inbound probe must stay under 1200B budget"
    );
    pair.client_routing.deliver(pkt1, &b_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());

    let mut c_largest = None;
    let b_addr_challenge = take_challenge_on_link(&pair, &b_link, &mut c_largest)
        .expect("client sent unexpanded PATH_CHALLENGE on b_link");

    // 2) Answer the unexpanded PATH_CHALLENGE: B enters `Progress::Address` and
    //    `LinkFacts.validation == Validated`, while 1200B validation continues.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &b_link, b_addr_challenge);
    assert_eq!(
        link_validation(&pair, &b_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(path_validation_is_validating(&pair, &b_link), Some(true));
    let b_min_challenge = take_challenge_on_link(&pair, &b_link, &mut c_largest)
        .expect("client sent 1200B PATH_CHALLENGE on b_link");

    // 3) Before 1200B validation completes, deliver a non-probing packet on B
    //    to trigger `MigrationStep::Switch` to B.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt_switch = seal_server_packet(&mut pair, client_path1_cid, 1002, &ping_payload);
    pair.client_routing.deliver(pkt_switch, &b_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    assert_eq!(active_link_of_additional_path(&pair), Some(b_link.clone()));
    assert_eq!(path_validation_is_validating(&pair, &b_link), Some(true));

    // 4) Complete B's 1200B validation (`MinimumSupported`).
    deliver_path_response(&mut pair, client_path1_cid, 1003, &b_link, b_min_challenge);
    assert_eq!(active_link_of_additional_path(&pair), Some(b_link.clone()));
    assert_eq!(
        link_validation(&pair, &b_link),
        Some(AddressValidation::Validated)
    );

    // 5) Receive a pure probing packet from an unknown address X: X must NOT
    //    receive `activate_on_validation = true`, and completing X's validation
    //    must not hijack active link B.
    let x_link = link();
    let pkt_x = seal_server_packet(&mut pair, client_path1_cid, 1004, &probe_payload);
    pair.client_routing.deliver(pkt_x, &x_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());

    let x_challenge = take_challenge_on_link(&pair, &x_link, &mut c_largest)
        .expect("client challenged unknown x_link");
    assert_eq!(
        awaits_validation(&pair, &x_link),
        Some(false),
        "pure probe after Progress::Address switch must have activate_on_validation = false"
    );

    deliver_path_response(&mut pair, client_path1_cid, 1005, &x_link, x_challenge);
    assert_eq!(
        link_validation(&pair, &x_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(b_link),
        "pure probe X must not hijack active link B"
    );
}

#[test]
fn inbound_auto_activate_without_validated_active_does_not_supersede_probe_and_switch() {
    let (mut pair, client_path1_cid) = prepare_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client));

    // Open ADDITIONAL_PATH with `follows_peer() == true` and an unvalidated Active link
    // so the path is opened (`!opening`) while `has_validated_active == false`.
    let initial_client_link = link();
    let root = KeyAddress::<Connection<ClientChoices, ExtParts>, _>::here();
    pair.client
        .borrow_mut()
        .lend::<_, Requests<
            NodeRequest<Connection<ClientChoices, ExtParts>, Connection<ClientChoices, ExtParts>>,
        >, _>(&root, |root_reqs| {
            root_reqs.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: ADDITIONAL_PATH,
                    link: initial_client_link.clone(),
                    start: LinkPathStart {
                        link: TestLink(initial_client_link.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: true,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(initial_client_link.clone())
    );
    assert_eq!(
        link_validation(&pair, &initial_client_link),
        Some(AddressValidation::NotValidated)
    );
    common::take_sent();
    common::take_sent_markings();

    // 1) Host starts `probe_and_switch(link1)` while no validated active link exists.
    let link1 = link();
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(link1.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    let mut c_largest = None;
    let challenge1 = take_challenge_on_link(&pair, &link1, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on link1");
    assert_eq!(awaits_validation(&pair, &link1), Some(true));

    // 2) An inbound packet from unknown X arrives and triggers `activate_on_validation = true`.
    let x_link = link();
    let mut probe_payload = Vec::new();
    write_path_challenge_frame(&mut probe_payload, PathChallengeFrame::new(*b"x_probe_"));
    let pkt_x = seal_server_packet(&mut pair, client_path1_cid, 1000, &probe_payload);
    pair.client_routing.deliver(pkt_x, &x_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    let x_challenge = take_challenge_on_link(&pair, &x_link, &mut c_largest)
        .expect("client challenged inbound x_link");
    assert_eq!(awaits_validation(&pair, &x_link), Some(true));

    // 3) Validate link1 first: X must NOT have superseded link1's epoch, so link1
    //    becomes the sole active link.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &link1, challenge1);
    assert_eq!(
        link_validation(&pair, &link1),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(link1.clone()),
        "link1 must not be superseded by inbound X when active link was not yet validated"
    );

    // 4) Completing X's validation later must not hijack link1.
    deliver_path_response(&mut pair, client_path1_cid, 1002, &x_link, x_challenge);
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(link1),
        "X must not hijack link1 after link1 activated"
    );
}
