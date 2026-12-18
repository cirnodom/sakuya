//! Verify `may_await` clears only `PeerPacket` waits without clearing
//! `probe_and_switch`'s `AutoActivate` intent.

use std::time::Duration;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::nitori_hetero::sum::Sum3;
use sakuya_connection::{
    kind::{Connection, LinkPath, LogicalPath, SendSide},
    protocol::{OneRttKeyOf, VersionOf},
    v1::{
        application_handles::atomic_caps::{CandidateLinkOptions, ProbeLinkPathCap},
        connection_ids::PathDestinationConnectionIdsOf,
        driver_declarations::LinkPathMigrationOf,
        keys::{OneRttKeys, OneRttProtection},
    },
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{
        FrameRun,
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        ping::{PingFrame, codec::write_ping_frame},
        set::Frames,
    },
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use super::*;

type ExtKeys =
    OneRttKeys<AwsLcBackend, Duration, VersionOf<ExtParts>, OneRttKeyOf<AwsLcBackend, ExtParts>>;

fn seal_server_packet(
    pair: &mut fixture::ExtConnected,
    destination: ConnectionId,
    number: u32,
    payload: &[u8],
) -> Bytes {
    pair.server
        .borrow_mut()
        .operate(
            &KeyAddress::<Connection<ServerChoices, ExtParts>, _>::here(),
            |view| {
                let keys = ViewField::<ExtKeys>::field(&view).send().unwrap();
                let mut packet = Vec::new();
                write_short_packet_header(
                    &mut packet,
                    ShortPacketHeader::new(
                        false,
                        keys.key_phase(),
                        PacketNumberLength::Four,
                        destination,
                    ),
                );
                let offset = packet.len();
                packet.extend_from_slice(&number.to_be_bytes());
                let header_len = packet.len();
                packet.extend_from_slice(payload);
                packet.resize(packet.len() + 16, 0);
                keys.packet()
                    .seal(
                        &ADDITIONAL_PATH,
                        PacketNumber::new(u64::from(number)).unwrap(),
                        &mut packet,
                        header_len,
                    )
                    .unwrap();
                keys.header().apply(&mut packet, offset).unwrap();
                Bytes::from(packet)
            },
        )
        .unwrap()
        .unwrap()
}

fn take_challenge_on_link(
    pair: &fixture::ExtConnected,
    target_link: &TestLinkId,
    largest: &mut Option<PacketNumber>,
) -> Option<[u8; 8]> {
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    let mut challenge_data = None;
    for ((_, datagram), (over, _)) in sent.into_iter().zip(markings) {
        if over != *target_link || datagram[0] & 0x80 != 0 {
            continue;
        }
        pair.server
            .borrow_mut()
            .operate(
                &KeyAddress::<Connection<ServerChoices, ExtParts>, _>::here(),
                |view| {
                    let keys = ViewField::<ExtKeys>::field(&view).receive().unwrap();
                    let offset = 1 + 8;
                    let mut wire = datagram.to_vec();
                    let truncated = keys.header().remove(&mut wire, offset).unwrap();
                    let number = truncated.decode(*largest);
                    *largest = Some(largest.map_or(number, |last| last.max(number)));
                    let payload = keys
                        .current()
                        .packet()
                        .open(
                            &ADDITIONAL_PATH,
                            number,
                            &mut wire,
                            offset + truncated.encoded_len().get(),
                        )
                        .unwrap();
                    for frame in Frames::new(&*payload, PhantomData::<ExtParts>) {
                        if let Sum3::V0(FrameRun::PathChallenge(challenge)) = frame.unwrap() {
                            challenge_data = Some(challenge.data());
                        }
                    }
                },
            )
            .unwrap()
            .unwrap();
    }
    challenge_data
}

fn awaits_validation(pair: &fixture::ExtConnected, link_id: &TestLinkId) -> Option<bool> {
    let at = LogicalPath::<ClientChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, ExtParts>, _>(link_id.clone()),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<LinkPathMigrationOf<ClientChoices>>::field(&view).awaits_validation()
        })
        .unwrap()
}

#[test]
fn may_await_clears_peer_packet_wait_without_clearing_probe_and_switch_auto_activate() {
    let mut pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let server_handle = ConnectionHandle::new(Rc::clone(&pair.server));

    // Wait until both sides have prepared path 1 and exchanged CIDs.
    let mut ready_to_claim = false;
    for _ in 1..=200 {
        advance_to(common::now() + ms(1));
        {
            let mut s = pair.server.borrow_mut();
            native_link::poll_and_deliver(
                &pair.server_outer,
                &mut *s,
                &pair.client_routing,
                &pair.client_link,
            );
        }
        {
            let mut c = pair.client.borrow_mut();
            native_link::poll_and_deliver(
                &pair.client_outer,
                &mut *c,
                &pair.server_routing,
                &pair.server_link,
            );
        }
        let c_has_peer_cid = pair
            .client
            .borrow_mut()
            .operate(
                &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
                    <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &pair.client_link)
                        .next()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        let s_has_peer_cid = pair
            .server
            .borrow_mut()
            .operate(
                &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
                    <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &pair.server_link)
                        .next()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        if c_has_peer_cid && s_has_peer_cid {
            ready_to_claim = true;
            break;
        }
    }
    assert!(
        ready_to_claim,
        "both sides prepared path 1 and exchanged CIDs"
    );
    common::take_sent();
    common::take_sent_markings();

    // Open ADDITIONAL_PATH with `peer_address_may_change: true` so client `follows_peer()` is true.
    let initial_client_link = link();
    let initial_server_link = link();
    assert!(matches!(
        client_handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        TestLink(initial_client_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: true,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("client must be live"),
                }
            }
        ),
        Ok(ADDITIONAL_PATH)
    ));
    assert!(matches!(
        server_handle.lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(
            |loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        ADDITIONAL_PATH,
                        TestLink(initial_server_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: false,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("server must be live"),
                }
            }
        ),
        Ok(())
    ));

    let mut both_open = false;
    for _ in 1..=100 {
        advance_to(common::now() + ms(1));
        {
            assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                let target_link = if tx_link == initial_client_link {
                    &initial_server_link
                } else {
                    &pair.server_link
                };
                pair.server_routing.deliver(datagram, target_link);
            }
        }
        {
            assert!(pair.server.with(|d| pair.server_outer.poll(d)).is_pending());
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                let target_link = if tx_link == initial_server_link {
                    &initial_client_link
                } else {
                    &pair.client_link
                };
                pair.client_routing.deliver(datagram, target_link);
            }
        }
        let c_active = pair
            .client
            .borrow_mut()
            .operate(
                &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .is_active(&initial_client_link)
                },
            )
            .unwrap()
            .unwrap_or(false);
        let s_active = pair
            .server
            .borrow_mut()
            .operate(
                &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .is_active(&initial_server_link)
                },
            )
            .unwrap()
            .unwrap_or(false);
        if c_active && s_active {
            both_open = true;
            break;
        }
    }
    assert!(both_open, "ADDITIONAL_PATH must open on initial links");
    common::take_sent();
    common::take_sent_markings();

    // Add a probe_only candidate (NotValidated so a PeerPacket triggers Await rather than
    // immediate switch) and an explicit probe_and_switch(auto_link) candidate.
    let probe_only_link = link();
    let auto_link = link();
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    TestLink(probe_only_link.clone()),
                    CandidateLinkOptions {
                        validation: Some(AddressValidation::NotValidated),
                        ..CandidateLinkOptions::probe_only()
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(auto_link.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    let mut c_largest = None;
    let challenge = take_challenge_on_link(&pair, &auto_link, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on auto_link");
    assert_eq!(awaits_validation(&pair, &probe_only_link), Some(false));
    assert_eq!(awaits_validation(&pair, &auto_link), Some(true));

    // Fetch a client destination CID for ADDITIONAL_PATH known to the server.
    let client_path1_cid = pair
        .server
        .borrow_mut()
        .operate(
            &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &initial_server_link)
                    .next()
                    .map(|offer| offer.id)
                    .unwrap()
            },
        )
        .unwrap()
        .unwrap();

    // 1) Deliver a non-probing packet on `probe_only_link` -> triggers `PeerPacket` wait + `may_await = true`.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt1 = seal_server_packet(&mut pair, client_path1_cid, 1000, &ping_payload);
    pair.client_routing.deliver(pkt1, &probe_only_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(true),
        "non-probing packet on probe_only candidate enters PeerPacket awaiting"
    );
    assert_eq!(awaits_validation(&pair, &auto_link), Some(true));

    // 2) Deliver a higher-PN non-probing packet on the active link -> triggers `may_await` cleanup.
    //    `probe_only` must be cleared (`false`), while `auto_link` keeps `AutoActivate` (`true`).
    let pkt2 = seal_server_packet(&mut pair, client_path1_cid, 1001, &ping_payload);
    pair.client_routing.deliver(pkt2, &initial_client_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(false),
        "may_await must clear PeerPacket wait on probe_only candidate"
    );
    assert_eq!(
        awaits_validation(&pair, &auto_link),
        Some(true),
        "may_await must preserve AutoActivate on probe_and_switch candidate"
    );

    // 3) Answer `auto_link`'s PATH_CHALLENGE and confirm `auto_link` activates as ActiveLinkPath.
    let mut response_payload = Vec::new();
    write_path_response_frame(&mut response_payload, PathResponseFrame::new(challenge));
    let pkt3 = seal_server_packet(&mut pair, client_path1_cid, 1002, &response_payload);
    pair.client_routing.deliver(pkt3, &auto_link);
    advance_to(common::now() + ms(1));
    assert!(pair.client.with(|d| pair.client_outer.poll(d)).is_pending());

    let active_after = pair
        .client
        .borrow_mut()
        .operate(
            &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten();
    assert_eq!(
        active_after,
        Some(auto_link),
        "auto_link must retain AutoActivate and activate upon validation"
    );
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(false),
        "probe_only candidate remains without awaiting"
    );
}
