//! A server's registration under the client's first destination connection
//! ID leads to the receiver of the first logical path: the end of another
//! one leaves it.

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_driver::request::NodeRequest;
use sakuya_connection::{
    kind::ConnectionRequest,
    v1::{
        connection_ids::InitialDestinationRegistration,
        keys::{DirectionKeys, ZeroRttReceiving},
    },
};
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;

use super::*;

type Root = Connection<ServerChoices, Parts>;

fn is_registered(server: &mut Direct<ServerDriver>) -> bool {
    server
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            ViewField::<InitialDestinationRegistration<()>>::field(&view).is_registered()
        })
        .unwrap()
        .expect("the connection has a root")
}

fn has_additional_path(server: &mut Direct<ServerDriver>) -> bool {
    server
        .operate(
            &LogicalPath::<ServerChoices, Parts>::at(ADDITIONAL_PATH),
            |_| (),
        )
        .unwrap()
        .is_some()
}

#[test]
fn the_end_of_an_additional_path_keeps_the_first_registration() {
    let mut pair = start_with_offer(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
        None,
    );
    // The server keeps the registration past the handshake while it can
    // still read 0-RTT packets.
    let root = KeyAddress::<Root, Root>::here();
    pair.server
        .operate(&root, |view| {
            let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xe1; 32]).unwrap();
            let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret);
            let early =
                ViewField::<ZeroRttReceiving<AwsLcBackend, core::time::Duration>>::into_field(view);
            assert!(early.open(keys).is_some());
        })
        .unwrap()
        .unwrap();
    confirm(&mut pair);
    let server = &mut pair.server;
    assert!(has_additional_path(server));
    assert!(is_registered(server));

    server
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::EndLogicalPath(ADDITIONAL_PATH),
            ));
        })
        .unwrap()
        .unwrap();
    assert!(!has_additional_path(server));
    assert!(is_registered(server));
}
