//! Client driver for the in-memory multipath handshake.

use std::sync::Arc;

use bytes::Bytes;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    v1::{
        self, advancing::HandshakeStart, amplification::AddressValidation,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_connection_multipath::{self as multipath, MultipathChoices, MultipathConnectionArgs};
use sakuya_wire::parts::list;
use sakuya_wire_multipath::path_id::PathId;

use crate::{
    Parts,
    common::{self, TestClock, TestLink, TestReceiver},
    fixtures::{
        CLIENT_CID, ClientEngine, Routing, TlsSynchronization, args, client_capacities,
        client_engine, first_local,
    },
};

choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);
impl MultipathChoices for ClientChoices {}

pub(super) struct Mine;
sakuya_connection::composition!(impl for Mine: client ClientChoices, [v1::Part, multipath::Part]);

pub(super) type ClientDriver = <Mine as NativeComposition<ClientChoices, Parts>>::Composition;

pub(super) fn start(
    multipath: MultipathConnectionArgs,
    clock: &Arc<ManualClock<TlsSynchronization>>,
    link: TestLink,
    receiver: TestReceiver,
    routing: &Routing,
) -> ConnectionDriver<ClientDriver> {
    <Mine as NativeComposition<ClientChoices, Parts>>::connection(
        TestClock,
        list![
            args(
                HandshakeStart::new(client_engine(clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                routing,
                first_local(&CLIENT_CID, 0xc1),
            ),
            multipath,
        ],
        PathId::ZERO,
        link,
    )
}
