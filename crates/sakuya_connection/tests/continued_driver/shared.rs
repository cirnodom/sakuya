//! A separate handle task waits on the same connection across the handoff.

use std::{
    cell::RefCell,
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
};

use sakuya_connection::{
    shared::SharedConnectionDriver,
    v1::{close::LocalCloseCause, continuation::SelectionError},
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

use super::*;

type Shared = Rc<RefCell<ConnectionDriver<Client>>>;
type Handle = ConnectionHandle<Shared>;
type Owner = SharedConnectionDriver<Shared>;
type Live = Running<Owner, SelectedStreams<ClientChoices, Parts, LockedStreamSetFamily>>;
type Locked = SelectedSetOf<ClientChoices, Parts, LockedStreamSetFamily>;

macro_rules! locked_stream {
    ($method:ident [$($parameters:tt)*]; $($arg:expr),+ $(,)?) => {
        <Locked as StreamSet<
            CloseCauseOf<ClientChoices, Parts>,
            SendTypes<ClientChoices, Parts>,
            StreamResetsOfParts<Parts>,
        >>::$method $($parameters)* ($($arg),+)
    };
}

struct Network {
    flow: Option<ClientHandshake<Client, ClientEngine>>,
    client_outer: Outer,
    client_routing: Routing,
    client_link: TestLinkId,
    server_outer: Outer,
    server_routing: Routing,
    server_link: TestLinkId,
}

impl Network {
    fn tick(&mut self, client: &mut Live, server: &mut (impl Future + Unpin)) {
        advance_to(common::now() + ms(1));
        poll_and_deliver(
            &self.server_outer,
            server,
            &self.client_routing,
            &self.client_link,
        );
        let mut cx = Context::from_waker(self.client_outer.waker());
        assert!(poll_client!(client, self.flow, cx).is_pending());
        deliver_to_server(&self.server_routing, &self.server_link);
    }
}

fn start(clock: &TlsClock) -> (Running<Owner>, Handle, NetworkStart) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (started, routing, link) = start_client();
    let shared = Rc::new(RefCell::new(started.driver));
    let handle = ConnectionHandle::new(shared.clone());
    let running = Running::new(SharedConnectionDriver::new(shared));
    let flow = ClientHandshake::new(
        started.handshake,
        client_engine(clock, 1),
        MessageLimits::default(),
    );
    (
        running,
        handle,
        NetworkStart {
            flow,
            routing,
            link,
        },
    )
}

struct NetworkStart {
    flow: ClientHandshake<Client, ClientEngine>,
    routing: Routing,
    link: TestLinkId,
}

fn at_selection() -> (Running<Owner>, Handle, Network, Direct<ServerDriver>) {
    let clock = tls_clock();
    let (mut client, handle, start) = start(&clock);
    let mut observer = Waiting::new(async move {
        handle
            .handshake_completed()
            .await
            .expect("client TLS completed");
        handle
    });
    assert!(observer.poll().is_pending());
    let client_outer = Outer::new();
    let mut cx = Context::from_waker(client_outer.waker());
    let mut flow = Some(start.flow);
    assert!(poll_client!(client, flow, cx).is_pending());
    let server_link = link();
    let first = common::take_sent();
    assert!(!first.is_empty());
    let datagrams = first
        .into_iter()
        .map(|(_, data)| arrived(data, &server_link))
        .collect();
    let (mut server, server_routing) = start_server(&clock, datagrams, &server_link);
    let server_outer = Outer::new();
    for tick in 0..=100 {
        advance_to(ms(tick));
        poll_and_deliver(&server_outer, &mut server, &start.routing, &start.link);
        let step = poll_client!(client, flow, cx);
        deliver_to_server(&server_routing, &server_link);
        if let Poll::Ready(choice) = step {
            assert_eq!(choice.unwrap(), Selection::Established);
            assert!(observer.wakes() > 0);
            let Poll::Ready(handle) = observer.poll() else {
                panic!("the original handle must already see handshake completion");
            };
            let network = Network {
                flow,
                client_outer,
                client_routing: start.routing,
                client_link: start.link,
                server_outer,
                server_routing,
                server_link,
            };
            return (client, handle, network, server);
        }
    }
    panic!("the client did not request its stream selection");
}

fn connected() -> (Live, Handle, Network, Direct<ServerDriver>) {
    let (client, handle, mut network, mut server) = at_selection();
    let Err(failed) = client.select(InDriver, InDriver) else {
        panic!("the driver must not continue without the deferred stream set");
    };
    assert!(matches!(failed.source, SelectionError::MissingStreams));
    let mut client = failed.running;
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Ok(Selection::Established))
    ));
    let mut client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            failed.datagrams,
        )
        .expect("retry the same boundary with a stream implementation");
    for _ in 0..100 {
        network.tick(&mut client, &mut server);
        let confirmed = client.with_driver(|driver| {
            handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
        });
        if confirmed && handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server)
        {
            return (client, handle, network, server);
        }
    }
    panic!("the connection did not continue after the failed selection");
}

fn wait_for_stream(client: &mut Live) -> Outer {
    let task = Outer::new();
    client
        .with_stream_access(|access| {
            assert!(
                access
                    .poll_accept_held(
                        Directionality::Bidirectional,
                        StreamWaiter::new(&mut None, task.waker()),
                    )
                    .is_pending()
            );
        })
        .expect("the selected client layer is live");
    task
}

#[test]
fn a_shared_handle_can_close_at_the_selection_before_any_streams_exist() {
    let (mut client, handle, network, _server) = at_selection();
    let mut closed = Waiting::new(handle.closed());
    assert!(closed.poll().is_pending());
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Ok(Selection::Established))
    ));
    let wakes = network.client_outer.wakes();
    handle.close(common::AppClose(31));
    assert!(network.client_outer.wakes() > wakes);
    assert!(closed.wakes() > 0);
    assert!(
        matches!(closed.poll(), Poll::Ready(CloseReason::Local(reason))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(31))))
    );
    assert!(!matches!(client.poll_step(&mut cx), Poll::Ready(Ok(_))));
    assert!(client.with_driver(|driver| driver.selection()).is_none());
}

#[test]
fn dropping_the_shared_owner_during_handshake_wakes_both_waits() {
    let (mut client, handle, start) = start(&tls_clock());
    let mut handshake = Waiting::new(handle.handshake_completed());
    let mut closed = Waiting::new(handle.closed());
    assert!(handshake.poll().is_pending());
    assert!(closed.poll().is_pending());
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    let mut flow = Some(start.flow);
    assert!(poll_client!(client, flow, cx).is_pending());
    assert!(!common::take_sent().is_empty());
    // An earlier connection state change may have consumed either waker.
    assert!(handshake.poll().is_pending() && closed.poll().is_pending());
    let previous = (closed.wakes(), handshake.wakes());
    drop(client);
    assert!(closed.wakes() > previous.0 && handshake.wakes() > previous.1);
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert!(matches!(handshake.poll(), Poll::Ready(Err(error))
        if matches!(error.reason(), CloseReason::Aborted(AbortCause::DriverDropped))));
    drop(flow);
}

#[test]
fn a_panicking_operation_wakes_the_selected_sets_waiter_and_the_shared_handle() {
    let (mut client, handle, network, _server) = connected();
    let waiting = wait_for_stream(&mut client);
    let layer = ready(handle.established()).unwrap();
    let mut ended = Waiting::new(layer.ended());
    let mut closed = Waiting::new(handle.closed());
    assert!(ended.poll().is_pending() && closed.poll().is_pending());
    struct Interrupted;
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _ = client.with_streams::<()>(|_, _| std::panic::panic_any(Interrupted));
    }));
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(matches!(
        client.poll_step(&mut cx),
        Poll::Ready(Err(CloseReason::Aborted(AbortCause::Panicked)))
    ));
    assert!(waiting.wakes() > 0);
    assert!(ended.wakes() > 0 && closed.wakes() > 0);
    assert!(matches!(ended.poll(), Poll::Ready(end) if panicked(&end)));
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
}

#[test]
fn the_selected_locked_set_accepts_a_stream_and_wakes_on_application_close() {
    const REQUEST: &[u8] = b"locked request";
    let (mut client, handle, mut network, server) = connected();
    let incoming = wait_for_stream(&mut client);
    let mut server = server.into_shared();
    let peer = ConnectionHandle::new(server.connection);
    let layer = ready(peer.established()).unwrap();
    let (mut writer, reader) = layer.try_open_bi().unwrap();
    let mut input = REQUEST;
    let sender = Outer::new();
    let mut cx = Context::from_waker(sender.waker());
    assert!(matches!(
        writer.poll_write_with(
            &mut cx,
            &mut input,
            &Default::default(),
            &sakuya_stream_v1::send_options::destination::AnyActiveLinkPath
        ),
        Poll::Ready(Ok(_))
    ));
    assert!(input.is_empty());
    writer.close().unwrap();
    let mut acknowledged = Waiting::new(writer.all_acknowledged());
    assert!(acknowledged.poll().is_pending());
    for tick in 0..=100 {
        network.tick(&mut client, &mut server.driver);
        if let Poll::Ready(result) = acknowledged.poll() {
            result.expect("the peer saw an ACK for the request and FIN");
            break;
        }
        assert!(tick < 100, "the request was never acknowledged");
    }

    assert!(incoming.wakes() > 0);
    let mut cx = Context::from_waker(incoming.waker());
    let Poll::Ready(Ok(HeldStream::Bidirectional {
        writer: local_writer,
        reader: local_reader,
    })) = client
        .with_stream_access(|access| {
            access.poll_accept_held(
                Directionality::Bidirectional,
                StreamWaiter::new(&mut None, incoming.waker()),
            )
        })
        .unwrap()
    else {
        panic!("the incoming stream was not queued");
    };
    assert_eq!(local_writer.stream_id(), local_reader.stream_id());
    assert_eq!(local_reader.stream_id().initiator(), Initiator::Server);
    assert_eq!(local_reader.stream_id().index(), 0);
    assert!(local_reader.end().is_none());
    {
        use nitori_io::ReadChunkHostExt as _;
        use sakuya_connection::v1::streams::native_set::StreamSetPositions;
        use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
        use std::num::NonZeroUsize;
        type Intent = <Parts as StreamSetPositions>::Intent;
        const REPLY: &[u8] = b"locked reply";
        client
            .with_stream_access(|access| {
                access
                    .with_reader(&local_reader, |set, publish, credential| {
                        let mut received = Vec::new();
                        assert!(matches!(
                            locked_stream!(poll_read_into [::<Intent, _, _>];
                                set, publish, credential, &mut cx, &mut received,
                            ),
                            Poll::Ready(Ok(n)) if n == REQUEST.len()
                        ));
                        assert_eq!(received, REQUEST);
                        assert!(matches!(
                            locked_stream!(poll_read_into [::<Intent, _, _>];
                                set, publish, credential, &mut cx, &mut received,
                            ),
                            Poll::Ready(Ok(0))
                        ));
                    })
                    .unwrap();
                access
                    .with_writer(&local_writer, |set, publish, credential| {
                        let mut reply = REPLY;
                        assert!(matches!(
                            locked_stream!(poll_write [::<Intent, _, _>];
                                set, publish, credential, &mut cx, &mut reply,
                                &Default::default(), &AnyActiveLinkPath,
                            ),
                            Poll::Ready(Ok(_))
                        ));
                        assert!(reply.is_empty());
                        locked_stream!(close [::<Intent, _>]; set, publish, credential).unwrap();
                    })
                    .unwrap();
            })
            .unwrap();
        let before = network.client_outer.wakes();
        drop(local_reader);
        assert!(
            network.client_outer.wakes() > before,
            "returning a half wakes the owner"
        );
        let mut reader = reader;
        let mut received = Vec::new();
        let mut finished = false;
        for tick in 0..=100 {
            network.tick(&mut client, &mut server.driver);
            while !finished {
                match poll_now(reader.read_chunk_unpin(NonZeroUsize::new(REPLY.len()).unwrap())) {
                    Poll::Ready(Ok(Some(data))) => received.extend_from_slice(&data.chunk),
                    Poll::Ready(Ok(None)) => finished = true,
                    Poll::Ready(Err(error)) => panic!("reading the reply failed: {error:?}"),
                    Poll::Pending => break,
                }
            }
            let ack = client
                .with_stream_access(|access| {
                    access.with_writer(&local_writer, |set, _, credential| {
                    locked_stream!(poll_all_acknowledged []; set, credential, &mut None, &mut cx)
                }).unwrap()
                })
                .unwrap();
            if finished && matches!(ack, Poll::Ready(Ok(()))) {
                break;
            }
            assert!(tick < 100, "the reply or its acknowledgment did not arrive");
        }
        assert_eq!(received, REPLY);
        assert!(local_writer.end().is_none());
    }

    let waiting = wait_for_stream(&mut client);
    let layer = ready(handle.established()).unwrap();
    let mut ended = Waiting::new(layer.ended());
    assert!(ended.poll().is_pending());
    handle.close(common::AppClose(73));
    let mut cx = Context::from_waker(network.client_outer.waker());
    for _ in 0..100 {
        advance_to(common::now() + ms(10));
        let result = client.poll_step(&mut cx);
        if waiting.wakes() > 0 || result.is_ready() {
            break;
        }
    }
    assert!(
        waiting.wakes() > 0,
        "the locked set woke its pending accept"
    );
    assert!(
        matches!(local_writer.end(), Some(LayerEnd::ConnectionClosed(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(73))))
    );
    let before = network.client_outer.wakes();
    drop(local_writer);
    assert_eq!(
        network.client_outer.wakes(),
        before,
        "an ended layer accepts no returns"
    );
    assert!(ended.wakes() > 0);
    assert!(
        matches!(ended.poll(), Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(73))))
    );
}

#[test]
fn abandoning_the_unstarted_handshake_reports_the_real_cause() {
    let (mut client, handle, start) = start(&tls_clock());
    let mut handshake = Waiting::new(handle.handshake_completed());
    assert!(handshake.poll().is_pending());
    drop(start.flow);
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    assert!(
        matches!(client.poll_step(&mut cx), Poll::Ready(Err(CloseReason::Local(reason)))
        if matches!(&*reason, LocalCloseCause::HandshakeAbandoned))
    );
    assert!(handshake.wakes() > 0);
    assert!(matches!(handshake.poll(), Poll::Ready(Err(error))
        if matches!(error.reason(), CloseReason::Local(reason)
            if matches!(&**reason, LocalCloseCause::HandshakeAbandoned))));
    assert!(common::take_sent().is_empty());
}

#[test]
fn the_same_stream_id_on_a_new_connection_does_not_authorize_old_credentials() {
    fn first(client: &mut Live) -> HeldStream<ClientChoices, Parts> {
        client
            .with_stream_access(|access| {
                access
                    .open_held(Directionality::Bidirectional, None)
                    .unwrap()
            })
            .unwrap()
    }

    let (old_writer, old_reader) = {
        let (mut client, _handle, _network, _server) = connected();
        let HeldStream::Bidirectional { writer, reader } = first(&mut client) else {
            panic!("a local bidirectional stream gives both halves");
        };
        (writer, reader)
    };
    assert!(matches!(
        old_reader.end(),
        Some(LayerEnd::ConnectionClosed(CloseReason::Aborted(
            AbortCause::DriverDropped
        )))
    ));
    let (mut client, _handle, _network, _server) = connected();
    let HeldStream::Bidirectional { writer, reader } = first(&mut client) else {
        panic!("the replacement connection opens a fresh stream");
    };
    assert_eq!(writer.stream_id(), old_writer.stream_id());
    assert_eq!(reader.stream_id(), old_reader.stream_id());
    client
        .with_stream_access(|access| {
            assert!(access.with_writer(&old_writer, |_, _, _| ()).is_none());
            assert!(access.with_reader(&old_reader, |_, _, _| ()).is_none());
            assert!(access.with_writer(&writer, |_, _, _| ()).is_some());
            assert!(access.with_reader(&reader, |_, _, _| ()).is_some());
        })
        .unwrap();
}

#[path = "shared/application.rs"]
mod application;
