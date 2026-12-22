use std::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::Bytes;
use nitori_driver::structure::KeyAddress;
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::{
    kind::{LinkPath, LogicalPath},
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        application_handles::established_layer::TryOpenStreamError, streams::StreamReaderCredential,
    },
};

use super::{
    ClientChoices, Parts,
    common::{self, ms},
    fixtures::{poll_now, ready},
    loopback::{Options, Run, handshake},
    stream_io::{exchange_measurement, read_now},
};

/// Give this test a scoped role change so it runs the link path's reactions.
mod client {
    pub type Q = sakuya_v1_test_client::Composition<crate::ClientChoices>;
}

pub(super) use client::Q as ClientDriver;

fn set_role(run: &Run, settling: Option<Duration>) {
    use nitori_hetero::list_pat;
    type Path = LogicalPath<ClientChoices, Parts>;
    type Link = LinkPath<ClientChoices, Parts>;

    let at = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<Link, _>(run.client_link.clone()),
    );
    run.client
        .borrow_mut()
        .operate_named(|mut operations| {
            operations.change_role(&at, |steps| {
                let ((active_changed, expiry_changed), notify) =
                    steps.next(|list_pat![id, active, expiry]| {
                        let mut active_changed = false;
                        if let Some(until) = settling {
                            if let Some(active) = active {
                                active_changed = active.clear_if(&id);
                            }
                            (active_changed, expiry.set_settling(until).is_some())
                        } else {
                            if let Some(active) = active {
                                active_changed = !active.is_active(&id);
                                active.set(Some(id));
                            }
                            (active_changed, expiry.clear_settling().is_some())
                        }
                    });
                let ((), notify) = notify.next(|mut firing| {
                    if active_changed {
                        firing.fire(());
                    }
                });
                notify.next(|mut firing| {
                    if expiry_changed {
                        firing.fire(());
                    }
                });
            })
        })
        .unwrap()
        .unwrap()
        .expect("the client link path still exists");
}

exchange_measurement!(measure_exchanges_on_the_locked_stream_set);

/// A request and its answer on a stream through the shared connection
/// of the locked set: the layer's handle opens and accepts it.
#[test]
fn a_client_and_a_server_exchange_a_request_and_its_answer_through_the_connection() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer.try_open_bi().expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            done = read_now!(reader, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}

/// The client's strategy ends the intent of a stream's data when the
/// client's link path changes role: the intent goes back to the stream,
/// whose destination falls back and publishes it again at once, and the
/// data reaches the server. While the link path is settling the data waits
/// with the strategy; it is the return to the active role that ends it.
/// The client's strategy keeps only what is published through its intake,
/// as the locked set publishes.
#[test]
fn a_stream_intent_the_strategy_ends_is_published_again_and_its_data_arrives() {
    let mut step = 0;
    let mut client_stream = None;
    let mut published = (0, 0);
    let mut server_layer = None;
    let mut server_stream = None;
    let mut read = Vec::new();
    let mut done = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        match step {
            0 => set_role(run, Some(common::now() + ms(60_000))),
            1 => {
                common::ending::end_at_next_role_change("Stream {");
                let (mut writer, reader) = client.try_open_bi().expect("the server grants streams");
                ready(writer.write_all_unpin(Bytes::from_static(b"hello"), ()))
                    .expect("the data is written");
                writer.close().expect("the stream ends");
                client_stream = Some((writer, reader));
                published.0 = common::ending::published("Stream {");
                set_role(run, None);
            }
            2 => published.1 = common::ending::published("Stream {"),
            _ => {}
        }
        step += 1;
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((_, reader)) = &mut server_stream
            && !done
        {
            done = read_now!(reader, read);
        }
        done
    });
    assert!(
        published.0 > 0,
        "the data's intent is published while settling"
    );
    assert_eq!(
        published.1,
        2 * published.0,
        "each intent ended is published again at once"
    );
    assert!(done, "the server read the stream's end within 3 s");
    assert_eq!(read, b"hello");
}

/// The same exchange as on a stream through the shared connection, on one
/// with independent shares: the layer's handle opens and accepts it with
/// the detached methods.
#[test]
fn a_client_and_a_server_exchange_a_request_and_its_answer_on_a_detached_stream() {
    let mut client_stream = None;
    let mut server_layer = None;
    let mut server_stream = None;
    let (mut request, mut answer) = (Vec::new(), Vec::new());
    let mut answered = false;
    let mut done = false;
    handshake(Options::default(), |run| {
        if client_stream.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer
                .try_open_bi_detached()
                .expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            writer.close().expect("the request ends");
            client_stream = Some((writer, reader.into_shared::<Arc<StreamReaderCredential>>()));
        }
        if server_layer.is_none()
            && let Poll::Ready(layer) = run.server_established()
        {
            server_layer = Some(layer);
        }
        if server_stream.is_none()
            && let Some(layer) = &server_layer
            && let Poll::Ready(stream) = poll_now(layer.accept_bi_detached())
        {
            server_stream = Some(stream.expect("the client's stream is accepted"));
        }
        if let Some((writer, reader)) = &mut server_stream
            && !answered
            && read_now!(reader, request)
        {
            ready(writer.write_all_unpin(Bytes::from_static(b"pong"), ())).expect("written");
            writer.close().expect("the answer ends");
            answered = true;
        }
        if let Some((_, reader)) = &mut client_stream
            && !done
        {
            let mut clone = reader.clone();
            done = read_now!(clone, answer);
        }
        done
    });
    assert!(done, "the client read the answer's end within 3 s");
    assert_eq!(request, b"ping");
    assert_eq!(answer, b"pong");
}

#[derive(Default)]
struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn dropping_open_bi_detached_future_releases_its_waker_before_limit_grows() {
    let mut tested = false;
    handshake(Options::default(), |run| {
        if !tested && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) {
            let mut opened = Vec::new();
            loop {
                match layer.try_open_bi_detached() {
                    Ok(stream) => opened.push(stream),
                    Err(TryOpenStreamError::AtLimit) => break,
                    Err(err) => panic!("unexpected open error: {err:?}"),
                }
            }

            let wakes: Vec<Arc<CountingWake>> = (0..4).map(|_| Arc::default()).collect();
            let mut pending = Vec::new();
            for wake in &wakes {
                let waker = Waker::from(Arc::clone(wake));
                let mut fut = Box::pin(layer.open_bi_detached());
                let mut cx = Context::from_waker(&waker);
                assert!(Pin::as_mut(&mut fut).poll(&mut cx).is_pending());
                drop(waker);
                assert_eq!(Arc::strong_count(wake), 2);
                pending.push(fut);
            }

            drop(pending);
            for (idx, wake) in wakes.iter().enumerate() {
                assert_eq!(
                    Arc::strong_count(wake),
                    1,
                    "open_bi_detached waker {idx} was retained after future drop"
                );
            }
            drop(opened);
            tested = true;
        }
        tested
    });
    assert!(tested, "established layer was reached");
}

#[test]
fn switching_back_to_an_active_link_path_does_not_revive_its_ping() {
    use super::loopback::ClientRoot;
    use nitori_driver::{driver::ViewField, request::NodeRequest};
    use sakuya_connection::{kind::ConnectionRequest, v1::send::PendingProbePings};
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::ApplicationData;

    handshake(Options::default(), |run| {
        if !run.confirmed() {
            return false;
        }
        let here = KeyAddress::<ClientRoot, ClientRoot>::here();
        let at = LogicalPath::<ClientChoices, Parts>::below(
            SoleLogicalPath,
            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(run.client_link.clone()),
        );
        let pending = || {
            run.client
                .borrow_mut()
                .operate(&at, |view| {
                    ViewField::<PendingProbePings>::field(&view).is_pending(ApplicationData)
                })
                .unwrap()
                .unwrap()
        };
        run.client
            .borrow_mut()
            .operate(&here, |view| {
                view.requests.push(NodeRequest::new(
                    here.clone(),
                    ConnectionRequest::PingPath {
                        path: SoleLogicalPath,
                    },
                ));
            })
            .unwrap()
            .unwrap();
        assert!(pending());
        set_role(run, Some(common::now() + ms(60_000)));
        assert!(!pending());
        set_role(run, None);
        assert!(!pending());
        true
    });
}

#[test]
fn cancelling_a_detached_accept_leaves_the_shared_accept_registered() {
    let mut tested = false;
    handshake(Options::default(), |run| {
        let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established()) else {
            return false;
        };
        let wake = Arc::new(CountingWake::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        let mut shared = Box::pin(layer.accept_uni());
        let mut detached = Box::pin(layer.accept_uni_detached_owned());
        assert!(shared.as_mut().poll(&mut cx).is_pending());
        assert!(detached.as_mut().poll(&mut cx).is_pending());
        drop(detached);
        assert_eq!(Arc::strong_count(&wake), 3);
        drop(shared);
        assert_eq!(Arc::strong_count(&wake), 2);
        tested = true;
        true
    });
    assert!(tested);
}

/// An accept of a stream with independent shares that was woken for one and
/// is dropped before it took it wakes the next one that waits.
#[test]
fn a_woken_detached_accept_that_is_dropped_wakes_the_next() {
    let mut waits = None;
    let mut opened = None;
    let mut tested = false;
    handshake(Options::default(), |run| {
        let Some((first, second)) = &mut waits else {
            if let Poll::Ready(layer) = run.server_established() {
                let wait = || {
                    let wakes = Arc::new(CountingWake::default());
                    let mut accept = Box::pin(layer.accept_bi_detached_owned());
                    let waker = Waker::from(Arc::clone(&wakes));
                    let polled = accept.as_mut().poll(&mut Context::from_waker(&waker));
                    assert!(polled.is_pending(), "the client opened no stream");
                    (wakes, Some(accept))
                };
                waits = Some((wait(), wait()));
            }
            return false;
        };
        if opened.is_none()
            && let Poll::Ready(Ok(layer)) = poll_now(run.client_handle.established())
        {
            let (mut writer, reader) = layer
                .try_open_bi_detached()
                .expect("the server grants streams");
            ready(writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("written");
            opened = Some((writer, reader));
        }
        if first.0.0.load(Ordering::Relaxed) == 0 {
            return false;
        }
        assert_eq!(
            second.0.0.load(Ordering::Relaxed),
            0,
            "one stream wakes one"
        );
        drop(first.1.take());
        assert_eq!(
            second.0.0.load(Ordering::Relaxed),
            1,
            "it takes the place of the first"
        );
        let accept = second.1.as_mut().expect("it still waits");
        let polled = accept
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Ready(Ok(_))), "the stream is there");
        tested = true;
        true
    });
    assert!(tested, "the client's stream woke the first");
}
