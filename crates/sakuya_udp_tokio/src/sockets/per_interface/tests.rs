//! A binding whose socket turns out to be none.

use core::{net::Ipv4Addr, time::Duration};
use std::{
    io::{self, Write},
    os::fd::OwnedFd,
};

use nitori_clock_tokio::TokioClock;
use nix::libc;

use super::*;
use crate::{
    BindingEndedError, SocketFailedError, UdpBindingConfig, link::SystemError, network::Network,
    shared::Shared,
};

/// What a binding shares that has `socket` alone.
fn shared_with(socket: OwnedFd) -> Arc<Shared<TokioClock>> {
    let ready = Arc::<Ready>::default();
    let opened = sys::Opened {
        socket: std::net::UdpSocket::from(socket),
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, 4433)),
        limits: SendLimits {
            no_fragment_v4: true,
            no_fragment_v6: false,
            send_buffer: None,
        },
    };
    let socket = Socket::new(opened, &ready).unwrap();
    socket.wait_for_more().unwrap();
    let sockets = Sockets {
        bound: socket.local,
        limits: socket.limits,
        layout: Layout::One(socket),
        by_interface: Mutex::default(),
        ready,
        runtime: Handle::current(),
    };
    let coverage = Coverage {
        tie: Tie::Host,
        versions: IpVersions::V4,
    };
    Arc::new(Shared::new(
        sockets,
        UdpBindingConfig::default(),
        TokioClock,
        Arc::new(Network::open().unwrap()),
        coverage,
    ))
}

#[test]
fn a_receive_that_fails_for_good_ends_the_binding() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    runtime.block_on(async {
        // The end of a pipe can be waited for, but nothing receives from it as
        // from a socket.
        let (reader, mut writer) = io::pipe().unwrap();
        rustix::io::ioctl_fionbio(&reader, true).unwrap();
        writer.write_all(b"readable").unwrap();
        let shared = shared_with(reader.into());

        tokio::time::timeout(Duration::from_secs(5), shared.read(None))
            .await
            .expect("the reader gives up");

        let error = io::Error::from_raw_os_error(libc::ENOTSOCK);
        let failure = BindingEndedError::SocketFailed {
            source: SocketFailedError {
                source: SystemError::of_socket(&error),
            },
        };
        assert_eq!(shared.end.get(), Some(&failure));
    });
}
