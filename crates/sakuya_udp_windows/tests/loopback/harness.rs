//! Sockets, control messages and time limits.

use std::{
    io::{self, IoSlice},
    net::{SocketAddr, UdpSocket},
    os::windows::io::AsSocket,
    panic::resume_unwind,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use sakuya_udp_windows::{
    IpVersion, MessageSocket, Received, set_exclusive_address_use, set_receive_ecn,
    set_receive_packet_info,
};
use socket2::{Domain, MsgHdr, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::time::timeout;

/// The loopback address of either version, with a port the system chooses.
pub const LOCALHOSTS: [&str; 2] = ["127.0.0.1:0", "[::1]:0"];

/// After this long a test is taken to be stuck.
const STUCK: Duration = Duration::from_secs(30);
/// After this long a datagram is taken to be lost.
const LOST: Duration = Duration::from_secs(5);

/// Runs `test` on a thread of its own, and fails if it gets stuck.
pub fn within_time(test: impl FnOnce() + Send + 'static) {
    let (done, finished) = mpsc::channel();
    let thread = thread::spawn(move || {
        test();
        done.send(())
    });
    if finished.recv_timeout(STUCK) == Err(RecvTimeoutError::Timeout) {
        panic!("stuck for {STUCK:?}");
    }
    if let Err(panic) = thread.join() {
        resume_unwind(panic);
    }
}

/// Runs `test` in a runtime for each address of [`LOCALHOSTS`].
pub fn on_each_localhost<F: Future<Output = ()>>(test: impl Fn(SocketAddr) -> F + Send + 'static) {
    within_time(move || {
        for address in LOCALHOSTS {
            println!("on {address}");
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(test(address.parse().unwrap()));
        }
    });
}

pub fn version(address: SocketAddr) -> IpVersion {
    if address.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    }
}

/// A socket that has its address and port to itself.
pub fn bind_exclusive(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    set_exclusive_address_use(socket.as_socket())?;
    socket.bind(&SockAddr::from(address))?;
    Ok(socket.into())
}

/// A socket that tells the codepoint and the arrival of what it receives.
pub fn receiver(address: SocketAddr) -> MessageSocket {
    let socket = bind_exclusive(address).unwrap();
    set_receive_ecn(socket.as_socket(), version(address)).unwrap();
    set_receive_packet_info(socket.as_socket(), version(address)).unwrap();
    MessageSocket::from_std(socket).unwrap()
}

/// The next datagram, or the error in its place.
pub async fn next(socket: &MessageSocket, buffer: &mut [u8]) -> io::Result<Received> {
    timeout(LOST, async {
        loop {
            socket.socket().readable().await.unwrap();
            match socket.try_receive(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    })
    .await
    .expect("nothing came")
}

/// A control message with a DWORD.
pub struct ControlMessage {
    pub level: i32,
    pub kind: i32,
    pub value: u32,
}

/// `WSACMSGHDR`, the value and what the alignment adds.
#[repr(C, align(8))]
struct ControlBuffer([u8; 24]);

/// Sends `data` in one call with `message`.
pub fn send_with(
    socket: &UdpSocket,
    data: &[u8],
    to: SocketAddr,
    message: &ControlMessage,
) -> io::Result<usize> {
    const LENGTH: usize = size_of::<usize>();
    const HEADER: usize = LENGTH + 8;
    let mut control = ControlBuffer([0; 24]);
    control.0[..LENGTH].copy_from_slice(&(HEADER + 4).to_ne_bytes());
    control.0[LENGTH..][..4].copy_from_slice(&message.level.to_ne_bytes());
    control.0[LENGTH + 4..][..4].copy_from_slice(&message.kind.to_ne_bytes());
    control.0[HEADER..][..4].copy_from_slice(&message.value.to_ne_bytes());
    let used = (HEADER + 4).next_multiple_of(LENGTH);
    let to = SockAddr::from(to);
    let data = [IoSlice::new(data)];
    let message = MsgHdr::new()
        .with_addr(&to)
        .with_buffers(&data)
        .with_control(&control.0[..used]);
    SockRef::from(socket).sendmsg(&message, 0)
}
