//! A host at the other end of a virtual interface.

use core::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::Instant,
};

use crate::harness::{Interface, try_run};

/// How long the host has to start, and a datagram to get to it.
const LIMIT: Duration = Duration::from_secs(10);

/// A program that acts as a host behind an interface: `host.py`.
pub(crate) struct Host {
    /// The interface of this host that leads to it.
    near: &'static str,
    child: Child,
    input: ChildStdin,
    output: Receiver<String>,
    /// The datagrams it got that nobody has asked for yet.
    unclaimed: Vec<Datagram>,
}

/// A datagram that a host got.
#[derive(Debug)]
pub(crate) struct Datagram {
    pub(crate) from: SocketAddr,
    pub(crate) to: SocketAddr,
    text: String,
}

impl Host {
    /// One behind `interface` that has `addresses`.
    pub(crate) fn new(interface: &Interface, addresses: &[&str]) -> Self {
        let mut child = Command::new("python3")
            .args(["-c", include_str!("host.py"), interface.far])
            .args(addresses)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("python3 runs");
        let input = child.stdin.take().expect("it is piped");
        let lines = BufReader::new(child.stdout.take().expect("it is piped")).lines();
        let (sender, output) = mpsc::channel();
        // It ends with the output of the program, or once nobody listens.
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let host = Self {
            near: interface.name,
            child,
            input,
            output,
            unclaimed: Vec::new(),
        };
        let first = host.output.recv_timeout(LIMIT);
        assert_eq!(
            first.as_deref(),
            Ok("ready"),
            "the host behind {} starts",
            host.near
        );
        host
    }

    /// Sends `text`, a word, from `from`.
    pub(crate) fn send(&mut self, from: SocketAddr, to: SocketAddr, text: &str) {
        let hardware = hardware_address(self.near);
        println!("behind {}: {from} sends {text} to {to}", self.near);
        writeln!(
            self.input,
            "{} {} {} {} {hardware} {text}",
            from.ip(),
            from.port(),
            to.ip(),
            to.port()
        )
        .unwrap_or_else(|error| panic!("the host behind {} takes no more: {error}", self.near));
    }

    /// Waits for the datagram `text`.
    pub(crate) fn receives(&mut self, text: &str) -> Datagram {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(at) = self.unclaimed.iter().position(|got| got.text == text) {
                return self.unclaimed.remove(at);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.output.recv_timeout(left) {
                Ok(line) => self.unclaimed.extend(read(&line)),
                Err(error) => panic!(
                    "the host behind {} did not get {text} ({error}), but {:?}",
                    self.near, self.unclaimed
                ),
            }
        }
    }

    /// Whether the datagram `text` has come.
    pub(crate) fn has_received(&mut self, text: &str) -> bool {
        while let Ok(line) = self.output.try_recv() {
            self.unclaimed.extend(read(&line));
        }
        self.unclaimed.iter().any(|got| got.text == text)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read(line: &str) -> Option<Datagram> {
    let words: Vec<_> = line.split(' ').collect();
    let ["got", from, from_port, to, to_port, text] = words[..] else {
        println!("a host says: {line}");
        return None;
    };
    let address = |ip: &str, port: &str| -> Option<SocketAddr> {
        let ip: IpAddr = ip.parse().ok()?;
        Some(SocketAddr::new(ip, port.parse().ok()?))
    };
    Some(Datagram {
        from: address(from, from_port)?,
        to: address(to, to_port)?,
        text: text.to_owned(),
    })
}

/// The Ethernet address of `interface`.
fn hardware_address(interface: &str) -> String {
    let told = try_run("/sbin/ifconfig", &[interface]).unwrap_or_else(|error| panic!("{error}"));
    told.lines()
        .find_map(|line| line.trim().strip_prefix("ether "))
        .unwrap_or_else(|| panic!("{interface} has an Ethernet address: {told}"))
        .trim()
        .to_owned()
}

/// A number that no other datagram of this run has. As the port of a peer, it makes
/// a link that is not there yet.
pub(crate) fn unused_number() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
