//! The interfaces that the tests make and change.

use core::{
    cell::Cell,
    fmt::Write,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    time::Duration,
};
use std::{
    process::{Command, Stdio},
    thread::sleep,
    time::Instant,
};

use sakuya_udp_tokio::InterfaceIndex;
use sakuya_udp_windows::{
    DadState, InterfaceLuid, IpVersion, UnicastAddress, adapter, ip_interfaces, unicast_addresses,
};

/// How long a script may take. The first one after a start of the system takes
/// several seconds.
const SCRIPT_LIMIT: Duration = Duration::from_secs(60);

/// How long the system may take to do what a script asked of it. It checks a new
/// address for duplicates for more than three seconds.
const SYSTEM_LIMIT: Duration = Duration::from_secs(15);

/// The link address of the neighbours that nobody is.
const NOBODY: &str = "02-00-00-00-00-09";

/// Runs `script` in PowerShell to its end, and gives what it printed, or how it
/// failed.
fn try_powershell(script: &str) -> Result<String, String> {
    println!("> {script}");
    let started = Instant::now();
    let whole = format!(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; {script}"
    );
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &whole])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{script}: {error}"))?;
    while child
        .try_wait()
        .map_err(|error| format!("{script}: {error}"))?
        .is_none()
    {
        if started.elapsed() > SCRIPT_LIMIT {
            if child.kill().is_ok() {
                let _ = child.wait();
            }
            return Err(format!("{script}: not done after {SCRIPT_LIMIT:?}"));
        }
        sleep(Duration::from_millis(10));
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{script}: {error}"))?;
    println!("  done after {:?}", started.elapsed());
    let told = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        return Ok(told);
    }
    let error = String::from_utf8_lossy(&output.stderr);
    Err(format!("{script}: {}: {told}{error}", output.status))
}

pub(crate) fn powershell(script: &str) -> String {
    try_powershell(script).unwrap_or_else(|error| panic!("{error}"))
}

/// Waits until `done`, which is `what`.
pub(crate) fn until(what: &str, done: impl FnMut() -> bool) {
    let started = Instant::now();
    assert!(
        comes_within(SYSTEM_LIMIT, done),
        "{what}: not after {SYSTEM_LIMIT:?}"
    );
    println!("  {what}: after {:?}", started.elapsed());
}

/// Whether `done` comes true within `limit`.
fn comes_within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while !done() {
        if started.elapsed() > limit {
            return false;
        }
        sleep(Duration::from_millis(20));
    }
    true
}

/// The interface of this host on an internal switch, both of the same name. The
/// switch is removed when the test is done. The script that runs the tests knows the
/// names too.
pub(crate) struct Interface {
    pub(crate) name: &'static str,
    /// Of the interface that was made last; `None` until it is there.
    luid: Cell<Option<InterfaceLuid>>,
}

impl Interface {
    /// The first of the two a test can have, with `addresses`, which can be used at
    /// once.
    pub(crate) fn first(addresses: &[&str]) -> Self {
        Self::new("sakuya-test-a", addresses)
    }

    /// The second.
    pub(crate) fn second(addresses: &[&str]) -> Self {
        Self::new("sakuya-test-b", addresses)
    }

    fn new(name: &'static str, addresses: &[&str]) -> Self {
        // One that a killed run left.
        powershell(&removing(name));
        let interface = Self {
            name,
            luid: Cell::new(None),
        };
        interface.make(addresses);
        interface
    }

    /// Makes the switch with its interface, which is not there, and gives that
    /// `addresses`.
    pub(crate) fn make(&self, addresses: &[&str]) {
        let name = self.name;
        let first_name = format!("vEthernet ({name})");
        powershell(&format!(
            "New-VMSwitch -Name '{name}' -SwitchType Internal | Out-Null"
        ));
        until("the interface is there", || called(&first_name).is_some());
        powershell(&format!(
            "Rename-NetAdapter -Name '{first_name}' -NewName '{name}'"
        ));
        until("the interface has its name", || {
            self.luid.set(called(name));
            self.luid.get().is_some()
        });

        let mut script = self.disabling_dhcp();
        for address in addresses {
            write!(script, "; {}", self.adding(address)).expect("a string takes it");
        }
        powershell(&script);
        for address in addresses {
            self.wait_for(without_length(address));
        }
        println!("{}", self.describe());
    }

    /// Without this, the system also gives the interface an address of its own
    /// choice, and keeps none that is added for good.
    fn disabling_dhcp(&self) -> String {
        format!(
            "Set-NetIPInterface -InterfaceAlias '{}' -AddressFamily IPv4 -Dhcp Disabled",
            self.name
        )
    }

    /// The script that adds `address`, given with the length of its prefix.
    fn adding(&self, address: &str) -> String {
        let (ip, length) = address.split_once('/').expect("a prefix length is given");
        format!(
            "New-NetIPAddress -InterfaceAlias '{}' -IPAddress {ip} -PrefixLength {length} | Out-Null",
            self.name
        )
    }

    fn removing_address(&self, address: &str) -> String {
        format!(
            "Remove-NetIPAddress -InterfaceAlias '{}' -IPAddress {} -Confirm:$false",
            self.name,
            without_length(address)
        )
    }

    /// Adds `address`, given with the length of its prefix. The system does not let
    /// anyone use it before it has checked it for duplicates.
    pub(crate) fn add(&self, address: &str) {
        powershell(&self.adding(address));
    }

    pub(crate) fn remove(&self, address: &str) {
        powershell(&self.removing_address(address));
        let ip = parsed(without_length(address));
        until("the address is gone", || self.address(ip).is_none());
    }

    /// Takes `address` away and puts it back, and waits until it can be used again.
    pub(crate) fn replace(&self, address: &str) {
        let ip = parsed(without_length(address));
        let before = self.address(ip).expect("the address is there").created;
        let (removing, adding) = (self.removing_address(address), self.adding(address));
        powershell(&format!("{removing}; {adding}"));
        self.wait_for(without_length(address));
        let after = self.address(ip).expect("the address is there").created;
        assert_ne!(before, after, "{ip} is a new address");
    }

    /// Gives `ip` another prefix length, and checks that it is no new address.
    pub(crate) fn set_prefix_length(&self, ip: &str, length: u8) {
        let before = self.address(parsed(ip)).expect("the address is there");
        powershell(&format!(
            "Set-NetIPAddress -InterfaceAlias '{}' -IPAddress {ip} -PrefixLength {length}",
            self.name
        ));
        let mut after = None;
        until("the address has the prefix length", || {
            after = self.address(parsed(ip));
            after
                .as_ref()
                .is_some_and(|address| address.prefix_length == length)
        });
        let after = after.expect("it was waited for");
        println!("{before:?}\n{after:?}");
        assert_eq!(before.created, after.created, "{ip} is a new address");
    }

    /// Runs `during` while the interface is called `name`.
    pub(crate) fn while_called(&self, name: &str, during: impl FnOnce()) {
        let rename = |from: &str, to: &str| {
            powershell(&format!("Rename-NetAdapter -Name '{from}' -NewName '{to}'"));
            until("the interface has its name", || {
                called(to) == self.luid.get()
            });
        };
        rename(self.name, name);
        during();
        rename(name, self.name);
    }

    /// Waits until the system lets a socket have `ip`.
    pub(crate) fn wait_for(&self, ip: &str) {
        let parsed = parsed(ip);
        until(&format!("{ip} can be used on {}", self.name), || {
            self.address(parsed)
                .is_some_and(|address| address.dad_state == DadState::Preferred)
        });
    }

    /// The link-local address that the system gave the interface.
    pub(crate) fn link_local(&self) -> String {
        let mut found = None;
        until("there is a link-local address", || {
            found = self
                .addresses()
                .into_iter()
                .find(|address| {
                    is_link_local(address.address) && address.dad_state == DadState::Preferred
                })
                .map(|address| address.address.to_string());
            found.is_some()
        });
        found.expect("it was waited for")
    }

    /// Disables the interface, and waits until it has no IP.
    pub(crate) fn disable(&self) {
        powershell(&self.disabling());
        until("there is no IP on the interface", || {
            !self.has_ip(IpVersion::V4) && !self.has_ip(IpVersion::V6)
        });
        println!("{}", self.describe());
    }

    /// The script that disables the interface.
    pub(crate) fn disabling(&self) -> String {
        format!("Disable-NetAdapter -Name '{}' -Confirm:$false", self.name)
    }

    pub(crate) fn enable(&self) {
        powershell(&self.enabling());
    }

    fn enabling(&self) -> String {
        format!("Enable-NetAdapter -Name '{}' -Confirm:$false", self.name)
    }

    /// Disables the interface and enables it at once.
    pub(crate) fn restart(&self) {
        powershell(&format!("{}; {}", self.disabling(), self.enabling()));
    }

    /// Takes one version of IP from the interface, and waits until it is gone.
    pub(crate) fn take_ip(&self, version: IpVersion) {
        powershell(&format!(
            "Disable-NetAdapterBinding -Name '{}' -ComponentID {}",
            self.name,
            component(version)
        ));
        until(&format!("there is no {version:?} on it"), || {
            !self.has_ip(version)
        });
        println!("{}", self.describe());
    }

    /// Gives that version of IP back, with `address`, which the system may have
    /// kept.
    pub(crate) fn give_ip_back(&self, version: IpVersion, address: &str) {
        powershell(&format!(
            "Enable-NetAdapterBinding -Name '{}' -ComponentID {}",
            self.name,
            component(version)
        ));
        until(&format!("there is {version:?} on it"), || {
            self.has_ip(version)
        });
        let ip = without_length(address);
        let kept = comes_within(Duration::from_secs(2), || {
            self.address(parsed(ip)).is_some()
        });
        println!("  the system kept {ip}: {kept}");
        if !kept {
            if version == IpVersion::V4 {
                powershell(&self.disabling_dhcp());
            }
            self.add(address);
        }
        self.wait_for(ip);
    }

    /// Removes the interface with its switch, and waits until it is gone.
    pub(crate) fn remove_whole(&self) {
        powershell(&self.removing());
        until("the interface is gone", || adapter(self.luid()).is_err());
    }

    /// The script that removes the interface with its switch.
    pub(crate) fn removing(&self) -> String {
        removing(self.name)
    }

    /// Sets the MTU for one version of IP. The system does not report that.
    pub(crate) fn set_mtu(&self, version: IpVersion, mtu: usize) {
        powershell(&format!(
            "Set-NetIPInterface -InterfaceAlias '{}' -AddressFamily IP{} -NlMtuBytes {mtu}",
            self.name,
            format!("{version:?}").to_lowercase()
        ));
    }

    /// Has the interface send what is for `ip`, which nobody has.
    pub(crate) fn add_neighbour(&self, ip: &str) {
        powershell(&format!(
            "New-NetNeighbor -InterfaceAlias '{}' -IPAddress {ip} -LinkLayerAddress '{NOBODY}' \
             -State Permanent -PolicyStore ActiveStore | Out-Null",
            self.name
        ));
    }

    /// Has the addresses of `prefix` be behind `neighbour`, which is on this
    /// interface.
    pub(crate) fn add_route(&self, prefix: &str, neighbour: &str) {
        powershell(&format!(
            "New-NetRoute -InterfaceAlias '{}' -DestinationPrefix '{prefix}' \
             -NextHop '{neighbour}' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null",
            self.name
        ));
    }

    /// How many unicast packets the interface has sent.
    pub(crate) fn packets_sent(&self) -> u64 {
        let told = powershell(&format!(
            "([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | \
             Where-Object Name -eq '{}').GetIPStatistics().UnicastPacketsSent",
            self.name
        ));
        told.trim()
            .parse()
            .unwrap_or_else(|error| panic!("{told:?}: {error}"))
    }

    fn luid(&self) -> InterfaceLuid {
        self.luid.get().expect("the interface was made")
    }

    pub(crate) fn index(&self) -> InterfaceIndex {
        let found = adapter(self.luid()).unwrap_or_else(|error| panic!("{}: {error}", self.name));
        InterfaceIndex::new(found.index.get()).expect("no interface has the number 0")
    }

    /// `ip` on this interface, with port 0.
    pub(crate) fn at(&self, ip: &str) -> SocketAddr {
        match parsed(ip) {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                SocketAddrV6::new(v6, 0, 0, self.index().get()).into()
            }
            ip => SocketAddr::new(ip, 0),
        }
    }

    fn has_ip(&self, version: IpVersion) -> bool {
        ip_interfaces()
            .expect("the system tells the IP interfaces")
            .iter()
            .any(|ip| ip.luid == self.luid() && ip.version == version)
    }

    fn addresses(&self) -> Vec<UnicastAddress> {
        let mut addresses = unicast_addresses().expect("the system tells the addresses");
        addresses.retain(|address| address.luid == self.luid());
        addresses
    }

    pub(crate) fn address(&self, ip: IpAddr) -> Option<UnicastAddress> {
        self.addresses()
            .into_iter()
            .find(|address| address.address == ip)
    }

    /// What the system says of the interface. It does not panic.
    fn describe(&self) -> String {
        let Some(luid) = self.luid.get() else {
            return format!("{} was not there yet", self.name);
        };
        let mut told = format!("{}: {:?}", self.name, adapter(luid));
        let mut add = |line: String| {
            told.push_str("\n    ");
            told.push_str(&line);
        };
        match ip_interfaces() {
            Ok(all) => all
                .iter()
                .filter(|ip| ip.luid == luid)
                .for_each(|ip| add(format!("{:?} with MTU {}", ip.version, ip.mtu))),
            Err(error) => add(format!("its versions of IP: {error}")),
        }
        match unicast_addresses() {
            Ok(all) => all
                .iter()
                .filter(|address| address.luid == luid)
                .for_each(|address| {
                    add(format!(
                        "{}/{} {:?}, created {}",
                        address.address, address.prefix_length, address.dad_state, address.created
                    ));
                }),
            Err(error) => add(format!("its addresses: {error}")),
        }
        told
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("when the test failed:\n{}", self.describe());
        }
        remove_or_tell(self.name);
    }
}

/// It does not panic.
fn remove_or_tell(name: &str) {
    if let Err(error) = try_powershell(&removing(name)) {
        println!("{error}");
    }
}

fn removing(name: &str) -> String {
    format!(
        "if (Get-VMSwitch | Where-Object Name -eq '{name}') {{ Remove-VMSwitch -Name '{name}' -Force }}"
    )
}

/// The interface called `name`, once it has IPv4.
fn called(name: &str) -> Option<InterfaceLuid> {
    ip_interfaces()
        .expect("the system tells the IP interfaces")
        .into_iter()
        .filter(|ip| ip.version == IpVersion::V4)
        .map(|ip| ip.luid)
        .find(|luid| adapter(*luid).is_ok_and(|found| found.alias == name))
}

/// What Windows calls a version of IP where an interface is bound to it.
fn component(version: IpVersion) -> &'static str {
    match version {
        IpVersion::V4 => "ms_tcpip",
        IpVersion::V6 => "ms_tcpip6",
    }
}

pub(crate) fn without_length(address: &str) -> &str {
    address.split('/').next().expect("a split gives something")
}

pub(crate) fn parsed(ip: &str) -> IpAddr {
    ip.parse().unwrap_or_else(|error| panic!("{ip}: {error}"))
}

fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}
