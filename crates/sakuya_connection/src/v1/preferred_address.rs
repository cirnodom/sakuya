//! Client access to a server's preferred address (RFC 9000 §9.6).
//!
//! Use [`wait_for_handshake_confirmation`] or observe changes independently.
//! Choosing an address and obtaining a link are application operations. A
//! client with a suitable link may submit it directly. No read reserves the
//! right to migrate. The initial path validates the new address with a fresh
//! destination connection ID before switching to it. If validation fails,
//! the original address remains active.

use core::{fmt, net::SocketAddr};

use sakuya_link::{Link, LinkId};
use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;

use super::{confirmation::HandshakeConfirmation, link::LinkClone};

mod access;
#[doc(hidden)]
pub mod driver;
pub mod probe;

/// The identity of a link of type `L`.
pub type LinkIdFor<L> = LinkId<<L as Link>::Local, <L as Link>::Peer>;

/// Independent operations on a client connection. Each operation borrows the
/// connection only for the duration of the call. A shared handle can be cloned
/// to give each observer its own access. A bare driver must also be polled
/// between calls to advance the connection.
pub trait ClientMigration {
    /// The transport of this connection.
    type Link: Link;
    /// Independent record of the probe accepted by a submission.
    type Probe: Clone;

    /// Observe the current probe, if any. Completing it removes it from
    /// the connection, but existing observers retain the result.
    fn pending_preferred_address_probe(&mut self) -> Result<Option<Self::Probe>, Self::Error>;
    /// Failure to access the driver. Normal closure is a state, not an error.
    type Error;
    /// A one-shot notification, independent of the loan and other observers.
    type Changed: Future<Output = ()>;

    /// Subscribe before reading. Confirmation, closure, path changes and a
    /// successful submission wake all observers. Changes can coalesce. After
    /// closure the subscription is immediately ready.
    fn migration_changed(&mut self) -> Result<Self::Changed, Self::Error>;

    /// The current handshake state, or `None` if the connection is closing.
    fn handshake_confirmation(&mut self) -> Result<Option<HandshakeConfirmation>, Self::Error>;

    /// The addresses advertised in this handshake, available only after
    /// confirmation. This does not indicate whether a probe is still possible.
    fn peer_preferred_address(&mut self) -> Result<Option<PreferredAddressFamilies>, Self::Error>;

    /// Borrow the active link of the initial logical path. A returned
    /// [`Link::ConnectBeside`] future does not borrow the connection. Do not
    /// re-enter the shared connection from the callback.
    fn with_initial_link<R>(
        &mut self,
        read: impl FnOnce(&LinkClone<Self::Link>) -> R,
    ) -> Result<Option<R>, Self::Error>;

    /// Whether this is still the active link and a preferred-address probe
    /// can still be requested. Submission checks the actual candidate too.
    fn can_probe_preferred_address(
        &mut self,
        active: &LinkIdFor<Self::Link>,
    ) -> Result<bool, Self::Error>;

    /// Submit an actual link to an advertised address on the same binding
    /// and local end. A returned record tracks the accepted submission.
    /// A refusal queues nothing and returns `None`.
    fn probe_preferred_address(
        &mut self,
        link: Self::Link,
    ) -> Result<Option<Self::Probe>, Self::Error> {
        self.probe_preferred_address_if_current(None, link)
    }

    /// Like [`Self::probe_preferred_address`], additionally rejecting a stale
    /// observation when the caller supplies the link it started from.
    fn probe_preferred_address_if_current(
        &mut self,
        active: Option<&LinkIdFor<Self::Link>>,
        link: Self::Link,
    ) -> Result<Option<Self::Probe>, Self::Error>;

    /// Report a failed attempt beside the active link. The caller must supply
    /// the actual error returned for this address. The connection verifies the
    /// active link and destination, but cannot authenticate the external I/O.
    /// An immediate refusal without an error has nothing to report.
    fn preferred_address_connect_failed(
        &mut self,
        active: &LinkIdFor<Self::Link>,
        address: SocketAddr,
        error: &<Self::Link as Link>::ConnectBesideError,
    ) -> Result<(), Self::Error>
    where
        <Self::Link as Link>::ConnectBesideError: fmt::Display;
}

/// Wait until the handshake is confirmed (`true`) or the connection is
/// closing (`false`). Drive the connection concurrently.
pub async fn wait_for_handshake_confirmation<H: ClientMigration>(
    connection: &mut H,
) -> Result<bool, H::Error> {
    loop {
        let changed = connection.migration_changed()?;
        match connection.handshake_confirmation()? {
            None => return Ok(false),
            Some(HandshakeConfirmation::Confirmed) => return Ok(true),
            Some(HandshakeConfirmation::NotConfirmed) => changed.await,
        }
    }
}

/// Iterate over the offered addresses in transport parameter order.
pub fn offered_addresses(offered: PreferredAddressFamilies) -> impl Iterator<Item = SocketAddr> {
    let addresses = match offered {
        PreferredAddressFamilies::Ipv4(ipv4) => [Some(ipv4.into()), None],
        PreferredAddressFamilies::Ipv6(ipv6) => [Some(ipv6.into()), None],
        PreferredAddressFamilies::Both(ipv4, ipv6) => [Some(ipv4.into()), Some(ipv6.into())],
    };
    addresses.into_iter().flatten()
}
