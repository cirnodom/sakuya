//! Links from the socket used by this connection to another peer.
//!
//! The maker supplies a connector for either side through
//! [`ConnectionArgs::socket_link_connector`](super::ConnectionArgs::socket_link_connector).
//! A client uses it to migrate to the server's preferred address (RFC 9000 §9.6).
//! Extensions can borrow it on either side.

use core::{
    fmt,
    future::{Future, Pending},
    net::SocketAddr,
};

use sakuya_link::Link;

/// Takes links of the type `L` for a connection: from this side's end of
/// a link the connection has, to another peer.
///
/// A link from the local end `x` comes only from a binding that
/// corresponds strictly to `x`, one whose own local end is `x`
/// ([`LinkBinding::local`](sakuya_link::LinkBinding::local)); without such
/// a binding there is no link to take. The connection only hands the
/// [`Error`](Self::Error) to its events.
pub trait SocketLinkConnector<L: Link> {
    /// Why no link was taken.
    type Error: fmt::Display;
    /// The taking of one link, under way.
    type Connect: Future<Output = Result<L, Self::Error>>;

    /// Take a link from the local end of `beside` to `peer`, on the binding
    /// whose own local end is exactly that one.
    fn connect_beside(&self, beside: &L, peer: SocketAddr) -> Self::Connect;
}

/// Takes no link: whatever is asked never completes, so a connection with it
/// stays on the links it has.
impl<L: Link> SocketLinkConnector<L> for () {
    type Error = !;
    type Connect = Pending<Result<L, !>>;

    fn connect_beside(&self, _: &L, _: SocketAddr) -> Self::Connect {
        core::future::pending()
    }
}

/// The connection node's socket link connector.
pub struct ConnectionSocketLinkConnector<Lc>(Lc);

impl<Lc> ConnectionSocketLinkConnector<Lc> {
    test_util_pub! {
        /// Borrow the connector the maker supplied for this connection.
        pub fn connector(&self) -> &Lc {
            &self.0
        }
    }

    /// Mutably borrow the connector the maker supplied for this connection.
    pub fn connector_mut(&mut self) -> &mut Lc {
        &mut self.0
    }
}

pub(super) mod driver;
