//! What a connection of the endpoint takes its own links with: the
//! endpoint's [`SocketLinkConnector`].
//!
//! Each connection's [`EndpointSocketLinkConnector`] keeps the binding the
//! connection was started on, as one of the types the endpoint's choices
//! list ([`EndpointChoices::Bindings`]): nothing is erased, so whether the
//! connector, its errors and the taking of a link are `Send` is checked
//! where the endpoint is composed. Asked for a link from the local end of a
//! link to a peer, it connects that binding to the peer and admits the
//! link as the binding handle does, when the binding corresponds strictly
//! to that local end ([`LinkBinding::local`](sakuya_link::LinkBinding::local));
//! otherwise it takes no link. A binding on a wildcard address never
//! corresponds strictly to the local end of a link it gives.
//!
//! A peer address is a remote of the binding when it converts into one
//! (`B::Remote: TryFrom<SocketAddr>`); a binding of another kind of remote
//! has a conversion that always fails.

use alloc::sync::Arc;
use core::{
    error::Error,
    fmt,
    future::Future,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use sakuya_connection::v1::socket_link_connector::SocketLinkConnector;
use sakuya_link::Link as _;
use sakuya_wire::parts::ErrorSum;

use self::sum::{ConnectingBindingSum, DisplaySum};
use crate::{
    choices::{EndpointChoices, LinkOf, SharedBindingOf},
    endpoint::EndpointClosedError,
};

/// Why an [`EndpointSocketLinkConnector`] of an endpoint of the choices `E` took
/// no link.
pub type EndpointSocketLinkConnectErrorOf<E> = EndpointSocketLinkConnectError<
    <SharedBindingOf<E> as ConnectingBindingSum<
        <E as EndpointChoices>::Links,
        <E as EndpointChoices>::Synchronization,
    >>::ConnectError,
>;

/// The link connector of a connection of an endpoint of the choices
/// `E`: it connects the binding the connection was started on, when that
/// binding corresponds strictly to the local end of the link it is given,
/// as the [module documentation](self) says.
pub struct EndpointSocketLinkConnector<E: EndpointChoices> {
    /// The original binding, absent if its driver ended before the
    /// incoming connection was published.
    binding: Option<Arc<SharedBindingOf<E>>>,
    /// Whether the endpoint has been closed.
    closed: Arc<AtomicBool>,
}

impl<E: EndpointChoices> EndpointSocketLinkConnector<E> {
    pub(crate) fn new(binding: Option<Arc<SharedBindingOf<E>>>, closed: Arc<AtomicBool>) -> Self {
        Self { binding, closed }
    }
}

impl<E: EndpointChoices> fmt::Debug for EndpointSocketLinkConnector<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointSocketLinkConnector")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl<E> SocketLinkConnector<LinkOf<E>> for EndpointSocketLinkConnector<E>
where
    E: EndpointChoices,
    SharedBindingOf<E>: ConnectingBindingSum<E::Links, E::Synchronization>,
{
    type Error = EndpointSocketLinkConnectErrorOf<E>;
    type Connect = impl Future<Output = Result<LinkOf<E>, EndpointSocketLinkConnectErrorOf<E>>>;

    /// Fails immediately when the endpoint is closed, the driver ended, the binding
    /// does not correspond strictly to the local end of `beside`, and when
    /// `peer` is no remote of the binding; then as the binding's connect
    /// does.
    fn connect_beside(&self, beside: &LinkOf<E>, peer: SocketAddr) -> Self::Connect {
        let connect = if self.closed.load(Ordering::Acquire) {
            Err(EndpointSocketLinkConnectError::EndpointClosed(
                EndpointClosedError,
            ))
        } else {
            self.binding
                .as_ref()
                .ok_or(EndpointSocketLinkConnectError::NoBinding)
                .map(|binding| binding.connect_beside(&beside.id().local, peer))
        };
        async move { connect?.await }
    }
}

/// An [`EndpointSocketLinkConnector`] took no link; `Es` is the sum of the
/// reasons of the endpoint's bindings, one member for each binding type.
#[derive(Debug)]
pub enum EndpointSocketLinkConnectError<Es> {
    /// The original binding is unavailable or does not correspond strictly
    /// to the local end of the link the new one was to be beside.
    NoBinding,
    /// The peer's address is no remote the binding connects to.
    UnaddressablePeer,
    /// The endpoint has been closed.
    EndpointClosed(EndpointClosedError),
    /// The binding could not set up the link, for its own reason: it shows
    /// as that reason.
    Binding(Es),
}

impl<Es> EndpointSocketLinkConnectError<Es> {
    /// The same failure, with the binding's reason put into another sum.
    fn map_binding<Fs>(self, map: impl FnOnce(Es) -> Fs) -> EndpointSocketLinkConnectError<Fs> {
        match self {
            Self::NoBinding => EndpointSocketLinkConnectError::NoBinding,
            Self::UnaddressablePeer => EndpointSocketLinkConnectError::UnaddressablePeer,
            Self::EndpointClosed(source) => EndpointSocketLinkConnectError::EndpointClosed(source),
            Self::Binding(reason) => EndpointSocketLinkConnectError::Binding(map(reason)),
        }
    }
}

impl<Es: DisplaySum> fmt::Display for EndpointSocketLinkConnectError<Es> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBinding => f.write_str("no binding has the local end of the link"),
            Self::UnaddressablePeer => f.write_str("the binding does not connect to the peer"),
            Self::EndpointClosed(_) => f.write_str("connecting on a closed endpoint"),
            Self::Binding(reason) => reason.fmt_member(f),
        }
    }
}

impl<Es: DisplaySum + ErrorSum + fmt::Debug> Error for EndpointSocketLinkConnectError<Es> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NoBinding | Self::UnaddressablePeer => None,
            Self::EndpointClosed(source) => Some(source),
            Self::Binding(reason) => reason.as_error().source(),
        }
    }
}

/// The sums an endpoint link connector works with: of the bindings it may
/// keep, and of their reasons for taking no link.
pub(crate) mod sum {
    use alloc::sync::Arc;
    use core::{fmt, future::Future, net::SocketAddr};

    use nitori_hetero::sum::{FullSum, Sum0, for_sum_shapes};
    use sakuya_link::ConnectingLinkBinding;

    use super::{EndpointClosedError, EndpointSocketLinkConnectError};
    use crate::{
        binding::shared::BindingShared,
        link::{EndpointLink, sum::LinkSum},
        synchronization::EndpointSynchronization,
    };

    /// A sum of the shared states of bindings that connect, whose links are
    /// in the sum `M`.
    pub trait ConnectingBindingSum<M: LinkSum, Y: EndpointSynchronization> {
        /// The sum of the members' reasons for taking no link.
        type ConnectError: DisplaySum;
        /// The taking of one link, under way.
        type Connect: Future<
            Output = Result<EndpointLink<M, Y>, EndpointSocketLinkConnectError<Self::ConnectError>>,
        >;

        /// The taking of a link from `local` to `peer` on the member's
        /// binding, which fails at once when the binding does not
        /// correspond strictly to `local` or `peer` is no remote of it.
        fn connect_beside(&self, local: &M::Local, peer: SocketAddr) -> Self::Connect;
    }

    /// The sum of no binding, which holds nothing.
    impl<M: LinkSum, Y: EndpointSynchronization> ConnectingBindingSum<M, Y> for Sum0 {
        type ConnectError = Sum0;
        type Connect =
            core::future::Pending<Result<EndpointLink<M, Y>, EndpointSocketLinkConnectError<Sum0>>>;

        fn connect_beside(&self, _: &M::Local, _: SocketAddr) -> Self::Connect {
            match *self {}
        }
    }

    macro_rules! binding_connections {
        (empty $empty:path) => {};
        (segment $krate:ident::sum::$segment:ident; $rest:ident Next;
            $(($binding:ident $value:ident $variant:ident))+) => {
            impl<M, Y, $($binding,)+ $rest> ConnectingBindingSum<M, Y>
                for $krate::sum::$segment<$(Arc<BindingShared<$binding, M, Y>>,)+ $rest>
            where
                M: LinkSum,
                Y: EndpointSynchronization,
                $($binding: ConnectingLinkBinding<Remote: TryFrom<SocketAddr>, ConnectError: fmt::Display>,)+
                $rest: FullSum + ConnectingBindingSum<M, Y, ConnectError: FullSum>,
            {
                type ConnectError = $krate::sum::$segment<$($binding::ConnectError,)+ $rest::ConnectError>;
                type Connect = impl Future<
                    Output = Result<EndpointLink<M, Y>, EndpointSocketLinkConnectError<Self::ConnectError>>,
                >;

                fn connect_beside(&self, local: &M::Local, peer: SocketAddr) -> Self::Connect {
                    enum Call<$($binding,)+ $rest> {
                        $($variant($binding),)+
                        Tail($rest),
                    }

                    let connect = match self {
                        $(Self::$variant(shared) => Call::$variant(connect_member(shared, local, peer)),)+
                        Self::Next(rest) => Call::Tail(rest.connect_beside(local, peer)),
                    };
                    async move {
                        match connect {
                            $(Call::$variant(connect) => connect.await.map_err(
                                |error| error.map_binding($krate::sum::$segment::$variant)
                            ),)+
                            Call::Tail(connect) => connect.await.map_err(
                                |error| error.map_binding($krate::sum::$segment::Next)
                            ),
                        }
                    }
                }
            }

            impl<$($binding: fmt::Display,)+ $rest: FullSum + DisplaySum>
                DisplaySum for $krate::sum::$segment<$($binding,)+ $rest>
            {
                fn fmt_member(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match self {
                        $(Self::$variant(reason) => fmt::Display::fmt(reason, f),)+
                        Self::Next(rest) => rest.fmt_member(f),
                    }
                }
            }
        };
    }

    for_sum_shapes!(binding_connections);

    /// The taking of a link from `local` to `peer` on the binding of
    /// `shared`.
    fn connect_member<B, M, Y>(
        shared: &Arc<BindingShared<B, M, Y>>,
        local: &M::Local,
        peer: SocketAddr,
    ) -> impl Future<
        Output = Result<EndpointLink<M, Y>, EndpointSocketLinkConnectError<B::ConnectError>>,
    > + use<B, M, Y>
    where
        M: LinkSum,
        Y: EndpointSynchronization,
        B: ConnectingLinkBinding,
        B::Remote: TryFrom<SocketAddr>,
    {
        let remote = if shared.local() == local {
            B::Remote::try_from(peer).map_err(|_| EndpointSocketLinkConnectError::UnaddressablePeer)
        } else {
            Err(EndpointSocketLinkConnectError::NoBinding)
        };
        let shared = Arc::clone(shared);
        async move {
            // The driver can be dropped after the incoming connection
            // captured its binding or before this future is first polled.
            if shared.ended() {
                return Err(EndpointSocketLinkConnectError::NoBinding);
            }
            let remote = remote?;
            let member = shared
                .binding()
                .connect(remote)
                .await
                .map_err(EndpointSocketLinkConnectError::Binding)?;
            // The binding's driver ends once the endpoint was closed and
            // nothing is registered, which can be while the binding connected.
            shared
                .admit_connected(member)
                .map_err(|_| EndpointSocketLinkConnectError::EndpointClosed(EndpointClosedError))
        }
    }

    /// A sum of reasons that can each be displayed.
    pub trait DisplaySum {
        /// Shows the reason this sum holds, as it shows.
        fn fmt_member(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    }

    impl DisplaySum for Sum0 {
        fn fmt_member(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {}
        }
    }
}
