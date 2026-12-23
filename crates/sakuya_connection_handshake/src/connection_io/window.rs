//! The receive windows the levels are open with, or open with next.

use core::pin::Pin;

use kasen_handshake::{engine::CryptoLevel, handshake::CryptoReceiveWindow};
use sakuya_connection::v1::{
    crypto::{CryptoWindowError, CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow},
    handshake::{HandshakeAccessError, HandshakeConnection, transport::Transport},
};
use snafu::{ResultExt as _, Snafu};

use super::{ConnectionFamily, HandshakeView};

/// A receive window that is not large enough, or is not provided for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub(crate) enum ReceiveWindowError {
    /// The level is not open, and the host gave no window to open it with.
    #[snafu(display("no receive window for the {level:?} level"))]
    NotProvided {
        /// The level.
        level: CryptoLevel,
    },
    /// The window is smaller than the handshake needs, or the connection does
    /// not open the level with it.
    #[snafu(transparent)]
    Window {
        /// Why not.
        source: CryptoWindowError,
    },
}

/// How an operation on the receive windows of a connection fails, where `E`
/// is what may be wrong with the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub(crate) enum ReceiveWindowOperationError<E: core::error::Error + 'static> {
    /// The window does not do.
    #[snafu(transparent)]
    Window {
        /// Why not.
        source: E,
    },
    /// The connection cannot be reached.
    #[snafu(display("cannot reach the connection of the handshake"))]
    Access {
        /// Why not.
        source: HandshakeAccessError,
    },
}

/// The capacity `level` is open with, or `given` to open it with.
fn capacity(
    transport: &mut impl Transport,
    level: CryptoLevel,
    given: Option<usize>,
) -> Result<usize, ReceiveWindowError> {
    match transport.window_state(level) {
        CryptoWindowState::Open { capacity } => Ok(capacity),
        CryptoWindowState::Pending => given.ok_or(ReceiveWindowError::NotProvided { level }),
        CryptoWindowState::Left => Err(CryptoWindowError::Left { level }.into()),
        CryptoWindowState::Refused => Err(CryptoWindowError::Refused.into()),
    }
}

/// Checks that the Initial level is open with `required` bytes.
fn check_initial_window(
    transport: &mut impl Transport,
    required: usize,
) -> Result<(), ReceiveWindowError> {
    let capacity = capacity(transport, CryptoLevel::Initial, None)?;
    InitialWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    Ok(())
}

/// The window the Handshake level is open with, or `given` to open it with,
/// of at least `required` bytes.
pub(super) fn handshake_window(
    transport: &mut impl Transport,
    given: Option<HandshakeWindow>,
    required: usize,
) -> Result<HandshakeWindow, ReceiveWindowError> {
    let given = given.map(HandshakeWindow::capacity);
    let capacity = capacity(transport, CryptoLevel::Handshake, given)?;
    let window = HandshakeWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    transport.check_handshake_window(window)?;
    Ok(window)
}

/// The window the 1-RTT level is open with, or `given` to open it with, of at
/// least `required` bytes.
pub(super) fn one_rtt_window(
    transport: &mut impl Transport,
    given: Option<OneRttWindow>,
    required: usize,
) -> Result<OneRttWindow, ReceiveWindowError> {
    let given = given.map(OneRttWindow::capacity);
    let capacity = capacity(transport, CryptoLevel::OneRtt, given)?;
    let window = OneRttWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    transport.check_one_rtt_window(window)?;
    Ok(window)
}

impl<C: HandshakeConnection> HandshakeView<'_, C> {
    /// Enlarges the Initial window at once. Returns whether it grew.
    ///
    /// # Errors
    ///
    /// [`ReceiveWindowOperationError`], when the connection cannot be reached
    /// or left the level.
    pub(crate) fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, ReceiveWindowOperationError<CryptoWindowError>> {
        let grew = self
            .interact(|transport| transport.ensure_initial_window(window))
            .context(receive_window_operation_error::AccessSnafu)??;
        Ok(grew)
    }
}

impl<C: HandshakeConnection> CryptoReceiveWindow for ConnectionFamily<C> {
    type WindowError = ReceiveWindowOperationError<ReceiveWindowError>;

    fn check_receive_window<'v>(
        view: Pin<&mut HandshakeView<'v, C>>,
        level: CryptoLevel,
        required: usize,
    ) -> Result<(), Self::WindowError>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let (handshake, one_rtt) = (view.io().handshake_window, view.io().one_rtt_window);
        let checked = view.interact(|transport| match level {
            CryptoLevel::Initial => check_initial_window(transport, required),
            CryptoLevel::Handshake => handshake_window(transport, handshake, required).map(drop),
            CryptoLevel::OneRtt => one_rtt_window(transport, one_rtt, required).map(drop),
        });
        match checked {
            Ok(checked) => Ok(checked?),
            // A connection that closed meanwhile is no mistake of the host.
            // The next operation reports it.
            Err(_) if view.closed().is_some() => Ok(()),
            Err(source) => Err(ReceiveWindowOperationError::Access { source }),
        }
    }
}
