//! Client and server handshakes for QUIC connections using kasen.
//!
//! The host runs the handshake alongside the connection. The handshake
//! keeps the TLS engine and its work in progress while the connection
//! transports CRYPTO data and applies the negotiated results.
//!
//! Use [`quic::ClientHandshake`] or [`quic::ServerHandshake`] to run with
//! a native connection. Pass the handshake authority from
//! [`Started`](sakuya_connection::v1::handshake::Started) to `new` when
//! the receiver already has all required CRYPTO windows. Use `with_windows`
//! to supply checked windows when only Initial is open. Poll with the
//! driver directly or use `run_shared` with a matching connection handle.
//! Before advancing the engine the flow checks the grants against this
//! connection. To correct a local window preparation error, call
//! [`quic::ClientHandshake::set_windows`] or [`quic::ServerHandshake::set_windows`]
//! and resume the same flow. Each buffer opens only when its level is enabled.
//!
//! For a custom transport, each side has two
//! operations. Start with [`client::Handshake`] or
//! [`server::Handshake`], then move the returned engine state into that
//! side's `Tickets` operation. Poll each operation with a
//! [`nitori_call::LentCall`]. The view supplied at each poll can borrow a
//! directly held driver or provide short access through a shared connection.
//! The transport must release a shared borrow before running engine code,
//! including while it waits for a signature.
//!
//! Handshake completion makes the negotiated results available to the
//! application. A server can finish issuing tickets. A client must continue
//! processing incoming post-handshake messages for the life of the open
//! connection, including when it chooses not to store tickets.

#![no_std]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod client;
pub mod first_flight;
pub mod quic;
pub mod server;

#[cfg(test)]
mod tests;
