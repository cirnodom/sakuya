//! Keeping a connection from its idle timeout (RFC 9000 §10.1.2), as a
//! part of a connection.
//!
//! A connection on which nothing arrives for its idle timeout closes
//! without a word. A host that wants one to last while the application is
//! silent composes it with [`Part`](struct@Part), and runs [`keep_alive`]
//! beside the connection's driver: it asks for a PING at every interval,
//! which the peer acknowledges, so both ends hear from each other. Only the
//! connections it runs for are kept alive.
//!
//! The part has no transport parameter and no frames of its own, and the
//! peer need not know of it. It is in the composition for the proof that
//! asking for a PING takes.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
extern crate self as sakuya_connection_keep_alive;

mod driver_part;
mod interval;
mod part;
mod pinging;

pub use interval::{KeepAliveInterval, ZeroKeepAliveIntervalError};
pub use part::{KeepAliveAuth, NoFrameKind, Part};
pub use pinging::{KeepAliveAccess, keep_alive};

#[doc(hidden)]
pub use crate::__keep_alive_part_entry as Part;

/// Declarations used by compositions that include the part.
#[doc(hidden)]
pub mod driver_declarations {
    #[nitori_driver::reexport_declarations(part)]
    pub use crate::driver_part::KeepAliveDriverPart;
}
