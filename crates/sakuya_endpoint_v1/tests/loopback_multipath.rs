//! Multipath UDP loopback integration tests.
//!
//! Split out from `loopback.rs` so the two inline `[v1::Part, mp::Part]`
//! compositions compile in their own `rustc` invocation rather than sharing
//! peak memory with `loopback.rs`'s single-path compositions.

#![cfg(target_os = "linux")]
#![recursion_limit = "512"]

mod common;

use common::loopback::*;

#[path = "loopback/multipath.rs"]
mod multipath;
