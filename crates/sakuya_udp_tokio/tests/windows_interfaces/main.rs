//! Bindings and links on Windows while interfaces and addresses change.
//!
//! These tests make internal virtual switches of Hyper-V and change the interfaces
//! that this host has on them, which takes an administrator, so `cargo test`
//! ignores them: `scripts/test_windows_interfaces.ps1` runs them. They leave the
//! other interfaces of the host alone.
//!
//! Nobody else is on those switches. What is to arrive is sent from the address it
//! is sent to.

#![cfg(windows)]

mod addresses;
mod connections;
mod harness;
mod interface;
mod ports;
mod sending;
mod size_limit;
