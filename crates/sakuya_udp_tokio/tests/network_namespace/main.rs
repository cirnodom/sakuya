//! Bindings and links while interfaces and addresses change.
//!
//! These tests change the network they run in, so they run only in a network
//! namespace of their own: `scripts/test_network_namespace.sh` makes one and
//! runs them.

#![cfg(target_os = "linux")]

mod changes;
mod harness;
mod interfaces;
mod replies;
mod requests;
mod sending;
