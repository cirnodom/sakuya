//! Bindings and links on macOS while interfaces and addresses change.
//!
//! These tests make virtual interfaces and change them, which takes root, so
//! `cargo test` ignores them: `scripts/test_macos_interfaces.sh` runs those in
//! `root` with `sudo`, and those in `ordinary_user` without. They leave the other
//! interfaces of the host alone.

#![cfg(target_os = "macos")]

mod harness;
mod host;
mod ordinary_user;

mod root {
    mod addresses;
    mod connections;
    mod delivery;
    mod ports;
    mod size_limit;
}
