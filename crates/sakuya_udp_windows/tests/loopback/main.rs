//! The crate on the loopback interface of Windows, without any privilege. Every
//! test fails when it is stuck.

#![cfg(windows)]

mod harness;
mod interfaces;
mod options;
mod receive;
mod subscription;
