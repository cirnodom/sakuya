//! Which interface a link sends through.

#[cfg(any(test, not(target_os = "linux")))]
mod by_address;
mod by_route;
