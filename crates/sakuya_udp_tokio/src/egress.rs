//! Which interface a link sends through.

#[cfg(any(test, not(target_os = "linux")))]
mod by_address;
#[cfg(target_os = "linux")]
mod by_route;
