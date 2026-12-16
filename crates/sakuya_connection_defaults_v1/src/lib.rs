//! Choose implementations for the extensions of a version 1 connection.
//! The host makes its choices once, independently of the protocol lists
//! and roles that use them.
#![no_std]
#![forbid(unsafe_code)]
#![feature(decl_macro)]
#![warn(missing_docs)]
#![expect(unused_macros, reason = "private helpers expand in the host crate")]

#[cfg(feature = "datagram")]
use sakuya_connection_datagram::DatagramChoices;
#[cfg(feature = "reset_stream_at")]
use sakuya_connection_reset_stream_at::ResetStreamAtChoices;

/// The extension defaults for a host `H`. The host remains the type on
/// which the connection is composed.
pub struct WithDefaults<H>(core::marker::PhantomData<fn() -> H>);

#[cfg(feature = "datagram")]
impl<H: 'static> DatagramChoices for WithDefaults<H> {}

#[cfg(feature = "reset_stream_at")]
impl<H: 'static> ResetStreamAtChoices for WithDefaults<H> {}

/// Implement the choices of every enabled extension on a local host type.
/// Omit a group to take all its defaults. The `datagram` feature supplies
/// `DatagramQueues` and `ResumedParametersPolicy`. The `reset_stream_at`
/// feature supplies its own `ResumedParametersPolicy`. The protocol list
/// still determines which extensions the connection uses.
///
/// ```
/// use sakuya_connection_defaults_v1::extension_choices;
/// struct Host;
/// extension_choices!(impl for Host {});
/// ```
///
/// Invoke this once per host. The generated implementations occupy the
/// same slots as handwritten implementations of the extension traits.
///
/// A group cannot be specified twice.
///
/// ```compile_fail
/// use sakuya_connection_defaults_v1::extension_choices;
/// struct Host;
/// extension_choices!(impl for Host { datagram {} datagram {} });
/// ```
#[cfg_attr(
    feature = "datagram",
    doc = r#"
Use a different queue family while keeping the default resumption policy.

```
use sakuya_connection_defaults_v1::extension_choices;
use sakuya_connection_datagram::locked::LockedDatagramQueuesFamily;
struct Host;
extension_choices!(impl for Host {
    datagram { type DatagramQueues = LockedDatagramQueuesFamily; }
});
```

A choice must implement the trait required by the extension.

```compile_fail,E0277
use sakuya_connection_defaults_v1::extension_choices;
struct Host;
extension_choices!(impl for Host {
    datagram { type DatagramQueues = (); }
});
```
"#
)]
#[cfg_attr(
    not(feature = "datagram"),
    doc = r#"
A disabled group cannot take overrides.

```compile_fail
use sakuya_connection_defaults_v1::extension_choices;
struct Host;
extension_choices!(impl for Host { datagram {} });
```
"#
)]
#[cfg_attr(
    not(feature = "reset_stream_at"),
    doc = r#"
The reliable reset group requires the `reset_stream_at` feature.

```compile_fail
use sakuya_connection_defaults_v1::extension_choices;
struct Host;
extension_choices!(impl for Host { reset_stream_at {} });
```
"#
)]
pub macro extension_choices {
    (impl for $host:ty { datagram { $($dg:tt)* } reset_stream_at { $($reset:tt)* } }) => {
        datagram!($host, { $($dg)* });
        reset_stream_at!($host, { $($reset)* });
    },
    (impl for $host:ty { reset_stream_at { $($reset:tt)* } datagram { $($dg:tt)* } }) => {
        extension_choices!(impl for $host { datagram { $($dg)* } reset_stream_at { $($reset)* } });
    },
    (impl for $host:ty { datagram { $($dg:tt)* } }) => {
        datagram!($host, { $($dg)* });
        reset_stream_at!($host);
    },
    (impl for $host:ty { reset_stream_at { $($reset:tt)* } }) => {
        datagram!($host);
        reset_stream_at!($host, { $($reset)* });
    },
    (impl for $host:ty {}) => {
        datagram!($host);
        reset_stream_at!($host);
    },
}

// Resolve the extension and its feature in this package, even when the
// caller uses a different dependency name or enables only one feature.
#[cfg(feature = "datagram")]
macro datagram {
    ($host:ty, { type ResumedParametersPolicy = $policy:ty; type DatagramQueues = $queues:ty; }) => {
        datagram!($host, { type DatagramQueues = $queues; type ResumedParametersPolicy = $policy; });
    },
    ($host:ty $(, { $(type DatagramQueues = $queues:ty;)? $(type ResumedParametersPolicy = $policy:ty;)? })?) => {
        impl DatagramChoices for $host {
            type DatagramQueues = choice!(
                <WithDefaults<Self> as DatagramChoices>::DatagramQueues
                $($(, $queues)?)?
            );
            type ResumedParametersPolicy = choice!(
                <WithDefaults<Self> as DatagramChoices>::ResumedParametersPolicy
                $($(, $policy)?)?
            );
        }
    },
}

#[cfg(not(feature = "datagram"))]
macro datagram {
    ($host:ty) => {},
    ($host:ty, $group:tt) => { compile_error!("enable the `datagram` feature to choose DATAGRAM implementations"); },
}

#[cfg(feature = "reset_stream_at")]
macro reset_stream_at($host:ty $(, { $(type ResumedParametersPolicy = $policy:ty;)? })?) {
    impl ResetStreamAtChoices for $host {
        type ResumedParametersPolicy = choice!(
            <WithDefaults<Self> as ResetStreamAtChoices>::ResumedParametersPolicy
            $($(, $policy)?)?
        );
    }
}

#[cfg(not(feature = "reset_stream_at"))]
macro reset_stream_at {
    ($host:ty) => {},
    ($host:ty, $group:tt) => { compile_error!("enable the `reset_stream_at` feature to choose reliable reset implementations"); },
}

#[cfg(any(feature = "datagram", feature = "reset_stream_at"))]
macro choice {
    ($fallback:ty) => { $fallback },
    ($fallback:ty, $explicit:ty) => { $explicit },
}
