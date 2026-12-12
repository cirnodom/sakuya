# routing-shuttle

Explores the interleavings of `sakuya_datagram_routing_v1` when its routing
domain is shared between threads, with [Shuttle](https://github.com/awslabs/shuttle).
It uses the `DashMapRouteIndex` from `sakuya_sync_std` and patches DashMap with
`shim/dashmap`. Each index bucket access takes a Shuttle lock and can be
interleaved with other work.

The test receivers keep their own datagram copies and claim candidates.
A test provider receives unclaimed Initials for the next routing round and
tracks the tickets that account for those copies.

This package has its own Cargo workspace and dependency graph.

## Running

Run from this directory. Rustup selects the toolchain of the repository root.

```sh
cargo test --release -- --test-threads=1 --nocapture
```

Shuttle enumerates schedules with a depth-first search and prints the count
and elapsed time for each scenario. A scenario fails if the search reaches
the bound of 2,000,000 schedules.

## What the models check

- A 0-RTT lookup finds at least one entry as an Initial association is handed
  over to a local association for the same key.
- Concurrent rechecks of two Initials for the same key publish one receiver
  and offer it the other datagram. If the receiver exits that candidate
  unclaimed, the other datagram reflows once and creates its own receiver.
- An Initial rechecked while a local entry is registered reaches either the
  local entry or a newly published receiver.
- Revoking and registering entries for one key while looking it up removes
  exactly the revoked instance.
- An Initial arriving as a receiver closes reflows exactly once.
- Two receivers can claim and process independent copies of the same
  datagram, suppressing reflow. When every candidate exits unclaimed, the
  datagram reflows once with its full offer history.
- A reoffer reuses the same reflow ticket. After a claim, the last undecided
  candidate keeps the ticket alive until it decides. Dropping unclaimed work
  or publishing a receiver also returns the ticket.

## Model limits

The shim shares one lock across a map. Real DashMap shards may allow work
on different keys to proceed in parallel. Shuttle schedules the shim and
test operations, and the claim core uses production atomics. Weak memory
orderings are covered separately by [claim-loom](../claim-loom/). Endpoints,
connections, stateless reset and short-header routing are outside these
scenarios.
