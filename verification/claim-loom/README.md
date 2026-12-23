# claim-loom

Explores the claim core of `sakuya_datagram_routing_v1` with
[loom](https://github.com/tokio-rs/loom). The real router matches one Initial
to two registered receivers, each of which copies the datagram and keeps its
own claim candidate. Each thread either claims or drops its candidate.

The required `--cfg sakuya_loom` flag selects Loom's reference count and
atomics for the claim core. Loom explores their interleavings and weak memory
orderings. Routing and the single-threaded index run before the threads start.
The shared routing index is covered by [routing-shuttle](../routing-shuttle/).

This package has its own Cargo workspace and dependency graph.

## Running

Run from this directory. Rustup selects the toolchain of the repository root.

```sh
RUSTFLAGS="--cfg sakuya_loom" cargo test --release
```

## What the models check

- When both candidates exit unclaimed, the last exit hands off one intact
  copy if the provider admitted it. When the provider refused the copy, the
  last exit reports the refusal once.
- A claim racing an exit suppresses both handoff and refusal reporting.
- Both receivers can claim and process their own copies.
- A decision taken out of a candidate decides alone, whatever becomes of the
  candidate left behind, and still suppresses or allows the handoff when it
  races the exit of the other candidate.
- When the routing domain does not admit the Initial, the candidates exit
  without requesting a reflow copy.
