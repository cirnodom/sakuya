#!/usr/bin/env bash
# Runs the tests that change the network: they are ignored by `cargo test`,
# and run here in a user and network namespace of their own, so they need no
# privileges and leave the network of the host alone.
#
# Usage: scripts/test_network_namespace.sh [TEST ARGUMENT]...
#
# The arguments go to the test program, for example the name of one test.
# Where the namespaces cannot be made, or `ip` is missing, it says so and
# exits with 77.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

skip() {
  echo "skipped: $1" >&2
  exit 77
}

command -v unshare >/dev/null || skip "unshare is not installed"
command -v ip >/dev/null || skip "ip is not installed"
unshare --user --map-root-user --net ip link add probe type dummy 2>/dev/null ||
  skip "a network namespace with a dummy interface cannot be made"

host=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${host}_RUNNER=unshare --user --map-root-user --net --"
export SAKUYA_NETWORK_NAMESPACE=1
exec cargo test --locked -p sakuya_udp_tokio --test network_namespace -- \
  --ignored --test-threads=1 "$@"
