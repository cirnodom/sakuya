#!/usr/bin/env bash
# Runs the tests that change the network: they are ignored by `cargo test`,
# and run here in user, network and mount namespaces of their own, so they
# need no privileges and leave the network of the host alone. Of the
# capabilities they have there, those that let a program use an interface or a
# port that an ordinary user cannot are taken away.
#
# Usage: scripts/test_network_namespace.sh [TEST ARGUMENT]...
#
# The arguments go to the test program, for example the name of one test.
# Where the namespaces cannot be made, or `ip` is missing, it says so and
# exits with 77.

set -euo pipefail
script=$(realpath "${BASH_SOURCE[0]}")

# Cargo runs the test program through this script, once in the namespaces.
if [[ ${1-} == --run ]]; then
  shift
  # shellcheck disable=SC2016 # the inner shell expands these
  exec unshare --user --map-root-user --net --mount -- bash -c '
    set -e
    # `ip netns` keeps the namespaces it makes there.
    mount -t tmpfs tmpfs /run
    ip link set lo up
    # Addresses can be used at once, and nothing changes by itself later.
    for of in all default; do
      echo 0 >"/proc/sys/net/ipv6/conf/$of/accept_dad"
    done
    exec setpriv --inh-caps=-all \
      --bounding-set=-net_raw,-net_bind_service "$@"
  ' bash "$@"
fi

skip() {
  echo "skipped: $1" >&2
  exit 77
}

command -v unshare >/dev/null || skip "unshare is not installed"
command -v setpriv >/dev/null || skip "setpriv is not installed"
command -v ip >/dev/null || skip "ip is not installed"
"$script" --run ip link add probe type dummy 2>/dev/null ||
  skip "network namespaces with interfaces of their own cannot be made"

cd "$(dirname "$script")/.."
host=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${host}_RUNNER=scripts/test_network_namespace.sh --run"
export SAKUYA_NETWORK_NAMESPACE=1
exec cargo test --locked -p sakuya_udp_tokio --test network_namespace -- \
  --ignored --test-threads=1 "$@"
