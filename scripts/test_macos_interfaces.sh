#!/usr/bin/env bash
# Runs the tests that make and change interfaces on macOS, which `cargo test`
# ignores. Most run with `sudo`, and a few without. They use virtual interfaces of
# their own (feth770 to feth773), and leave the others of the host alone.
#
# Usage: scripts/test_macos_interfaces.sh [TEST ARGUMENT]...
#
# The arguments go to the test program, for example the name of one test.
# On another system, as root, where `sudo` asks for a password, or without python3,
# it says so and exits with 77.

set -euo pipefail

# Cargo runs the test program through this script, to run it as root.
if [[ ${1-} == --run-as-root ]]; then
  shift
  # shellcheck disable=SC2016 # the inner shell expands these
  exec sudo -n env PATH="$PATH" sh -c '
    # One test takes a few thousand ports.
    ulimit -n 8192
    exec "$@"
  ' sh "$@"
fi

skip() {
  echo "skipped: $1" >&2
  exit 77
}

[[ $(uname -s) == Darwin ]] || skip "this is not macOS"
[[ $(id -u) != 0 ]] || skip "some of the tests need a user other than root"
command -v python3 >/dev/null || skip "python3 is not installed"
sudo -n true 2>/dev/null || skip "sudo asks for a password"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
host=$(rustc -vV | sed -n 's/^host: //p' | tr 'a-z-' 'A-Z_')
run_tests() {
  cargo test --locked -p sakuya_udp_tokio --test macos_interfaces "$@"
}
run_tests --no-run

# Each test undoes what it does, unless it is killed.
largest_mtu=$(sysctl -n net.link.fake.max_mtu)
clean_up() {
  local interface
  for interface in feth770 feth771 feth772 feth773; do
    if ifconfig "$interface" >/dev/null 2>&1; then
      echo "removing $interface, which a test left" >&2
      sudo -n ifconfig "$interface" destroy || true
    fi
  done
  if [[ $(sysctl -n net.link.fake.max_mtu) != "$largest_mtu" ]]; then
    sudo -n sysctl "net.link.fake.max_mtu=$largest_mtu" || true
  fi
}
trap clean_up EXIT

arguments=(--ignored --test-threads=1 --nocapture)
status=0
echo "== as root"
(
  export "CARGO_TARGET_${host}_RUNNER=scripts/test_macos_interfaces.sh --run-as-root"
  run_tests -- "${arguments[@]}" --skip ordinary_user:: "$@"
) || status=1
echo "== as $(id -un)"
run_tests -- "${arguments[@]}" --skip root:: "$@" || status=1
exit "$status"
