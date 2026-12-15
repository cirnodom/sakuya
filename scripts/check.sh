#!/usr/bin/env bash
# The checks of this repository; CI and the README both run this script.
#
# Every item prints "== <name>", runs, and prints "ok" or "FAILED (exit N)".
# A failed item does not stop the others; the failed items are listed at the
# end and make the script exit 1. Output of the commands is not captured.
#
# Items:
#   1. rustfmt                  cargo fmt --all --check
#   2. Git dependency sources   scripts/check_git_sources.py on `cargo metadata --locked`
#   3. README Layout            scripts/check_readme_layout.py on `cargo metadata --locked --no-deps`
#   4. clippy per package       cargo clippy --locked -p <package> --all-targets -- -D warnings, each workspace package
#   5. clippy workspace         cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
#   6. no_std build             cargo build --locked -p sakuya_var_int --target x86_64-unknown-none
#   7. no_std clippy            cargo clippy --locked -p sakuya_var_int --target x86_64-unknown-none --no-default-features -- -D warnings
#   8. tests                    cargo test --locked --workspace --all-targets
#   9. tests, all features      cargo test --locked --workspace --all-targets --all-features
#  10. doctests                 cargo test --locked --workspace --doc
#  11. documentation            RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
#
# Environment variables such as CARGO_NET_OFFLINE, CARGO_BUILD_JOBS,
# RUST_TEST_THREADS, CARGO_TARGET_DIR and RUSTFLAGS are read by cargo itself.
# The no_std packages are the ones with `no_std` in crates/*/src/lib.rs
# (only sakuya_var_int); rust-toolchain.toml installs the target x86_64-unknown-none.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."

failed=()

run() {
  local name=$1
  shift
  echo "== $name"
  "$@"
  local status=$?
  if [ "$status" -eq 0 ]; then
    echo "ok"
  else
    echo "FAILED (exit $status)"
    failed+=("$name")
  fi
}

git_sources() {
  cargo metadata --locked --format-version 1 | python3 -I scripts/check_git_sources.py
}

readme_layout() {
  cargo metadata --locked --no-deps --format-version 1 | python3 -I scripts/check_readme_layout.py
}

clippy_per_package() {
  local packages package status=0
  packages=$(cargo metadata --locked --no-deps --format-version 1 \
    | python3 -I -c 'import json, sys; print("\n".join(sorted(p["name"] for p in json.load(sys.stdin)["packages"])))') || return 1
  while IFS= read -r package; do
    echo "-- clippy $package"
    cargo clippy --locked -p "$package" --all-targets -- -D warnings || status=1
  done <<<"$packages"
  return $status
}

documentation() {
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
}

run "rustfmt" cargo fmt --all --check
run "Git dependency sources" git_sources
run "README Layout" readme_layout
run "clippy per package" clippy_per_package
run "clippy workspace, all features" cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run "no_std build: sakuya_var_int" cargo build --locked -p sakuya_var_int --target x86_64-unknown-none
run "no_std clippy: sakuya_var_int" cargo clippy --locked -p sakuya_var_int --target x86_64-unknown-none --no-default-features -- -D warnings
run "tests" cargo test --locked --workspace --all-targets
run "tests, all features" cargo test --locked --workspace --all-targets --all-features
run "doctests" cargo test --locked --workspace --doc
run "documentation" documentation

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed items:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "All items passed."
