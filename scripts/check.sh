#!/usr/bin/env bash
# The checks of this repository; CI and the README both run this script.
#
# Usage: scripts/check.sh [GROUP]...
#
# Without arguments every item runs. CI runs each group in a job of its own,
# because one hosted runner has neither the time nor the memory for all of
# them:
#   lint                items 1 to 8 and 12
#   tests               items 9 and 11
#   tests-all-features  item 10
#
# Every item prints "== <name>", runs, and prints "ok" or "FAILED (exit N)".
# A failed item does not stop the others; the failed items are listed at the
# end and make the script exit 1. Only the parallel workspace
# Clippy output is buffered, so the two reports stay separate.
#
# Items:
#   1. rustfmt                  cargo fmt --all --check
#   2. Git dependency sources   scripts/check_git_sources.py on `cargo metadata --locked`
#   3. README Layout            scripts/check_readme_layout.py on `cargo metadata --locked --no-deps`
#   4. CI groups                .github/workflows/ci.yml runs every group of this script
#   5. clippy per package       cargo clippy --locked -p <package> --all-targets -- -D warnings, each workspace package
#   6. clippy workspace         cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
#   7. no_std build             cargo build --locked -p sakuya_var_int --target x86_64-unknown-none
#   8. no_std clippy            cargo clippy --locked -p sakuya_var_int --target x86_64-unknown-none --no-default-features -- -D warnings
#   9. tests                    cargo test --locked --workspace --all-targets
#  10. tests, all features      cargo test --locked --workspace --all-targets --all-features
#  11. doctests                 cargo test --locked --workspace --doc
#  12. documentation            RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
#
# Environment variables such as CARGO_NET_OFFLINE, CARGO_BUILD_JOBS,
# RUST_TEST_THREADS, CARGO_TARGET_DIR and RUSTFLAGS are read by cargo itself.
# The no_std packages are the ones with `no_std` in crates/*/src/lib.rs
# (only sakuya_var_int); rust-toolchain.toml installs the target x86_64-unknown-none.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."

all_groups=(lint tests tests-all-features)
groups=("$@")
if [ "$#" -eq 0 ]; then
  groups=("${all_groups[@]}")
fi
for group in "${groups[@]}"; do
  if [[ " ${all_groups[*]} " != *" $group "* ]]; then
    echo "unknown group: $group (the groups are: ${all_groups[*]})" >&2
    exit 2
  fi
done

wants() {
  [[ " ${groups[*]} " == *" $1 "* ]]
}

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

# A group that the workflow does not name would silently not run in CI.
ci_groups() {
  local list
  printf -v list '%s, ' "${all_groups[@]}"
  grep -qF "group: [${list%, }]" .github/workflows/ci.yml && return
  echo ".github/workflows/ci.yml does not list the groups [${list%, }]"
  return 1
}

# Test this before even rustfmt or metadata can populate the target directory.
cold_target=
# Bash 5 provides wait -f, which waits for termination even with job control.
if [[ ${BASH_VERSINFO[0]} -ge 5 && ${CARGO_INCREMENTAL-} == 0 && -n ${CARGO_TARGET_DIR-} &&
      ${CARGO_BUILD_JOBS-} =~ ^[1-9][0-9]*$ ]]; then
  cold_target=$(python3 -I -c '
import os
from pathlib import Path
path = Path(os.environ["CARGO_TARGET_DIR"])
try:
    target = path.resolve()
    if (5 <= int(os.environ["CARGO_BUILD_JOBS"]) <= 2**31 - 1
            and "\n" not in str(target) and not path.is_symlink()
            and (not target.exists() or not any(target.iterdir()))):
        print(target)
except (OSError, RuntimeError, ValueError):
    pass
')
fi

# A separate build-dir can make two target directories share artifacts.
isolated_target() (
  set -o pipefail
  cargo metadata --locked --no-deps --format-version 1 | python3 -I -c '
import json, os, sys
from pathlib import Path
metadata = json.load(sys.stdin)
target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
sys.exit(not all(metadata.get(key) and Path(metadata[key]).resolve() == target
                 for key in ("target_directory", "build_directory")))
'
)

clippy_packages() {
  local package status=0
  for package in "$@"; do
    echo "-- clippy $package"
    cargo clippy --locked -p "$package" --all-targets -- -D warnings || status=1
  done
  return "$status"
}

clippy_workspace() {
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
}

# Keep the copy and its log in a private sibling of the caller's target.
scratch=
workspace_pid=
packages_pid=

cleanup_clippy() {
  # An early exit (including a closed output pipe) must not leave a worker
  # using the copy. Each worker owns a process group, which may be stopped.
  trap '' HUP INT TERM PIPE
  local pid
  for pid in "$packages_pid" "$workspace_pid"; do
    if [[ -n $pid ]]; then
      kill -TERM -- "-$pid" 2>/dev/null || true
      kill -CONT -- "-$pid" 2>/dev/null || true
    fi
  done
  for pid in "$packages_pid" "$workspace_pid"; do
    if [[ -n $pid ]]; then
      wait -f "$pid" 2>/dev/null || true
    fi
  done
  if [[ -n $scratch ]]; then
    rm -rf -- "$scratch" || failed+=("Clippy temporary directory cleanup")
    scratch=
  fi
  trap - EXIT HUP INT TERM PIPE
}

clippy_per_package() {
  local packages package status=0 seed=false
  local all=() remaining=()
  packages=$(cargo metadata --locked --no-deps --format-version 1 \
    | python3 -I -c 'import json, sys; print("\n".join(sorted(p["name"] for p in json.load(sys.stdin)["packages"])))') || return 1
  while IFS= read -r package; do
    all+=("$package")
    if [[ $package == sakuya_interop ]]; then
      seed=true
    else
      remaining+=("$package")
    fi
  done <<<"$packages"
  if [[ -z $cold_target ]] || ! $seed || ! isolated_target; then
    clippy_packages "${all[@]}"
    return
  fi

  # Metadata can leave even the target's parent missing.
  trap cleanup_clippy EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 141' PIPE
  trap 'exit 143' TERM
  if ! mkdir -p -- "$cold_target" ||
     ! scratch=$(mktemp -d "${cold_target%/*}/.clippy.XXXXXXXX") ||
     ! CARGO_TARGET_DIR="$scratch/target" isolated_target; then
    cleanup_clippy
    clippy_packages "${all[@]}"
    return
  fi

  # Only copy a successful, idle build. Never retry the seed on fallback.
  clippy_packages sakuya_interop || status=1
  if (( status )) || ! cp -a --reflink=always -- "$cold_target/." "$scratch/target"; then
    cleanup_clippy
    clippy_packages "${remaining[@]}" || status=1
    return "$status"
  fi

  local full=$((CARGO_BUILD_JOBS / 2)) defaults=$(((CARGO_BUILD_JOBS + 1) / 2))
  echo "-- parallel Clippy: $defaults jobs per package, $full jobs for the workspace"
  set -m
  CARGO_TARGET_DIR="$scratch/target" CARGO_BUILD_JOBS=$full RUST_TEST_THREADS=$full \
    clippy_workspace >"$scratch/workspace.log" 2>&1 &
  workspace_pid=$!
  CARGO_BUILD_JOBS=$defaults RUST_TEST_THREADS=$defaults clippy_packages "${remaining[@]}" &
  packages_pid=$!
  wait -f "$packages_pid"
  status=$?
  packages_pid=
  return "$status"
}

workspace_result() {
  if [[ -z $workspace_pid ]]; then
    clippy_workspace
    return
  fi
  wait -f "$workspace_pid"
  local status=$?
  workspace_pid=
  set +m
  cat "$scratch/workspace.log" || status=1
  cleanup_clippy
  return "$status"
}

documentation() {
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
}

if wants lint; then
  run "rustfmt" cargo fmt --all --check
  run "Git dependency sources" git_sources
  run "README Layout" readme_layout
  run "CI groups" ci_groups
  run "clippy per package" clippy_per_package
  run "clippy workspace, all features" workspace_result
  run "no_std build: sakuya_var_int" cargo build --locked -p sakuya_var_int --target x86_64-unknown-none
  run "no_std clippy: sakuya_var_int" cargo clippy --locked -p sakuya_var_int --target x86_64-unknown-none --no-default-features -- -D warnings
fi
if wants tests; then
  run "tests" cargo test --locked --workspace --all-targets
fi
if wants tests-all-features; then
  run "tests, all features" cargo test --locked --workspace --all-targets --all-features
fi
if wants tests; then
  run "doctests" cargo test --locked --workspace --doc
fi
if wants lint; then
  run "documentation" documentation
fi

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed items:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "All items passed (groups: ${groups[*]})."
