#!/usr/bin/env bash
# Execute this file so the settings stay in Cargo's process tree.
if (return 0 2>/dev/null); then
    return 1
fi

# Cargo applies [env] after launch. Exporting a variable here would take
# precedence over a configured value that doesn't use force = true.
cargo_config_allows_tuning() (
    set -o pipefail
    cargo -Zunstable-options config get --frozen --format=json-value |
        python3 -I -c '
import json, sys
config = json.load(sys.stdin)
reserved = set(sys.argv[1:]).intersection(config.get("env", {}))
tools = {"rustc", "rustc-wrapper", "rustc-workspace-wrapper"}.intersection(config.get("build", {}))
sys.exit(bool(reserved or tools))
' "$@"
)

accepts_jemalloc_options() {
    local report option
    report=$(MALLOC_CONF="confirm_conf:true,$options" "$@" 2>&1) || return 1
    report=$'\n'"$report"$'\n'
    if [[ $1 == rustc ]]; then
        [[ $report == *$'\nhost: x86_64-unknown-linux-gnu\n'* ]] || return 1
    fi
    for option in ${options//,/ }; do
        [[ $report == *"<jemalloc>: -- Set conf value: $option"$'\n'* ]] || return 1
    done
}

tune_incremental_build() {
    case ${1-} in
        check|clippy|build) ;;
        *) return ;;
    esac
    # Ask for a positive opt-in even if the profile normally uses incremental builds.
    [[ ${CARGO_INCREMENTAL-} == 1 ]] || return
    local reserved=(CI MALLOC_CONF GLIBC_TUNABLES RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
                    CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)
    local key arg
    for key in "${reserved[@]}"; do
        [[ ! -v $key ]] || return
    done
    for arg in "$@"; do
        case $arg in
            --) break ;;
            --config|--config=*) return ;;
        esac
    done
    local system libc
    system=$(uname -sm) && libc=$(getconf GNU_LIBC_VERSION) || return
    [[ $system == "Linux x86_64" && $libc == "glibc "* ]] || return
    cargo_config_allows_tuning "${reserved[@]}" CARGO_INCREMENTAL || return

    local options=oversize_threshold:0,dirty_decay_ms:2000,thp:never
    local tunables=glibc.cpu.x86_memset_non_temporal_threshold=262144:glibc.cpu.x86_non_temporal_threshold=262144
    local report
    report=$(GLIBC_TUNABLES="$tunables" ld.so --list-tunables) || return
    [[ $report == *'glibc.cpu.x86_memset_non_temporal_threshold: 0x40000 '* &&
       $report == *'glibc.cpu.x86_non_temporal_threshold: 0x40000 '* ]] || return
    accepts_jemalloc_options rustc -vV || return
    if [[ $1 == clippy ]]; then
        accepts_jemalloc_options clippy-driver --version || return
    fi
    export MALLOC_CONF="$options" GLIBC_TUNABLES="$tunables"
}

tune_incremental_build "$@" </dev/null 2>/dev/null || :
exec cargo "$@"
