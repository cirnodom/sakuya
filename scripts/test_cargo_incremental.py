"""Exercise cargo-incremental.sh without invoking a real toolchain."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().with_name("cargo-incremental.sh")
OPTIONS = "oversize_threshold:0,dirty_decay_ms:2000,thp:never"
TUNABLES = ("glibc.cpu.x86_memset_non_temporal_threshold=262144:"
            "glibc.cpu.x86_non_temporal_threshold=262144")

TOOL = """#!/bin/bash
case ${0##*/} in
    cargo)
        if [[ $* == "-Zunstable-options config get --frozen --format=json-value" ]]; then
            echo "$CONFIG"
            exit "${CONFIG_STATUS-0}"
        fi
        printf '%s\\0' "${MALLOC_CONF-unset}" "${GLIBC_TUNABLES-unset}" "${CARGO_INCREMENTAL-unset}" "$CARGO_TARGET_DIR" "$@"
        echo diagnostic >&2
        exit 42 ;;
    uname) echo "${SYSTEM-Linux x86_64}" ;;
    getconf) echo "${LIBC-glibc 2.40}" ;;
    ld.so)
        [[ $1 == --list-tunables && $GLIBC_TUNABLES == "$EXPECTED_TUNABLES" ]] || exit 1
        echo 'glibc.cpu.x86_non_temporal_threshold: 0x40000 (min: 0)'
        echo "glibc.cpu.x86_memset_non_temporal_threshold: ${VALUE-0x40000} (min: 0)" ;;
    rustc|clippy-driver)
        [[ $MALLOC_CONF == "confirm_conf:true,$EXPECTED_OPTIONS" ]] || exit 1
        echo "host: ${HOST-x86_64-unknown-linux-gnu}"
        for option in ${EXPECTED_OPTIONS//,/ }; do
            [[ $option == "$MISSING" ]] || echo "<jemalloc>: -- Set conf value: $option" >&2
        done
        [[ ${0##*/} != "$FAIL" ]] ;;
esac
"""


class IncrementalCargo(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for name in ("cargo", "uname", "getconf", "ld.so", "rustc", "clippy-driver"):
            path = Path(temp.name, name)
            path.write_text(TOOL)
            path.chmod(0o755)
        self.env = dict(PATH=temp.name + os.pathsep + os.defpath, CARGO_INCREMENTAL="1",
                        CARGO_TARGET_DIR="build artifacts", CONFIG="{}",
                        EXPECTED_OPTIONS=OPTIONS, EXPECTED_TUNABLES=TUNABLES)

    def invoke(self, *args, tuned=False, **overrides):
        env = {**self.env, **overrides}
        result = subprocess.run([SCRIPT, *args], env=env, capture_output=True)
        settings = (OPTIONS, TUNABLES) if tuned else (
            env.get("MALLOC_CONF", "unset"), env.get("GLIBC_TUNABLES", "unset"))
        self.assertEqual(result.returncode, 42)
        expected = (*settings, env.get("CARGO_INCREMENTAL", "unset"), env["CARGO_TARGET_DIR"], *args)
        self.assertEqual(result.stdout, ("\0".join(expected) + "\0").encode())
        self.assertEqual(result.stderr, b"diagnostic\n")

    def test_arguments_and_status(self):
        self.invoke("check", "-p", "sakuya_var_int", tuned=True)
        self.invoke("build", "--target-dir", "a b", tuned=True)
        self.invoke("clippy", "--test", "handshake", "--", "-D", "warnings", "", "*", tuned=True)

    def test_opt_in_and_existing_settings(self):
        self.invoke()
        for command in ("test", "run", "+stable", "--version"):
            self.invoke(command)
        for key in ("MALLOC_CONF", "GLIBC_TUNABLES", "CI", "RUSTC", "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER",
                    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
            conflict = {
                "GLIBC_TUNABLES": "glibc.cpu.x86_non_temporal_threshold=524288",
                "MALLOC_CONF": "dirty_decay_ms:500",
            }.get(key, "custom")
            for value in ("", conflict):
                with self.subTest(key=key, value=value):
                    self.invoke("check", **{key: value})
        self.invoke("build", "--config=build.rustc='other'")
        self.invoke("check", "--config", "build.rustc='other'")
        self.invoke("check", CARGO_INCREMENTAL="0")
        del self.env["CARGO_INCREMENTAL"]
        self.invoke("check")

    def test_cargo_configuration(self):
        for config in (
            {"env": {"MALLOC_CONF": "dirty_decay_ms:500"}},
            {"env": {"GLIBC_TUNABLES": {"value": "", "force": True}}},
            {"build": {"rustc": "custom"}},
            {"build": {"rustc-wrapper": "wrapper"}},
            {"build": {"rustc-workspace-wrapper": "wrapper"}},
        ):
            with self.subTest(config=config):
                self.invoke("check", CONFIG=json.dumps(config))
        self.invoke("check", CONFIG_STATUS="101")
        self.invoke("check", CONFIG="invalid")
        self.invoke("check", CONFIG=json.dumps({"env": {"OTHER": "value"}}), tuned=True)

    def test_unsupported_hosts_and_compilers(self):
        for overrides in (dict(SYSTEM="Linux aarch64"), dict(SYSTEM="Darwin x86_64"),
                          dict(LIBC="musl"), dict(VALUE="0x80000"), dict(HOST="other"),
                          dict(FAIL="rustc"), dict(FAIL="clippy-driver"), dict(MISSING="thp:never")):
            with self.subTest(**overrides):
                self.invoke("clippy", **overrides)

    def test_source_returns_to_caller(self):
        subprocess.run(["bash", "-c", 'source "$1" check || :; [[ ! ${MALLOC_CONF+x} && ! ${GLIBC_TUNABLES+x} ]]',
                        "bash", SCRIPT], env=self.env, check=True)


if __name__ == "__main__":
    unittest.main()
