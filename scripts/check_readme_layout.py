"""Check that the README Layout lists exactly the workspace packages.

Reads the output of `cargo metadata --locked --no-deps --format-version 1`
from standard input (or from the file named by the first argument), and runs
from the repository root.
"""

import json
import re
import sys
from pathlib import Path


def main():
    root = Path.cwd().resolve()
    text = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    packages = json.loads(text)["packages"]
    members = {package["name"] for package in packages}
    by_dir = {
        Path(package["manifest_path"]).resolve().parent.relative_to(root).as_posix(): package["name"]
        for package in packages
    }
    layout = Path("README.md").read_text().split("\n## Layout\n", 1)[1].split("\n## ", 1)[0]
    listed = set()
    for path in re.findall(r"`(crates/[^`]+)`", layout):
        listed.add(by_dir.get(path.rstrip("/"), path))
    for line in layout.splitlines():
        if line.startswith("|"):
            listed |= set(re.findall(r"`(sakuya_\w+)`", line))
    if members != listed:
        print("workspace packages missing from the README Layout:", sorted(members - listed))
        print("README Layout entries that are no workspace package:", sorted(listed - members))
        sys.exit(1)


main()
