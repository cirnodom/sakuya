"""Check that every Git dependency is locked to its declared source and revision.

Reads the output of `cargo metadata --locked --format-version 1` (with
dependencies) from standard input (or from the file named by the first
argument), and runs from the repository root.

Every `[workspace.dependencies]` entry with `git` and `rev` declares a source
URL and a revision. Every package in the metadata whose source starts with
`git+<URL>` of such an entry (transitive packages such as `snafu-derive`
included) must have the source `git+<URL>?rev=<rev>#<rev>`, and every declared
Git dependency must appear in the metadata.
"""

import json
import sys
import tomllib
from pathlib import Path


def main():
    dependencies = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["dependencies"]
    text = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    packages = json.loads(text)["packages"]

    declared = {
        spec.get("package", key): spec
        for key, spec in dependencies.items()
        if isinstance(spec, dict) and "git" in spec and "rev" in spec
    }
    expected = {spec["git"]: f'git+{spec["git"]}?rev={spec["rev"]}#{spec["rev"]}' for spec in declared.values()}
    errors = []
    for url, source in expected.items():
        for package in packages:
            package_source = package.get("source") or ""
            if package_source.startswith(f"git+{url}") and package_source != source:
                errors.append(f'{package["name"]}: source {package_source}, expected {source}')
    for name, spec in declared.items():
        if not any(package["name"] == name for package in packages):
            errors.append(f"{name}: declared Git dependency is not in the metadata")
    for error in errors:
        print(error)
    if errors:
        sys.exit(1)
    print(f"{len(declared)} Git dependencies from {len(expected)} sources checked")


main()
