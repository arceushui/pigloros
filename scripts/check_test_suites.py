#!/usr/bin/env python3
"""Refuse a test file that no test program runs.

A crate with ``autotests = false`` builds its integration tests as modules of
the programs it lists under ``[[test]]``. Cargo then ignores every other file
in ``tests/``, so a forgotten one would never run and nothing would fail.
Every ``tests/*.rs`` and ``tests/*/main.rs`` of such a crate must be a listed
program or a ``mod`` declared at the top level of one.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = re.compile(r"^(?:pub(?:\(\w+\))? )?mod (\w+);$", re.MULTILINE)
SKIPPED = {"target", "node_modules"}


def forgotten(manifest: Path) -> list[Path]:
    """Return the test files of one crate that none of its programs run."""
    crate = manifest.parent
    parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
    if parsed.get("package", {}).get("autotests", True):
        return []
    tests = crate / "tests"
    files = {*tests.glob("*.rs"), *tests.glob("*/main.rs")}
    run: set[Path] = set()
    for entry in parsed.get("test", []):
        paths = (
            [crate / entry["path"]]
            if "path" in entry
            else [tests / f"{entry['name']}.rs", tests / entry["name"] / "main.rs"]
        )
        for program in paths:
            if program in files:
                run.add(program)
                names = MODULE.findall(program.read_text(encoding="utf-8"))
                run.update(program.parent / f"{name}.rs" for name in names)
    return sorted(files - run)


def main(root: Path) -> int:
    """Check every crate below ``root``."""
    manifests = [
        path for path in sorted(root.rglob("Cargo.toml")) if not SKIPPED & set(path.relative_to(root).parts)
    ]
    missing = [path for manifest in manifests for path in forgotten(manifest)]
    for path in missing:
        print(f"{path.relative_to(root)}: no test program runs this file; add it to the crate's suite.rs", file=sys.stderr)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT))
