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
MODULE = re.compile(r"^((?:#\[[^\]]*\]\s*)*)(?:pub(?:\(\w+\))? )?mod (\w+);$", re.MULTILINE)
MODULE_PATH = re.compile(r'#\[path = "([^"]+)"\]')
LINE_COMMENT = re.compile(r"^\s*//.*\n", re.MULTILINE)
INNERMOST_BLOCK_COMMENT = re.compile(r"/\*(?:(?!/\*|\*/).)*\*/", re.DOTALL)
SKIPPED = {"target", "node_modules"}


def modules(program: Path) -> set[Path]:
    """Return the files that a program declares as top-level modules."""
    source = LINE_COMMENT.sub("", program.read_text(encoding="utf-8"))
    nested = 1
    while nested:
        source, nested = INNERMOST_BLOCK_COMMENT.subn("", source)
    found: set[Path] = set()
    for attributes, name in MODULE.findall(source):
        path = MODULE_PATH.search(attributes)
        found.add(program.parent / (path.group(1) if path else f"{name}.rs"))
    return found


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
                run |= modules(program)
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
