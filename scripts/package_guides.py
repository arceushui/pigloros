#!/usr/bin/env python3
"""Assemble the folder of the guides that ships beside the Gateway release bundle.

The folder holds the setup and use guides and the documents they link to, at their paths in the
repository, so that the links work without a network, and one digest list
(`sha256sum --check SHA256SUMS`). Beside it are `<folder>.tar.gz`, the same bytes for the same
input, and `<folder>.tar.gz.sha256`. Nothing of it is part of the bundle or of its closure.
Nothing is published.

    package_guides.py pigloros-guides-<version>
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
import tempfile
from pathlib import Path

from package_gateway import ROOT, fresh_outputs, publish_folder
from package_web import PackageError, copy

GUIDES = ("docs/guides/setup-guide.md", "docs/guides/user-guide.md")
# What the guides send their reader to, and what those documents name for a host.
LINKED = (
    "docs/gateway-operator-runbook.md",
    "docs/resident-keys-operator-guide.md",
    "apps/piglor-gateway/README.md",
)
# The target of a Markdown link, without its heading.
LINK = re.compile(r"\]\(([^)#]*)(?:#[^)]*)?\)")


def check_links(root: Path, guide: str) -> None:
    """Refuse a guide with a link to a file that the folder does not hold."""
    for target in LINK.findall((root / guide).read_text(encoding="utf-8")):
        if not target or "://" in target:
            continue
        path = posixpath.normpath(posixpath.join(posixpath.dirname(guide), target))
        if path not in (*GUIDES, *LINKED):
            raise PackageError(f"{guide} links to {target}, which is not packaged")


def assemble(root: Path, output: Path) -> None:
    """Write the guides folder, its archive and the archive's digest."""
    archive, checksum = fresh_outputs(output)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        package = Path(scratch) / "package"
        package.mkdir()
        for name in (*GUIDES, *LINKED):
            copy(root / name, package / name, 0o644)
        for guide in GUIDES:
            check_links(package, guide)
        publish_folder(package, output, archive, checksum)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args(argv)
    try:
        assemble(arguments.root, arguments.output)
    except (PackageError, OSError) as error:
        print(f"package_guides.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
