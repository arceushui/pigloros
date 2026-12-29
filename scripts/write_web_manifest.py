#!/usr/bin/env python3
"""Write the file list of the web client's `manifest.json`: each file's size and BLAKE3 digest.

The other members of the manifest are kept as they are. The client has no outside code, so
this list is what pins it, in the place of a dependency lockfile.

    write_web_manifest.py            # rewrite deploy/web/client/manifest.json
    write_web_manifest.py --check    # fail if it does not match the folder
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from generate_pmf1_golden_vectors import blake3

CLIENT = Path(__file__).resolve().parent.parent / "deploy" / "web" / "client"
MANIFEST = "manifest.json"


def names(client: Path) -> list[str]:
    """Every file or link below `client` but the manifest, as `/`-separated paths."""
    return sorted(
        path.relative_to(client).as_posix()
        for path in client.rglob("*")
        if (path.is_symlink() or not path.is_dir()) and path != client / MANIFEST
    )


def manifest_text(client: Path) -> str:
    """The manifest of `client` with its file list made anew."""
    manifest = json.loads((client / MANIFEST).read_text(encoding="utf-8"))
    files = []
    for name in names(client):
        content = (client / name).read_bytes()
        files.append({"path": name, "size": len(content), "blake3": blake3(content).hex()})
    manifest["files"] = files
    return json.dumps(manifest, indent=2) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--client", type=Path, default=CLIENT)
    arguments = parser.parse_args(argv)
    text = manifest_text(arguments.client)
    target = arguments.client / MANIFEST
    if not arguments.check:
        target.write_text(text, encoding="utf-8")
    elif target.read_text(encoding="utf-8") != text:
        print(f"write_web_manifest.py: {target} does not match the folder", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
