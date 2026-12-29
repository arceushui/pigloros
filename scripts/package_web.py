#!/usr/bin/env python3
"""Assemble the web package a hardened host is given, beside the Gateway bundle.

The package holds the `pos` program, the web unit, the client folder and its manifest, the
desktop files that open the client, a CycloneDX SBOM, the licence notices and one digest list
(`sha256sum --check SHA256SUMS`). The SBOM names the client as one component with the digest of
its manifest and an empty dependency list: it has no outside code.

It packages files that are already built:

    cargo build --locked --release --bin pos
    cargo metadata --format-version 1 --locked \\
        --filter-platform x86_64-unknown-linux-gnu >metadata.json
    package_web.py --pos target/release/pos --metadata metadata.json \\
        --notices <third-party-notices artifact> OUTPUT_DIRECTORY

The packaged `pos` checks the client folder, so a folder it would refuse to serve is never
shipped.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from generate_pmf1_golden_vectors import blake3
from write_web_manifest import names

ROOT = Path(__file__).resolve().parent.parent
CLIENT = ROOT / "deploy" / "web" / "client"
UNITS = ROOT / "deploy" / "systemd" / "web"
UNIT_FILES = ("piglor-web.service", "piglor-web.service.d/air-gapped.conf")
DESKTOP = ROOT / "deploy" / "desktop"
BROWSER_UNITS = ROOT / "deploy" / "systemd" / "desktop"
BROWSER_UNIT_FILES = ("piglor-browser@.service", "piglor-browser-open@.service")
# Each desktop file with its mode.
DESKTOP_FILES = (
    ("piglor-open-client", 0o755),
    ("piglor-browser-socket", 0o755),
    ("piglor-copy-downloads", 0o755),
    ("49-piglor-client.rules", 0o644),
    ("pigloros-local.desktop", 0o644),
    ("pigloros-air-gapped.desktop", 0o644),
    ("firefox-policies.json", 0o644),
)
NOTICE_FILES = ("THIRD-PARTY-NOTICES.txt", "third-party-notices.json")
DIGEST_LIST = "SHA256SUMS"
PACKAGE = "pos-cli"
CLIENT_COMPONENT = "pigloros-web-client"
# The path segments `pos web` accepts, "." and ".." apart.
SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")


class PackageError(Exception):
    """The package cannot be assembled."""


def sbom(metadata: dict, program: str = PACKAGE) -> dict:
    """A CycloneDX list of `program` and every crate its non-development graph links."""
    packages = {package["id"]: package for package in metadata["packages"]}
    edges = {
        node["id"]: [
            dependency["pkg"]
            for dependency in node["deps"]
            if any(kind["kind"] != "dev" for kind in dependency["dep_kinds"])
        ]
        for node in metadata["resolve"]["nodes"]
    }
    roots = [key for key, package in packages.items() if package["name"] == program]
    if len(roots) != 1:
        raise PackageError(f"the metadata does not name one {program} package")
    linked: set[str] = set()
    pending = list(roots)
    while pending:
        key = pending.pop()
        if key not in linked:
            linked.add(key)
            pending.extend(edges[key])

    def component(key: str) -> dict:
        package = packages[key]
        licence = package.get("license")
        return {
            "type": "application" if key == roots[0] else "library",
            "name": package["name"],
            "version": package["version"],
            "licenses": [{"expression": licence}] if licence else [],
        }

    components = sorted(
        (component(key) for key in linked if key != roots[0]),
        key=lambda each: (each["name"], each["version"]),
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": component(roots[0])},
        "components": components,
    }


def copy(source: Path, target: Path, mode: int) -> None:
    """Copy one plain file, with `mode`."""
    if source.is_symlink() or not source.is_file():
        raise PackageError(f"{source} is not a plain file")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(mode)


def listed_paths(client: Path) -> list[str]:
    """The files of the manifest, each a plain path that stays inside the folder."""
    manifest = json.loads((client / "manifest.json").read_text(encoding="utf-8"))
    paths = [file["path"] for file in manifest["files"]]
    for path in paths:
        segments = path.split("/") if isinstance(path, str) else [""]
        if not all(SEGMENT.fullmatch(part) and part not in (".", "..") for part in segments):
            raise PackageError(f"the manifest may not list {path!r}")
    return paths


def digest_list(package: Path) -> str:
    """One `sha256sum` line for every file of the folder `package`."""
    return "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  "
        f"{path.relative_to(package).as_posix()}\n"
        for path in sorted(package.rglob("*"))
        if path.is_file()
    )


def check_complete(client: Path, listed: list[str]) -> None:
    """Refuse a client folder that holds a file its manifest does not list."""
    unlisted = sorted(set(names(client)) - set(listed))
    if unlisted:
        raise PackageError(f"the manifest does not list {', '.join(unlisted)}")


def add_client(bill: dict, client: Path) -> None:
    """Add the client folder to the SBOM, identified by the digest of its manifest."""
    content = (client / "manifest.json").read_bytes()
    bill["components"].append(
        {
            "type": "application",
            "bom-ref": CLIENT_COMPONENT,
            "name": CLIENT_COMPONENT,
            "version": json.loads(content)["client_version"],
            # The client is part of this workspace and under its licence.
            "licenses": bill["metadata"]["component"]["licenses"],
            "hashes": [{"alg": "BLAKE3", "content": blake3(content).hex()}],
        }
    )
    bill["dependencies"] = [{"ref": CLIENT_COMPONENT, "dependsOn": []}]


def check_client(pos: Path, client: Path) -> None:
    """Let the packaged program check the packaged client folder."""
    with tempfile.TemporaryDirectory() as scratch:
        outcome = subprocess.run(
            [pos, "web", "setup-files", client, "--out", scratch],
            check=False,
            capture_output=True,
            text=True,
        )
    if outcome.returncode != 0:
        raise PackageError(f"pos refuses the client folder: {outcome.stderr.strip()}")


def assemble(pos: Path, notices: Path, metadata: Path, client: Path, output: Path) -> None:
    """Write the package into the new directory `output`."""
    if output.exists() or output.is_symlink():
        raise PackageError(f"{output} already exists")
    bill = sbom(json.loads(metadata.read_text(encoding="utf-8")))
    paths = listed_paths(client)
    check_complete(client, paths)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        package = Path(scratch) / "package"
        package.mkdir()
        package.chmod(0o755)
        copy(pos, package / "bin" / "pos", 0o755)
        for name in UNIT_FILES:
            copy(UNITS / name, package / "systemd" / name, 0o644)
        for name in BROWSER_UNIT_FILES:
            copy(BROWSER_UNITS / name, package / "systemd" / name, 0o644)
        for name, mode in DESKTOP_FILES:
            copy(DESKTOP / name, package / "desktop" / name, mode)
        for name in NOTICE_FILES:
            copy(notices / name, package / "notices" / name, 0o644)
        for name in ["manifest.json", *paths]:
            copy(client / name, package / "client" / name, 0o644)
        check_client(package / "bin" / "pos", package / "client")
        add_client(bill, package / "client")
        (package / "sbom.cdx.json").write_text(
            json.dumps(bill, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (package / DIGEST_LIST).write_text(digest_list(package), encoding="utf-8")
        package.rename(output)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pos", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--client", type=Path, default=CLIENT)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args(argv)
    try:
        assemble(
            arguments.pos,
            arguments.notices,
            arguments.metadata,
            arguments.client,
            arguments.output,
        )
    except (PackageError, OSError) as error:
        print(f"package_web.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
