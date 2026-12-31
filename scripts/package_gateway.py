#!/usr/bin/env python3
"""Assemble the release folder of the Gateway: the program and its digest-bound closure.

The folder holds `piglor-gateway` and its SBOM, the systemd units, one digest list
(`sha256sum --check SHA256SUMS`) and `closure/`, the files an Air-Gapped host needs offline.
`closure/manifest.json` lists every closure file by path, size and BLAKE3; the BLAKE3 of the
manifest is the digest `piglor-gateway verify-bundle` prints.

It packages files that are already built:

    cargo build --locked --release --bin piglor-gateway
    cargo metadata --format-version 1 --locked \\
        --filter-platform x86_64-unknown-linux-gnu >metadata.json
    scripts/package-reference-evaluator.sh evaluator
    package_gateway.py --gateway target/release/piglor-gateway --metadata metadata.json \\
        --notices <third-party-notices artifact> --evaluator evaluator \\
        pigloros-gateway-<version>

Beside the folder it writes `<folder>.tar.gz`, the same bytes for the same input, and
`<folder>.tar.gz.sha256`. Those two files are what a release holds. Nothing is published.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
from pathlib import Path

from generate_pmf1_golden_vectors import blake3
from package_web import NOTICE_FILES, PackageError, copy, digest_list, sbom

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = "piglor-gateway"
CLOSURE = "closure"
MANIFEST = "manifest.json"
DIGEST_LIST = "SHA256SUMS"
CLOSURE_SBOM = "sbom.cdx.json"
# Where the closure's members and the units come from, below the repository root.
CONTRACT = "contracts/gateway/v1"
FIXTURES = "fixtures/conformance"
# Never shipped: the public test keys, and the source tree's own digest lists.
FIXTURES_LEFT_OUT = ("trust", "BLAKE3SUMS", "SHA256SUMS")
FAILURE_POLICY = "docs/counterfactual-failure-policy.md"
PLUGINS = "deploy/gateway/plugins.json"
LICENCE = "LICENSE"
UNITS = "deploy/systemd"
# What the evaluator refuses to run without, as its package script writes it. Its digest
# list names the others in this order.
EVALUATOR_DIGESTS = "BLAKE3SUMS"
EVALUATOR_FILES = (
    EVALUATOR_DIGESTS,
    "Cargo.lock",
    "bin/pos-reference-evaluator",
    "licences.json",
    "provenance.json",
    "sbom.cdx.json",
    "source/pigloros-source.tar.gz",
)
# The limits `piglor-gateway verify-bundle` holds a closure to.
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 2048
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_PATH_BYTES = 255
FORMAT_VERSION = 1
MODE_PROFILE = "gateway-mode-air-gapped-v1"
NUMBER = r"(0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")
# One part of a path the manifest may list.
SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


def files_below(folder: Path, left_out: tuple[str, ...] = ()) -> list[str]:
    """The files below `folder`, apart from the entries at any depth named in `left_out`."""
    if folder.is_symlink() or not folder.is_dir():
        raise PackageError(f"{folder} is not a plain directory")
    found = []
    for name in sorted(os.listdir(folder)):
        path = folder / name
        if name in left_out:
            continue
        if path.is_dir() and not path.is_symlink():
            found.extend(f"{name}/{below}" for below in files_below(path, left_out))
        elif path.is_file() and not path.is_symlink():
            found.append(name)
        else:
            raise PackageError(f"{path} is a link or a special file")
    return found


def copy_file(source: Path, target: Path) -> None:
    """Copy one plain file, executable if the source is."""
    copy(source, target, 0o755 if source.stat().st_mode & 0o111 else 0o644)


def copy_tree(source: Path, target: Path, left_out: tuple[str, ...] = ()) -> None:
    """Copy every file below `source` to the same path below `target`."""
    for name in files_below(source, left_out):
        copy_file(source / name, target / name)


def check_evaluator(evaluator: Path) -> None:
    """Refuse an evaluator package that is not exactly what its package script writes."""
    found = set(files_below(evaluator))
    missing = sorted(set(EVALUATOR_FILES) - found)
    if missing:
        raise PackageError(f"the evaluator package misses {', '.join(missing)}")
    extra = sorted(found - set(EVALUATOR_FILES))
    if extra:
        raise PackageError(f"the evaluator package also holds {', '.join(extra)}")
    listed = "".join(
        f"{member(evaluator / name)['blake3']}  {name}\n"
        for name in EVALUATOR_FILES
        if name != EVALUATOR_DIGESTS
    )
    if (evaluator / EVALUATOR_DIGESTS).read_bytes() != listed.encode("ascii"):
        raise PackageError(f"the evaluator package does not match its {EVALUATOR_DIGESTS}")


def copy_members(root: Path, notices: Path, evaluator: Path, closure: Path) -> None:
    """Copy every member of the closure but its SBOM into `closure`."""
    check_evaluator(evaluator)
    policy = root / FAILURE_POLICY
    if not policy.is_file() or policy.stat().st_mode & 0o111:
        raise PackageError(f"{policy} is not a plain document")
    copy_tree(root / CONTRACT, closure / "contract")
    copy_tree(root / FIXTURES, closure / "fixtures", FIXTURES_LEFT_OUT)
    copy_tree(evaluator, closure / "evaluator")
    copy(policy, closure / "policy" / policy.name, 0o644)
    copy(root / PLUGINS, closure / "plugins.json", 0o644)
    for name in NOTICE_FILES:
        copy(notices / name, closure / "notices" / name, 0o644)
    copy(root / LICENCE, closure / LICENCE, 0o644)


def closure_sbom(members: dict[str, dict], version: str) -> dict:
    """A CycloneDX list of the closure's members."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "data", "name": "pigloros-gateway-closure", "version": version}
        },
        "components": [
            {
                "type": "file",
                "name": path,
                "hashes": [{"alg": "BLAKE3", "content": member["blake3"]}],
            }
            for path, member in sorted(members.items())
        ],
    }


def member(path: Path) -> dict:
    """The size and BLAKE3 of the file at `path`."""
    data = path.read_bytes()
    return {"blake3": blake3(data).hex(), "size": len(data)}


def listable(name: str) -> bool:
    """Whether the manifest may list the path `name`."""
    return len(name) <= MAX_PATH_BYTES and name != MANIFEST and all(
        SEGMENT.fullmatch(part) and part not in (".", "..") for part in name.split("/")
    )


def write_manifest(closure: Path, version: str) -> None:
    """Write the SBOM of the closure's members, then the manifest that lists them all."""
    names = files_below(closure)
    for name in names:
        if not listable(name):
            raise PackageError(f"the manifest may not list {name!r}")
    members = {name: member(closure / name) for name in names}
    bill = closure / CLOSURE_SBOM
    bill.write_text(
        json.dumps(closure_sbom(members, version), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    members[CLOSURE_SBOM] = member(bill)
    manifest = {
        "bundle_version": version,
        "files": [{"path": path, **members[path]} for path in sorted(members)],
        "format_version": FORMAT_VERSION,
        "mode_profile_id": MODE_PROFILE,
    }
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
    if len(members) > MAX_FILES:
        raise PackageError(f"the closure holds more than {MAX_FILES} files")
    if sum(each["size"] for each in members.values()) > MAX_TOTAL_BYTES:
        raise PackageError(f"the closure is larger than {MAX_TOTAL_BYTES} bytes")
    if len(text) > MAX_MANIFEST_BYTES:
        raise PackageError(f"the manifest is larger than {MAX_MANIFEST_BYTES} bytes")
    (closure / MANIFEST).write_text(text, encoding="ascii")


def write_archive(folder: Path, archive: Path) -> None:
    """Write `folder` as a gzip tar that does not depend on times, owners or the host."""
    with archive.open("xb") as raw, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw, mtime=0
    ) as zipped, tarfile.open(fileobj=zipped, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path in [folder, *sorted(folder.rglob("*"))]:
            name = (Path(folder.name) / path.relative_to(folder)).as_posix()
            entry = tar.gettarinfo(path, arcname=name)
            entry.uid = entry.gid = entry.mtime = 0
            entry.uname = entry.gname = ""
            entry.mode = 0o755 if entry.isdir() or entry.mode & 0o111 else 0o644
            with path.open("rb") if entry.isreg() else contextlib.nullcontext() as data:
                tar.addfile(entry, data)


def fresh_outputs(output: Path) -> tuple[Path, Path]:
    """The archive and digest paths beside `output`; refuse any of the three that exists."""
    archive = output.with_name(f"{output.name}.tar.gz")
    checksum = output.with_name(f"{archive.name}.sha256")
    for path in (output, archive, checksum):
        if path.exists() or path.is_symlink():
            raise PackageError(f"{path} already exists")
    return archive, checksum


def publish_folder(package: Path, output: Path, archive: Path, checksum: Path) -> None:
    """List the digests of `package`, move it to `output` and write its archive and digest."""
    (package / DIGEST_LIST).write_text(digest_list(package), encoding="utf-8")
    for folder in [package, *(path for path in package.rglob("*") if path.is_dir())]:
        folder.chmod(0o755)
    package.rename(output)
    write_archive(output, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")


def assemble(arguments: argparse.Namespace) -> None:
    """Write the release folder, its archive and the archive's digest."""
    output: Path = arguments.output
    archive, checksum = fresh_outputs(output)
    bill = sbom(json.loads(arguments.metadata.read_text(encoding="utf-8")), PROGRAM)
    version = arguments.bundle_version or bill["metadata"]["component"]["version"]
    if not VERSION.fullmatch(version):
        raise PackageError(f"{version!r} is not a bundle version")
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        package = Path(scratch) / "package"
        package.mkdir()
        copy(arguments.gateway, package / PROGRAM, 0o755)
        (package / f"{PROGRAM}.sbom.cdx.json").write_text(
            json.dumps(bill, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        copy_tree(arguments.root / UNITS, package / "systemd")
        copy_members(arguments.root, arguments.notices, arguments.evaluator, package / CLOSURE)
        write_manifest(package / CLOSURE, version)
        publish_folder(package, output, archive, checksum)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True)
    parser.add_argument("--evaluator", type=Path, required=True)
    parser.add_argument("--bundle-version", help="default: the version of piglor-gateway")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("output", type=Path)
    try:
        assemble(parser.parse_args(argv))
    except (PackageError, OSError) as error:
        print(f"package_gateway.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
