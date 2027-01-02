#!/usr/bin/env python3
"""Build the release bundle of a reviewed commit with its release table, and record how.

Usage:
  release_build.py closure --notices D --evaluator D --output D
  release_build.py build --table D --closure D --notices D --evaluator D --output D
                         [--measurement]

Run it on the build computer, from a clean checkout of the commit, with ``--output`` and the
inputs outside it. ``--notices`` is the ``third-party-notices`` artifact of the commit and
``--evaluator`` the folder of ``package-reference-evaluator.sh``.

The release table names the Air-Gapped bundle closure, so a release takes two passes.
``closure`` writes that closure alone; it needs no build and no table. Its digest goes into the
table (``make_release_table.py --closure-manifest <output>/manifest.json``). ``build`` then
checks the table against the commit, builds ``piglor-gateway`` with it by the commands of the
CI release job, packages it and verifies the bundle. It removes the program of an earlier build
first and refuses a program that does not hold the table's records, and a bundle whose closure
is not that of the first pass. ``<output>`` holds the bundle, its archive and
``provenance.json``, which also holds the output of the table check.

Both passes need a checkout with no changed file and no untracked file that a ``.gitignore``
of the tree does not name.

``--measurement`` builds from a provisional table of ``make_provisional_table.py``, whose
``closure`` folder is then ``--closure``. Such a build is never approved.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

import check_release_table_tree as tree_check
import make_release_table as make
import package_gateway
from package_web import sbom

ROOT = Path(__file__).resolve().parent.parent
TARGET = "x86_64-unknown-linux-gnu"
# The two commands of the CI release job.
BUILD_COMMAND = ("cargo", "build", "--locked", "--release", "--bin", "piglor-gateway")
METADATA_COMMAND = (
    "cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET,
)
TABLE_VARIABLE = "PIGLOROS_RELEASE_TABLE_DIR"
# The variables of the caller's shell that change what is built.
RECORDED_VARIABLES = (
    "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR", "CC", "CFLAGS",
    "RUSTC", "RUSTC_WRAPPER", "RUSTFLAGS",
)
# Every setting of the release profile is recorded too.
RECORDED_PREFIX = "CARGO_PROFILE_RELEASE_"
CLOSURE_ROW = "deterministic-air-gapped-v1"


def execute(command: tuple[str, ...], environment: dict | None = None) -> str:
    """Run ``command`` in the source tree; returns its output.

    With an ``environment`` the command is the build: its output goes to the terminal.
    """
    done = subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        env=environment,
        stdout=None if environment else subprocess.PIPE,
        text=True,
    )
    return done.stdout or ""


def git(*arguments: str) -> str:
    return tree_check.git(ROOT, *arguments).decode("utf-8").strip()


def clean_commit() -> tuple[str, str]:
    """The commit and tree of the checkout, refused if it is not exactly that commit."""
    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    make.refuse_any(make.SourceTree(ROOT, tree).checkout_problems())
    # An untracked file anywhere can change what is built, also one that only this
    # computer's own exclude lists hide.
    untracked = git("ls-files", "--others", "--exclude-per-directory=.gitignore")
    make.refuse_any(
        [f"the checkout is not the source tree: {name}" for name in untracked.splitlines()]
    )
    return commit, tree


def new_output(output: Path) -> Path:
    output = output.resolve()
    if output.exists():
        raise make.Refused(f"the output {output} already exists")
    if output.is_relative_to(ROOT):
        raise make.Refused("the output must be outside the source tree")
    return output


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def closure(options: argparse.Namespace) -> None:
    output = new_output(options.output)
    clean_commit()
    metadata = json.loads(execute(METADATA_COMMAND))
    version = sbom(metadata, package_gateway.PROGRAM)["metadata"]["component"]["version"]
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        made = Path(scratch) / "closure"
        package_gateway.copy_members(ROOT, options.notices, options.evaluator, made)
        package_gateway.write_manifest(made, version)
        made.rename(output)
    manifest = (output / package_gateway.MANIFEST).read_bytes()
    print(f"closure manifest: {output / package_gateway.MANIFEST}")
    print(f"closure digest: {package_gateway.blake3(manifest).hex()}")


def refuse_another_closure(table: Path, manifest: bytes) -> None:
    """Refuse, before the build, a table that names another Air-Gapped closure."""
    rows = json.loads((table / "release-table.json").read_bytes())["rows"]
    named = [row["epf1"] for row in rows if row["profile_id"] == CLOSURE_ROW]
    rule = f"air-gapped-closure-v1:{package_gateway.blake3(manifest).hex()}".encode("ascii")
    if len(named) != 1 or rule not in (table / named[0]).read_bytes():
        raise make.Refused("the release table does not name this closure")


def checked_table(table: Path, commit: str, measurement: bool) -> str:
    """What ``check_release_table_tree.py`` prints for the table; refused if it rejects it."""
    arguments = ["--input", str(table), "--repo", str(ROOT), "--commit", commit]
    arguments += ["--measurement"] if measurement else []
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = tree_check.main(arguments)
    if code:
        raise make.Refused(err.getvalue().strip())
    return out.getvalue().strip()


def refuse_another_table(program: Path, table: Path) -> None:
    """Refuse a program that does not hold every record of the table."""
    if not program.is_file():
        raise make.Refused(f"the build left no program at {program}")
    built = program.read_bytes()
    missing = [each.name for each in sorted(table.glob("*.epf1")) if each.read_bytes() not in built]
    if missing:
        raise make.Refused(f"{program} does not hold {', '.join(missing)} of the table")


def provenance(commit: str, tree: str, table: Path, measurement: bool) -> dict:
    """What the build was made from, and by what."""
    return {
        "built_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "commit": commit,
        "source_tree_id": tree,
        "measurement": measurement,
        "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
        "cargo_config_sha256": sha256(ROOT / ".cargo/config.toml"),
        "rustc": execute(("rustc", "--version", "--verbose")),
        "cargo": execute(("cargo", "--version")),
        "os_release": Path("/etc/os-release").read_text(encoding="utf-8"),
        "machine": platform.machine(),
        "environment": {
            **{name: os.environ.get(name) for name in RECORDED_VARIABLES},
            **{
                name: value
                for name, value in os.environ.items()
                if name.startswith(RECORDED_PREFIX)
            },
        },
        "commands": [
            f"{TABLE_VARIABLE}={table} {' '.join(BUILD_COMMAND)}",
            " ".join(METADATA_COMMAND),
        ],
        "table_blake3": {
            path.name: package_gateway.member(path)["blake3"] for path in sorted(table.iterdir())
        },
    }


def build(options: argparse.Namespace) -> None:
    output = new_output(options.output)
    commit, tree = clean_commit()
    table = options.table.resolve()
    stated = (options.closure / package_gateway.MANIFEST).read_bytes()
    version = json.loads(stated)["bundle_version"]
    checked = checked_table(table, commit, options.measurement)
    refuse_another_closure(table, stated)
    record = provenance(commit, tree, table, options.measurement)
    record["tree_check"] = checked
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    program = target / "release" / package_gateway.PROGRAM
    program.unlink(missing_ok=True)
    # Named, so that no cargo configuration puts the program elsewhere.
    environment = {**os.environ, "CARGO_TARGET_DIR": str(target), TABLE_VARIABLE: str(table)}
    execute(BUILD_COMMAND, environment)
    refuse_another_table(program, table)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        made = Path(scratch) / "release"
        made.mkdir()
        metadata = Path(scratch) / "metadata.json"
        metadata.write_text(execute(METADATA_COMMAND), encoding="utf-8")
        package = made / f"pigloros-gateway-{version}"
        package_gateway.assemble(
            argparse.Namespace(
                gateway=program,
                metadata=metadata,
                notices=options.notices,
                evaluator=options.evaluator,
                bundle_version=version,
                root=ROOT,
                output=package,
            )
        )
        if (package / package_gateway.CLOSURE / package_gateway.MANIFEST).read_bytes() != stated:
            raise make.Refused("the packaged closure is not the closure of the first pass")
        execute(
            (
                str(package / package_gateway.PROGRAM),
                "verify-bundle",
                str(package / package_gateway.CLOSURE),
            )
        )
        record["closure_manifest_blake3"] = package_gateway.blake3(stated).hex()
        record["binary_sha256"] = sha256(package / package_gateway.PROGRAM)
        record["bundle_sha256"] = sha256(package.with_name(f"{package.name}.tar.gz"))
        record["gateway_version"] = execute(
            (str(package / package_gateway.PROGRAM), "version")
        ).strip()
        text = json.dumps(record, indent=2, sort_keys=True) + "\n"
        (made / "provenance.json").write_text(text, encoding="utf-8")
        made.rename(output)
    print(checked)
    print(f"release: {output}")
    print(f"binary SHA-256: {record['binary_sha256']}")
    print(f"bundle SHA-256: {record['bundle_sha256']}")


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    first = commands.add_parser("closure", help="write the Air-Gapped bundle closure")
    second = commands.add_parser("build", help="build and package with the release table")
    second.add_argument("--table", type=Path, required=True)
    second.add_argument("--closure", type=Path, required=True)
    second.add_argument("--measurement", action="store_true", help="the table is provisional")
    for command in (first, second):
        for name in ("notices", "evaluator", "output"):
            command.add_argument(f"--{name}", type=Path, required=True)
    options = parser.parse_args(arguments)
    try:
        (closure if options.command == "closure" else build)(options)
    except (
        make.Refused,
        tree_check.Rejected,
        package_gateway.PackageError,
        subprocess.CalledProcessError,
        OSError,
        KeyError,
        TypeError,
        ValueError,
    ) as error:
        print(f"release_build.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
