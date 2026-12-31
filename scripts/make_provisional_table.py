#!/usr/bin/env python3
"""Make the provisional release table of a measurement build for the release VMs.

Usage:
  make_provisional_table.py --release-trust-local F --release-trust-air-gapped F \\
      --row-writer F --evaluator D --notices D --output D

Run it on the build computer, which runs Linux, from a clean checkout of the commit to build.
The two release trust files are the public anchors of the trial keys, made with the signing
tool; no private key is read or made here. ``--row-writer`` is the built
``release_table_rows`` example of ``pos-conformance``.

``<output>/table`` is the provisional table and ``<output>/closure`` the Air-Gapped bundle
closure that it names. ``release_build.py build --measurement`` builds and packages from them.
Every record is marked provisional: the release generator and the release tree check refuse
it, and no build of it is approved.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import epf1_budgets_ci as measurement
import make_release_table as make
import package_gateway
import release_table


def anchors_of(options: argparse.Namespace) -> dict:
    """The two release trust files, held to the rules of the release generator."""
    paths = (options.release_trust_local, options.release_trust_air_gapped)
    anchors = {
        mode: make.read(path, f"{mode} release trust file", tomllib.loads)
        for mode, path in zip(make.MODES, paths)
    }
    problems = []
    for mode, anchor in anchors.items():
        schema = make.ANCHOR_SCHEMAS[mode]
        problems += make.schema_problems(schema, anchor, f"{mode} release trust")
    make.refuse_any(problems)
    make.refuse_any(make.anchor_problems(anchors))
    return anchors


def provisional(options: argparse.Namespace) -> Path:
    """Write the output directory and return it; a refused run leaves none."""
    anchors = anchors_of(options)
    output = options.output.resolve()
    if output.exists():
        raise make.Refused(f"the output {output} already exists")
    if output.is_relative_to(measurement.ROOT):
        raise make.Refused("the output must be outside the source tree")
    tree = measurement.git("rev-parse", "HEAD^{tree}")
    make.refuse_any(make.SourceTree(measurement.ROOT, tree).checkout_problems())
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        work = Path(scratch) / "made"
        work.mkdir()
        writer = str(options.row_writer.resolve())
        measurement.write_measurement_input(
            work, writer, options.notices, options.evaluator, anchors
        )
        work.rename(output)
    return output


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in (
        "release-trust-local", "release-trust-air-gapped", "row-writer", "evaluator",
        "notices", "output",
    ):
        parser.add_argument(f"--{name}", type=Path, required=True)
    try:
        output = provisional(parser.parse_args(arguments))
    except (
        make.Refused,
        release_table.WriterFailed,
        package_gateway.PackageError,
        subprocess.CalledProcessError,
        OSError,
    ) as error:
        print(f"make_provisional_table.py: {error}", file=sys.stderr)
        return 1
    manifest = (output / "closure" / "manifest.json").read_bytes()
    print(f"provisional table: {output / 'table'}")
    print(f"closure: {output / 'closure'}")
    print(f"closure digest: {package_gateway.blake3(manifest).hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
