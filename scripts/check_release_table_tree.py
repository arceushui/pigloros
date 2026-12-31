#!/usr/bin/env python3
"""Check a release table input against the reviewed source tree.

The Rust build checks the input's files, digests and table rules, and does not
read Git. Run this before a release build for what needs the repository:

- the manifest's ``source_tree_id`` is the tree of the reviewed commit;
- the two deterministic dossiers carry the same failure-policy item, at the
  manifest's path;
- the reviewed tree holds a regular file (mode ``100644``) with that Git blob ID
  at that path, and its bytes are the input's copy of the document;
- field 7 of each deterministic EPF1 is the reviewed tree's
  ``SOCIETY_AREA_DRIVER_ORDER_V1``;
- no EPF1 carries the mark of a provisional record, unless ``--measurement``
  says the input is that of a measurement build.

Usage: check_release_table_tree.py --input DIR --commit REV [--repo PATH] [--measurement]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from epf1_budget_tool import RunFailed, cbor_item
from release_table import MEASUREMENT_MARKER

MANIFEST = "release-table.json"
BLOCK = "pigloros-release-row"
DETERMINISTIC = ("deterministic-local-v1", "deterministic-air-gapped-v1")
REGULAR_FILE_MODE = "100644"
# The source that states the Driver order, and the EPF1 field that names it.
DRIVER_SOURCE = "plugins/society/src/area.rs"
DRIVER_ORDER_FIELD = 7


class Rejected(Exception):
    """The input does not match the reviewed tree."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


def git(repo: Path, *args: str) -> bytes:
    command = [
        "git",
        "-C",
        str(repo),
        "--no-replace-objects",
        "--literal-pathspecs",
        *args,
    ]
    return subprocess.run(command, check=True, capture_output=True).stdout


def input_file(directory: Path, name: str) -> bytes:
    require(Path(name).name == name, f"{name!r} is not a plain file name")
    return (directory / name).read_bytes()


def dossier_item(text: str) -> dict[str, str]:
    """Return the failure-policy item of the one release row block."""
    framed = f"\n{text}\n"
    require(framed.count(BLOCK) == 1, "a dossier needs exactly one release row block")
    _, opened, rest = framed.partition(f"\n```{BLOCK}\n")
    block, closed, _ = rest.partition("\n```\n")
    require(bool(opened and closed), "a dossier has no complete release row block")
    return json.loads(block)["failure_policy"]


def row_file(manifest: dict, profile_id: str, key: str) -> str:
    """Return the file name one row gives under ``key``."""
    names = [row[key] for row in manifest["rows"] if row["profile_id"] == profile_id]
    require(len(names) == 1, f"the manifest needs one {profile_id} row")
    return names[0]


def deterministic_item(directory: Path, manifest: dict) -> dict[str, str]:
    """Return the item both deterministic dossiers carry."""
    items = []
    for profile_id in DETERMINISTIC:
        name = row_file(manifest, profile_id, "dossier")
        items.append(dossier_item(input_file(directory, name).decode("utf-8")))
    require(items[0] == items[1], "the deterministic dossiers carry different items")
    return items[0]


def tree_blob(repo: Path, tree: str, path: str) -> str:
    """Return the ID of the regular file the tree holds at exactly this path."""
    listing = git(repo, "ls-tree", "-z", "--full-tree", tree, "--", path)
    entries = [entry for entry in listing.split(b"\0") if entry]
    require(len(entries) == 1, f"the reviewed tree has no single entry at {path!r}")
    header, _, name = entries[0].partition(b"\t")
    mode, kind, object_id = header.decode("ascii").split(" ")
    require(name == path.encode("utf-8"), f"the reviewed tree has no file at {path!r}")
    require(
        (mode, kind) == (REGULAR_FILE_MODE, "blob"),
        f"{path!r} is not a regular file of mode {REGULAR_FILE_MODE}",
    )
    return object_id


def driver_order(source: str) -> list[str]:
    """Return ``SOCIETY_AREA_DRIVER_ORDER_V1`` as the text of ``area.rs`` states it."""
    names = dict(re.findall(r'Self::(\w+) => "([a-z-]+-driver)"', source))
    constant = re.search(
        r"const SOCIETY_AREA_DRIVER_ORDER_V1:[^=]*=\s*\[(.*?)\];", source, re.DOTALL
    )
    variants = re.findall(r"SocietyArea::(\w+)\.driver_name\(\)", constant[1]) if constant else []
    require(
        bool(variants) and set(variants) <= set(names),
        f"the reviewed tree's {DRIVER_SOURCE} states no Driver order",
    )
    return [names[variant] for variant in variants]


def stated_driver_order(directory: Path, name: str) -> object:
    """Return field 7 of the EPF1 record in the file ``name``."""
    try:
        record, _ = cbor_item(input_file(directory, name))
        return record[DRIVER_ORDER_FIELD]
    except (RunFailed, IndexError, TypeError) as error:
        raise Rejected(f"{name!r} is not an EPF1 record") from error


def check_driver_order(directory: Path, repo: Path, tree: str, manifest: dict) -> None:
    object_id = tree_blob(repo, tree, DRIVER_SOURCE)
    expected = driver_order(git(repo, "cat-file", "blob", object_id).decode("utf-8"))
    for profile_id in DETERMINISTIC:
        require(
            stated_driver_order(directory, row_file(manifest, profile_id, "epf1")) == expected,
            f"{profile_id}: EPF1 field 7 is not the reviewed tree's Driver order {expected}",
        )


def check_no_measurement_record(directory: Path, manifest: dict) -> None:
    for row in manifest["rows"]:
        require(
            MEASUREMENT_MARKER.encode("ascii") not in input_file(directory, row["epf1"]),
            f"{row['epf1']!r} is a provisional measurement record",
        )


def check(directory: Path, repo: Path, commit: str, measurement: bool = False) -> None:
    manifest = json.loads(input_file(directory, MANIFEST))
    revision = f"{commit}^{{tree}}"
    tree = git(repo, "rev-parse", "--verify", "--end-of-options", revision).decode("ascii").strip()
    require(
        manifest["source_tree_id"] == tree,
        f"source_tree_id is not the tree of {commit}: {tree}",
    )
    document = manifest["failure_policy"]
    item = deterministic_item(directory, manifest)
    require(item["path"] == document["path"], "the dossier path is not the manifest path")
    require(document["git_mode"] == REGULAR_FILE_MODE, "the manifest git_mode is not 100644")
    object_id = tree_blob(repo, tree, item["path"])
    require(item["git_blob_id"] == object_id, f"git_blob_id is not the tree's blob: {object_id}")
    require(
        git(repo, "cat-file", "blob", object_id) == input_file(directory, document["file"]),
        "the input document is not the reviewed tree's file",
    )
    check_driver_order(directory, repo, tree, manifest)
    if not measurement:
        check_no_measurement_record(directory, manifest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, type=Path, help="release table directory")
    parser.add_argument("--commit", required=True, help="reviewed commit")
    parser.add_argument("--repo", default=Path("."), type=Path, help="repository of the commit")
    parser.add_argument(
        "--measurement",
        action="store_true",
        help="the input of a measurement build, whose records are provisional",
    )
    args = parser.parse_args(argv)
    try:
        check(args.input, args.repo, args.commit, args.measurement)
    except subprocess.CalledProcessError as error:
        reason = error.stderr.decode("utf-8", errors="replace").strip()
    except (Rejected, OSError, KeyError, TypeError, ValueError) as error:
        reason = str(error)
    else:
        print("release table input matches the reviewed tree")
        return 0
    print(f"release table input rejected: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
