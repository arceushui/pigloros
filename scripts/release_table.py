#!/usr/bin/env python3
"""The one writer of a release table input directory.

``make_release_table.py`` uses it for the release, and ``epf1_budgets_ci.py`` for
the provisional table of a measurement run. It chooses no value of its own: each
caller states the EPF1 fields, the anchors and the dossier texts.

The row writer is the built ``release_table_rows`` example of ``pos-conformance``.
It encodes the EPF1 files, and it checks a finished directory with the rules of
the release build.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from package_gateway import FAILURE_POLICY

MANIFEST = "release-table.json"
BLOCK = "pigloros-release-row"
# The artifact rule that marks a provisional record. A release record never holds it.
MEASUREMENT_MARKER = "provisional-measurement-only"
# The Drivers of the launch release, in the order the deterministic rows name them.
LAUNCH_DRIVERS = ("society-area-a-driver", "society-area-b-driver", "society-area-c-driver")
# The file name, profile ID and scope of each row, as the row writer names them.
ROWS = (
    ("live-local", "live-local-v1", "local"),
    ("live-air-gapped", "live-air-gapped-v1", "air-gapped"),
    ("replay-local", "replay-v1", "local"),
    ("replay-air-gapped", "replay-v1", "air-gapped"),
    ("deterministic-local", "deterministic-local-v1", "local"),
    ("deterministic-air-gapped", "deterministic-air-gapped-v1", "air-gapped"),
)


class WriterFailed(Exception):
    """The row writer refused its input or the finished table."""


def run_writer(writer: str, *arguments: str) -> None:
    done = subprocess.run([writer, *arguments], capture_output=True, text=True, errors="replace")
    if done.returncode != 0:
        reason = done.stderr.strip() or f"exit status {done.returncode}"
        raise WriterFailed(f"the row writer's {arguments[0]} failed: {reason}")


def write_epf1s(writer: str, directory: Path, values: dict) -> None:
    """Write one EPF1 file per row into ``directory``.

    ``values`` is the row writer's input: ``source_tree_id``,
    ``air_gapped_closure_digest``, ``failure_policy_digest`` and, by row name,
    the ``rows``.
    """
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as stated:
        json.dump(values, stated)
        stated.flush()
        run_writer(writer, "write", str(directory), stated.name)


def check_table(writer: str, directory: Path) -> None:
    """Load the finished directory with the rules of the release build."""
    run_writer(writer, "check", str(directory.resolve()))


def dossier_block(
    profile_id: str, scope: str, operator_public_key: str, failure_item: dict | None
) -> str:
    """The one machine-readable block of a dossier, fenced."""
    item = {
        "profile_id": profile_id,
        "scope": scope,
        "signing_key_id": "deployment-operator",
        "signing_root_version": 1,
        "operator_public_key": operator_public_key,
    }
    if failure_item is not None:
        item["failure_policy"] = failure_item
    return f"```{BLOCK}\n{json.dumps(item, indent=2)}\n```\n"


def write_table(
    directory: Path,
    tree: str,
    anchors: dict,
    failure_item: dict,
    document: bytes,
    texts: dict[str, str],
) -> None:
    """Write the manifest, the dossiers and the failure-policy copy.

    ``anchors`` holds, by scope, the ``policy_id``, ``operator_public_key`` and
    ``genesis_tps1_digest``; ``texts`` holds each row's dossier without its block.
    The two deterministic dossiers carry ``failure_item``.
    """
    name = Path(FAILURE_POLICY).name
    (directory / name).write_bytes(document)
    rows = []
    for row, profile_id, scope in ROWS:
        item = failure_item if profile_id.startswith("deterministic-") else None
        block = dossier_block(profile_id, scope, anchors[scope]["operator_public_key"], item)
        (directory / f"{row}.md").write_bytes(f"{texts[row]}\n{block}".encode("utf-8"))
        rows.append(
            {"profile_id": profile_id, "scope": scope, "epf1": f"{row}.epf1", "dossier": f"{row}.md"}
        )
    manifest = {
        "source_tree_id": tree,
        "local_anchor": anchors["local"],
        "air_gapped_anchor": anchors["air-gapped"],
        "failure_policy": {"file": name, "path": FAILURE_POLICY, "git_mode": "100644"},
        "rows": rows,
    }
    (directory / MANIFEST).write_bytes((json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
