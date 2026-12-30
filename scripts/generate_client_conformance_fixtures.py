#!/usr/bin/env python3
"""Generate the client conformance cases, their rules and their expected outcomes.

Every expected outcome is written here by hand from the case's description and encoded by the
deterministic CBOR encoder below. It runs neither a Gateway nor a client, and shares no code
with the transcript checker that it is compared with.

Run without arguments to write the files, or with --check to verify them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "fixtures/client-conformance"

CLIENTS = ["command-line", "web"]
MODES = ["local", "air-gapped"]
REQUEST_FIELDS = {"createExport": ["/include"], "createPreference": ["/weights"]}

WEIGHTS = {
    "/weights": [
        {"dimension": "nature", "weight_micro": 800_000},
        {"dimension": "cost", "weight_micro": -400_000},
    ]
}
INCLUDE = {"/include": ["events", "revisions"]}


def operation(name: str, status: int, fields: dict, code: str | None = None) -> dict:
    """One state-changing operation of an expected outcome."""
    entry = {"operation": name, "status": status, "fields": fields}
    return entry if code is None else {**entry, "code": code}


ON_DEMAND = "a real Gateway cannot be made to give this answer on demand"

# The main path runs against a real Gateway. Its expected outcome holds the person and body
# ids of each run's setup files, so the test derives it and no fixture holds its bytes.
MAIN_PATH_RULES = {
    "format": "pigloros.client-fixture-rules.v1",
    "peer": "real-gateway",
    "request_fields": {
        "createScenarioRoom": ["/descriptor"],
        "createPreference": ["/weights"],
        "createOptionSpec": ["/options"],
        "createDecisionPreview": ["/profile_id"],
        "submitSimulatedAction": [
            "/observed_seq",
            "/payload/action_kind",
            "/payload/params",
            "/payload/catalogue_version",
            "/payload/tick",
        ],
        "createEnsemble": ["/conditions", "/horizon_ticks", "/measures", "/profile_id"],
        "createExport": ["/include"],
    },
    "drop": [],
    "label": ["entity_id", "governance_ref", "privacy_export_ref", "target_entity_id"],
    "refused_reads": [],
}

# id, why it is a stand-in, the operations and the refused reads of the expected outcome.
CASES = [
    (
        "denied",
        ON_DEMAND,
        [operation("createPreference", 403, WEIGHTS, "unauthorized")],
        [],
    ),
    (
        "revoked",
        "the refusal is isolated from the person keys that a real revocation needs; "
        "the main path covers it on a real Gateway",
        [operation("createExport", 403, INCLUDE, "revoked")],
        [],
    ),
    (
        "lost-answer",
        "the recorder drops one answer, and the stand-in answers the retry",
        [operation("createPreference", 201, WEIGHTS)],
        [],
    ),
    (
        "unsupported-version",
        ON_DEMAND,
        [operation("createExport", 400, INCLUDE, "unsupported-version")],
        [],
    ),
    (
        "erased",
        ON_DEMAND,
        [operation("createPreference", 201, WEIGHTS)],
        [{"operation": "getPreferenceRevision", "status": 410, "code": "deleted"}],
    ),
]

# Required client failures that no case covers yet.
NOT_COVERED = ["incomplete-fork", "missing-artifact"]

LIMITATIONS = [
    "The stand-in answers are the contract's examples, with the Session, the authoring "
    "context and the mode identity of the case's mode. They prove nothing about the Gateway.",
    "A stand-in case blocks no network route of a client, so it says nothing about "
    "Air-Gapped network use.",
    "A transcript does not show what a client displays; each client's own tests cover that.",
]


def head(major: int, value: int) -> bytes:
    """The shortest CBOR head of `major` with `value`."""
    if value < 24:
        return bytes([major << 5 | value])
    for extra, width in enumerate((1, 2, 4, 8)):
        if value < 1 << (8 * width):
            return bytes([major << 5 | (24 + extra)]) + value.to_bytes(width, "big")
    raise ValueError("too large for CBOR")


def cbor(value: object) -> bytes:
    """Deterministic CBOR of the JSON values an outcome holds: map keys by encoded bytes."""
    if isinstance(value, bool) or value is None:
        return {False: b"\xf4", True: b"\xf5", None: b"\xf6"}[value]
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, str):
        data = value.encode("utf-8")
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(each) for each in value)
    if isinstance(value, dict):
        pairs = sorted((cbor(name), cbor(member)) for name, member in value.items())
        return head(5, len(pairs)) + b"".join(name + member for name, member in pairs)
    raise TypeError(f"an outcome holds no {type(value).__name__}")


def pretty(value: object) -> bytes:
    return (json.dumps(value, indent=1) + "\n").encode("utf-8")


def rules(peer: str, refused_reads: list) -> dict:
    return {
        "format": "pigloros.client-fixture-rules.v1",
        "peer": peer,
        "request_fields": REQUEST_FIELDS,
        "drop": [],
        "label": [],
        "refused_reads": refused_reads,
    }


def files() -> dict[str, bytes]:
    """Every generated file, by its path under the output folder."""
    generated = {"main-path/rules.json": pretty(MAIN_PATH_RULES)}
    listed = [
        {
            "id": "main-path",
            "peer": "real-gateway",
            "clients": CLIENTS,
            "modes": MODES,
            "expected_outcome": "derived by the test from the ids of its setup files",
        }
    ]
    for name, reason, operations, refused_reads in CASES:
        outcome = {
            "format": "pigloros.client-outcome.v1",
            "operations": operations,
            "events": [],
            "claims": [],
            "refused_reads": refused_reads,
        }
        generated[f"{name}/rules.json"] = pretty(rules("stand-in", refused_reads))
        generated[f"{name}/outcome.cbor"] = cbor(outcome)
        listed.append(
            {
                "id": name,
                "peer": "stand-in",
                "stand_in_reason": reason,
                "clients": CLIENTS,
                "modes": MODES,
            }
        )
    generated["cases.json"] = pretty(
        {
            "format": "pigloros.client-cases.v1",
            "subject_adapter": "exported-artifact",
            "cases": listed,
            "not_covered": NOT_COVERED,
            "limitations": LIMITATIONS,
        }
    )
    return generated


def main(arguments: list[str] | None = None, output: Path = OUTPUT) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the committed files")
    check = parser.parse_args(arguments).check
    stale = []
    for relative, content in files().items():
        path = output / relative
        if not check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        elif not path.is_file() or path.read_bytes() != content:
            stale.append(relative)
    if stale:
        print(f"stale client conformance files: {', '.join(stale)}", file=sys.stderr)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
