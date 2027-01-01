#!/usr/bin/env python3
"""Generate the client conformance cases, their rules and their expected outcomes.

Every expected outcome is written here by hand from the case's description, with the Events of
a case copied from the contract examples that its stand-in serves, and encoded by the
deterministic CBOR encoder below. It runs neither a Gateway nor a client, and shares no code
with the transcript checker that it is compared with.

Run without arguments to write the files, or with --check to verify them.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "fixtures/client-conformance"
EXAMPLES = ROOT / "contracts/gateway/v1/examples"

CLIENTS = ["command-line", "web"]
MODES = ["local", "air-gapped"]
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
    if isinstance(value, float):
        for major, form in ((b"\xf9", ">e"), (b"\xfa", ">f")):
            try:
                packed = struct.pack(form, value)
            except OverflowError:
                continue
            if struct.unpack(form, packed)[0] == value:
                return major + packed
        return b"\xfb" + struct.pack(">d", value)
    if isinstance(value, str):
        data = value.encode("utf-8")
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(each) for each in value)
    if isinstance(value, dict):
        pairs = sorted((cbor(name), cbor(member)) for name, member in value.items())
        return head(5, len(pairs)) + b"".join(name + member for name, member in pairs)
    raise TypeError(f"an outcome holds no {type(value).__name__}")


REQUEST_FIELDS = {
    "createPreference": ["/weights"],
    "createEnsemble": ["/conditions", "/horizon_ticks", "/measures"],
    "createExport": ["/include"],
}


def weights(*chosen: tuple[str, int]) -> dict:
    return {"/weights": [{"dimension": name, "weight_micro": value} for name, value in chosen]}


WEIGHTS = weights(("nature", 800_000), ("cost", -400_000))
INCLUDE = {"/include": ["events", "revisions", "ensemble"]}
SOCIETY = "01JC0GATEWAYW90S0C1ETY0001"


def condition(label: str, name: str, value_micro: int) -> dict:
    change = {
        "ordinal": 0,
        "effective_tick": 2,
        "target_entity_id": SOCIETY,
        "field": "signal_a",
        "operation": "set",
        "value_micro": value_micro,
    }
    return {"label": label, "condition": name, "interventions": [change]}


COMPARISON = {
    "/conditions": [
        condition("Ordinary", "ordinary", 250_000),
        condition("Adversarial", "adversarial", -750_000),
    ],
    "/horizon_ticks": 3,
    "/measures": [],
}


def operation(name: str, status: int, fields: dict | None = None, code: str | None = None) -> dict:
    """One state-changing operation of an expected outcome."""
    entry = {"operation": name, "status": status}
    if code is not None:
        entry["code"] = code
    if fields:
        entry["fields"] = fields
    return entry


# What both clients send to reach a comparison of two Forks.
TO_A_COMPARISON = [
    operation("createScenarioRoom", 201),
    operation("createPreference", 201, weights(("nature", 800_000))),
    operation("createOptionSpec", 201),
    operation("createDecisionPreview", 202),
    operation("createEnsemble", 202, COMPARISON),
]


def claims(state: str, replay_claim: str) -> list:
    """The states the clients read; each names the operation that first answered with its id."""
    return [
        {"operation": "getDecisionPreview", "of": 3, "state": "committed"},
        {"operation": "getEnsemble", "of": 4, "state": state, "replay_claim": replay_claim},
    ]


def events(*names: str) -> list:
    """The Events of the named examples, as an outcome orders them."""
    found = {}
    for name in names:
        body = json.loads((EXAMPLES / f"{name}.json").read_bytes())["response"]["body"]
        for event in body["events"]:
            found[event["id"]] = event
    entries = [
        (event["seq"], {"event_type": event["event_type"], "payload": event["payload"]})
        for event in found.values()
    ]
    return [entry for _, entry in sorted(entries, key=lambda each: (each[0], cbor(each[1])))]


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
        "createReplay": ["/reproducibility_class", "/profile_id", "/minimum_replay_claim"],
    },
    "drop": [],
    "label": ["entity_id", "governance_ref", "privacy_export_ref", "target_entity_id"],
    "refused_reads": [],
}

# Why no real Gateway gives a stand-in case its answer. A case without a reason runs on one.
STAND_IN_REASONS = {
    "unsupported-version": "neither client can be told to send a version that the Gateway "
    "does not support, so only a stand-in can answer that one is not supported",
    "erased": "a real Gateway can answer this, on a host with resident keys and an erasure "
    "driver; the case has not been built there, because the erasure ends on its own time and "
    "makes the web client read everything again",
    "incomplete-fork": "a Fork ends incomplete only when the Fork worker cannot finish it, "
    "and the client test hosts give no way to make a real worker stop part-way",
    "missing-artifact": "a Fork fails for a missing artifact only when a file it needs is "
    "gone from the host, and the client test hosts give no way to remove one",
    "missing-artifact-replay": "the hosts of the failure cases install no replay-v1 profile, "
    "so a real Gateway there refuses the Replay before it looks for any file",
}
# Why a client that a case leaves out cannot meet it.
NOT_MET: dict[str, dict[str, str]] = {}


def case(name: str, operations: list, **seen: list) -> tuple[str, dict]:
    """One failure case and the expected outcome its description gives."""
    outcome = {"events": [], "claims": [], "refused_reads": [], **seen}
    return name, {"format": "pigloros.client-outcome.v1", "operations": operations, **outcome}


CASES = [
    case("denied", [operation("createPreference", 403, WEIGHTS, "unauthorized")]),
    case(
        "revoked",
        [operation("revokeConsent", 201), operation("createExport", 403, INCLUDE, "revoked")],
    ),
    case("lost-answer", [operation("createExport", 202, INCLUDE)]),
    case(
        "unsupported-version",
        [operation("createExport", 400, INCLUDE, "unsupported-version")],
    ),
    case(
        "erased",
        [operation("createPreference", 201, WEIGHTS)],
        refused_reads=[{"operation": "getPreferenceRevision", "status": 410, "code": "deleted"}],
    ),
    case(
        "incomplete-fork",
        TO_A_COMPARISON,
        events=events("pagination-first-page", "events-counterfactual-fork"),
        claims=claims("incomplete", "structural-only"),
    ),
    case(
        "missing-artifact",
        TO_A_COMPARISON,
        events=events("pagination-first-page"),
        claims=claims("failed", "unverifiable-artifacts-missing"),
    ),
    case(
        "missing-artifact-replay",
        [operation("createReplay", 409, code="artifact-missing")],
        # Both clients read the export for its manifest digest before they ask.
        claims=[{"operation": "getExport", "of": None, "state": "exported", "replay_claim": "exact"}],
    ),
]

LIMITATIONS = [
    "The stand-in answers are the contract's examples, some with a failure code, a state or "
    "the mode identity of the case changed. They prove nothing about the Gateway.",
    "The stand-in's Air-Gapped authoring context is the contract's example with a governance "
    "record id put in: the example names none, and a Scenario Room without one is not a valid "
    "request.",
    "A stand-in case blocks no network route of a client, so it says nothing about "
    "Air-Gapped network use.",
    "A transcript does not show what a client displays; each client's own tests cover that.",
    "An outcome keeps the state and the claim of a Replay, not what it verified. The main-path "
    "tests require the clients to be told that the Replay reproduced the Timeline exactly.",
]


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
    for name, outcome in CASES:
        reason = STAND_IN_REASONS.get(name)
        peer = "real-gateway" if reason is None else "stand-in"
        generated[f"{name}/rules.json"] = pretty(rules(peer, outcome["refused_reads"]))
        generated[f"{name}/outcome.cbor"] = cbor(outcome)
        not_met = NOT_MET.get(name, {})
        entry = {
            "id": name,
            "peer": peer,
            "clients": [client for client in CLIENTS if client not in not_met],
            "modes": MODES,
        }
        if reason is not None:
            entry["stand_in_reason"] = reason
        if not_met:
            entry["not_met"] = not_met
        listed.append(entry)
    generated["cases.json"] = pretty(
        {
            "format": "pigloros.client-cases.v1",
            "subject_adapter": "exported-artifact",
            "cases": listed,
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
