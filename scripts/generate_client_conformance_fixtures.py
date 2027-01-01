#!/usr/bin/env python3
"""Generate the client conformance cases, their rules and their expected outcomes.

Every expected outcome is written here by hand from the case's description, with the Events of
a case copied from the contract examples that its stand-in serves, and encoded by the
deterministic CBOR encoder below. It runs neither a Gateway nor a client, and shares no code
with the transcript checker that it is compared with.

The same cases are grouped into the seven fixture families of the test corpus from which the
evaluator reports on a client: for each family the schema, the payload and the record of the
expected outcomes. The record of the positive family is not written: it holds the main path,
whose expected outcome each run derives.

Run without arguments to write the files, or with --check to verify them.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_report  # noqa: E402
import generate_pmf1_golden_vectors as golden  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts/gateway/v1/openapi.json"
OUTPUT = ROOT / "fixtures/client-conformance"
# The schema digests that the client corpus's executor declaration pins.
DIGESTS = ROOT / "crates/pos-reference/src/client_family/schema_digests.rs"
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
    if isinstance(value, bytes):
        return head(2, len(value)) + value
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
    "createReplay": ["/reproducibility_class", "/profile_id", "/minimum_replay_claim"],
}


def weights(*chosen: tuple[str, int]) -> dict:
    return {"/weights": [{"dimension": name, "weight_micro": value} for name, value in chosen]}


WEIGHTS = weights(("nature", 800_000), ("cost", -400_000))
INCLUDE = {"/include": ["events", "revisions", "ensemble"]}
# What both clients ask of a Replay. The export and the Timeline are the stand-in's.
REPLAY = {
    "/reproducibility_class": "recorded-replay",
    "/profile_id": "replay-v1",
    "/minimum_replay_claim": "exact",
}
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
        "createReplay": REQUEST_FIELDS["createReplay"],
    },
    "drop": [],
    "label": ["entity_id", "governance_ref", "privacy_export_ref", "target_entity_id"],
    "refused_reads": [],
    "lost_answers": [],
}

# The operations whose answers the recorder drops, by case. No other case drops one.
LOST_ANSWERS = {"lost-answer": ["createExport"]}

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
        [operation("createReplay", 409, REPLAY, "artifact-missing")],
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


def rules(peer: str, refused_reads: list, lost_answers: list) -> dict:
    return {
        "format": "pigloros.client-fixture-rules.v1",
        "peer": peer,
        "request_fields": REQUEST_FIELDS,
        "drop": [],
        "label": [],
        "refused_reads": refused_reads,
        "lost_answers": lost_answers,
    }


# The seven fixture families in the order of their codes, with the client cases each holds.
FAMILIES = [
    ("positive", ["main-path", "lost-answer"]),
    ("denied", ["denied", "revoked"]),
    ("malformed", []),
    ("resource-exhaustion", []),
    (
        "deletion-redaction",
        ["erased", "incomplete-fork", "missing-artifact", "missing-artifact-replay"],
    ),
    ("downgrade", ["unsupported-version"]),
    ("independent-evaluation", []),
]

NORMATIVE = """# Client corpus: pigloros.fixture.client-conformance 1.0.0

Each of the seven families has one fixture whose payload lists its client cases, each with its
peer, its stand-in reason and its rules, and the digest of the pinned Gateway contract.

A client is judged by the transcripts that a recorder kept of it. The offline checker judges
each transcript under the rules of its case. The observed record of a family holds the outcome
of each case in the order of the payload.

- A case that breaks a rule has the outcome `rejected` with the rule's code, and its family
  fails.
- Otherwise a case without a readable transcript leaves its family not executed.
- Otherwise the observed record equals the expected record byte for byte, or the family fails.

The malformed, resource-exhaustion and independent-evaluation families hold no client case. They
are not mandatory and are never executed.
"""


def limitations() -> str:
    """What the reports of this corpus do not say."""
    points = [
        "They are engineering evidence. The corpus is signed with a test key, the evaluator "
        "identity in them is a test build, and they are not issued reports. The production "
        "evaluator binary dispatches only with a sandbox and an executor declaration, which no "
        "client has.",
        "A report holds one digest per family, not one per client case. The per-case results "
        "stay in the report file.",
        "A family shown as not executed may also hold a case that the report file shows as "
        "failed: a missing transcript hides another case's different outcome.",
        "The transcripts are recorded by the client tests before the evaluation. Nothing but "
        "the CI job ties them to the named client build.",
        "The evaluator is technically independent of the clients and not independent of them "
        "in authorship or organisation: Claude models wrote the evaluator and both clients.",
        "No report is issued or handed to anyone until a reviewer who wrote neither client "
        "has reviewed the client, case and recording files it was made from. The recording "
        "files are the test program that records the clients, the host and confinement it "
        "sets up, and the contract, manifest and test vector it reads, not the Gateway or "
        "other product code. The reviewer it names did not review the evaluator.",
        "The corpus cannot support a Stable claim: each positive fixture lists one mode, the "
        "evaluator has no authorship independence, and the profile is a Draft signed with a "
        "test key.",
        "The cases that a stand-in answers, in the deletion-redaction and downgrade families, "
        "prove nothing about the Gateway.",
        "The downgrade family shows only that a request refused as `unsupported-version` is "
        "not sent again.",
        "The evaluator runs as a library inside a test process, not as a separate process.",
        "The claim and redaction fields describe only the comparison of each family record, not "
        "what a client was told or what can still be replayed.",
        "A transcript cannot show everything, including unblocked channels and Air-Gapped "
        "network use.",
        client_report.AIR_GAPPED,
        *LIMITATIONS,
    ]
    return "# Limitations\n\n" + "".join(f"- {point}\n" for point in points)


def family_schema(family: str, names: list) -> dict:
    """The shape of a family's payload and record, both deterministic CBOR."""

    def entries(members: dict) -> dict:
        listed = [
            {
                "type": "object",
                "properties": {"id": {"const": name}, **members},
                "required": ["id", *members],
            }
            for name in names
        ]
        if not listed:
            return {"type": "array", "maxItems": 0}
        return {"type": "array", "prefixItems": listed, "items": False, "minItems": len(names)}

    def form(version: str, members: dict) -> dict:
        properties = {"format": {"const": version}, "family": {"const": family}, **members}
        return {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        }

    peer = {"peer": {"enum": ["real-gateway", "stand-in"]}, "rules": {"type": "object"}}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:pigloros:client-family:{family}:1",
        "$defs": {
            "payload": form(
                "pigloros.client-family-payload.v1",
                {"contract_digest": {"description": "32 bytes"}, "cases": entries(peer)},
            ),
            "record": form(
                "pigloros.client-family-outcome.v1",
                {"cases": entries({"outcome": {"type": "object"}})},
            ),
        },
    }


def family_files(case_rules: dict, expected: dict) -> dict[str, bytes]:
    """The members of the corpus that do not depend on a run."""
    contract = golden.blake3(CONTRACT.read_bytes())
    generated = {
        "families/normative-requirements.md": NORMATIVE.encode("utf-8"),
        "families/limitations.md": limitations().encode("utf-8"),
    }
    for family, names in FAMILIES:
        cases = []
        for name in names:
            entry = {"id": name, "peer": case_rules[name]["peer"], "rules": case_rules[name]}
            if name in STAND_IN_REASONS:
                entry["stand_in_reason"] = STAND_IN_REASONS[name]
            cases.append(entry)
        payload = {
            "format": "pigloros.client-family-payload.v1",
            "family": family,
            "contract_digest": contract,
            "cases": cases,
        }
        generated[f"families/{family}.schema.json"] = pretty(family_schema(family, names))
        generated[f"families/{family}.payload.cbor"] = cbor(payload)
        if "main-path" not in names:
            record = {
                "format": "pigloros.client-family-outcome.v1",
                "family": family,
                "cases": [{"id": name, "outcome": expected[name]} for name in names],
            }
            generated[f"families/{family}.record.cbor"] = cbor(record)
    return generated


def files() -> dict[str, bytes]:
    """Every generated file, by its path under the output folder."""
    generated = {"main-path/rules.json": pretty(MAIN_PATH_RULES)}
    case_rules = {"main-path": MAIN_PATH_RULES}
    expected = dict(CASES)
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
        case_rules[name] = rules(peer, outcome["refused_reads"], LOST_ANSWERS.get(name, []))
        generated[f"{name}/rules.json"] = pretty(case_rules[name])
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
    return generated | family_files(case_rules, expected)


def schema_digests_rust(generated: dict[str, bytes]) -> bytes:
    """The Rust source that pins the digest of each family's schema member."""
    families = [family for family, _ in FAMILIES]
    names = [family.upper().replace("-", "_") for family in families]
    lines = [
        "// @generated by scripts/generate_client_conformance_fixtures.py; do not edit.",
        "",
        "//! The pinned digests of the schema members of the seven client families.",
        "",
    ]
    for family, name in zip(families, names):
        digest = golden.blake3(generated[f"families/{family}.schema.json"])
        lines.append(f"const {name}: [u8; 32] = [")
        for start in range(0, 32, 16):
            row = " ".join(f"0x{byte:02x}," for byte in digest[start : start + 16])
            lines.append(f"    {row}")
        lines.append("];")
    lines += ["", "/// The pinned digests, by family code."]
    lines.append("pub(super) const PINNED: [[u8; 32]; 7] = [")
    lines += [f"    {name}," for name in names]
    lines.append("];")
    return ("\n".join(lines) + "\n").encode()


def main(
    arguments: list[str] | None = None, output: Path = OUTPUT, digests: Path = DIGESTS
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the committed files")
    check = parser.parse_args(arguments).check
    generated = files()
    targets = [(relative, output / relative, content) for relative, content in generated.items()]
    targets.append((digests.name, digests, schema_digests_rust(generated)))
    stale = []
    for relative, path, content in targets:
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
