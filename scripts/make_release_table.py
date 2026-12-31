#!/usr/bin/env python3
"""Make the release table input from the reviewed release values.

Usage:
  make_release_table.py template >claims.json
  make_release_table.py generate --claims claims.json --ceilings ceilings.json \\
      --facts-local facts-local.json --facts-air-gapped facts-air-gapped.json \\
      --release-trust-local release-trust-local.toml \\
      --release-trust-air-gapped release-trust-airgap.toml \\
      --closure-manifest closure/manifest.json --source-tree <40 hex> \\
      --row-writer target/debug/examples/release_table_rows --output <absolute directory>

``generate`` writes the directory for ``PIGLOROS_RELEASE_TABLE_DIR``: the
manifest, six EPF1 files, six dossiers and the failure-policy copy. The same
inputs give the same bytes. It takes no value from a default: a value that no
input states is refused by name, and so is a value that disagrees with another
input or with the source tree. A refused run leaves no output.

Every input is public. No private key is read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import check_release_table_tree as tree_check
import collect_host_facts as host_facts
import epf1_budget_tool as tool
import package_gateway
import release_table

ROOT = package_gateway.ROOT
LISTS = "scripts/epf1_budgets"
WORKLOADS = ("live", "replay", "deterministic")
MODES = ("local", "air-gapped")
UNITS = {"local": tool.LOCAL_UNIT, "air-gapped": tool.AIR_GAPPED_UNIT}
# The profile values of the claims file that each row takes.
GROUPS = {
    "live-local": "live-local",
    "live-air-gapped": "live-air-gapped",
    "replay-local": "replay",
    "replay-air-gapped": "replay",
    "deterministic-local": "deterministic",
    "deterministic-air-gapped": "deterministic",
}
LAUNCH_DRIVERS = ("society-area-a-driver", "society-area-b-driver", "society-area-c-driver")
AREA_SCHEMAS = ("society.signal.area_a", "society.signal.area_b", "society.signal.area_c")
# Fields that an accepted rule settles, so no input states them.
FIRST_RECORD = {"semantic_version": "1.0.0", "network_allowed": False, "capability_ids": []}
SETTLED = {
    "live-local": {},
    "live-air-gapped": {"semantic_version": "1.0.0", "network_allowed": False},
    "replay": FIRST_RECORD,
    "deterministic": {**FIRST_RECORD, "scheduler_driver_order": list(LAUNCH_DRIVERS)},
}
CLOSURE_POLICY = f"policy/{Path(package_gateway.FAILURE_POLICY).name}"
HEX = re.compile("[0-9a-f]{64}")
TREE = re.compile("[0-9a-f]{40}")
METER_STATEMENT = (
    "No WorldCut meter is installed. PiglorOS does not measure or limit the CPU use of"
    " in-process Plugin calls in this release. WorldCuts are refused."
)
CPU_FUEL_STATEMENT = (
    "The `cpu_fuel` claim is only that the EPF1 record holds this value. It is not evidence"
    " that CPU use is measured or limited."
)
BUDGET_STATEMENTS = (
    "`memory_bytes` misses page cache, kernel memory and swapped pages (swap is off during runs).",
    "`storage_bytes` does not see temporary files deleted before the stop.",
    "`host_calls` is not counted: its 0 follows from the absence of a community Plugin host,"
    " and the ceiling 1 stands for that 0.",
    "`simulation_time_ns` is computed by convention and is not measured.",
    "No community Plugin runs in this release.",
    "The Gateway does not refuse larger requests because of these budgets.",
)
DETERMINISTIC_COMPARISON = (
    "Every suite fixture gives `VerifiedExact` under the row's profile on its host, and the two"
    " hosts' authoritative outputs are equal: `suffix_digest` (for equal store epochs),"
    " recomputed Event bytes and `replay_claim` are equal. CFR1's profile, trust and evaluator"
    " identity fields and the fields derived from them may differ."
)
REPLAY_COMPARISON = (
    "The `RecordedReplay` cases give `VerifiedExact` under the one `replay-v1` record on each host."
)

# The kinds of an input value, with what each accepts.
TEXT = "text"
TEXTS = "a list of text"
NAMES = "a non-empty list of text"
FLAG = "true or false"
NUMBER = "a whole number above 0"
DIGEST = "64 lower-case hexadecimal characters"
DIGESTS = "an object of names and 64 lower-case hexadecimal characters"
OBJECT = "a non-empty object"
LIST = "a non-empty list"


def is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and "\r" not in value


def is_digest(value: object) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


KINDS = {
    TEXT: is_text,
    TEXTS: lambda value: isinstance(value, list) and all(map(is_text, value)),
    NAMES: lambda value: isinstance(value, list) and bool(value) and all(map(is_text, value)),
    FLAG: lambda value: isinstance(value, bool),
    NUMBER: lambda value: type(value) is int and value > 0,
    DIGEST: is_digest,
    DIGESTS: lambda value: (
        isinstance(value, dict) and bool(value) and all(map(is_digest, value.values()))
    ),
    OBJECT: lambda value: isinstance(value, dict) and bool(value),
    LIST: lambda value: isinstance(value, list) and bool(value),
}

EPF1_FIELDS = {
    "architecture_rules": NAMES,
    "numeric_rules": NAMES,
    "tick_policy": TEXT,
    "schemas_and_upcasters": NAMES,
    "artifact_rules": TEXTS,
    "allowed_operational_differences": TEXTS,
    "minimum_evaluator_version": TEXT,
    "maximum_evaluator_version": TEXT,
}
# The claims a dossier states, each with its evidence and limits.
CLAIMS = (
    "architecture_and_abi",
    "kernel_and_runtime",
    "execution_mode",
    "workload",
    "scheduler_driver_tick_order",
    "schema_upcaster_artifact_rules",
    "numeric_policy",
    "network_and_capabilities",
    "deterministic_budgets",
    "compatibility_window",
    "plugin_roster",
)
CLAIMS_SCHEMA = {
    "profiles": {
        "live-local": {
            **EPF1_FIELDS, "scheduler_driver_order": NAMES, "semantic_version": TEXT,
            "network_allowed": FLAG, "capability_ids": TEXTS,
        },
        "live-air-gapped": {
            **EPF1_FIELDS, "scheduler_driver_order": NAMES, "capability_ids": TEXTS,
        },
        "replay": {**EPF1_FIELDS, "scheduler_driver_order": NAMES},
        "deterministic": EPF1_FIELDS,
    },
    "claims": {name: {"claim": TEXT, "evidence": TEXT, "limits": TEXT} for name in CLAIMS},
    "air_gapped": {"clock_source": TEXT, "tps1_renewal": TEXT, "client_arrangement": TEXT},
    "parity_suite": {
        "source_path": TEXT,
        "fixture_set_digest": DIGEST,
        "expected_digests": DIGESTS,
        "replay_cases": TEXT,
    },
    "budgets_page": {"wiki_version": NUMBER, "sha256": DIGEST},
}
CEILINGS_SCHEMA = {
    "ceilings": {str(row): dict.fromkeys(tool.BUDGETS, NUMBER) for row in tool.ROWS},
    "inputs": {
        str(row): {
            "workload_sha256": DIGEST,
            "setup_script_sha256": DIGEST,
            "unit_sha256": DIGEST,
            "drop_in_sha256": DIGESTS,
            "claimed_maxima": OBJECT,
        }
        for row in tool.ROWS
    },
    "claimed_largest_timeline_events": {"5": NUMBER, "6": NUMBER},
}
ANCHOR_SCHEMA = {
    "policy_id": TEXT,
    "operator_public_key": DIGEST,
    "genesis_digest": DIGEST,
    "deployment_scope": TEXT,
}
ANCHOR_SCHEMAS = {
    "local": ANCHOR_SCHEMA,
    "air-gapped": {**ANCHOR_SCHEMA, "drift_margin_seconds": NUMBER},
}
CLOSURE_SCHEMA = {
    "bundle_version": TEXT,
    "files": LIST,
    "format_version": NUMBER,
    "mode_profile_id": TEXT,
}


class Refused(Exception):
    """An input is missing or disagrees; nothing was written."""


def refuse_any(problems: list[str]) -> None:
    if problems:
        raise Refused("\n".join(problems))


def schema_problems(schema: object, value: object, name: str) -> list[str]:
    """Every value below ``name`` that is missing, of another kind, or not a field."""
    if isinstance(schema, str):
        if value is None:
            return [f"{name} is missing"]
        return [] if KINDS[schema](value) else [f"{name} is not {schema}"]
    if value is not None and not isinstance(value, dict):
        return [f"{name} is not an object"]
    stated = value or {}
    found = [f"{name}.{key} is not a field" for key in sorted(set(stated) - set(schema))]
    for key, inner in schema.items():
        found += schema_problems(inner, stated.get(key), f"{name}.{key}")
    return found


def template(schema: object) -> object:
    """The shape of a claims file, with every value still to be stated."""
    if isinstance(schema, str):
        return None
    return {key: template(inner) for key, inner in schema.items()}


def read(path: Path, name: str, parse=json.loads) -> object:
    try:
        return parse(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"the {name} {path} can't be read: {error}") from error


def fact_problems(found: object, mode: str) -> list[str]:
    name = f"the {mode} host facts"
    if not isinstance(found, dict) or not isinstance(found.get("facts"), dict):
        return [f"{name} are not a file of collect_host_facts.py"]
    if (found.get("format"), found.get("mode")) != (host_facts.FORMAT, mode):
        return [f"{name} are of another format or mode"]
    facts = found["facts"]
    return [
        f"{name}: {fact} is missing"
        for fact in host_facts.required(mode)
        if not isinstance(facts.get(fact), str)
        or (not facts[fact] and fact not in host_facts.MAY_BE_EMPTY)
    ]


def load_inputs(options: argparse.Namespace) -> dict:
    """Every input file, refused as one list of what is missing."""
    inputs = {
        "claims": read(options.claims, "claims file"),
        "ceilings": read(options.ceilings, "ceilings file"),
        "facts": {
            mode: read(path, f"{mode} host facts")
            for mode, path in zip(MODES, (options.facts_local, options.facts_air_gapped))
        },
        "anchors": {
            mode: read(path, f"{mode} release trust file", tomllib.loads)
            for mode, path in zip(
                MODES, (options.release_trust_local, options.release_trust_air_gapped)
            )
        },
        "closure": read(options.closure_manifest, "closure manifest"),
    }
    problems = schema_problems(CLAIMS_SCHEMA, inputs["claims"], "claims")
    problems += schema_problems(CEILINGS_SCHEMA, inputs["ceilings"], "ceilings file")
    for mode in MODES:
        problems += fact_problems(inputs["facts"][mode], mode)
        anchor = inputs["anchors"][mode]
        problems += schema_problems(ANCHOR_SCHEMAS[mode], anchor, f"{mode} release trust")
    problems += schema_problems(CLOSURE_SCHEMA, inputs["closure"], "closure manifest")
    refuse_any(problems)
    return inputs


def claim_problems(claims: dict) -> list[str]:
    """Claims that an accepted rule forbids."""
    found = []
    for group, fields in claims["profiles"].items():
        if release_table.MEASUREMENT_MARKER in fields["artifact_rules"]:
            found.append(f"claims.profiles.{group} is marked as a provisional measurement record")
        # A colon marks a typed entry, and the row writer adds those itself.
        if any(":" in rule for rule in fields["artifact_rules"]):
            found.append(f"claims.profiles.{group}.artifact_rules states a typed entry")
        rules = fields["architecture_rules"] + fields["numeric_rules"]
        if "authoritative-floats-forbidden" in rules:
            found.append(f"claims.profiles.{group} copies the Draft fixtures' float rule")
    if set(claims["profiles"]["replay"]["scheduler_driver_order"]) & set(LAUNCH_DRIVERS):
        found.append("claims.profiles.replay names a Driver, and a Replay runs none")
    if "gateway.network.v1" in claims["profiles"]["live-air-gapped"]["capability_ids"]:
        found.append("claims.profiles.live-air-gapped grants gateway.network.v1")
    schemas = claims["profiles"]["deterministic"]["schemas_and_upcasters"]
    found += [
        f"claims.profiles.deterministic.schemas_and_upcasters lacks {schema}"
        for schema in AREA_SCHEMAS
        if not any(schema in entry for entry in schemas)
    ]
    if release_table.BLOCK in json.dumps(claims):
        found.append(f"the claims hold the text {release_table.BLOCK}")
    return found


def ceiling_problems(ceilings: dict) -> list[str]:
    limits = ceilings["ceilings"]
    found = [
        f"ceilings file: row {row} {name} is above the hard cap {tool.HARD_CAPS[name]}"
        for row, row_limits in limits.items()
        for name, value in row_limits.items()
        if value > tool.HARD_CAPS[name]
    ]
    found += [
        f"ceilings file: row {row} cpu_fuel is not {tool.HARD_CAPS['cpu_fuel']}"
        for row, row_limits in limits.items()
        if row_limits["cpu_fuel"] != tool.HARD_CAPS["cpu_fuel"]
    ]
    found += [
        f"ceilings file: rows {first} and {second} have different ceilings"
        for first, second in tool.PAIRS
        if limits[str(first)] != limits[str(second)]
    ]
    found += [
        f"ceilings file: row {row} claims a Timeline of {longest} Events, above its event_count"
        for row, longest in ceilings["claimed_largest_timeline_events"].items()
        if longest > limits[row]["event_count"]
    ]
    return found


class SourceTree:
    """The files of the reviewed source tree."""

    def __init__(self, repo: Path, tree: str) -> None:
        self.repo = repo
        self.tree = tree
        if TREE.fullmatch(tree) is None or self.git("cat-file", "-t", tree) != b"tree\n":
            raise Refused(f"the source tree {tree!r} is not the ID of a tree of {repo}")

    def git(self, *arguments: str) -> bytes:
        try:
            return tree_check.git(self.repo, *arguments)
        except subprocess.CalledProcessError as error:
            reason = error.stderr.decode("utf-8", errors="replace").strip()
            raise Refused(f"the source tree: {reason}") from error

    def read(self, path: str) -> bytes:
        return self.git("cat-file", "blob", f"{self.tree}:{path}")

    def sha256(self, path: str) -> str:
        return hashlib.sha256(self.read(path)).hexdigest()

    def unit(self, mode: str) -> str:
        return UNITS[mode].relative_to(tool.ROOT).as_posix()


def workloads(source: SourceTree) -> dict[int, tuple[str, dict]]:
    """Each row's workload list in the source tree, with its path."""
    found = {}
    for name in WORKLOADS:
        path = f"{LISTS}/{name}.json"
        plan = json.loads(source.read(path))
        found.update({int(row): (path, plan) for row in plan["rows"]})
    return found


def measured_problems(source: SourceTree, row: int, path: str, plan: dict, stated: dict) -> list[str]:
    """Where the runs that chose a row's ceilings used other files than the source tree's."""
    mode = "air-gapped" if tool.air_gapped(row) else "local"
    expected = {
        "workload_sha256": source.sha256(path),
        "setup_script_sha256": source.sha256(f"{LISTS}/{plan['setup_script']}"),
        "unit_sha256": source.sha256(source.unit(mode)),
        "claimed_maxima": plan.get("claimed_maxima", {}),
    }
    found = [
        f"ceilings file: row {row} {key} is not that of the source tree"
        for key, value in expected.items()
        if stated[key] != value
    ]
    own = sorted(
        value
        for installed, value in stated["drop_in_sha256"].items()
        if Path(installed).parent.name == f"{tool.SERVICE}.d"
    )
    if own != sorted(source.sha256(name) for name in plan["rows"][str(row)]["drop_ins"]):
        found.append(f"ceilings file: row {row} drop-ins are not those of the source tree")
    return found


def tree_problems(source: SourceTree, inputs: dict, document: bytes) -> list[str]:
    found = []
    for row, (path, plan) in sorted(workloads(source).items()):
        stated = inputs["ceilings"]["inputs"][str(row)]
        found += measured_problems(source, row, path, plan, stated)
    for mode in MODES:
        if inputs["facts"][mode]["facts"]["unit_sha256"] != source.sha256(source.unit(mode)):
            found.append(f"the {mode} host facts: the installed unit is not the source tree's")
    if METER_STATEMENT not in " ".join(document.decode("utf-8").split()):
        found.append("the failure-policy document does not hold the no-meter statement")
    suite = inputs["claims"]["parity_suite"]["source_path"]
    if not source.git("ls-tree", "--full-tree", source.tree, "--", suite):
        found.append(f"claims.parity_suite.source_path {suite!r} is not in the source tree")
    return found


def host_problems(inputs: dict) -> list[str]:
    found = [
        f"{mode} release trust is for the scope {anchor['deployment_scope']!r}"
        for mode, anchor in inputs["anchors"].items()
        if anchor["deployment_scope"] != mode
    ]
    if inputs["anchors"]["air-gapped"]["drift_margin_seconds"] != 86400:
        found.append("air-gapped release trust: drift_margin_seconds is not 86400")
    machines = {inputs["facts"][mode]["facts"]["machine"] for mode in MODES}
    if len(machines) != 1:
        found.append(f"the two hosts have different architectures: {sorted(machines)}")
    return found


def closure_problems(closure: dict, document: bytes) -> list[str]:
    found = [
        f"closure manifest: {key} is not {expected}"
        for key, expected in (
            ("mode_profile_id", package_gateway.MODE_PROFILE),
            ("format_version", package_gateway.FORMAT_VERSION),
        )
        if closure[key] != expected
    ]
    members = [
        each.get("blake3")
        for each in closure["files"]
        if isinstance(each, dict) and each.get("path") == CLOSURE_POLICY
    ]
    if members != [package_gateway.blake3(document).hex()]:
        found.append(f"closure manifest: {CLOSURE_POLICY} is not the source tree's document")
    return found


def profile_rows(inputs: dict) -> dict:
    """The EPF1 fields of each row: the claims, what is settled, and the row's ceilings."""
    rows = {}
    for number, (name, _, _) in enumerate(release_table.ROWS, start=1):
        group = GROUPS[name]
        limits = inputs["ceilings"]["ceilings"][str(number)]
        rows[name] = {
            **inputs["claims"]["profiles"][group],
            **SETTLED[group],
            "deterministic_budgets": [limits[budget] for budget in tool.BUDGETS],
        }
    return rows


def block_json(value: object) -> str:
    return f"```json\n{json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)}\n```"


def bullets(values) -> str:
    return "\n".join(f"- {value}" for value in values)


def identity_section(context: dict, number: int, epf1: bytes) -> list[str]:
    name, profile_id, scope = release_table.ROWS[number - 1]
    anchor = context["inputs"]["anchors"][scope]
    hosts = [
        f"{mode} host: `{context['inputs']['facts'][mode]['facts']['uname']}`" for mode in MODES
    ]
    return [
        f"# Qualification dossier: `{profile_id}`, {scope} scope (row {number}, `{name}`)",
        "## Identity",
        bullets(
            (
                f"Reviewed source tree: `{context['tree']}`",
                f"EPF1 BLAKE3: `{package_gateway.blake3(epf1).hex()}`",
                "Signing key ID `deployment-operator`, root version 1: the trust root under"
                " which the host admits this EPF1. The EPF1 carries no signature.",
                f"Operator public key: `{anchor['operator_public_key']}`",
                f"Trust policy `{anchor['policy_id']}`, genesis TPS1 `{anchor['genesis_digest']}`",
                *hosts,
            )
        ),
        f"Exact EPF1 bytes, hexadecimal:\n\n```\n{epf1.hex()}\n```",
    ]


def claim_section(context: dict, name: str) -> list[str]:
    claims = context["inputs"]["claims"]["claims"]
    stated = [
        f"### {claim.replace('_', ' ').capitalize()}\n\n{claims[claim]['claim']}\n\n"
        f"Evidence: {claims[claim]['evidence']}\n\nLimits: {claims[claim]['limits']}"
        for claim in CLAIMS
    ]
    return ["## Claims", *stated, "## EPF1 fields as stated", block_json(context["rows"][name])]


def budget_section(context: dict, number: int) -> list[str]:
    inputs = context["inputs"]
    ceilings = inputs["ceilings"]
    measured = ceilings["inputs"][str(number)]
    path, plan = context["workloads"][number]
    page = inputs["claims"]["budgets_page"]
    largest = ceilings["claimed_largest_timeline_events"].get(str(number))
    maxima = dict(measured["claimed_maxima"])
    if largest is not None:
        maxima["timeline_events"] = largest
    drop_ins = plan["rows"][str(number)]["drop_ins"]
    return [
        "## Deterministic budgets",
        bullets(
            f"slot {slot} `{budget}`: {ceilings['ceilings'][str(number)][budget]}"
            for slot, budget in enumerate(tool.BUDGETS)
        ),
        bullets((*BUDGET_STATEMENTS, CPU_FUEL_STATEMENT)),
        f"Claimed maxima:\n\n{block_json(maxima)}",
        bullets(
            (
                f"Definitions: EPF1 budgets page, wiki version {page['wiki_version']},"
                f" SHA-256 `{page['sha256']}`",
                f"Workload list `{path}`, SHA-256 `{measured['workload_sha256']}`",
                f"Setup script `{LISTS}/{plan['setup_script']}`, SHA-256"
                f" `{measured['setup_script_sha256']}`",
                f"Serve unit SHA-256 `{measured['unit_sha256']}`",
                *(
                    f"Drop-in `{name}`, SHA-256 `{context['source'].sha256(name)}`"
                    for name in drop_ins
                ),
            )
        ),
        "## CPU use",
        METER_STATEMENT,
    ]


def host_section(context: dict, scope: str) -> list[str]:
    inputs = context["inputs"]
    facts = inputs["facts"][scope]["facts"]
    sections = [
        "## Host facts",
        block_json({name: facts[name] for name in host_facts.required(scope)}),
    ]
    if scope == "air-gapped":
        stated = inputs["claims"]["air_gapped"]
        margin = inputs["anchors"][scope]["drift_margin_seconds"]
        sections += [
            "## Air-Gapped",
            bullets(
                (
                    f"Closure digest `{context['closure_digest']}`",
                    f"Bundle version `{inputs['closure']['bundle_version']}`",
                    f"Maximum clock drift margin: {margin} seconds",
                )
            ),
            f"### Clock source\n\n{stated['clock_source']}",
            f"### TPS1 renewal\n\n{stated['tps1_renewal']}",
            f"### Client arrangement\n\n{stated['client_arrangement']}",
        ]
    return sections


def evidence_section(context: dict, profile_id: str) -> list[str]:
    """The parity suite of rows 3 to 6, and the failure policy of rows 5 and 6."""
    if profile_id.startswith("live-"):
        return []
    suite = context["inputs"]["claims"]["parity_suite"]
    deterministic = profile_id.startswith("deterministic-")
    compared = [
        f"EPF1 BLAKE3 of `{name}`: `{context['epf1_digests'][name]}`"
        for name, other, _ in release_table.ROWS
        if other == profile_id or (deterministic and other.startswith("deterministic-"))
    ]
    sections = [
        "## Parity suite",
        bullets(
            (
                f"Source path `{suite['source_path']}` in the reviewed tree",
                f"Fixture set digest `{suite['fixture_set_digest']}`",
                *compared,
                f"Replay cases: {suite['replay_cases']}",
                "Run on the final candidate on both hosts; its results are not in this dossier.",
            )
        ),
        f"Expected authoritative digests:\n\n{block_json(suite['expected_digests'])}",
        DETERMINISTIC_COMPARISON if deterministic else REPLAY_COMPARISON,
    ]
    if deterministic:
        item = context["failure_item"]
        sections += [
            "## Failure policy",
            bullets(
                (
                    f"Path `{item['path']}`",
                    f"Git blob ID `{item['git_blob_id']}`",
                    f"BLAKE3 `{item['blake3']}`",
                )
            ),
        ]
    return sections


def dossier(context: dict, number: int, epf1: bytes) -> str:
    """One row's dossier without its machine-readable block."""
    name, profile_id, scope = release_table.ROWS[number - 1]
    sections = [
        *identity_section(context, number, epf1),
        *claim_section(context, name),
        *budget_section(context, number),
        *host_section(context, scope),
        *evidence_section(context, profile_id),
        "## Release row",
    ]
    return "\n\n".join(sections) + "\n"


def write_directory(directory: Path, context: dict, writer: str) -> None:
    inputs = context["inputs"]
    values = {
        "source_tree_id": context["tree"],
        "air_gapped_closure_digest": context["closure_digest"],
        "failure_policy_digest": context["failure_item"]["blake3"],
        "rows": context["rows"],
    }
    release_table.write_epf1s(writer, directory, values)
    context["epf1_digests"] = {
        name: package_gateway.blake3((directory / f"{name}.epf1").read_bytes()).hex()
        for name, _, _ in release_table.ROWS
    }
    texts = {
        name: dossier(context, number, (directory / f"{name}.epf1").read_bytes())
        for number, (name, _, _) in enumerate(release_table.ROWS, start=1)
    }
    anchors = {
        mode: {
            "policy_id": anchor["policy_id"],
            "operator_public_key": anchor["operator_public_key"],
            "genesis_tps1_digest": anchor["genesis_digest"],
        }
        for mode, anchor in inputs["anchors"].items()
    }
    release_table.write_table(
        directory, context["tree"], anchors, context["failure_item"], context["document"], texts
    )
    release_table.check_table(writer, directory)
    tree_check.check(directory, context["source"].repo, context["tree"])


def prepare_context(options: argparse.Namespace) -> dict:
    """Read and check every input. Nothing is written."""
    inputs = load_inputs(options)
    source = SourceTree(options.repo, options.source_tree)
    path = package_gateway.FAILURE_POLICY
    document = source.read(path)
    problems = claim_problems(inputs["claims"]) + ceiling_problems(inputs["ceilings"])
    problems += host_problems(inputs) + closure_problems(inputs["closure"], document)
    problems += tree_problems(source, inputs, document)
    refuse_any(problems)
    return {
        "inputs": inputs,
        "source": source,
        "tree": options.source_tree,
        "document": document,
        "rows": profile_rows(inputs),
        "workloads": workloads(source),
        "closure_digest": package_gateway.blake3(options.closure_manifest.read_bytes()).hex(),
        "failure_item": {
            "path": path,
            "git_blob_id": tree_check.tree_blob(source.repo, source.tree, path),
            "blake3": package_gateway.blake3(document).hex(),
        },
    }


def check_output(output: Path, repo: Path) -> None:
    if not output.is_absolute() or output.resolve().is_relative_to(repo.resolve()):
        raise Refused(f"{output} is not an absolute path outside the source tree")
    if output.exists() or output.is_symlink():
        raise Refused(f"{output} already exists")


def generate(options: argparse.Namespace) -> None:
    check_output(options.output, options.repo)
    context = prepare_context(options)
    staging = Path(tempfile.mkdtemp(prefix=f".{options.output.name}.", dir=options.output.parent))
    try:
        write_directory(staging, context, str(options.row_writer.resolve()))
        os.rename(staging, options.output)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    print(f"release table input written to {options.output}; BLAKE3 of each file:")
    for path in sorted(options.output.iterdir()):
        print(f"{package_gateway.blake3(path.read_bytes()).hex()}  {path.name}")


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("template", help="print a claims file with every value still to state")
    one = commands.add_parser("generate", help="write the release table directory")
    for name, help_text in (
        ("--claims", "the reviewed profile values and claim texts"),
        ("--ceilings", "the file epf1_budget_tool.py summarize printed"),
        ("--facts-local", "collect_host_facts.py output of the Local host"),
        ("--facts-air-gapped", "collect_host_facts.py output of the Air-Gapped host"),
        ("--release-trust-local", "the Local host's release trust file"),
        ("--release-trust-air-gapped", "the Air-Gapped host's release trust file"),
        ("--closure-manifest", "manifest.json of the release's Air-Gapped closure"),
        ("--row-writer", "the built release_table_rows example"),
        ("--output", "the new directory, absolute and outside the source tree"),
    ):
        one.add_argument(name, type=Path, required=True, help=help_text)
    one.add_argument("--source-tree", required=True, help="Git tree ID of the reviewed commit")
    one.add_argument("--repo", type=Path, default=ROOT, help="repository that holds the tree")
    return parser.parse_args(arguments)


def main(arguments: list[str]) -> int:
    options = parse_arguments(arguments)
    if options.command == "template":
        print(json.dumps(template(CLAIMS_SCHEMA), indent=2))
        return 0
    try:
        generate(options)
    except (Refused, release_table.WriterFailed, tree_check.Rejected, OSError) as error:
        print(f"release table refused:\n{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
