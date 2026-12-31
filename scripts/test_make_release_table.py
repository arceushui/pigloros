#!/usr/bin/env python3
"""Tests for the release table generator.

Every input here is synthetic: no value is measured and no key is real. The
source tree is a temporary repository holding copies of the files the generator
reads, the release parity program's among them, and made-up claims. The row
writer is a stand-in; ``release_table_writer_e2e.py`` runs the same inputs
against the built one.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import collect_host_facts as host_facts
import epf1_budget_tool as tool
import epf1_budgets_ci as measurement
import make_release_table as make
import package_gateway
import release_table
import test_check_release_table_tree as tree_tests

ROOT = make.ROOT
MODES = make.MODES
TARGET = "x86_64-unknown-linux-gnu"
MIB = tool.MIB
TICK_NANOSECONDS = 100_000_000
KEYS = {"local": "11" * 32, "air-gapped": "22" * 32}
# The values the checked-in claims file still leaves open.
OPEN_CLAIMS = (
    "air_gapped.clock_source",
    "budgets_page.sha256",
)
FAKE_WRITER = """#!{python}
import json, sys
from pathlib import Path

sys.path.insert(0, {scripts!r})
from test_check_release_table_tree import epf1

command, directory = sys.argv[1], Path(sys.argv[2])
# A tick policy that makes this writer name the Drivers in another order.
REORDER = "made-up reordering writer"
if command == "write":
    values = json.loads(Path(sys.argv[3]).read_text())
    rows = values.pop("rows")
    for name, row in rows.items():
        stated = json.dumps([values, row], sort_keys=True)
        drivers = row["scheduler_driver_order"]
        if row["tick_policy"] == REORDER:
            drivers = drivers[::-1]
        record = epf1(drivers, stated)
        (directory / f"{{name}}.epf1").write_bytes(record)
else:
    manifest = json.loads((directory / "release-table.json").read_text())
    if manifest["local_anchor"]["policy_id"] == "refused-by-the-writer":
        sys.exit("Error: the writer says no")
"""


def git(*arguments: str, repo: Path = ROOT) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *tree_tests.IDENTITY, *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def blob(path: str) -> bytes:
    """A file of this repository, as the temporary checkout holds it."""
    return (ROOT / path).read_bytes()


def suite_paths() -> list[str]:
    return [path for paths in make.parity.SUITE.values() for path in paths]


def copied_paths() -> list[str]:
    """The files of this repository that the generator reads in the source tree."""
    found = [package_gateway.FAILURE_POLICY, "plugins/society/src/area.rs", *suite_paths()]
    found += [unit.relative_to(ROOT).as_posix() for unit in make.UNITS.values()]
    for name in make.WORKLOADS:
        path = f"{make.LISTS}/{name}.json"
        plan = json.loads(blob(path))
        found += [path, f"{make.LISTS}/{plan['setup_script']}"]
        found += [each for row in plan["rows"].values() for each in row["drop_ins"]]
    return sorted(set(found))


def commit(repo: Path) -> str:
    """Commit everything in ``repo`` and return the tree."""
    git("add", "--all", repo=repo)
    git("commit", "--quiet", "--allow-empty", "--no-gpg-sign", "-m", "reviewed", repo=repo)
    return git("rev-parse", "HEAD^{tree}", repo=repo)


def checkout(directory: Path) -> Path:
    """The temporary repository below ``directory``, made on first use."""
    repo = directory / "repo"
    if repo.exists():
        return repo
    for path in copied_paths():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, repo / path)
    git("init", "--quiet", repo=repo)
    commit(repo)
    return repo


def filled(schema: object, name: str) -> object:
    """A made-up value of the schema's shape."""
    if isinstance(schema, dict):
        return {key: filled(inner, f"{name}.{key}") for key, inner in schema.items()}
    return {
        make.TEXT: f"made-up {name}",
        make.TEXTS: [],
        make.NAMES: [f"made-up {name}"[-128:]],
        make.FLAG: False,
        make.NUMBER: 7,
        make.DIGEST: "ab" * 32,
        make.DIGESTS: {"fork": "cd" * 32},
    }[schema]


def claims() -> dict:
    document = filled(make.CLAIMS_SCHEMA, "claims")
    for name, fields in document["profiles"].items():
        fields["minimum_evaluator_version"] = "1.0.0"
        fields["maximum_evaluator_version"] = "1.0.0"
        fields["artifact_rules"] = [f"made-up-rule-{name}"]
        fields["architecture_rules"] = [TARGET]
    document["profiles"]["live-local"]["semantic_version"] = "1.0.0"
    document["profiles"]["deterministic"]["schemas_and_upcasters"] = [
        *make.AREA_SCHEMAS,
        "no-upcasters",
    ]
    document["parity_suite"] = {part: list(paths) for part, paths in make.parity.SUITE.items()}
    return document


def ceilings() -> dict:
    """What ``summarize`` prints for the workload lists, with made-up limits."""
    document = {"ceilings": {}, "inputs": {}, "claimed_largest_timeline_events": {}}
    for name in make.WORKLOADS:
        path = f"{make.LISTS}/{name}.json"
        plan = json.loads(blob(path))
        for row, settings in plan["rows"].items():
            mode = "air-gapped" if tool.air_gapped(int(row)) else "local"
            unit = make.UNITS[mode].relative_to(ROOT).as_posix()
            document["ceilings"][row] = {
                "memory_bytes": MIB,
                "cpu_fuel": tool.HARD_CAPS["cpu_fuel"],
                "host_calls": 1,
                "event_count": 1000,
                "output_bytes": MIB,
                "storage_bytes": MIB,
                "execution_steps": 360,
                "simulation_time_ns": 360 * TICK_NANOSECONDS if int(row) >= 5 else 1,
            }
            document["inputs"][row] = {
                "workload_sha256": make.hashlib.sha256(blob(path)).hexdigest(),
                "setup_script_sha256": make.hashlib.sha256(
                    blob(f"{make.LISTS}/{plan['setup_script']}")
                ).hexdigest(),
                "unit_sha256": make.hashlib.sha256(blob(unit)).hexdigest(),
                "drop_in_sha256": {
                    f"/etc/systemd/system/{tool.SERVICE}.d/{Path(each).name}": (
                        make.hashlib.sha256(blob(each)).hexdigest()
                    )
                    for each in settings["drop_ins"]
                },
                "claimed_maxima": plan["claimed_maxima"],
            }
    document["claimed_largest_timeline_events"] = {"5": 500, "6": 500}
    document["binary_sha256"] = "ee" * 32
    document["origin"] = "release-host"
    return document


def facts(mode: str) -> dict:
    values = {name: f"made-up {mode} {name}" for name in host_facts.required(mode)}
    values["machine"] = "x86_64"
    unit = make.UNITS[mode].relative_to(ROOT).as_posix()
    values["unit_sha256"] = make.hashlib.sha256(blob(unit)).hexdigest()
    return {"format": host_facts.FORMAT, "mode": mode, "facts": values}


def anchor(mode: str) -> dict:
    document = {
        "policy_id": "made-up-policy",
        "operator_public_key": KEYS[mode],
        "genesis_digest": "33" * 32 if mode == "local" else "44" * 32,
        "deployment_scope": mode,
    }
    if mode == "air-gapped":
        document["drift_margin_seconds"] = 86400
    return document


def closure() -> dict:
    document = blob(package_gateway.FAILURE_POLICY)
    member = {
        "blake3": package_gateway.blake3(document).hex(),
        "path": make.CLOSURE_POLICY,
        "size": len(document),
    }
    return {
        "bundle_version": "made-up",
        "files": [member],
        "format_version": package_gateway.FORMAT_VERSION,
        "mode_profile_id": package_gateway.MODE_PROFILE,
    }


def documents() -> dict:
    """Every input of one release, all of it made up."""
    return {
        "claims": claims(),
        "ceilings": ceilings(),
        "facts-local": facts("local"),
        "facts-air-gapped": facts("air-gapped"),
        "release-trust-local": anchor("local"),
        "release-trust-air-gapped": anchor("air-gapped"),
        "closure-manifest": closure(),
    }


def toml(document: dict) -> str:
    return "".join(f"{key} = {json.dumps(value)}\n" for key, value in document.items())


def arguments(directory: Path, inputs: dict, writer: Path, output: Path) -> list[str]:
    """Write the inputs and name them in a ``generate`` call.

    The claims are committed to the temporary checkout; the other inputs are
    files beside it. A document given as text is written as it is.
    """
    repo = checkout(directory)
    claims_file = repo / make.CLAIMS_PATH
    claims_file.parent.mkdir(parents=True, exist_ok=True)
    claims_file.unlink(missing_ok=True)
    found = ["generate", "--row-writer", str(writer), "--output", str(output)]
    for name, document in inputs.items():
        if document is None:
            continue
        if isinstance(document, str):
            text = document
        else:
            text = toml(document) if name.startswith("release-trust") else json.dumps(document)
        if name == "claims":
            claims_file.write_text(text, encoding="utf-8")
            continue
        path = directory / name
        path.write_text(text, encoding="utf-8")
        found += [f"--{name}", str(path)]
    return [*found, "--source-tree", commit(repo)]


def stated(path: Path) -> list:
    """What the stand-in writer put in one EPF1: the common values and the row's."""
    return json.loads(tool.cbor_item(path.read_bytes())[0][8])


def run(command: list[str], directory: Path) -> tuple[int, str, str]:
    """Run the generator from the temporary checkout below ``directory``."""
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch.object(make, "ROOT", directory / "repo"),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        code = make.main(command)
    return code, out.getvalue(), err.getvalue()


def contents(directory: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


class GeneratorTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.writer = self.base / "writer"
        script = FAKE_WRITER.format(python=sys.executable, scripts=str(ROOT / "scripts"))
        self.writer.write_text(script, encoding="utf-8")
        self.writer.chmod(0o755)
        self.output = self.base / "table"
        self.inputs = documents()

    def command(self, output: Path | None = None) -> list[str]:
        return arguments(self.base, self.inputs, self.writer, output or self.output)

    def generate(self, output: Path | None = None) -> tuple[int, str, str]:
        return run(self.command(output), self.base)

    def dossiers(self) -> dict[str, str]:
        return {
            name: (self.output / f"{name}.md").read_text() for name, _, _ in release_table.ROWS
        }

    def refused(self, *names: str, command: list[str] | None = None) -> None:
        """The run fails, names each of ``names`` and leaves no output."""
        code, _, err = run(command or self.command(), self.base)
        self.assertEqual(1, code, err)
        for name in names:
            self.assertIn(name, err)
        self.assertFalse(self.output.exists())
        self.assertEqual([], sorted(self.base.glob(".table.*")))

    def test_the_same_inputs_give_the_same_bytes(self) -> None:
        code, out, err = self.generate()
        self.assertEqual((0, ""), (code, err))
        second = self.base / "again"
        self.assertEqual(0, self.generate(second)[0])
        self.assertEqual(contents(self.output), contents(second))
        names = sorted(contents(self.output))
        self.assertEqual(14, len(names))
        for name in names:
            self.assertIn(name, out)

    def test_each_scope_takes_its_own_anchor(self) -> None:
        self.assertEqual(0, self.generate()[0])
        manifest = json.loads((self.output / "release-table.json").read_text())
        self.assertEqual(
            git("rev-parse", "HEAD^{tree}", repo=self.base / "repo"), manifest["source_tree_id"]
        )
        self.assertEqual(
            (KEYS["local"], "33" * 32, KEYS["air-gapped"], "44" * 32),
            (
                manifest["local_anchor"]["operator_public_key"],
                manifest["local_anchor"]["genesis_tps1_digest"],
                manifest["air_gapped_anchor"]["operator_public_key"],
                manifest["air_gapped_anchor"]["genesis_tps1_digest"],
            ),
        )
        self.assertEqual(
            [(profile, scope) for _, profile, scope in release_table.ROWS],
            [(row["profile_id"], row["scope"]) for row in manifest["rows"]],
        )
        for (name, _, scope), text in zip(release_table.ROWS, self.dossiers().values()):
            block = text.split(f"```{release_table.BLOCK}\n", 1)[1].split("\n```", 1)[0]
            self.assertEqual(KEYS[scope], json.loads(block)["operator_public_key"], name)

    def test_each_row_takes_its_own_ceilings_and_what_is_settled(self) -> None:
        for number, row in enumerate(("1", "2", "3", "4", "5", "6")):
            self.inputs["ceilings"]["ceilings"][row]["memory_bytes"] = (1 + number // 2) * MIB
        self.inputs["ceilings"]["ceilings"]["2"]["memory_bytes"] = 9 * MIB
        self.assertEqual(0, self.generate()[0])
        written = {name: stated(self.output / f"{name}.epf1") for name, _, _ in release_table.ROWS}
        rows = {name: row for name, (_, row) in written.items()}
        self.assertEqual(
            [1, 9, 2, 2, 3, 3],
            [rows[name]["deterministic_budgets"][0] // MIB for name, _, _ in release_table.ROWS],
        )
        self.assertEqual(rows["replay-local"], rows["replay-air-gapped"])
        self.assertEqual(
            package_gateway.blake3((self.base / "closure-manifest").read_bytes()).hex(),
            written["live-air-gapped"][0]["air_gapped_closure_digest"],
        )
        deterministic = rows["deterministic-local"]
        self.assertEqual(list(make.LAUNCH_DRIVERS), deterministic["scheduler_driver_order"])
        self.assertEqual(("1.0.0", False, []), (
            deterministic["semantic_version"],
            deterministic["network_allowed"],
            deterministic["capability_ids"],
        ))
        air_gapped = rows["live-air-gapped"]
        self.assertEqual(
            ("1.0.0", False), (air_gapped["semantic_version"], air_gapped["network_allowed"])
        )

    def test_the_dossiers_state_what_the_accepted_texts_ask(self) -> None:
        self.assertEqual(0, self.generate()[0])
        dossiers = self.dossiers()
        budget_statements = (
            "misses page cache",
            "does not see temporary files",
            "`host_calls` is not counted",
            "computed by convention and is not measured",
            "No community Plugin runs",
            "does not refuse larger requests",
        )
        runs_line = (
            f"Preliminary runs of origin `release-host`, on the Gateway binary of SHA-256"
            f" `{'ee' * 32}`"
        )
        for name, _, scope in release_table.ROWS:
            text = dossiers[name]
            epf1 = (self.output / f"{name}.epf1").read_bytes()
            self.assertIn(epf1.hex(), text)
            self.assertIn(package_gateway.blake3(epf1).hex(), text)
            self.assertIn(make.METER_STATEMENT, text)
            self.assertIn(make.CPU_FUEL_STATEMENT, text)
            for statement in (*budget_statements, runs_line):
                self.assertIn(statement, text)
            for claim in make.SHARED_CLAIMS:
                self.assertIn(f"Limits: made-up claims.claims.shared.{claim}.limits", text)
            for claim in make.ROW_CLAIMS:
                self.assertIn(f"Limits: made-up claims.claims.rows.{name}.{claim}.limits", text)
            self.assertEqual(len(make.CLAIMS), text.count("\nLimits: "))
            self.assertIn(f"made-up {scope} uname", text)
            self.assertNotIn("gateway_sha256", text)
            self.assertEqual(scope == "air-gapped", "## Air-Gapped" in text)
            self.assertEqual(not name.startswith("live-"), "## Parity suite" in text)
            self.assertEqual(name.startswith("deterministic-"), "## Failure policy" in text)
            self.assertIn(f"Operator public key: `{KEYS[scope]}`", text)
        self.assertIn('"timeline_events": 500', dossiers["deterministic-local"])
        self.assertIn(
            package_gateway.blake3((self.base / "closure-manifest").read_bytes()).hex(),
            dossiers["live-air-gapped"],
        )

    def test_the_deterministic_dossiers_state_what_parity_compares(self) -> None:
        self.assertEqual(0, self.generate()[0])
        dossiers = self.dossiers()
        for name in ("deterministic-local", "deterministic-air-gapped"):
            paragraphs = dossiers[name].split("\n\n")
            equal = next(each for each in paragraphs if each.startswith("Equal, at equal"))
            differ = next(each for each in paragraphs if each.startswith("Allowed to differ:"))
            self.assertEqual(
                "Equal, at equal store epochs: the recomputed Events per Tick (types, schema"
                " versions, entities, order and payload bytes), the member's state, last"
                " committed Tick and failure, and `replay_claim`. `counterfactual.checkpoint`"
                " Events are left out.",
                equal,
            )
            self.assertIn("`suffix_digest` among them", differ)
            self.assertTrue(differ.endswith("Other IDs, digests and wall times may differ."))
            for row in ("deterministic-local", "deterministic-air-gapped"):
                digest = package_gateway.blake3((self.output / f"{row}.epf1").read_bytes()).hex()
                self.assertIn(f"EPF1 BLAKE3 of `{row}`: `{digest}`", dossiers[name])
        for name in ("deterministic-local", "deterministic-air-gapped"):
            self.assertIn(
                "\n\nPass condition: every list of the release parity program that creates a Fork"
                " or an ensemble reads content equal to the committed expected content, under row 5"
                " on the Local host and row 6 on the Air-Gapped host, with the row's EPF1 digest"
                " and, for an ensemble, `replay_claim` `exact`.\n\n",
                dossiers[name],
            )
        for name in ("replay-local", "replay-air-gapped"):
            self.assertNotIn("suffix_digest", dossiers[name])
            self.assertIn(
                "\n\nPass condition, on each host: a `createReplay` of the Timeline that the"
                " release parity program's list names ends `complete` and `verified-exact` with"
                " `replay_claim` `exact` and the digest of the one `replay-v1` EPF1, and the"
                " erasure list gives the answers that ADR-104 D8 names.\n\n",
                dossiers[name],
            )

    def suite_named(self, output: Path) -> dict:
        """The files and digests of the parity suite, which the four dossiers state alike."""
        found = []
        for name, _, _ in release_table.ROWS:
            text = (output / f"{name}.md").read_text()
            if not name.startswith("live-"):
                block = text.split("## Parity suite", 1)[1].split("```json\n", 1)[1]
                found.append(json.loads(block.split("\n```", 1)[0]))
        self.assertEqual(4, len(found))
        self.assertEqual([found[0]] * 4, found)
        return found[0]

    def test_the_suite_digests_are_computed_from_the_source_tree(self) -> None:
        self.assertEqual(0, self.generate()[0])
        expected = {
            part: {path: package_gateway.blake3(blob(path)).hex() for path in paths}
            for part, paths in make.parity.SUITE.items()
        }
        self.assertEqual(
            ["expected_content", "program", "request_lists", "setup_script"], sorted(expected)
        )
        self.assertEqual(expected, self.suite_named(self.output))
        # Another content of one file in the reviewed tree gives another digest.
        changed = self.base / "repo" / make.parity.EXPECTED
        changed.write_bytes(b"{}\n")
        second = self.base / "second"
        self.assertEqual(0, self.generate(second)[0])
        self.assertEqual(
            {make.parity.EXPECTED: package_gateway.blake3(b"{}\n").hex()},
            self.suite_named(second)["expected_content"],
        )

    def test_a_suite_that_is_not_the_programs_is_refused(self) -> None:
        for part, paths in make.parity.SUITE.items():
            for named in ([*paths, "scripts/release_table.py"], [*paths, paths[0]], ["no/such"]):
                with self.subTest(part=part, named=named):
                    self.inputs = documents()
                    self.inputs["claims"]["parity_suite"][part] = named
                    self.refused(f"claims.parity_suite.{part} does not name the files")

    def test_a_suite_file_that_the_tree_lacks_is_refused(self) -> None:
        repo = checkout(self.base)
        (repo / make.parity.EXPECTED).unlink()
        self.refused(f"{make.parity.EXPECTED} is no file of the source tree")

    def test_a_missing_value_is_refused_by_name(self) -> None:
        cases = (
            ("claims", ("claims", "shared", "kernel_and_runtime", "limits"),
             "claims.claims.shared.kernel_and_runtime.limits"),
            ("claims", ("claims", "rows", "replay-air-gapped", "execution_mode"),
             "claims.claims.rows.replay-air-gapped.execution_mode.claim"),
            ("claims", ("profiles", "replay", "numeric_rules"),
             "claims.profiles.replay.numeric_rules"),
            ("claims", ("budgets_page", "sha256"), "claims.budgets_page.sha256"),
            ("claims", ("parity_suite",), "claims.parity_suite.expected_content"),
            ("ceilings", ("ceilings", "4"), "ceilings file.ceilings.4.memory_bytes"),
            ("ceilings", ("inputs", "1", "unit_sha256"), "ceilings file.inputs.1.unit_sha256"),
            ("ceilings", ("binary_sha256",), "ceilings file.binary_sha256"),
            ("ceilings", ("origin",), "ceilings file.origin"),
            ("facts-local", ("facts", "cpus"), "the local host facts: cpus"),
            ("facts-air-gapped", ("facts", "net_route"), "the air-gapped host facts: net_route"),
            ("release-trust-local", ("operator_public_key",),
             "local release trust.operator_public_key"),
            ("release-trust-air-gapped", ("genesis_digest",),
             "air-gapped release trust.genesis_digest"),
            ("closure-manifest", ("bundle_version",), "closure manifest.bundle_version"),
        )
        for document, path, name in cases:
            with self.subTest(name=name):
                self.inputs = documents()
                parent = self.inputs[document]
                for key in path[:-1]:
                    parent = parent[key]
                del parent[path[-1]]
                self.refused(f"{name} is missing")

    def test_every_missing_value_is_named_in_one_run(self) -> None:
        del self.inputs["claims"]["air_gapped"]["clock_source"]
        self.inputs["facts-local"]["facts"]["memory"] = None
        self.refused("claims.air_gapped.clock_source", "the local host facts: memory")

    def test_the_unfilled_template_is_refused(self) -> None:
        code, out, _ = run(["template"], self.base)
        self.assertEqual(0, code)
        self.inputs["claims"] = json.loads(out)
        self.refused("claims.budgets_page.wiki_version is missing")

    def test_the_checked_in_claims_are_refused_by_each_open_value(self) -> None:
        self.inputs["claims"] = (ROOT / make.CLAIMS_PATH).read_text(encoding="utf-8")
        code, _, err = self.generate()
        self.assertEqual(1, code, err)
        self.assertEqual(
            sorted(f"claims.{name} is missing" for name in OPEN_CLAIMS),
            sorted(err.splitlines()[1:]),
        )
        self.assertFalse(self.output.exists())

    def test_a_source_tree_without_claims_is_refused(self) -> None:
        self.inputs["claims"] = None
        self.refused(make.CLAIMS_PATH)
        self.inputs["claims"] = "{"
        self.refused(f"the source tree's {make.CLAIMS_PATH} can't be read")

    def test_a_key_stated_twice_is_refused(self) -> None:
        for document in ("claims", "ceilings", "facts-local", "closure-manifest"):
            with self.subTest(document=document):
                self.inputs = documents()
                text = json.dumps(self.inputs[document])
                first = next(iter(self.inputs[document]))
                self.inputs[document] = f'{{"{first}": 1, {text[1:]}'
                self.refused(f"the key '{first}' is stated twice")

    def test_inputs_that_disagree_are_refused(self) -> None:
        def state(document: str, *path: str):
            def change(value: object) -> None:
                parent = self.inputs[document]
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value

            return change

        def profile(group: str, field: str):
            return state("claims", "profiles", group, field)

        def limit(row: str, budget: str):
            return state("ceilings", "ceilings", row, budget)

        workload = ("claims", "claims", "rows", "live-local", "workload", "claim")
        areas = list(make.AREA_SCHEMAS)
        cases = (
            (profile("replay", "extra"), 1, "extra is not a field"),
            (state("release-trust-local", "operator_seed"), "55" * 32,
             "operator_seed is not a field"),
            (profile("replay", "tick_policy"), " ", "tick_policy is not text"),
            (profile("replay", "tick_policy"), "a\r", "tick_policy is not text"),
            (state(*workload), "two\r\nlines", "workload.claim is not text"),
            (state("claims", "budgets_page", "wiki_version"), True, "is not a whole number"),
            (limit("1", "host_calls"), 0, "is not a whole number above 0"),
            (limit("1", "event_count"), 1_000_001, "above the hard cap"),
            (limit("1", "cpu_fuel"), 1, "row 1 cpu_fuel is not"),
            (limit("1", "host_calls"), 2, "row 1 host_calls is not 1"),
            (limit("1", "memory_bytes"), MIB + 1, "row 1 memory_bytes is neither"),
            (limit("3", "output_bytes"), 1000, "row 3 output_bytes is neither"),
            (limit("5", "storage_bytes"), 2, "row 5 storage_bytes is neither"),
            (limit("4", "simulation_time_ns"), 2, "row 4 simulation_time_ns is not 1"),
            (limit("5", "simulation_time_ns"), 1, "row 5 simulation_time_ns is not 36000000000"),
            (limit("6", "execution_steps"), 361, "row 6 simulation_time_ns is not 36100000000"),
            (limit("3", "memory_bytes"), 2 * MIB, "rows 3 and 4 have different"),
            (state("ceilings", "origin"), "ci", "the runs are of origin 'ci'"),
            (state("ceilings", "claimed_largest_timeline_events", "5"), 1001,
             "above its event_count"),
            (state("ceilings", "inputs", "1", "workload_sha256"), "0" * 64,
             "row 1 workload_sha256"),
            (state("ceilings", "inputs", "2", "setup_script_sha256"), "0" * 64,
             "row 2 setup_script"),
            (state("ceilings", "inputs", "3", "unit_sha256"), "0" * 64, "row 3 unit_sha256"),
            (state("ceilings", "inputs", "5", "claimed_maxima"), {"a": 1}, "row 5 claimed_maxima"),
            (
                state("ceilings", "inputs", "6", "drop_in_sha256"),
                {f"/etc/systemd/system/{tool.SERVICE}.d/other.conf": "0" * 64},
                "row 6 drop-ins",
            ),
            (state("facts-local", "facts", "unit_sha256"), "0" * 64,
             "local host facts: the installed"),
            (state("facts-local", "facts", "machine"), "aarch64", "different architectures"),
            (state("facts-local", "mode"), "air-gapped", "of another format or mode"),
            (state("facts-local", "facts"), [], "not a file of collect_host_facts.py"),
            (state("release-trust-local", "deployment_scope"), "air-gapped", "is for the scope"),
            (state("release-trust-air-gapped", "operator_public_key"), KEYS["local"],
             "name one operator key"),
            (state("release-trust-air-gapped", "drift_margin_seconds"), 1, "is not 86400"),
            (state("release-trust-local", "operator_public_key"), "AA" * 32,
             "is not 64 lower-case"),
            (state("closure-manifest", "mode_profile_id"), "other", "mode_profile_id is not"),
            (state("closure-manifest", "format_version"), 2, "format_version is not"),
            (state("closure-manifest", "files"), [{"path": "a"}],
             "is not the source tree's document"),
            (profile("live-local", "artifact_rules"), [release_table.MEASUREMENT_MARKER],
             "provisional measurement record"),
            (profile("deterministic", "artifact_rules"), ["failure-policy-v1:00"],
             "states a typed entry"),
            (profile("deterministic", "numeric_rules"), ["authoritative-floats-forbidden"],
             "float rule"),
            (profile("live-local", "architecture_rules"),
             [TARGET, "authoritative-floats-forbidden"], "float rule"),
            (profile("replay", "architecture_rules"), ["made-up-rule"],
             f"replay.architecture_rules lacks {TARGET}"),
            (profile("replay", "architecture_rules"), ["x86_64-linux"],
             f"replay.architecture_rules lacks {TARGET}"),
            (profile("deterministic", "architecture_rules"),
             [TARGET, "aarch64-unknown-linux-gnu"], "names aarch64-unknown-linux-gnu"),
            (profile("live-local", "architecture_rules"), [TARGET, "x86_64-unknown-linux-musl"],
             "names x86_64-unknown-linux-musl"),
            (profile("live-local", "tick_policy"), "fixed-tick", "the stand-in 'fixed-tick'"),
            (profile("live-local", "scheduler_driver_order"), ["driver-a"],
             "the stand-in 'driver-a'"),
            (profile("live-air-gapped", "schemas_and_upcasters"), ["schema-v1"],
             "the stand-in 'schema-v1'"),
            (profile("replay", "numeric_rules"), ["TBD"], "the claims hold TBD"),
            (state(*workload), "The bound is tbd.", "the claims hold TBD"),
            (profile("replay", "scheduler_driver_order"), ["society-area-a-driver"],
             "a Replay runs none"),
            (profile("replay", "scheduler_driver_order"), ["fold", "rule-agent-driver"],
             "a Replay runs none"),
            (profile("live-air-gapped", "capability_ids"), ["gateway.network.v1"],
             "grants gateway.network.v1"),
            (profile("deterministic", "schemas_and_upcasters"), areas[:2],
             "lacks society.signal.area_c"),
            (profile("deterministic", "schemas_and_upcasters"),
             [f"{areas[0]}.v2", *areas[1:]], "lacks society.signal.area_a"),
            (profile("deterministic", "schemas_and_upcasters"), [*areas, "area_a upcaster v1"],
             "states the upcaster 'area_a upcaster v1'"),
            (state(*workload), release_table.BLOCK, "the claims hold the text"),
        )
        for change, value, message in cases:
            with self.subTest(message=message):
                self.inputs = documents()
                change(copy.deepcopy(value))
                self.refused(message)

    def test_a_failure_policy_without_the_meter_statement_is_refused(self) -> None:
        repo = checkout(self.base)
        document = repo / package_gateway.FAILURE_POLICY
        text = document.read_text(encoding="utf-8")
        self.assertIn("No WorldCut meter", text)
        document.write_text(text.replace("No WorldCut meter", "A meter"), encoding="utf-8")
        self.refused("does not hold the no-meter statement")

    def test_a_table_that_fails_the_tree_check_leaves_nothing(self) -> None:
        self.inputs["claims"]["profiles"]["deterministic"]["tick_policy"] = (
            "made-up reordering writer"
        )
        self.refused("EPF1 field 7 is not the reviewed tree's Driver order")

    def test_a_checkout_that_is_not_the_source_tree_is_refused(self) -> None:
        command = self.command()
        repo = self.base / "repo"
        # Files outside the scripts that Git does not track are the operator's own.
        (repo / "notes").write_text("made up\n", encoding="utf-8")
        self.assertEqual(0, run(command, self.base)[0])
        shutil.rmtree(self.output)
        (repo / "scripts/json.py").write_text("raise SystemExit\n", encoding="utf-8")
        self.refused("the checkout is not the source tree: scripts/json.py", command=command)
        (repo / "scripts/json.py").unlink()
        script = repo / "scripts/epf1_budgets/setup-store.sh"
        script.write_bytes(script.read_bytes() + b"# edited\n")
        self.refused(
            "the checkout is not the source tree: scripts/epf1_budgets/setup-store.sh",
            command=command,
        )
        commit(repo)
        self.refused("the checkout's HEAD is not the source tree", command=command)

    def test_a_distribution_drop_in_does_not_count(self) -> None:
        self.inputs["ceilings"]["inputs"]["1"]["drop_in_sha256"][
            "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
        ] = "0" * 64
        self.assertEqual(0, self.generate()[0])

    def test_a_table_the_row_writer_refuses_leaves_nothing(self) -> None:
        self.inputs["release-trust-local"]["policy_id"] = "refused-by-the-writer"
        self.refused("the writer says no")

    def test_a_source_tree_that_is_no_tree_is_refused(self) -> None:
        command = self.command()
        repo = self.base / "repo"
        for tree in ("HEAD", "0" * 40, git("rev-parse", "HEAD", repo=repo)):
            with self.subTest(tree=tree):
                command[command.index("--source-tree") + 1] = tree
                self.refused("source tree", command=command)

    def test_an_input_that_cannot_be_read_is_refused(self) -> None:
        self.inputs["ceilings"] = "{"
        self.refused("the ceilings file")

    def test_the_output_is_a_new_directory_outside_the_source_tree(self) -> None:
        self.output.mkdir()
        for output, message in (
            (self.output, "already exists"),
            (Path("table"), "not an absolute path outside"),
            (self.base / "repo" / "table", "not an absolute path outside"),
        ):
            with self.subTest(output=str(output)):
                code, _, err = self.generate(output)
                self.assertEqual(1, code)
                self.assertIn(message, err)
        self.assertEqual([], list(self.output.iterdir()))


class SettledValueTests(unittest.TestCase):
    """What the generator states or reads itself is what its sources write."""

    def test_the_checked_in_claims_pass_the_rules_once_the_open_values_are_stated(self) -> None:
        document = make.load_json((ROOT / make.CLAIMS_PATH).read_text(encoding="utf-8"))
        for name in OPEN_CLAIMS:
            *path, key = name.split(".")
            parent = document
            for step in path:
                parent = parent[step]
            self.assertIsNone(parent[key], name)
            parent[key] = "ab" * 32 if key == "sha256" else "made-up value"
        self.assertEqual([], make.schema_problems(make.CLAIMS_SCHEMA, document, "claims"))
        self.assertEqual([], make.claim_problems(document, "x86_64"))

    def test_the_ceilings_file_of_summarize_has_the_shape_the_generator_reads(self) -> None:
        # That module needs the pinned Python packages, which the row writer's job lacks.
        from test_epf1_budget_tool import runs

        records = runs(rows=tool.ROWS)
        for record in records:
            identity = dict.fromkeys(record["identity"], "ab" * 32)
            record["identity"] = {**identity, "drop_in_sha256": {"/made-up.conf": "ab" * 32}}
        chosen = tool.summarize(records)
        self.assertEqual([], make.schema_problems(make.CEILINGS_SCHEMA, chosen, "ceilings"))

    def test_each_row_states_exactly_the_fields_the_row_writer_reads(self) -> None:
        writer = (ROOT / "crates/pos-conformance/examples/release_table_rows.rs").read_text()
        struct = writer.split("struct Profile {", 1)[1].split("\n}", 1)[0]
        fields = set(re.findall(r"^    (\w+):", struct, re.MULTILINE))
        released = make.profile_rows({"claims": claims(), "ceilings": ceilings()})
        for rows in (released, measurement.provisional_rows()):
            self.assertEqual([name for name, _, _ in release_table.ROWS], list(rows))
            for row in rows.values():
                self.assertEqual(fields, set(row))

    def test_the_drivers_and_schemas_are_those_of_the_society_areas(self) -> None:
        source = (ROOT / "plugins/society/src/area.rs").read_text(encoding="utf-8")
        for name in (*make.LAUNCH_DRIVERS, *make.AREA_SCHEMAS):
            self.assertIn(f'"{name}"', source)
        self.assertEqual(sorted(make.LAUNCH_DRIVERS), list(make.LAUNCH_DRIVERS))


if __name__ == "__main__":
    unittest.main()
