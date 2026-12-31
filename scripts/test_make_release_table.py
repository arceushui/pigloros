#!/usr/bin/env python3
"""Tests for the release table generator.

Every input here is synthetic: no value is measured and no key is real. The row
writer is a stand-in; ``release_table_writer_e2e.py`` runs the same inputs
against the built one.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import collect_host_facts as host_facts
import epf1_budget_tool as tool
import epf1_budgets_ci as measurement
import make_release_table as make
import package_gateway
import release_table

ROOT = make.ROOT
MODES = make.MODES
SUITE = "scripts/epf1_budgets/replay.json"
KEYS = {"local": "11" * 32, "air-gapped": "22" * 32}
FAKE_WRITER = """#!{python}
import json, sys
from pathlib import Path

sys.path.insert(0, {scripts!r})
from test_check_release_table_tree import epf1

command, directory = sys.argv[1], Path(sys.argv[2])
if command == "write":
    values = json.loads(Path(sys.argv[3]).read_text())
    rows = values.pop("rows")
    for name, row in rows.items():
        stated = json.dumps([values, row], sort_keys=True)
        record = epf1(row["scheduler_driver_order"], stated)
        (directory / f"{{name}}.epf1").write_bytes(record)
else:
    manifest = json.loads((directory / "release-table.json").read_text())
    if manifest["local_anchor"]["policy_id"] == "refused-by-the-writer":
        sys.exit("Error: the writer says no")
"""


def git(*arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *arguments], check=True, capture_output=True, text=True
    ).stdout.strip()


def blob(path: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", f"HEAD:{path}"],
        check=True,
        capture_output=True,
    ).stdout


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
    document["profiles"]["live-local"]["semantic_version"] = "1.0.0"
    document["profiles"]["deterministic"]["schemas_and_upcasters"] = list(make.AREA_SCHEMAS)
    document["parity_suite"]["source_path"] = SUITE
    return document


def ceilings() -> dict:
    """What ``summarize`` prints for the workload lists of HEAD, with made-up limits."""
    document = {"ceilings": {}, "inputs": {}, "claimed_largest_timeline_events": {}}
    for name in make.WORKLOADS:
        path = f"{make.LISTS}/{name}.json"
        plan = json.loads(blob(path))
        for row, settings in plan["rows"].items():
            mode = "air-gapped" if tool.air_gapped(int(row)) else "local"
            unit = make.UNITS[mode].relative_to(ROOT).as_posix()
            document["ceilings"][row] = {
                **dict.fromkeys(tool.BUDGETS, 1000),
                "cpu_fuel": tool.HARD_CAPS["cpu_fuel"],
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
    """Write the input files into ``directory`` and name them in a ``generate`` call."""
    found = ["generate", "--row-writer", str(writer), "--output", str(output)]
    found += ["--source-tree", git("rev-parse", "HEAD^{tree}")]
    for name, document in inputs.items():
        path = directory / name
        text = toml(document) if name.startswith("release-trust") else json.dumps(document)
        path.write_text(text, encoding="utf-8")
        found += [f"--{name}", str(path)]
    return found


def stated(path: Path) -> list:
    """What the stand-in writer put in one EPF1: the common values and the row's."""
    return json.loads(tool.cbor_item(path.read_bytes())[0][8])


def run(command: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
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

    def generate(self, output: Path | None = None) -> tuple[int, str, str]:
        return run(arguments(self.base, self.inputs, self.writer, output or self.output))

    def refused(self, *names: str) -> None:
        """The run fails, names each of ``names`` and leaves no output."""
        code, _, err = self.generate()
        self.assertEqual(1, code)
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

    def test_the_table_names_the_stated_anchors_and_rows(self) -> None:
        self.assertEqual(0, self.generate()[0])
        manifest = json.loads((self.output / "release-table.json").read_text())
        self.assertEqual(git("rev-parse", "HEAD^{tree}"), manifest["source_tree_id"])
        self.assertEqual(KEYS["air-gapped"], manifest["air_gapped_anchor"]["operator_public_key"])
        self.assertEqual("33" * 32, manifest["local_anchor"]["genesis_tps1_digest"])
        self.assertEqual(
            [(profile, scope) for _, profile, scope in release_table.ROWS],
            [(row["profile_id"], row["scope"]) for row in manifest["rows"]],
        )

    def test_each_row_takes_its_own_ceilings_and_what_is_settled(self) -> None:
        for number, row in enumerate(("1", "2", "3", "4", "5", "6")):
            self.inputs["ceilings"]["ceilings"][row]["memory_bytes"] = 100 + (number // 2)
        self.inputs["ceilings"]["ceilings"]["2"]["memory_bytes"] = 222
        self.assertEqual(0, self.generate()[0])
        rows = {
            name: stated(self.output / f"{name}.epf1")[1] for name, _, _ in release_table.ROWS
        }
        self.assertEqual(
            [100, 222, 101, 101, 102, 102],
            [rows[name]["deterministic_budgets"][0] for name, _, _ in release_table.ROWS],
        )
        self.assertEqual(rows["replay-local"], rows["replay-air-gapped"])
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
        dossiers = {
            name: (self.output / f"{name}.md").read_text() for name, _, _ in release_table.ROWS
        }
        for name, _, scope in release_table.ROWS:
            text = dossiers[name]
            epf1 = (self.output / f"{name}.epf1").read_bytes()
            self.assertIn(epf1.hex(), text)
            self.assertIn(package_gateway.blake3(epf1).hex(), text)
            self.assertIn(make.METER_STATEMENT, text)
            self.assertIn(make.CPU_FUEL_STATEMENT, text)
            self.assertIn(f"made-up {scope} uname", text)
            self.assertIn(KEYS[scope], text)
            self.assertNotIn("gateway_sha256", text)
            self.assertEqual(scope == "air-gapped", "## Air-Gapped" in text)
            self.assertEqual(not name.startswith("live-"), "## Parity suite" in text)
            self.assertEqual(name.startswith("deterministic-"), "## Failure policy" in text)
        for name in ("deterministic-local", "deterministic-air-gapped"):
            for row in ("deterministic-local", "deterministic-air-gapped"):
                digest = package_gateway.blake3((self.output / f"{row}.epf1").read_bytes()).hex()
                self.assertIn(f"EPF1 BLAKE3 of `{row}`: `{digest}`", dossiers[name])
        self.assertIn('"timeline_events": 500', dossiers["deterministic-local"])
        self.assertIn("suffix_digest", dossiers["deterministic-air-gapped"])
        self.assertNotIn("suffix_digest", dossiers["replay-local"])
        self.assertIn("RecordedReplay", dossiers["replay-local"])
        self.assertIn(
            package_gateway.blake3((self.base / "closure-manifest").read_bytes()).hex(),
            dossiers["live-air-gapped"],
        )

    def test_a_missing_value_is_refused_by_name(self) -> None:
        cases = (
            ("claims", ("claims", "kernel_and_runtime", "limits"), "claims.claims.kernel_and_runtime.limits"),
            ("claims", ("profiles", "replay", "numeric_rules"), "claims.profiles.replay.numeric_rules"),
            ("claims", ("budgets_page", "sha256"), "claims.budgets_page.sha256"),
            ("claims", ("parity_suite",), "claims.parity_suite.expected_digests"),
            ("ceilings", ("ceilings", "4"), "ceilings file.ceilings.4.memory_bytes"),
            ("ceilings", ("inputs", "1", "unit_sha256"), "ceilings file.inputs.1.unit_sha256"),
            ("facts-local", ("facts", "cpus"), "the local host facts: cpus"),
            ("facts-air-gapped", ("facts", "net_route"), "the air-gapped host facts: net_route"),
            ("release-trust-local", ("operator_public_key",), "local release trust.operator_public_key"),
            ("release-trust-air-gapped", ("genesis_digest",), "air-gapped release trust.genesis_digest"),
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
        code, out, _ = run(["template"])
        self.assertEqual(0, code)
        self.inputs["claims"] = json.loads(out)
        self.refused("claims.budgets_page.wiki_version is missing")

    def test_inputs_that_disagree_are_refused(self) -> None:
        def state(document: str, *path: str):
            def change(value: object) -> None:
                parent = self.inputs[document]
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value

            return change

        cases = (
            (state("claims", "profiles", "replay", "extra"), 1, "extra is not a field"),
            (state("release-trust-local", "operator_seed"), "55" * 32, "operator_seed is not a field"),
            (state("claims", "profiles", "replay", "tick_policy"), " ", "tick_policy is not text"),
            (state("claims", "budgets_page", "wiki_version"), True, "is not a whole number"),
            (state("ceilings", "ceilings", "1", "host_calls"), 0, "is not a whole number above 0"),
            (state("ceilings", "ceilings", "1", "event_count"), 1_000_001, "above the hard cap"),
            (state("ceilings", "ceilings", "1", "cpu_fuel"), 1, "row 1 cpu_fuel is not"),
            (state("ceilings", "ceilings", "3", "memory_bytes"), 1, "rows 3 and 4 have different"),
            (state("ceilings", "claimed_largest_timeline_events", "5"), 1001, "above its event_count"),
            (state("ceilings", "inputs", "1", "workload_sha256"), "0" * 64, "row 1 workload_sha256"),
            (state("ceilings", "inputs", "2", "setup_script_sha256"), "0" * 64, "row 2 setup_script"),
            (state("ceilings", "inputs", "3", "unit_sha256"), "0" * 64, "row 3 unit_sha256"),
            (state("ceilings", "inputs", "5", "claimed_maxima"), {"a": 1}, "row 5 claimed_maxima"),
            (
                state("ceilings", "inputs", "6", "drop_in_sha256"),
                {f"/etc/systemd/system/{tool.SERVICE}.d/other.conf": "0" * 64},
                "row 6 drop-ins",
            ),
            (state("facts-local", "facts", "unit_sha256"), "0" * 64, "local host facts: the installed"),
            (state("facts-local", "facts", "machine"), "aarch64", "different architectures"),
            (state("facts-local", "mode"), "air-gapped", "of another format or mode"),
            (state("facts-local", "facts"), [], "not a file of collect_host_facts.py"),
            (state("release-trust-local", "deployment_scope"), "air-gapped", "is for the scope"),
            (state("release-trust-air-gapped", "drift_margin_seconds"), 1, "is not 86400"),
            (state("release-trust-local", "operator_public_key"), "AA" * 32, "is not 64 lower-case"),
            (state("closure-manifest", "mode_profile_id"), "other", "mode_profile_id is not"),
            (state("closure-manifest", "format_version"), 2, "format_version is not"),
            (state("closure-manifest", "files"), [{"path": "a"}], "is not the source tree's document"),
            (
                state("claims", "profiles", "live-local", "artifact_rules"),
                [release_table.MEASUREMENT_MARKER],
                "provisional measurement record",
            ),
            (
                state("claims", "profiles", "deterministic", "artifact_rules"),
                ["failure-policy-v1:00"],
                "states a typed entry",
            ),
            (
                state("claims", "profiles", "deterministic", "numeric_rules"),
                ["authoritative-floats-forbidden"],
                "float rule",
            ),
            (
                state("claims", "profiles", "replay", "scheduler_driver_order"),
                ["society-area-a-driver"],
                "a Replay runs none",
            ),
            (
                state("claims", "profiles", "live-air-gapped", "capability_ids"),
                ["gateway.network.v1"],
                "grants gateway.network.v1",
            ),
            (
                state("claims", "profiles", "deterministic", "schemas_and_upcasters"),
                list(make.AREA_SCHEMAS[:2]),
                "lacks society.signal.area_c",
            ),
            (
                state("claims", "claims", "workload", "claim"),
                release_table.BLOCK,
                "the claims hold the text",
            ),
            (state("claims", "parity_suite", "source_path"), "no/such/file", "is not in the source tree"),
            (state("claims", "parity_suite", "expected_digests"), {}, "expected_digests is not"),
        )
        for change, value, message in cases:
            with self.subTest(message=message):
                self.inputs = documents()
                change(copy.deepcopy(value))
                self.refused(message)

    def test_a_distribution_drop_in_does_not_count(self) -> None:
        self.inputs["ceilings"]["inputs"]["1"]["drop_in_sha256"][
            "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
        ] = "0" * 64
        self.assertEqual(0, self.generate()[0])

    def test_a_table_the_row_writer_refuses_leaves_nothing(self) -> None:
        self.inputs["release-trust-local"]["policy_id"] = "refused-by-the-writer"
        self.refused("the writer says no")

    def test_a_source_tree_that_is_no_tree_is_refused(self) -> None:
        command = arguments(self.base, self.inputs, self.writer, self.output)
        for stated in ("HEAD", "0" * 40, git("rev-parse", "HEAD")):
            with self.subTest(stated=stated):
                command[command.index("--source-tree") + 1] = stated
                code, _, err = run(command)
                self.assertEqual(1, code)
                self.assertIn("source tree", err)
                self.assertFalse(self.output.exists())

    def test_an_input_that_cannot_be_read_is_refused(self) -> None:
        command = arguments(self.base, self.inputs, self.writer, self.output)
        (self.base / "ceilings").write_text("{", encoding="utf-8")
        code, _, err = run(command)
        self.assertEqual(1, code)
        self.assertIn("the ceilings file", err)

    def test_the_output_is_a_new_directory_outside_the_source_tree(self) -> None:
        self.output.mkdir()
        for output, message in (
            (self.output, "already exists"),
            (Path("table"), "not an absolute path outside"),
            (ROOT / "table", "not an absolute path outside"),
        ):
            with self.subTest(output=str(output)):
                code, _, err = self.generate(output)
                self.assertEqual(1, code)
                self.assertIn(message, err)
        self.assertEqual([], list(self.output.iterdir()))


class SettledValueTests(unittest.TestCase):
    """What the generator states or reads itself is what its sources write."""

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
        fields = set(make.re.findall(r"^    (\w+):", struct, make.re.MULTILINE))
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
