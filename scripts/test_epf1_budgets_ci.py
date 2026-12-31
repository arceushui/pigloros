#!/usr/bin/env python3
"""Tests for the scheduled EPF1 budget run: its setup and its judgment of the records."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

import check_epf1_budget_runs as judge
import check_release_table_tree
import epf1_budgets_ci as ci
from test_check_release_table_tree import epf1
from test_epf1_budget_tool import record

ROOT = ci.ROOT
RUN_VALUES = {"memory_bytes": 4_000_000, "output_bytes": 1000, "execution_steps": 20}
BASELINE = "scripts/epf1_budgets/ci-baseline.json"


def passing_set() -> list[dict]:
    return [record(row, run, **RUN_VALUES) for row in range(1, 7) for run in range(ci.RUNS)]


class JudgeTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.records = self.base / "records"
        self.records.mkdir()
        self.baseline = self.base / "ci-baseline.json"
        self.proposed = self.base / "proposed.json"
        self.summary = self.base / "summary.md"

    def judged(self, records: list[dict]) -> tuple[int, str]:
        for old in self.records.glob("*.json"):
            old.unlink()
        for index, each in enumerate(records):
            (self.records / f"{index}.json").write_text(json.dumps(each))
        arguments = [str(self.records), "--baseline", str(self.baseline)]
        arguments += ["--proposed", str(self.proposed)]
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(self.summary)}),
        ):
            code = judge.main(arguments)
        return code, output.getvalue()

    def set_baseline(self, records: list[dict]) -> None:
        self.judged(records)
        self.proposed.rename(self.baseline)

    def assert_fails(self, message: str, records: list[dict]) -> None:
        code, output = self.judged(records)
        self.assertEqual(1, code, output)
        self.assertIn(message, output)

    def test_a_missing_baseline_fails_and_the_values_are_still_proposed(self) -> None:
        self.assert_fails("can't be read: FileNotFoundError", passing_set())
        self.assertIn("FileNotFoundError", self.summary.read_text())
        proposal = json.loads(self.proposed.read_text())
        self.assertEqual({str(row) for row in range(1, 7)}, set(proposal["rows"]))
        self.assertEqual(set(judge.COMPARED), set(proposal["rows"]["1"]))
        self.assertEqual(4_000_000, proposal["rows"]["1"]["memory_bytes"])

    def test_a_set_at_its_baseline_and_at_the_threshold_passes(self) -> None:
        records = passing_set()
        self.set_baseline(records)
        self.assertEqual(0, self.judged(records)[0])
        for each in records:
            each["values"]["memory_bytes"] = 5_000_000
        code, output = self.judged(records)
        self.assertEqual(0, code, output)

    def test_a_rise_above_the_baseline_fails(self) -> None:
        records = passing_set()
        self.set_baseline(records)
        records[1]["values"]["memory_bytes"] = 5_000_001
        self.assert_fails("row 1 memory_bytes rose from 4000000 to 5000001", records)
        # The set itself passes, so its values are still offered for review.
        self.assertEqual(5_000_001, json.loads(self.proposed.read_text())["rows"]["1"]["memory_bytes"])

    def test_a_rise_of_any_compared_value_fails(self) -> None:
        names = {
            "memory_bytes",
            "host_calls",
            "event_count",
            "output_bytes",
            "storage_bytes",
            "execution_steps",
            "simulation_time_ns",
            "largest_timeline_events",
        }
        self.assertEqual(names, set(judge.COMPARED))
        self.set_baseline(passing_set())
        # A host_calls above 0 already fails the runs themselves.
        for name in sorted(names - {"host_calls"}):
            records = passing_set()
            before = records[0]["values"][name]
            for each in records:
                each["values"][name] = before * 2 + 1
            with self.subTest(name):
                self.assert_fails(f"row 1 {name} rose from {before} to {before * 2 + 1}", records)

    def test_a_failed_record_fails_and_proposes_nothing(self) -> None:
        records = passing_set()
        records[4].update(status="failed", failure="step create-room: status 409")
        self.assert_fails("failed: step create-room: status 409", records)
        self.assertFalse(self.proposed.exists())

    def test_missing_runs_fail(self) -> None:
        self.assert_fails("there are no records", [])
        records = passing_set()
        self.assert_fails("row 6 has no record", [r for r in records if r["row"] != 6])
        self.assert_fails("row 1 has 1 runs, not 2", records[1:])

    def test_unequal_values_of_rows_3_to_6_fail(self) -> None:
        for name in ("event_count", "execution_steps", "host_calls", "simulation_time_ns"):
            records = passing_set()
            records[-1]["values"][name] += 1
            expected = "host_calls is not 0" if name == "host_calls" else f"rows 5 and 6 {name}"
            with self.subTest(name):
                self.assert_fails(expected, records)

    def test_an_unreadable_baseline_or_record_fails(self) -> None:
        records = passing_set()
        self.set_baseline(records)
        good = json.loads(self.baseline.read_text())
        lacking = copy.deepcopy(good)
        del lacking["rows"]["6"]["storage_bytes"]
        for message, text in (
            ("lacks storage_bytes of row 6", json.dumps(lacking)),
            ("not a baseline of format 1", json.dumps({**good, "format": 2})),
            ("can't be read", "{"),
        ):
            self.baseline.write_text(text)
            with self.subTest(message):
                self.assert_fails(message, records)
        self.baseline.unlink()
        self.assert_fails("can't be read", [{"row": 1}])

    def test_the_checked_in_baseline_is_whole(self) -> None:
        judge.baseline_rows(ROOT / BASELINE)


class SetupTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def test_the_table_names_the_files_of_the_row_writer_and_passes_the_tree_check(self) -> None:
        writer = ROOT / "crates/pos-conformance/examples/release_table_rows.rs"
        written = re.findall(r'Row::\w+ => "([a-z-]+)",', writer.read_text())
        names = [name for name, _, _ in ci.release_table.ROWS]
        self.assertEqual(names, written)
        self.assertEqual(names, list(ci.provisional_rows()))

        path = ci.package_gateway.FAILURE_POLICY
        document = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "blob", f"HEAD:{path}"],
            check=True,
            capture_output=True,
        ).stdout
        trust = {
            mode: {
                "policy_id": "pigloros-local",
                "operator_public_key": digit * 64,
                "genesis_digest": digit * 64,
            }
            for mode, digit in zip(ci.MODES, "ab")
        }
        tree = ci.git("rev-parse", "HEAD^{tree}")
        ci.write_table(self.base, tree, ci.git("rev-parse", f"HEAD:{path}"), document, trust)
        (self.base / Path(path).name).write_bytes(document)
        rows = ci.provisional_rows()
        for name, values in rows.items():
            record = epf1(values["scheduler_driver_order"], values["artifact_rules"][0])
            (self.base / f"{name}.epf1").write_bytes(record)
        check_release_table_tree.check(self.base, ROOT, "HEAD", measurement=True)
        with self.assertRaisesRegex(check_release_table_tree.Rejected, "provisional"):
            check_release_table_tree.check(self.base, ROOT, "HEAD")
        manifest = json.loads((self.base / "release-table.json").read_text())
        self.assertEqual("b" * 64, manifest["air_gapped_anchor"]["operator_public_key"])
        for row in manifest["rows"]:
            text = (self.base / row["dossier"]).read_text()
            self.assertTrue(text.startswith(ci.PROVISIONAL_DOSSIER))
            self.assertEqual(1, text.count("pigloros-release-row"))
            self.assertEqual(row["profile_id"].startswith("deterministic-"), "failure_policy" in text)

    def test_the_shim_binds_to_the_host_key_only(self) -> None:
        directory = ci.systemd_creds_shim(self.base / "shim", program="/bin/echo")
        arguments = ["encrypt", "--name=a b", "--with-key=host+tpm2", "in", "out"]
        done = subprocess.run(
            [str(directory / "systemd-creds"), *arguments],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual("encrypt --name=a b --with-key=host in out\n", done.stdout)
        script = (ROOT / "scripts/epf1_budgets/setup-store.sh").read_text()
        self.assertIn("--with-key=host+tpm2 ", script)

    def test_each_mode_runs_its_three_rows_with_both_drop_ins(self) -> None:
        for mode, rows, prefix in (
            ("local", ["1", "3", "5"], ""),
            ("air-gapped", ["2", "4", "6"], "air-gapped-"),
        ):
            found = ci.rows_of(mode)
            self.assertEqual(rows, [row for _, row, _ in found])
            for _, _, chosen in found:
                commands: list[tuple] = []
                with mock.patch.object(ci, "root", lambda *command: commands.append(command)):
                    ci.install_drop_ins(chosen["drop_ins"])
                installed = [command for command in commands if command[0] == "install"]
                self.assertEqual(
                    ["local-erasure.conf", "positive-registration.conf"],
                    [Path(command[-1]).name for command in installed],
                )
                self.assertTrue(all(Path(c[-2]).name.startswith(prefix) for c in installed))

    def test_each_row_is_run_twice(self) -> None:
        for mode, rows in (("local", "113355"), ("air-gapped", "224466")):
            with (
                mock.patch.object(ci, "install_drop_ins"),
                mock.patch.object(ci, "logged"),
                mock.patch.object(ci.subprocess, "run") as run,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                ci.run_rows(mock.Mock(mode=mode), Path("/prepared"), Path("/records"))
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(list(rows), [each[each.index("--row") + 1] for each in commands])
            # A CI run marks its records, so they choose no release ceiling.
            self.assertEqual({"ci"}, {each[each.index("--origin") + 1] for each in commands})

    def parity(self, *, exits=(0, 0), judged=0) -> list[list]:
        """Run the ``parity`` command with every host action stubbed; return its programs."""
        work = self.base / "work"
        work.mkdir()
        (work / "trust.json").write_text(json.dumps(dict.fromkeys(ci.MODES, {})))
        commands: list[list] = []
        self.prepared: list[tuple] = []
        self.drop_ins: list[list] = []
        codes = [*exits, judged]

        def run(command, **_):
            commands.append(command)
            return subprocess.CompletedProcess(command, codes[len(commands) - 1])

        def prepare(host, signer, directory, shim, trust, script, prepared):
            # ``measure`` has written into ``work/<mode>``, which cannot be used twice.
            self.assertEqual(f"parity-{host.mode}", directory.name)
            self.assertEqual([], list(directory.iterdir()))
            self.prepared.append((host.mode, script.relative_to(ROOT).as_posix(), str(prepared)))
            return prepared

        arguments = ["parity", "--work", str(work), "--gateway", "g", "--signer", "s"]
        with (
            mock.patch.dict(os.environ, {"CI": "true"}),
            mock.patch.object(ci, "install"),
            mock.patch.object(ci, "root"),
            mock.patch.object(ci, "prepare_store", prepare),
            mock.patch.object(ci, "start_registered", lambda _, each: self.drop_ins.append(each)),
            mock.patch.object(ci, "Gateway", lambda mode, actor: mock.Mock(mode=mode)),
            mock.patch.object(ci.subprocess, "run", run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ci.main(arguments)
        return commands

    def test_the_parity_program_runs_in_both_modes_and_is_judged(self) -> None:
        local, air_gapped, judge_command = self.parity()
        program = str(ROOT / "scripts/epf1_parity_tool.py")
        for mode, command in zip(ci.MODES, (local, air_gapped)):
            self.assertEqual(["sudo", ci.PYTHON, program, "run", "--mode", mode], command[:6])
            self.assertEqual(
                f"/root/parity-prepared-{mode}", command[command.index("--prepared") + 1]
            )
            self.assertEqual(
                str((self.base / "work/table").resolve()),
                command[command.index("--release-table") + 1],
            )
            self.assertEqual("ci", command[command.index("--origin") + 1])
        self.assertEqual([ci.PYTHON, program, "judge"], judge_command[:3])
        self.assertEqual(
            [
                (mode, "scripts/epf1_parity/setup-store.sh", f"/root/parity-prepared-{mode}")
                for mode in ci.MODES
            ],
            self.prepared,
        )
        self.assertEqual(
            [["local-erasure.conf"], ["air-gapped-local-erasure.conf"]],
            [[Path(each[0]).name] for each in self.drop_ins],
        )

    def test_any_parity_failure_fails_the_command(self) -> None:
        for exits, judged in (((1, 0), 0), ((0, 2), 0), ((0, 0), 1)):
            with self.subTest(exits=exits, judged=judged):
                shutil.rmtree(self.base / "work", ignore_errors=True)
                with self.assertRaisesRegex(AssertionError, "did not pass"):
                    self.parity(exits=exits, judged=judged)

    def acceptance(self, *, exits=(0, 0)) -> list[list]:
        """Run the ``acceptance`` command with every host action stubbed; return its programs."""
        work = self.base / "work"
        work.mkdir()
        (work / "trust.json").write_text(json.dumps(dict.fromkeys(ci.MODES, {})))
        commands: list[list] = []
        self.order: list[str] = []
        self.signed: list[tuple] = []
        self.saved: list[tuple] = []

        def run(command, **_):
            commands.append(command)
            return subprocess.CompletedProcess(command, exits[len(commands) - 1])

        def sign(signer, keys_of, table, mode, directory):
            self.order.append(f"sign {mode}")
            self.signed.append((keys_of, table, directory))
            return directory / "successors.json"

        arguments = ["acceptance", "--work", str(work), "--gateway", "g", "--signer", "s"]
        with (
            mock.patch.dict(os.environ, {"CI": "true"}),
            mock.patch.object(ci, "install"),
            mock.patch.object(ci, "root"),
            mock.patch.object(ci, "prepare_store", lambda *each: each[-1]),
            mock.patch.object(
                ci, "start_registered", lambda host, _: self.order.append(f"register {host.mode}")
            ),
            mock.patch.object(
                ci, "check_approval", lambda host, _: self.order.append(f"approve {host.mode}")
            ),
            mock.patch.object(ci, "other_closure", lambda _, target: target),
            mock.patch.object(
                ci, "setup_store", lambda shim, script, *arguments: self.saved.append(arguments)
            ),
            mock.patch.object(ci, "sign_successors", sign),
            mock.patch.object(ci, "Gateway", lambda mode, actor: mock.Mock(mode=mode)),
            mock.patch.object(ci.subprocess, "run", run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ci.main(arguments)
        return commands

    def test_the_acceptance_cases_run_in_both_modes(self) -> None:
        local, air_gapped = self.acceptance()
        program = str(ROOT / "scripts/epf1_acceptance_tool.py")
        work = (self.base / "work").resolve()
        for mode, command in zip(ci.MODES, (local, air_gapped)):
            self.assertEqual(["sudo", ci.PYTHON, program, "run", "--mode", mode], command[:6])
            self.assertEqual(
                f"/root/acceptance-prepared-{mode}-served",
                command[command.index("--prepared") + 1],
            )
            self.assertEqual(
                str(work / f"acceptance-records/approved-{mode}.json"),
                command[command.index("--approved") + 1],
            )
            self.assertEqual("ci", command[command.index("--origin") + 1])
            self.assertEqual(
                str(work / f"acceptance-{mode}/successors.json"),
                command[command.index("--successors") + 1],
            )
        self.assertNotIn("--closure-other", local)
        self.assertEqual(
            str(work / "acceptance-air-gapped/closure-other"),
            air_gapped[air_gapped.index("--closure-other") + 1],
        )
        self.assertEqual(
            [f"{step} {mode}" for mode in ci.MODES for step in ("register", "approve", "sign")],
            self.order,
        )
        self.assertEqual((work / "local", work / "table"), self.signed[0][:2])
        # The store is saved again after the host was started for its approval.
        self.assertEqual(
            [("save", f"/root/acceptance-prepared-{mode}-served") for mode in ci.MODES],
            self.saved,
        )

    def test_any_acceptance_failure_fails_the_command(self) -> None:
        for exits in ((1, 0), (0, 2)):
            with self.subTest(exits):
                shutil.rmtree(self.base / "work", ignore_errors=True)
                with self.assertRaisesRegex(AssertionError, "did not pass"):
                    self.acceptance(exits=exits)

    def approval(self, codes: list[int], lines: list[str] | None = None) -> list[tuple]:
        """``check_approval`` with these exit codes of the tool; returns what it ran."""
        commands: list[tuple] = []
        records = self.base / "records"
        records.mkdir(exist_ok=True)
        program = self.base / "piglor-gateway"
        program.write_bytes(b"ELF")
        added = f"{ci.UNITS}/{ci.UNIT}.d/zz-unapproved.conf"
        # What the tool prints at describe, at each check and at the last one.
        printed = lines or [
            "",
            "",
            f"unit file {added} is only in the second\n",
            f"the program {program}: not the approved one\n",
            "fact held_packages differs\n",
            "",
        ]
        answers = iter(zip(codes, printed))

        def run(command, check=False, **_):
            commands.append(("run", *command))
            code, line = next(answers)
            if check and code:
                raise subprocess.CalledProcessError(code, command)
            return subprocess.CompletedProcess(command, code, line, "")

        host = mock.Mock(mode="local")
        with (
            mock.patch.object(ci, "root", lambda *each: commands.append(each)),
            mock.patch.object(ci, "BINARY", str(program)),
            mock.patch.object(ci.subprocess, "run", run),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            ci.check_approval(host, records)
        host.start.assert_called_once_with()
        host.stop.assert_called_once_with()
        return commands

    # describe, accepted, the three refusals, accepted again.
    EXITS = (0, 0, 1, 1, 1, 0)

    def test_the_host_is_accepted_and_each_change_refused(self) -> None:
        commands = self.approval(list(self.EXITS))
        words = [each[4] if each[0] == "run" else " ".join(each[:2]) for each in commands]
        self.assertEqual(
            [
                "describe",
                "check",
                "install -m",
                "systemctl daemon-reload",
                "check",
                f"rm {ci.UNITS}/{ci.UNIT}.d/zz-unapproved.conf",
                "systemctl daemon-reload",
                "install -m",
                "check",
                "install -m",
                "apt-mark hold",
                "check",
                "apt-mark unhold",
                "check",
            ],
            words,
        )
        # The changed program is installed, and then the program of before.
        changed, original = (Path(commands[index][3]) for index in (7, 9))
        self.assertEqual((b"ELF\0", b"ELF"), (changed.read_bytes(), original.read_bytes()))
        self.assertIn("--records", commands[1])

    def test_a_host_that_is_not_accepted_or_not_refused_fails(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            self.approval([1])
        for codes in ([0, 1], [0, 0, 1, 1, 1, 1]):
            with self.subTest(codes), self.assertRaisesRegex(AssertionError, "was not accepted"):
                self.approval(codes)
        for index, what in ((2, "an added drop-in"), (3, "a changed program"), (4, "a changed host")):
            codes = list(self.EXITS)
            codes[index] = 0
            with self.subTest(what), self.assertRaisesRegex(AssertionError, what):
                self.approval(codes)
        with self.assertRaisesRegex(AssertionError, "an added drop-in was not refused by its name"):
            self.approval(list(self.EXITS), ["other\n"] * 6)

    def test_the_successors_revoke_the_live_record_of_the_mode(self) -> None:
        table = self.base / "table"
        table.mkdir()
        signer = self.base / "signer"
        signer.write_text(
            "#!/usr/bin/env bash\n"
            'out=${!#}\nprintf "%s\\n" "$@" >"${out}"\n'
        )
        signer.chmod(0o755)
        for mode, margin in (("local", 0), ("air-gapped", 86400)):
            (table / f"live-{mode}.epf1").write_bytes(mode.encode())
            directory = self.base / mode
            directory.mkdir()
            before = time.time()
            path = ci.sign_successors(str(signer), self.base / "keys", table, mode, directory)
            found = ci.acceptance_tool.read_successors(path)
            signed = {
                name: found[name].read_text().splitlines()
                for name in ("revoked", "stale", "expired")
            }
            with self.subTest(mode):
                for name, arguments in signed.items():
                    self.assertEqual("trust-snapshot", arguments[0])
                    self.assertEqual("2", arguments[arguments.index("--epoch") + 1])
                    self.assertEqual(
                        str(self.base / "keys/genesis.tps1"),
                        arguments[arguments.index("--previous") + 1],
                    )
                    self.assertEqual(name == "revoked", "--revoked-artifact" in arguments)
                revoked = signed["revoked"]
                self.assertEqual(
                    ci.blake3(mode.encode()).hex(),
                    revoked[revoked.index("--revoked-artifact") + 1],
                )
                left = found["valid_through"] - margin - before
                self.assertTrue(ci.EXPIRY_SECONDS - 2 <= left <= ci.EXPIRY_SECONDS + 10, left)

    def test_the_other_closure_is_whole_and_has_another_manifest(self) -> None:
        closure = self.base / "closure"
        (closure / "policy").mkdir(parents=True)
        (closure / "policy/one.md").write_text("one")
        ci.package_gateway.write_manifest(closure, ci.CLOSURE_VERSION)
        other = ci.other_closure(closure, self.base / "other")
        manifests = [
            json.loads((folder / "manifest.json").read_text()) for folder in (closure, other)
        ]
        self.assertNotEqual(manifests[0]["bundle_version"], manifests[1]["bundle_version"])
        self.assertEqual(
            *[[each["path"] for each in manifest["files"]] for manifest in manifests]
        )

    def test_it_runs_only_on_a_ci_runner_and_outside_the_source_tree(self) -> None:
        arguments = ["prepare", "--work", str(ROOT / "work"), "--signer", "s"]
        arguments += ["--row-writer", "w", "--evaluator", "e", "--notices", "n"]
        with mock.patch.dict(os.environ, {"CI": ""}):
            with self.assertRaisesRegex(AssertionError, "CI runner"):
                ci.main(arguments)
        with mock.patch.dict(os.environ, {"CI": "true"}):
            with self.assertRaisesRegex(AssertionError, "outside the source tree"):
                ci.main(arguments)
        self.assertFalse((ROOT / "work").exists())


class WorkflowTests(unittest.TestCase):
    """The workflow must run the judge on what was measured, and fail when it does."""

    JUDGED = "${{ !cancelled() && steps.measure.outcome != 'skipped' }}"

    def setUp(self) -> None:
        text = (ROOT / ".github/workflows/epf1-budgets.yml").read_text(encoding="utf-8")
        self.job = yaml.safe_load(text)["jobs"]["measure"]
        self.steps = {step.get("name"): step for step in self.job["steps"]}

    def test_no_failure_is_let_through(self) -> None:
        for each in (self.job, *self.job["steps"]):
            self.assertNotIn("continue-on-error", each)

    def test_the_records_of_the_measure_step_are_judged_against_the_baseline(self) -> None:
        measure = self.steps["Run every row in Local and Air-Gapped mode"]
        self.assertEqual("measure", measure["id"])
        self.assertNotIn("if", measure)
        self.assertEqual(
            ["python3", "scripts/epf1_budgets_ci.py", "measure", "--work", "${RUNNER_TEMP}/epf1"],
            shlex.split(measure["run"])[:5],
        )
        judging = self.steps["Judge the run records"]
        self.assertEqual(self.JUDGED, judging["if"])
        self.assertEqual(
            [
                "python3",
                "scripts/check_epf1_budget_runs.py",
                "${RUNNER_TEMP}/epf1/records",
                "--baseline",
                BASELINE,
                "--proposed",
                "${RUNNER_TEMP}/epf1/proposed-baseline.json",
            ],
            shlex.split(judging["run"]),
        )

    def test_the_parity_program_runs_after_a_failed_measurement_and_is_uploaded(self) -> None:
        parity = self.steps["Run the release parity program in Local and Air-Gapped mode"]
        self.assertEqual(self.JUDGED, parity["if"])
        self.assertEqual(
            ["python3", "scripts/epf1_budgets_ci.py", "parity", "--work", "${RUNNER_TEMP}/epf1"],
            shlex.split(parity["run"])[:5],
        )
        uploaded = self.steps["Upload the run records"]["with"]["path"].split()
        self.assertIn("parity-records", " ".join(uploaded))
        # A list may wait for its own limit, and the step must outlast it.
        longest = max(
            json.loads((ROOT / f"scripts/epf1_parity/{name}.json").read_text())["timeout_ms"]
            for name in ci.parity_tool.LISTS
        )
        self.assertGreater(parity["timeout-minutes"] * 60, longest / 1000)

    def test_the_acceptance_cases_run_after_a_failed_measurement_and_are_uploaded(self) -> None:
        acceptance = self.steps["Run the release acceptance cases in Local and Air-Gapped mode"]
        self.assertEqual(self.JUDGED, acceptance["if"])
        self.assertEqual(
            ["python3", "scripts/epf1_budgets_ci.py", "acceptance", "--work",
             "${RUNNER_TEMP}/epf1"],
            shlex.split(acceptance["run"])[:5],
        )
        uploaded = self.steps["Upload the run records"]["with"]["path"].split()
        self.assertIn("acceptance-records", " ".join(uploaded))
        # The step outlasts the short successor of both modes.
        self.assertGreater(acceptance["timeout-minutes"] * 60, 2 * ci.EXPIRY_SECONDS)

    def test_the_steps_at_their_limits_leave_the_job_its_builds(self) -> None:
        # So that it is not cancelled, which would lose the records.
        names = (
            "Run every row in Local and Air-Gapped mode",
            "Run the release parity program in Local and Air-Gapped mode",
            "Run the release acceptance cases in Local and Air-Gapped mode",
        )
        spent = sum(self.steps[name]["timeout-minutes"] for name in names)
        self.assertEqual(60, self.job["timeout-minutes"])
        self.assertLessEqual(spent, self.job["timeout-minutes"] - 15)

    def test_a_measure_step_that_hangs_still_leaves_time_to_judge_and_upload(self) -> None:
        # A job that times out is cancelled, which skips both steps and loses the records.
        measure = self.steps["Run every row in Local and Air-Gapped mode"]
        self.assertLessEqual(measure["timeout-minutes"], self.job["timeout-minutes"] - 40)
        self.assertEqual(self.JUDGED, self.steps["Upload the run records"]["if"])


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1])
