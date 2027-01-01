#!/usr/bin/env python3
"""Tests of the client conformance generator and of the client identity digests."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_cnr1  # noqa: E402
import client_identity  # noqa: E402
import client_report  # noqa: E402
import generate_client_conformance_fixtures as fixtures  # noqa: E402


class Cases(unittest.TestCase):
    def test_the_committed_files_are_the_generated_ones(self) -> None:
        self.assertEqual(fixtures.main(["--check"]), 0)

    def test_written_files_pass_the_check_and_a_changed_one_fails(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            digests = output / "schema_digests.rs"
            self.assertEqual(fixtures.main([], output, digests), 0)
            self.assertEqual(fixtures.main(["--check"], output, digests), 0)
            (output / "denied/outcome.cbor").write_bytes(b"")
            digests.write_bytes(b"")
            with contextlib.redirect_stderr(io.StringIO()) as said:
                self.assertEqual(fixtures.main(["--check"], output, digests), 1)
            self.assertIn("denied/outcome.cbor, schema_digests.rs", said.getvalue())

    def test_a_replay_outcome_holds_what_was_asked_of_the_replay(self) -> None:
        # Without these a client that asks for another class, profile or claim would pass.
        asked = ["/reproducibility_class", "/profile_id", "/minimum_replay_claim"]
        for case in ["main-path", "missing-artifact-replay"]:
            rules = json.loads((fixtures.OUTPUT / case / "rules.json").read_bytes())
            self.assertEqual(rules["request_fields"]["createReplay"], asked, case)
        outcome = (fixtures.OUTPUT / "missing-artifact-replay/outcome.cbor").read_bytes()
        for value in ["recorded-replay", "replay-v1", "exact"]:
            self.assertIn(fixtures.cbor(value), outcome)

    def test_a_family_without_cases_has_an_empty_array_schema(self) -> None:
        # Draft 2020-12 requires `prefixItems` to hold at least one schema.
        for family, names in fixtures.FAMILIES:
            defs = fixtures.family_schema(family, names)["$defs"]
            for form in defs.values():
                cases = form["properties"]["cases"]
                if names:
                    self.assertEqual(len(cases["prefixItems"]), len(names), family)
                else:
                    self.assertEqual(cases, {"type": "array", "maxItems": 0}, family)

    def test_the_encoder_gives_the_deterministic_forms(self) -> None:
        # RFC 8949 appendix A and section 4.2.1.
        self.assertEqual(fixtures.cbor([23, 24, -1, 1000000]).hex(), "841718182" "01a000f4240")
        self.assertEqual(fixtures.cbor({"aa": None, "b": True}).hex(), "a26162f5626161f6")


def stand_in_recording_files(root: Path) -> None:
    """Give the tree under `root` one stand-in for every recording entry of this repository."""
    for entry in client_identity.RECORDING:
        directory = (client_identity.ROOT / entry).is_dir()
        path = root / entry / "stand-in" if directory else root / entry
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")


class Identity(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        stand_in_recording_files(self.root)
        for name, content in [
            ("clients/clean-room-cli/pigloros.py", "start"),
            ("clients/clean-room-cli/pigloros_client/api.py", "api"),
            ("clients/clean-room-cli/pigloros_client/__pycache__/api.pyc", "cache"),
            ("clients/clean-room-cli/tests/test_api.py", "test"),
            ("deploy/web/client/app.js", "app"),
            ("contracts/gateway/v1/openapi.json", "{}"),
            (".github/workflows/ci.yml", "chrome-version: 1.2\nchrome-version: 1.2\n"),
            ("Cargo.lock", "lock"),
            ("rust-toolchain.toml", "toolchain"),
        ]:
            self.write(name, content)

    def write(self, name: str, content: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def command_line(self) -> dict:
        return client_identity.identity("command-line", None, self.root)

    def test_only_program_files_change_the_command_line_digests(self) -> None:
        before = self.command_line()
        self.write("clients/clean-room-cli/tests/test_api.py", "other")
        self.assertEqual(self.command_line(), before)
        self.write("clients/clean-room-cli/pigloros_client/api.py", "other")
        after = self.command_line()
        self.assertNotEqual(after["source_digest"], before["source_digest"])
        self.assertNotEqual(after["binary_digest"], before["binary_digest"])
        self.assertEqual(after["build_digest"], before["build_digest"])
        self.assertNotEqual(before["source_digest"], before["binary_digest"])

    def test_the_web_digests_cover_the_browser_and_the_pos_program(self) -> None:
        with mock.patch.object(client_identity, "program_digest", return_value=bytes(32)):
            before = client_identity.identity("web", Path("pos"), self.root)
            self.write(".github/workflows/ci.yml", "chrome-version: 1.3\n")
            browser = client_identity.identity("web", Path("pos"), self.root)
        with mock.patch.object(client_identity, "program_digest", return_value=bytes([1]) * 32):
            program = client_identity.identity("web", Path("pos"), self.root)
        self.assertNotEqual(browser["build_digest"], before["build_digest"])
        self.assertNotEqual(program["binary_digest"], browser["binary_digest"])
        self.assertEqual(program["source_digest"], before["source_digest"])

    def test_the_pos_program_is_needed_for_the_web_client_only(self) -> None:
        for client, pos in [("web", None), ("command-line", Path("pos"))]:
            with self.assertRaises(SystemExit):
                client_identity.identity(client, pos, self.root)

    def test_two_browser_pins_are_refused(self) -> None:
        self.write(".github/workflows/ci.yml", "chrome-version: 1\nchrome-version: 2\n")
        with self.assertRaises(SystemExit):
            client_identity.browser_version(self.root)

    def test_b3sum_gives_the_program_digest(self) -> None:
        done = mock.Mock(stdout="ab" * 32 + "\n")
        with mock.patch.object(client_identity.subprocess, "run", return_value=done):
            self.assertEqual(client_identity.program_digest(Path("pos")), bytes([0xAB]) * 32)

    def test_a_review_holds_only_for_the_source_and_the_cases_it_read(self) -> None:
        source = self.command_line()["source_digest"]
        self.write("fixtures/client-conformance/cases.json", "{}")
        cases = client_identity.case_files_digest(self.root)
        review = {"reviewer": "someone", "date": "a day", "cases_digest": cases}
        review["clients"] = {"command-line": source}
        self.write(client_identity.REVIEWS, json.dumps({"reviews": [review]}))
        declared = client_identity.declaration("command-line", source, self.root)
        self.assertEqual(
            declared["review"], {"state": "reviewed", "reviewer": "someone", "date": "a day"}
        )
        self.assertEqual(
            declared["report"], "not issued: a CNR1 over the test corpus is engineering evidence"
        )
        for client, digest in [("web", source), ("command-line", "0" * 64)]:
            declared = client_identity.declaration(client, digest, self.root)
            self.assertEqual(declared["review"]["state"], "not yet reviewed")
        self.write("fixtures/client-conformance/cases.json", "{ }")
        declared = client_identity.declaration("command-line", source, self.root)
        self.assertEqual(declared["review"]["state"], "not yet reviewed")

    def test_a_recording_entry_that_is_not_there_stops_the_digest(self) -> None:
        (self.root / "deploy/web/client/manifest.json").unlink()
        with self.assertRaises(FileNotFoundError):
            client_identity.case_files_digest(self.root)

    def test_a_changed_recording_file_lapses_the_review(self) -> None:
        source = self.command_line()["source_digest"]
        self.write("fixtures/client-conformance/cases.json", "{}")
        for name in [
            "apps/pos-cli/tests/web_browser.rs",
            "apps/pos-cli/tests/web_client/launch_path.rs",
            "apps/pos-cli/tests/web_client/transcript_proxy.rs",
            "apps/pos-cli/tests/web_client/failures.rs",
            "apps/piglor-gateway/src/test_composition.rs",
            "apps/piglor-gateway/src/test_composition/profiles.rs",
            "apps/piglor-gateway/tests/data/air_gapped_closure/manifest.json",
            "contracts/gateway/v1/examples/session-local.json",
            "contracts/gateway/v1/problem-types.json",
            "deploy/web/client/manifest.json",
            "scripts/air-gapped-namespace.sh",
        ]:
            self.write(name, "before")
            cases = client_identity.case_files_digest(self.root)
            review = {"reviewer": "someone", "date": "a day", "cases_digest": cases}
            review["clients"] = {"command-line": source}
            self.write(client_identity.REVIEWS, json.dumps({"reviews": [review]}))
            self.assertIsNotNone(client_identity.review_of("command-line", source, self.root))
            self.write(name, "after")
            self.assertIsNone(client_identity.review_of("command-line", source, self.root), name)

    def test_no_file_that_the_browser_test_names_is_left_out(self) -> None:
        root = client_identity.ROOT
        crate = root / "apps/pos-cli"
        reviewed = set(
            client_identity.program_files(
                root, ".", [client_identity.CASES, *client_identity.RECORDING]
            )
        ) - {root / client_identity.REVIEWS}
        # The clients under test: each is named by its own source digest.
        clients = {root / client_identity.WEB, root / client_identity.COMMAND_LINE}
        program = [crate / "tests/web_browser.rs", *(crate / "tests/web_client").rglob("*")]
        modules = re.findall(r'#\[path = "([^"]+)"\]', program[0].read_text(encoding="utf-8"))
        program.extend(crate / "tests" / module for module in modules)
        named = set()
        for source in program:
            if source.suffix not in (".rs", ".py", ".js"):
                continue
            text = source.read_text(encoding="utf-8")
            # A path is relative to the crate or to the file that names it.
            for literal in re.findall(r'"(/?(?:\.\./)+[^"{}]*|tests/[^"{}]*)"', text):
                bases = (crate, source.parent)
                found = {Path(os.path.normpath(f"{base}/{literal}")) for base in bases}
                existing = [path for path in found if path.exists()]
                self.assertTrue(existing, f"{source.name}: {literal}")
                named.update(existing)
            if "piglor_gateway::" in text and "test_composition" in text:
                named.add(root / "apps/piglor-gateway/src/test_composition.rs")
                named.add(root / "apps/piglor-gateway/src/test_composition")
        self.assertIn(crate / "tests/web_client/launch_path.rs", program)
        self.assertIn(root / "contracts/gateway/v1", named)
        for path in named - clients:
            files = set(client_identity.program_files(root, ".", [path.relative_to(root)]))
            files.discard(root / client_identity.REVIEWS)
            self.assertTrue(files, path)
            self.assertLessEqual(files, reviewed, path)
        for entry in client_identity.RECORDING:
            self.assertTrue((root / entry).exists(), entry)
        self.assertIn(root / client_identity.WEB / "manifest.json", reviewed)

    def test_the_declaration_is_printed_with_the_identity(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(client_identity.main(["command-line"]), 0)
        printed = json.loads(said.getvalue())
        self.assertIn(printed["review"]["state"], ["reviewed", "not yet reviewed"])
        self.assertFalse(printed["organisationally_independent"])
        self.assertIsNone(printed["implementation"]["organization_id"])


# Stands in for the offline checker: the transcript says the exit code and the outcome.
CHECKER = """#!/usr/bin/env python3
import json, sys
found = json.load(open(sys.argv[3]))
open(sys.argv[4], "wb").write(bytes.fromhex(found.get("outcome", "")))
print("said")
sys.exit(found["exit"])
"""


class Reports(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.kept = Path(folder.name)
        self.judge = self.kept / "checker"
        self.judge.write_text(CHECKER, encoding="utf-8")
        self.judge.chmod(0o755)

    def keep(self, mode: str, case: str, **said: object) -> None:
        name = f"command-line.{mode}.{case}.transcript.json"
        (self.kept / name).write_text(json.dumps(said), encoding="utf-8")

    def expected(self, case: str) -> str:
        return (fixtures.OUTPUT / case / "outcome.cbor").read_bytes().hex()

    def run_report(self, client: str, mode: str, *more: str) -> tuple[int, dict]:
        arguments = [client, mode, "--transcripts", str(self.kept), "--judge", str(self.judge)]
        with contextlib.redirect_stdout(io.StringIO()) as said:
            code = client_report.main([*arguments, *more])
        return code, json.loads(said.getvalue())

    def test_a_report_says_what_the_checker_says_of_each_kept_transcript(self) -> None:
        (self.kept / "local.main-path.expected.cbor").write_bytes(b"\x01")
        self.keep("local", "main-path", exit=0, outcome="01")
        self.keep("local", "denied", exit=0, outcome=self.expected("denied"))
        self.keep("local", "revoked", exit=0, outcome="00")
        self.keep("local", "lost-answer", exit=1)
        self.keep("local", "erased", exit=2)
        code, report = self.run_report("command-line", "local")
        self.assertEqual(code, 0)
        results = {case["id"]: case["result"] for case in report["cases"]}
        self.assertEqual(
            results,
            {
                "main-path": "pass",
                "denied": "pass",
                "revoked": "fail",
                "lost-answer": "fail",
                "unsupported-version": "non-executed",
                "erased": "non-executed",
                "incomplete-fork": "non-executed",
                "missing-artifact": "non-executed",
                "missing-artifact-replay": "non-executed",
            },
        )
        self.assertIn("not issued", report["report"])
        self.assertEqual(report["format"], "pigloros.client-report.v1")
        self.assertNotIn(client_report.AIR_GAPPED, report["limitations"])
        self.assertEqual(self.run_report("command-line", "local", "--require-pass")[0], 1)

    def test_an_unmet_case_is_named_with_its_reason(self) -> None:
        case = {"id": "one", "peer": "stand-in", "clients": [], "not_met": {"web": "no view"}}
        path = self.kept / client_report.CASES / "cases.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"cases": [case]}), encoding="utf-8")
        found = client_report.results("web", "local", self.kept, self.judge, self.kept)
        self.assertEqual(
            found, [{"id": "one", "peer": "stand-in", "result": "not-met", "reason": "no view"}]
        )

    def test_the_air_gapped_report_is_limited(self) -> None:
        with mock.patch.object(client_identity, "program_digest", return_value=bytes(32)):
            _, report = self.run_report("web", "air-gapped", "--pos", "pos")
        unmet = [case for case in report["cases"] if case["result"] == "not-met"]
        self.assertEqual(unmet, [])
        self.assertIn(client_report.AIR_GAPPED, report["limitations"])

    def test_every_case_passed_is_accepted(self) -> None:
        passed = [{"id": "denied", "result": "pass"}, {"id": "other", "result": "not-met"}]
        with mock.patch.object(client_report, "results", return_value=passed):
            self.assertEqual(self.run_report("command-line", "local", "--require-pass")[0], 0)

    def test_a_checker_that_cannot_run_stops_the_report(self) -> None:
        self.keep("local", "denied", exit=3)
        with self.assertRaises(SystemExit):
            self.run_report("command-line", "local")


class Cnr1(unittest.TestCase):
    """The script that makes the CNR1s, over a tree with a test review record."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.kept = self.root / "kept"
        self.kept.mkdir()
        cases = self.root / client_identity.CASES
        cases.mkdir(parents=True)
        (cases / "cases.json").write_text("{}", encoding="utf-8")
        stand_in_recording_files(self.root)
        self.record([])

    def record(self, clients: list[str]) -> None:
        review = {
            "reviewer": "a test reviewer",
            "reviewer_id": "test/reviewer",
            "date": "a day",
            "cases_digest": client_identity.case_files_digest(self.root),
            "clients": {client: "source" for client in clients},
        }
        written = json.dumps({"reviews": [review]})
        (self.root / client_identity.REVIEWS).write_text(written, encoding="utf-8")

    def keep_main_paths(self, modes: list[str]) -> None:
        for mode in modes:
            (self.kept / f"{mode}.main-path.expected.cbor").write_bytes(b"expected")

    def run_script(self, *ran: mock.Mock) -> tuple[int, str, list, list]:
        identity = {"source_digest": "source"}
        asked = []

        def program(command: list, **_kwargs: object) -> mock.Mock:
            asked.append(json.loads(Path(command[1]).read_bytes()))
            return ran[len(asked) - 1]

        arguments = ["--program", "program", "--pos", "pos"]
        arguments += ["--transcripts", str(self.kept), "--output", str(self.root / "out")]
        with mock.patch.object(
            client_identity, "identity", return_value=identity
        ) as identified, mock.patch.object(
            client_cnr1.subprocess, "run", side_effect=program
        ), contextlib.redirect_stdout(io.StringIO()) as said:
            code = client_cnr1.main(arguments, self.root)
        return code, said.getvalue(), asked, identified.call_args_list

    def test_a_missing_main_path_record_stops_every_report(self) -> None:
        self.keep_main_paths(["local"])
        self.record(["command-line", "web"])
        code, said, asked, identified = self.run_script()
        self.assertEqual((code, asked, identified), (1, [], []))
        self.assertIn("no expected main-path record for air-gapped", said)

    def test_a_client_without_a_review_gets_no_report_and_no_failure(self) -> None:
        self.keep_main_paths(["local", "air-gapped"])
        code, said, asked, _ = self.run_script()
        self.assertEqual((code, asked), (0, []))
        self.assertEqual(
            said, f"command-line: {client_cnr1.NOT_REVIEWED}\nweb: {client_cnr1.NOT_REVIEWED}\n"
        )

    def test_a_reviewed_client_is_reported_in_each_mode(self) -> None:
        self.keep_main_paths(["local", "air-gapped"])
        self.record(["command-line", "web"])
        passed = mock.Mock(returncode=0, stdout='{"failed": []}\n', stderr="")
        code, _, asked, identified = self.run_script(passed, passed, passed, passed)
        self.assertEqual(code, 0)
        self.assertEqual(
            [(each["client"], each["mode"]) for each in asked],
            [(client, mode) for client in client_cnr1.CLIENTS for mode in client_cnr1.MODES],
        )
        self.assertEqual({each["reviewer_id"] for each in asked}, {"test/reviewer"})
        # Only the web client is served by the `pos` program.
        self.assertEqual(
            [call.args[:2] for call in identified],
            [("command-line", None), ("web", Path("pos"))],
        )

    def test_a_failed_family_or_program_fails_the_run(self) -> None:
        self.keep_main_paths(["local", "air-gapped"])
        self.record(["command-line"])
        passed = mock.Mock(returncode=0, stdout='{"failed": []}', stderr="")
        failed = mock.Mock(returncode=0, stdout='{"failed": ["one"]}', stderr="")
        broken = mock.Mock(returncode=1, stdout="", stderr="it crashed")
        self.assertEqual(self.run_script(failed, passed)[0], 1)
        code, said, asked, _ = self.run_script(passed, broken)
        self.assertEqual((code, len(asked)), (1, 2))
        self.assertIn("command-line air-gapped: it crashed", said)


if __name__ == "__main__":
    unittest.main()
