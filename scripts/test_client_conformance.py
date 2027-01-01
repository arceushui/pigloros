#!/usr/bin/env python3
"""Tests of the client conformance generator and of the client identity digests."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_identity  # noqa: E402
import client_report  # noqa: E402
import generate_client_conformance_fixtures as fixtures  # noqa: E402


class Cases(unittest.TestCase):
    def test_the_committed_files_are_the_generated_ones(self) -> None:
        self.assertEqual(fixtures.main(["--check"]), 0)

    def test_written_files_pass_the_check_and_a_changed_one_fails(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            self.assertEqual(fixtures.main([], output), 0)
            self.assertEqual(fixtures.main(["--check"], output), 0)
            (output / "denied/outcome.cbor").write_bytes(b"")
            with contextlib.redirect_stderr(io.StringIO()) as said:
                self.assertEqual(fixtures.main(["--check"], output), 1)
            self.assertIn("denied/outcome.cbor", said.getvalue())

    def test_the_encoder_gives_the_deterministic_forms(self) -> None:
        # RFC 8949 appendix A and section 4.2.1.
        self.assertEqual(fixtures.cbor([23, 24, -1, 1000000]).hex(), "841718182" "01a000f4240")
        self.assertEqual(fixtures.cbor({"aa": None, "b": True}).hex(), "a26162f5626161f6")


class Identity(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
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
        self.assertEqual(declared["report"], "not issued: it is not a CNR1")
        for client, digest in [("web", source), ("command-line", "0" * 64)]:
            declared = client_identity.declaration(client, digest, self.root)
            self.assertEqual(declared["review"]["state"], "not yet reviewed")
        self.write("fixtures/client-conformance/cases.json", "{ }")
        declared = client_identity.declaration("command-line", source, self.root)
        self.assertEqual(declared["review"]["state"], "not yet reviewed")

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


if __name__ == "__main__":
    unittest.main()
