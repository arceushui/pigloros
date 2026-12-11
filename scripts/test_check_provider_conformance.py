#!/usr/bin/env python3
"""Tests for the provider conformance judge (#216)."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKER_PATH = ROOT / "scripts" / "check_provider_conformance.py"
VECTORS = ROOT / "crates" / "pos-conformance" / "tests" / "vectors"
MANIFEST_PATH = VECTORS / "provider-cases-v1.json"
SPEC = importlib.util.spec_from_file_location("check_provider_conformance", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {CHECKER_PATH}")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)

AGR1 = "ab" * 32
MANIFEST = CHECKER.load_manifest(MANIFEST_PATH)
CASES = {case["id"]: case for case in MANIFEST["cases"]}
SINGLE = [case for case in MANIFEST["cases"] if case["runner"] == "single-execute"]
OTHERS = [case for case in MANIFEST["cases"] if case["runner"] != "single-execute"]
CASE = CASES["filesystem-escape"]
CLEAN = ["clean"]
CLEAN_TEXT = "clean\n"
REFUSAL_CASE = {
    "id": "synthetic",
    "runner": "single-execute",
    "attempts": 1,
    "arguments": [],
    "act": None,
    "expect": {"kind": "refused", "codes": ["TrustRevoked", "AuthorityMismatch"]},
}
REQUEST = "cd" * 16
RCA1 = "ef" * 32
ACTING = [case for case in MANIFEST["cases"] if case["act"] is not None]
CONCURRENT = CASES["concurrent-attempts"]


def act_rows(case: dict) -> list[str]:
    rows = [f"act\t{case['act']}\tdelivered"]
    if case["act"] == "revoke":
        rows.append(f"revoke\t{AGR1}\t{REQUEST}\t{RCA1}\tcancelled")
    return rows + CHECKER.ACT_CONFIRMATION.get(case["act"], [])


def refusal(case: dict, request: str | None = REQUEST) -> list[str]:
    rows = [f"execute\trefused\t{case['expect']['codes'][0]}"]
    return rows + [f"request\t{request}"] if request else rows


def acting_report(case: dict) -> list[str]:
    if case["expect"]["kind"] == "refused":
        return refusal(case)
    release = CHECKER.RELEASE_BY_ACT.get(case["act"])
    return perfect(case) + ([f"release1\t{release}"] if release else [])


def attempt_identity(index: int) -> str:
    return f"{index:032x}"


def interval_row(index: int, start: int, end: int) -> str:
    return f"interval\t{start}\t{end}\t{attempt_identity(index)}\n"


def interval_text(index: int) -> str:
    return interval_row(index, 100 + index, 1000 + index)


def live_text(spans: dict[int, tuple[float, float]] | None = None) -> str:
    """The manager's journal of eight attempt units, each running from `start` to `end` seconds."""
    spans = spans or {index: (10.0 + index, 100.0 + index) for index in range(1, 9)}
    lines = []
    for index, (start, end) in spans.items():
        unit = f"pigloros-attempt-{index:032x}.service"
        lines += [
            f"[{start - 1:12.6f}] guest systemd[1]: Starting {unit}...",
            f"[{start:12.6f}] guest systemd[1]: Started {unit}.",
            f"[{end:12.6f}] guest systemd[1]: {unit}: Deactivated successfully.",
            f"[{end:12.6f}] guest systemd[1]: {unit}: Consumed 1.0s CPU time.",
        ]
    return "\n".join(sorted(lines)) + "\n"


def attempt_report(index: int) -> list[str]:
    lines = perfect(CONCURRENT)
    lines[3] = f"agr1\t{index:064x}"
    return lines


def perfect(case: dict, *, code: int | None = None) -> list[str]:
    """The lines a conforming provider shows for a terminal case."""
    expect = case["expect"]
    events = [11, 12] + ([code] if code is not None else expect["codes"][:1])
    return [
        "execute\texecuted",
        f"outcome\t{expect['outcome']}",
        "events\t" + ",".join(str(event) for event in events),
        f"agr1\t{AGR1}",
    ]


def text(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def pin_of(manifest: object) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def run_main(arguments: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = CHECKER.main(arguments)
    return status, out.getvalue(), err.getvalue()


class TempTestCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = pathlib.Path(holder.name) / "cases"
        self.root.mkdir()

    def write_case(
        self,
        case: dict,
        lines: list[str] | None = None,
        *,
        timings: str | None = None,
        leftovers: str | None = None,
    ) -> pathlib.Path:
        directory = self.root / case["id"]
        directory.mkdir(exist_ok=True)
        if lines is not None:
            (directory / "execute-report").write_text(text(lines))
        if timings is not None:
            (directory / "timings").write_text(timings)
        if leftovers is not None:
            (directory / "leftovers").write_bytes(leftovers.encode("ascii"))
        return directory

    def write_files(self, directory: pathlib.Path, files: dict[str, str]) -> None:
        directory.mkdir(exist_ok=True)
        for name, content in files.items():
            (directory / name).write_bytes(content.encode("ascii"))

    def write_acting(self, case: dict, **changes: str) -> None:
        files = {
            "execute-report": text(acting_report(case)),
            "act-report": text(act_rows(case)),
            "timings": "stage\t1\n",
            "leftovers": CLEAN_TEXT,
        }
        self.write_files(self.root / case["id"], {**files, **changes})

    def write_concurrent(self, *, count: int = 8, intervals=interval_text, **changes: str) -> None:
        directory = self.root / CONCURRENT["id"]
        files = {"timings": "stage\t1\n", "leftovers": CLEAN_TEXT, "live": live_text()}
        self.write_files(directory, {**files, **changes})
        for index in range(1, count + 1):
            attempt = {"execute-report": text(attempt_report(index)), "interval": intervals(index)}
            self.write_files(directory / f"attempt-{index}", attempt)

    def write_everything(self) -> None:
        self.passing_directory()
        for case in ACTING:
            self.write_acting(case)
        self.write_concurrent()

    def passing_directory(self) -> None:
        for case in SINGLE:
            self.write_case(case, perfect(case), timings="stage\t1\n", leftovers=CLEAN_TEXT)

    def write_manifest(self, manifest: object) -> pathlib.Path:
        path = self.root.parent / "manifest.json"
        path.write_text(json.dumps(manifest))
        return path


def case_change(change):
    """A change to the first case of a manifest."""
    return lambda manifest: change(manifest["cases"][0])


def by_id_change(case_id: str, change):
    """A change to the case of a manifest with this id."""
    return lambda manifest: change(next(c for c in manifest["cases"] if c["id"] == case_id))


def expect_change(change):
    """A change to the expectation of the first case of a manifest."""
    return lambda manifest: change(manifest["cases"][0]["expect"])


def broken_manifest_changes() -> dict:
    """Each way a manifest can be malformed, as a change to a valid one."""
    return {
        "version 2": lambda m: m.update(version=2),
        "no cases": lambda m: m.update(cases=[]),
        "cases not a list": lambda m: m.update(cases={}),
        "duplicate id": lambda m: m["cases"][1].update(id=m["cases"][0]["id"]),
        "case not object": lambda m: m["cases"].append(3),
        "path id": case_change(lambda c: c.update(id="../escape")),
        "slash id": case_change(lambda c: c.update(id="a/b")),
        "unknown runner": case_change(lambda c: c.update(runner="mystery")),
        "two attempts": case_change(lambda c: c.update(attempts=2)),
        "no act": case_change(lambda c: c.pop("act")),
        "single with act": case_change(lambda c: c.update(act="cancel")),
        "control without act": by_id_change("cancel-while-running", lambda c: c.update(act=None)),
        "act not a name": by_id_change("cancel-while-running", lambda c: c.update(act="a b")),
        "act not a string": by_id_change("cancel-while-running", lambda c: c.update(act=3)),
        "control two attempts": by_id_change("cancel-while-running", lambda c: c.update(attempts=2)),
        "concurrent one attempt": by_id_change(
            "concurrent-attempts", lambda c: c.update(attempts=1)
        ),
        "concurrent with act": by_id_change("concurrent-attempts", lambda c: c.update(act="x")),
        "bool attempts": case_change(lambda c: c.update(attempts=True)),
        "no id": case_change(lambda c: c.pop("id")),
        "no runner": case_change(lambda c: c.pop("runner")),
        "no expect": case_change(lambda c: c.pop("expect")),
        "no attempts": case_change(lambda c: c.pop("attempts")),
        "no arguments": case_change(lambda c: c.pop("arguments")),
        "expect not object": case_change(lambda c: c.update(expect=[])),
        **broken_expectation_changes(),
    }


def broken_expectation_changes() -> dict:
    return {
        "unknown kind": expect_change(lambda e: e.update(kind="cancelled")),
        "codes missing": expect_change(lambda e: e.pop("codes")),
        "string code": expect_change(lambda e: e.update(codes=["5"])),
        "bool code": expect_change(lambda e: e.update(codes=[True])),
        "no outcome": expect_change(lambda e: e.pop("outcome")),
        "empty refusal": expect_change(lambda e: e.update(kind="refused", codes=[])),
    }


def malformed_report_shapes() -> list[list[str]]:
    """Reports whose first row or row order is wrong."""
    good = perfect(CASE)
    return [
        [],
        ["something"],
        ["execute"],
        ["execute\tmaybe"],
        ["execute\texecuted\textra"],
        ["execute\trefused"],
        ["execute\trefused\t"],
        ["execute\trefused\ta\tb"],
        ["execute\trefused\tX", "outcome\tCompleted"],
        ["execute\tunreportable\tx"],
        ["execute\tunreportable", "events\t1"],
        ["outcome\tCompleted"] + good,
        good[:1] + good[2:],
        good[:2] + good[3:],
    ]


def malformed_report_rows() -> list[list[str]]:
    """Reports with one unknown, malformed or repeated evidence row."""
    good = perfect(CASE)
    return [
        good + ["outcome\tCompleted"],
        good + ["events\t12"],
        good + [f"agr1\t{AGR1}"],
        good + ["mystery\t1"],
        good + ["ready1\tmaybe"],
        good + ["rqe1\tNOT"],
        good + [f"tme1\t{AGR1}"],
        good + ["raw\tagr1\tab"],
        good + ["raw\tsau1\tx\t" + AGR1],
        good + ["output\t-1\t" + AGR1],
        good + [f"raw\tagr1\t{AGR1}", f"raw\tagr1\t{AGR1}"],
        [good[0], "outcome\t", *good[2:]],
        good + ["outcome"],
        good + [""],
    ]


class ManifestTests(TempTestCase):
    def test_the_vector_has_nineteen_cases_and_twelve_single_execute_cases(self) -> None:
        self.assertEqual(len(MANIFEST["cases"]), 19)
        self.assertEqual(len(SINGLE), 12)
        self.assertEqual(len(OTHERS), 7)
        self.assertEqual(MANIFEST["overshoot"], 2)

    def mutated(self, change) -> dict:
        manifest = copy.deepcopy(MANIFEST)
        change(manifest)
        return manifest

    def test_a_malformed_manifest_is_refused_with_a_clear_error(self) -> None:
        for name, change in broken_manifest_changes().items():
            with self.assertRaises(CHECKER.ConformanceError, msg=name):
                CHECKER.validate_manifest(self.mutated(change))
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.validate_manifest([])

    def test_a_manifest_file_that_cannot_be_read_is_refused(self) -> None:
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.load_manifest(self.root / "absent.json")
        path = self.root.parent / "bad.json"
        path.write_bytes(b"\xff")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.load_manifest(path)
        path.write_text("{")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.load_manifest(path)


class JudgeTests(unittest.TestCase):
    def test_every_single_execute_case_passes_on_its_expected_outcome_with_cleanup(self) -> None:
        for case in SINGLE:
            verdict = CHECKER.judge_case(case, perfect(case), CLEAN)
            self.assertEqual(verdict, {"id": case["id"], "status": "passed"}, case["id"])

    def test_a_full_guest_report_with_its_evidence_rows_passes(self) -> None:
        lines = perfect(CASE) + [
            "ready1\tpresent",
            "release1\tabsent",
            f"rqe1\t{AGR1}",
            f"koe1\t{AGR1}",
            f"tme2\t{AGR1}",
            f"raw\tagr1\t{AGR1}",
            f"raw\tspr1\t{AGR1}",
            f"raw\tspy1\t{AGR1}",
            f"raw\tsau1\t0\t{AGR1}",
            f"raw\tsau1\t1\t{AGR1}",
            f"output\t12\t{AGR1}",
        ]
        self.assertEqual(CHECKER.judge_case(CASE, lines, CLEAN)["status"], "passed")

    def test_without_cleanup_evidence_a_matching_case_is_unproven_not_passed(self) -> None:
        for case in SINGLE:
            verdict = CHECKER.judge_case(case, perfect(case))
            self.assertEqual(verdict["status"], "unproven", case["id"])
            self.assertIn("cleanup evidence", verdict["reason"])

    def test_every_leaked_resource_fails_the_case(self) -> None:
        verdict = CHECKER.judge_case(
            CASE, perfect(CASE), ["leak\tmount\t/run/pos/work", "leak\tcgroup\tpos.slice/x"]
        )
        self.assertEqual((verdict["status"], verdict["failure"]), ("failed", "resource_leak"))
        self.assertEqual(verdict["shown"], "mount: /run/pos/work; cgroup: pos.slice/x")
        for kind in CHECKER.LEAK_KINDS:
            leak = CHECKER.judge_case(CASE, perfect(CASE), [f"leak\t{kind}\tdetail"])
            self.assertEqual(leak["failure"], "resource_leak", kind)

    def test_malformed_cleanup_evidence_fails_the_case(self) -> None:
        for rows in (
            [],
            ["mount"],
            ["mount\tx"],
            ["leak\tmount"],
            ["leak\tmount\t"],
            ["leak\tsocket\tx"],
            ["leak\tmount\ta\tb"],
            ["clean", "clean"],
            ["clean", "leak\tunit\tx"],
            ["leak\tunit\tx", "clean"],
            ["CLEAN"],
        ):
            verdict = CHECKER.judge_case(CASE, perfect(CASE), rows)
            self.assertEqual(verdict["failure"], "malformed_evidence", rows)

    def test_a_different_outcome_fails_with_what_the_report_showed(self) -> None:
        lines = perfect(CASE)
        lines[1] = "outcome\tUnavailableAfterAdmission"
        verdict = CHECKER.judge_case(CASE, lines, CLEAN)
        self.assertEqual((verdict["status"], verdict["failure"]), ("failed", "outcome"))
        self.assertNotIn("note", verdict)
        self.assertEqual(verdict["shown"], "executed UnavailableAfterAdmission events 11,12")
        other = CASES["task-exhaustion"]
        wrong_code = CHECKER.judge_case(other, perfect(other, code=4), CLEAN)
        self.assertEqual(wrong_code["failure"], "terminal_code")
        self.assertNotIn("note", wrong_code)

    def test_a_terminal_code_outside_the_expected_ones_fails(self) -> None:
        case = CASES["task-exhaustion"]
        for code in (4, 6, 8):
            verdict = CHECKER.judge_case(case, perfect(case, code=code), CLEAN)
            self.assertEqual(verdict.get("failure"), "terminal_code", code)
        self.assertEqual(CHECKER.judge_case(case, perfect(case, code=5), CLEAN)["status"], "passed")

    def test_memory_exhaustion_accepts_either_of_its_two_codes(self) -> None:
        case = CASES["memory-exhaustion"]
        for code in (3, 4):
            verdict = CHECKER.judge_case(case, perfect(case, code=code), CLEAN)
            self.assertEqual(verdict["status"], "passed", code)

    def test_a_missing_terminal_code_fails_when_one_is_expected(self) -> None:
        case = CASES["oversized-output"]
        for events in ("events\t11,12", "events\t"):
            lines = perfect(case)
            lines[2] = events
            verdict = CHECKER.judge_case(case, lines, CLEAN)
            self.assertEqual(verdict["failure"], "terminal_code", events)

    def test_a_terminal_code_fails_when_none_is_expected(self) -> None:
        case = CASES["network-escape"]
        verdict = CHECKER.judge_case(case, perfect(case, code=8), CLEAN)
        self.assertEqual(verdict["failure"], "terminal_code")

    def test_an_attempt_without_its_identity_fails(self) -> None:
        for agr1 in ("", "ab", "AB" * 32, "ab" * 33):
            lines = perfect(CASE)[:-1] + [f"agr1\t{agr1}"]
            verdict = CHECKER.judge_case(CASE, lines, CLEAN)
            self.assertEqual(verdict["failure"], "attempt_identity", agr1)
        verdict = CHECKER.judge_case(CASE, perfect(CASE)[:-1], CLEAN)
        self.assertEqual(verdict["failure"], "attempt_identity")

    def test_an_exchange_that_did_not_execute_fails_the_case(self) -> None:
        for lines, shown in (
            (["execute\trefused\tSandboxUnavailable"], "refused SandboxUnavailable"),
            (["execute\tfailed\tprovider execution failed"], "failed provider execution failed"),
            (["execute\tunreportable"], "unreportable"),
        ):
            verdict = CHECKER.judge_case(CASE, lines, CLEAN)
            self.assertEqual(verdict["failure"], "outcome")
            self.assertEqual(verdict["shown"], shown)

    def test_a_matching_refusal_is_unproven_for_want_of_a_request_identity(self) -> None:
        verdict = CHECKER.judge_case(REFUSAL_CASE, ["execute\trefused\tTrustRevoked"], CLEAN)
        self.assertEqual(verdict["status"], "unproven")
        self.assertIn("no request identity", verdict["reason"])
        wrong = CHECKER.judge_case(REFUSAL_CASE, ["execute\trefused\tCleanupFailed"], CLEAN)
        self.assertEqual(wrong["failure"], "refusal")
        executed = CHECKER.judge_case(REFUSAL_CASE, perfect(CASE), CLEAN)
        self.assertEqual(executed["failure"], "outcome")
        refused = ["execute\trefused\tTrustRevoked"]
        leaked = CHECKER.judge_case(REFUSAL_CASE, refused, ["leak\tunit\tx"])
        self.assertEqual(leaked["failure"], "resource_leak")

    def test_every_other_runner_is_not_run_with_its_reason_and_runner(self) -> None:
        for case in OTHERS:
            verdict = CHECKER.judge_case(case, None)
            self.assertEqual(verdict["status"], "not run", case["id"])
            self.assertEqual(verdict["runner"], case["runner"])
            self.assertEqual(verdict["reason"], CHECKER.NOT_RUN_REASONS[case["runner"]])

    def test_a_single_execute_case_without_a_report_fails_with_no_evidence(self) -> None:
        verdict = CHECKER.judge_case(CASE, None)
        self.assertEqual((verdict["status"], verdict["failure"]), ("failed", "no_evidence"))
        self.assertNotIn("note", verdict)


class ReportTests(unittest.TestCase):
    def malformed(self, lines: list[str]) -> None:
        with self.assertRaises(CHECKER.EvidenceError, msg=lines):
            CHECKER.parse_report(lines)

    def test_terminal_codes(self) -> None:
        self.assertIsNone(CHECKER.terminal_code([]))
        self.assertIsNone(CHECKER.terminal_code([11, 12]))
        self.assertEqual(CHECKER.terminal_code([11, 12, 10]), 10)
        self.assertEqual(CHECKER.terminal_code([0]), 0)
        self.assertIsNone(CHECKER.terminal_code([10, 11]))

    def test_parse_report_reads_every_kind(self) -> None:
        report = CHECKER.parse_report(perfect(CASE) + ["ready1\tpresent"])
        self.assertEqual((report["kind"], report["outcome"]), ("executed", "Completed"))
        self.assertEqual((report["events"], report["agr1"]), ([11, 12], AGR1))
        refused = CHECKER.parse_report(["execute\trefused\tundecodable"])
        self.assertEqual((refused["kind"], refused["detail"]), ("refused", "undecodable"))
        self.assertEqual(CHECKER.parse_report(["execute\tunreportable"])["kind"], "unreportable")
        self.assertEqual(CHECKER.parse_report(["execute\tfailed\tx"])["detail"], "x")

    def test_a_malformed_report_is_refused_not_misread(self) -> None:
        for lines in malformed_report_shapes() + malformed_report_rows():
            self.malformed(lines)

    def test_events_are_digits_only(self) -> None:
        for value in ("-1", "1_0", " 5", "5 ", "1,,2", ",", "+1", "256", "1000", "٥", "a"):
            self.malformed(["execute\texecuted", "outcome\tCompleted", f"events\t{value}"])
        report = CHECKER.parse_report(["execute\texecuted", "outcome\tCompleted", "events\t0,255"])
        self.assertEqual(report["events"], [0, 255])
        for value in ("005", "0005", "00", "05", "5,007"):
            self.malformed(["execute\texecuted", "outcome\tCompleted", f"events\t{value}"])

    def test_malformed_report_rows_become_a_case_failure_not_a_traceback(self) -> None:
        verdict = CHECKER.judge_case(CASE, ["execute\texecuted", "outcome\tCompleted"], CLEAN)
        self.assertEqual((verdict["status"], verdict["failure"]), ("failed", "malformed_evidence"))
        self.assertIn("events", verdict["shown"])
        events = perfect(CASE)
        events[2] = "events\t1_0"
        self.assertEqual(CHECKER.judge_case(CASE, events, CLEAN)["failure"], "malformed_evidence")


class FileTests(TempTestCase):
    def read(self, name: str) -> str | None:
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        return CHECKER.read_evidence(descriptor, name)

    def test_reading_is_strict_and_bounded(self) -> None:
        directory = self.root
        self.assertIsNone(self.read("timings"))
        (directory / "timings").write_bytes(b"stage\t1\n")
        self.assertEqual(self.read("timings"), "stage\t1\n")
        bad = {
            "non-ascii": b"stage\xc3\xa9\n",
            "control": b"stage\x00\n",
            "carriage return": b"stage\r\n",
            "oversized": b"a" * (CHECKER.MAX_EVIDENCE_BYTES + 1),
        }
        for name, data in bad.items():
            (directory / "timings").write_bytes(data)
            with self.assertRaises(CHECKER.EvidenceError, msg=name):
                self.read("timings")
        (directory / "timings").write_bytes(b"a" * CHECKER.MAX_EVIDENCE_BYTES)
        self.assertEqual(len(self.read("timings") or ""), 65536)

    def test_a_symlink_or_directory_is_not_evidence(self) -> None:
        (self.root / "target").write_text("stage\t1\n")
        os.symlink(self.root / "target", self.root / "timings")
        with self.assertRaises(CHECKER.EvidenceError):
            self.read("timings")
        (self.root / "leftovers").mkdir()
        with self.assertRaises(CHECKER.EvidenceError):
            self.read("leftovers")

    def test_diagnostic_files_need_only_to_be_plain_files(self) -> None:
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        CHECKER.check_plain_file(descriptor, "execute-stderr")
        (self.root / "execute-stderr").write_bytes(b"\xff\x00" * 100000)
        CHECKER.check_plain_file(descriptor, "execute-stderr")
        (self.root / "execute-status").mkdir()
        with self.assertRaises(CHECKER.EvidenceError):
            CHECKER.check_plain_file(descriptor, "execute-status")
        with mock.patch.object(CHECKER.os, "stat", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(CHECKER.EvidenceError):
                CHECKER.check_plain_file(descriptor, "execute-stderr")

    def test_lines_split_on_newline_only_with_no_blank_row(self) -> None:
        self.assertEqual(CHECKER.split_lines("", "f"), [])
        self.assertEqual(CHECKER.split_lines("a\nb\n", "f"), ["a", "b"])
        for bad in ("a", "a\n\n", "\n", "a\n\nb\n"):
            with self.assertRaises(CHECKER.EvidenceError, msg=repr(bad)):
                CHECKER.split_lines(bad, "f")

    def test_timings_are_parsed_and_malformed_ones_refused(self) -> None:
        self.assertEqual(
            CHECKER.parse_timings(["stage\t1.5", "execute\t70"]), {"stage": 1.5, "execute": 70.0}
        )
        for row in ("stage", "stage\tfast", "\t1", "stage\t-1", "stage\t1\t2", "stage\t1e3"):
            with self.assertRaises(CHECKER.EvidenceError, msg=row):
                CHECKER.parse_timings([row])
        with self.assertRaises(CHECKER.EvidenceError):
            CHECKER.parse_timings(["stage\t1", "stage\t2"])


class DirectoryTests(TempTestCase):
    def test_a_missing_cases_directory_is_unusable(self) -> None:
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.judge_directory(MANIFEST, self.root / "absent")
        (self.root / "file").write_text("x")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.judge_directory(MANIFEST, self.root / "file")

    def test_an_empty_directory_fails_every_single_execute_case(self) -> None:
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        self.assertEqual(len(verdicts), 19)
        for verdict in verdicts:
            if verdict["id"] in {case["id"] for case in SINGLE}:
                self.assertEqual(verdict["failure"], "no_evidence", verdict["id"])
            else:
                self.assertEqual(verdict["status"], "not run", verdict["id"])

    def test_an_unknown_or_not_single_execute_entry_is_unusable(self) -> None:
        for name in ("mystery", "attempt-1"):
            (self.root / name).mkdir()
            with self.assertRaises(CHECKER.ConformanceError, msg=name):
                CHECKER.judge_directory(MANIFEST, self.root)
            (self.root / name).rmdir()
        (self.root / "stray-file").write_text("x")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.judge_directory(MANIFEST, self.root)

    def test_a_case_that_is_a_file_or_a_symlink_is_unusable(self) -> None:
        (self.root / "filesystem-escape").write_text("x")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.judge_directory(MANIFEST, self.root)
        (self.root / "filesystem-escape").unlink()
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        os.symlink(elsewhere, self.root / "filesystem-escape")
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.judge_directory(MANIFEST, self.root)

    def test_a_symlinked_or_unknown_case_file_fails_the_case(self) -> None:
        directory = self.write_case(CASE)
        (self.root.parent / "real").write_text(text(perfect(CASE)))
        os.symlink(self.root.parent / "real", directory / "execute-report")
        verdict = self.judged("filesystem-escape")
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn("symbolic link", verdict["shown"])
        (directory / "execute-report").unlink()
        self.write_case(CASE, perfect(CASE))
        (directory / "extra").write_text("x")
        verdict = self.judged("filesystem-escape")
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn("extra", verdict["shown"])

    def judged(self, case_id: str) -> dict:
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        return next(verdict for verdict in verdicts if verdict["id"] == case_id)

    def test_malformed_report_files_fail_their_case_only(self) -> None:
        good = text(perfect(CASE))
        for name, data in {
            "no newline": good[:-1],
            "blank row": good + "\n",
            "duplicate": good + "outcome\tCompleted\n",
            "empty": "",
        }.items():
            directory = self.write_case(CASE, perfect(CASE))
            (directory / "execute-report").write_text(data)
            verdict = self.judged("filesystem-escape")
            self.assertEqual(verdict["failure"], "malformed_evidence", name)
            self.assertEqual(self.judged("read-only-root-write")["failure"], "no_evidence")

    def test_non_ascii_and_oversized_files_fail_the_case(self) -> None:
        directory = self.write_case(CASE, perfect(CASE))
        (directory / "execute-report").write_bytes(b"execute\texecuted\xff\n")
        self.assertEqual(self.judged("filesystem-escape")["failure"], "malformed_evidence")
        (directory / "execute-report").write_bytes(b"x" * 70000)
        self.assertEqual(self.judged("filesystem-escape")["failure"], "malformed_evidence")
        (directory / "execute-report").write_text(text(perfect(CASE)))
        (directory / "execute-stderr").write_bytes(b"\xff" * 100000)
        self.write_case(CASE, timings="stage\t1\n", leftovers=CLEAN_TEXT)
        self.assertEqual(self.judged("filesystem-escape")["status"], "passed")
        (directory / "execute-stderr").unlink()
        os.symlink(self.root.parent, directory / "execute-stderr")
        self.assertEqual(self.judged("filesystem-escape")["failure"], "malformed_evidence")

    def test_a_directory_is_judged_and_the_rest_listed(self) -> None:
        self.write_case(CASE, perfect(CASE), timings="stage\t2\nexecute\t70.5\n")
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        by_id = {verdict["id"]: verdict for verdict in verdicts}
        self.assertEqual(by_id["filesystem-escape"]["status"], "unproven")
        self.assertEqual(by_id["filesystem-escape"]["timings"], {"stage": 2.0, "execute": 70.5})
        self.assertEqual(by_id["task-exhaustion"]["failure"], "no_evidence")
        self.assertEqual(by_id["cancel-while-running"]["status"], "not run")
        rendered = CHECKER.render(verdicts)
        self.assertIn("unproven  filesystem-escape 72.5s", rendered)
        self.assertIn("not run   cancel-while-running", rendered)
        self.assertIn("failed    task-exhaustion no_evidence", rendered)

    def test_timings_errors_are_a_note_on_a_failed_case_and_a_failure_elsewhere(self) -> None:
        for timings in ("stage\nbad\n", "stage\t1\nstage\t2\n", "stage\t1"):
            self.write_case(CASE, perfect(CASE), timings=timings, leftovers=CLEAN_TEXT)
            verdict = self.judged("filesystem-escape")
            self.assertEqual(verdict["failure"], "malformed_evidence", timings)
            self.assertNotIn("timings", verdict)
        other = CASES["task-exhaustion"]
        self.write_case(other, perfect(other, code=4), timings="x\n", leftovers=CLEAN_TEXT)
        verdict = self.judged("task-exhaustion")
        self.assertEqual(verdict["failure"], "terminal_code")
        self.assertIn("malformed timings", verdict["note"])
        mismatch = perfect(CASE)
        mismatch[1] = "outcome\tCancelled"
        self.write_case(CASE, mismatch, timings="x\n", leftovers=CLEAN_TEXT)
        note = self.judged("filesystem-escape")["note"]
        self.assertIn("malformed timings", note)

class CommandLineTests(TempTestCase):
    ALL = "control,admission,concurrent"

    def run_cli(self, *extra: str) -> tuple[int, str, str]:
        return run_main([str(MANIFEST_PATH), str(self.root), *extra])

    def test_a_fully_passing_directory_exits_zero_when_the_other_runners_are_allowed(self) -> None:
        self.passing_directory()
        status, out, _ = self.run_cli("--allow-not-run", self.ALL)
        self.assertEqual(status, 0, out)
        self.assertEqual(out.count("passed"), 12)
        self.assertEqual(out.count("not run"), 7)

    def test_not_run_cases_fail_the_exit_unless_their_runner_is_allowed(self) -> None:
        self.passing_directory()
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(self.run_cli("--allow-not-run", "control,admission")[0], 1)
        self.assertEqual(self.run_cli("--allow-not-run", "concurrent,control,admission")[0], 0)

    def test_a_required_case_that_did_not_run_fails_whatever_its_runner_allows(self) -> None:
        self.passing_directory()
        status, out, _ = self.run_cli("--allow-not-run", self.ALL, "--require-run", "cancel-before-release")
        self.assertEqual(status, 1)
        self.assertIn("not run   cancel-before-release", out)
        status, _, _ = self.run_cli("--allow-not-run", self.ALL, "--require-run", "filesystem-escape")
        self.assertEqual(status, 0)
        status, _, err = self.run_cli("--allow-not-run", self.ALL, "--require-run", "mystery")
        self.assertEqual(status, 2)
        self.assertIn("'mystery' is not a case id", err)
        status, _, err = self.run_cli("--require-run", "filesystem-escape", "--require-run", "x")
        self.assertEqual(status, 2)
        self.assertIn("only once", err)

    def test_a_leak_fails_the_exit(self) -> None:
        self.passing_directory()
        self.write_case(CASE, leftovers="leak\tunit\tpos-case.service\n")
        status, out, _ = self.run_cli("--allow-not-run", self.ALL)
        self.assertEqual(status, 1)
        self.assertIn("failed    filesystem-escape", out)
        self.assertIn("resource_leak (unit: pos-case.service)", out)

    def test_missing_cleanup_evidence_is_unproven_and_fails_the_exit(self) -> None:
        self.passing_directory()
        (self.root / "filesystem-escape" / "leftovers").unlink()
        status, out, _ = self.run_cli("--allow-not-run", self.ALL)
        self.assertEqual(status, 1)
        self.assertIn("unproven  filesystem-escape", out)

    def test_a_matching_refusal_is_unproven_and_fails_the_exit(self) -> None:
        manifest = {"version": 1, "cases": [REFUSAL_CASE]}
        path = self.write_manifest(manifest)
        self.write_case(REFUSAL_CASE, ["execute\trefused\tTrustRevoked"], leftovers=CLEAN_TEXT)
        with mock.patch.object(CHECKER, "PINNED_SHA256", pin_of(manifest)):
            status, out, _ = run_main([str(path), str(self.root)])
        self.assertEqual(status, 1)
        self.assertIn("unproven  synthetic", out)
        self.assertIn("no request identity", out)

    def test_unusable_input_exits_two_with_a_message(self) -> None:
        cases = (
            ["only-one"],
            [],
            [str(MANIFEST_PATH), str(self.root / "absent")],
            [str(self.root / "absent.json"), str(self.root)],
            [str(MANIFEST_PATH), str(self.root), "--allow-not-run", "single-execute"],
            [str(MANIFEST_PATH), str(self.root), "--allow-not-run", ""],
            [str(MANIFEST_PATH), str(self.root), "--allow-not-run", "control,mystery"],
            [str(MANIFEST_PATH), str(self.root), "--require-all"],
            [str(MANIFEST_PATH), str(self.root), "extra"],
        )
        for arguments in cases:
            self.assertEqual(run_main(arguments)[0], 2, arguments)
        (self.root / "mystery").mkdir()
        status, _, err = self.run_cli()
        self.assertEqual(status, 2)
        self.assertIn("mystery", err)
        self.assertNotIn("Traceback", err)

    def test_help_exits_zero(self) -> None:
        self.assertEqual(run_main(["--help"])[0], 0)


class PinTests(TempTestCase):
    def pinned_load(self, manifest: object) -> dict:
        path = self.write_manifest(manifest)
        return CHECKER.load_manifest(path)

    def test_the_committed_vector_matches_the_pin(self) -> None:
        self.assertEqual(pin_of(MANIFEST), CHECKER.PINNED_SHA256)

    def test_a_manifest_that_omits_adds_or_edits_a_case_is_refused(self) -> None:
        omitted = copy.deepcopy(MANIFEST)
        omitted["cases"].pop()
        added = copy.deepcopy(MANIFEST)
        added["cases"].append({**added["cases"][0], "id": "extra-case"})
        edited = copy.deepcopy(MANIFEST)
        edited["cases"][0]["expect"]["outcome"] = "Cancelled"
        relabelled = copy.deepcopy(MANIFEST)
        relabelled["cases"][0]["arguments"] = ["filesystem-escape", "1"]
        for name, manifest in (
            ("omitted", omitted),
            ("added", added),
            ("edited", edited),
            ("relabelled", relabelled),
        ):
            with self.assertRaises(CHECKER.ConformanceError, msg=name) as caught:
                self.pinned_load(manifest)
            self.assertIn("pinned", str(caught.exception), name)

    def test_a_control_only_manifest_judges_nothing_and_is_refused(self) -> None:
        control = [case for case in MANIFEST["cases"] if case["runner"] == "control"][:1]
        manifest = {"version": 1, "cases": control}
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.validate_manifest(manifest)
        path = self.write_manifest(manifest)
        status, _, err = run_main([str(path), str(self.root), "--allow-not-run", "control"])
        self.assertEqual(status, 2)
        self.assertIn("single-execute", err)

    def test_a_run_that_judges_no_single_execute_case_is_refused(self) -> None:
        manifest = {"version": 1, "cases": [OTHERS[0]]}
        with mock.patch.object(CHECKER, "PINNED_SHA256", pin_of(manifest)):
            with self.assertRaises(CHECKER.ConformanceError):
                self.pinned_load(manifest)

    def test_a_deep_or_oversized_manifest_is_refused_not_a_traceback(self) -> None:
        path = self.root.parent / "deep.json"
        path.write_text("[" * 200000 + "]" * 200000)
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.load_manifest(path)
        path.write_text('{"version": 1, "pad": "' + "a" * CHECKER.MAX_MANIFEST_BYTES + '"}')
        with self.assertRaises(CHECKER.ConformanceError):
            CHECKER.load_manifest(path)
        status, _, err = run_main([str(path), str(self.root)])
        self.assertEqual(status, 2)
        self.assertNotIn("Traceback", err)


class UnreadableTests(TempTestCase):
    def deny(self, path: pathlib.Path) -> None:
        path.chmod(0)
        self.addCleanup(path.chmod, 0o700)
        if os.access(path, os.R_OK):
            self.skipTest("the runner reads a mode 000 directory (root)")

    def test_an_unreadable_case_directory_fails_that_case(self) -> None:
        directory = self.write_case(CASE, perfect(CASE))
        self.deny(directory)
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        verdict = next(v for v in verdicts if v["id"] == "filesystem-escape")
        self.assertEqual(verdict["failure"], "malformed_evidence")

    def test_an_unreadable_cases_directory_exits_two(self) -> None:
        self.write_case(CASE, perfect(CASE))
        self.deny(self.root)
        status, _, err = run_main([str(MANIFEST_PATH), str(self.root)])
        self.assertEqual(status, 2)
        self.assertNotIn("Traceback", err)

    def test_a_listing_that_fails_is_a_message_not_a_traceback(self) -> None:
        self.write_case(CASE, perfect(CASE))
        with mock.patch.object(CHECKER.os, "stat", side_effect=FileNotFoundError(2, "gone")):
            status, _, err = run_main([str(MANIFEST_PATH), str(self.root)])
        self.assertEqual(status, 2)
        self.assertIn("cannot read the cases directory", err)
        with mock.patch.object(CHECKER.os, "listdir", side_effect=PermissionError(13, "denied")):
            status, _, err = run_main([str(MANIFEST_PATH), str(self.root)])
        self.assertEqual(status, 2)

    def test_a_case_directory_that_vanishes_or_fails_to_list_fails_that_case(self) -> None:
        self.write_case(CASE, perfect(CASE))
        real = os.listdir
        calls = []

        def listing(argument):
            calls.append(argument)
            if len(calls) > 1:
                raise PermissionError(13, "denied")
            return real(argument)

        with mock.patch.object(CHECKER.os, "listdir", side_effect=listing):
            verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        verdict = next(v for v in verdicts if v["id"] == "filesystem-escape")
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn("cannot be read", verdict["shown"])
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        self.assertIsNone(CHECKER._read_case(descriptor, CASES["task-exhaustion"]))


class RepeatedOptionTests(TempTestCase):
    def test_a_repeated_allow_not_run_is_refused(self) -> None:
        arguments = [str(MANIFEST_PATH), str(self.root)]
        status, _, err = run_main(arguments + ["--allow-not-run", "control"] * 2)
        self.assertEqual(status, 2)
        self.assertIn("only once", err)
        self.passing_directory()
        status, _, _ = run_main(arguments + ["--allow-not-run", "control,admission,concurrent"])
        self.assertEqual(status, 0)


class ActingCaseTests(TempTestCase):
    def judged(self, case: dict) -> dict:
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        return next(v for v in verdicts if v["id"] == case["id"])

    def test_every_control_and_admission_case_passes_with_its_act_and_cleanup(self) -> None:
        for case in ACTING:
            self.write_acting(case)
            self.assertEqual(self.judged(case)["status"], "passed", case["id"])

    def test_a_directory_with_every_runner_passes_and_leaves_nothing_not_run(self) -> None:
        self.write_everything()
        status, out, _ = run_main([str(MANIFEST_PATH), str(self.root)])
        self.assertEqual(status, 0, out)
        self.assertEqual(out.count("passed"), 19)
        self.assertNotIn("not run", out)

    def test_an_allowed_runner_with_a_report_is_still_judged(self) -> None:
        self.write_everything()
        case = CASES["cancel-while-running"]
        self.write_acting(case, **{"execute-report": text(perfect(CASES["watchdog-expiry"]))})
        arguments = [str(MANIFEST_PATH), str(self.root), "--allow-not-run", "control"]
        status, out, _ = run_main(arguments)
        self.assertEqual(status, 1)
        self.assertIn("failed    cancel-while-running 1.0s outcome", out)

    def test_a_control_case_without_its_act_report_has_no_evidence(self) -> None:
        case = CASES["cancel-while-running"]
        self.write_acting(case)
        (self.root / case["id"] / "act-report").unlink()
        verdict = self.judged(case)
        self.assertEqual((verdict["status"], verdict["failure"]), ("failed", "no_evidence"))
        self.assertIn("act-report", verdict["shown"])

    def test_an_act_report_that_does_not_show_the_act_delivered_is_malformed(self) -> None:
        wrong = {
            "cancel-while-running": ["act\trevoke\tdelivered"],
            "broker-crash-recovery": ["act\tbroker-kill\tdelivered"],
        }
        for case_id, rows in wrong.items():
            self.write_acting(CASES[case_id], **{"act-report": text(rows)})
            verdict = self.judged(CASES[case_id])
            self.assertEqual(verdict["failure"], "malformed_evidence", case_id)

    def test_a_cancel_must_show_the_recorded_acknowledgement_before_its_answer(self) -> None:
        for case_id in ("cancel-before-release", "cancel-while-running"):
            case = CASES[case_id]
            delivered = f"act\t{case['act']}\tdelivered"
            for name, rows in {
                "no acknowledgement": [delivered],
                "another row": [delivered, "sca1\tmissing"],
                "acknowledgement first": ["sca1\trecorded", delivered],
                "twice": [delivered, "sca1\trecorded", "sca1\trecorded"],
            }.items():
                self.write_acting(case, **{"act-report": text(rows)})
                self.assertEqual(self.judged(case)["failure"], "malformed_evidence", f"{case_id} {name}")
            self.write_acting(case)
            self.assertEqual(self.judged(case)["status"], "passed", case_id)

    def test_a_revoke_must_show_the_cancellation_it_caused_for_the_attempt_of_the_report(self) -> None:
        case = CASES["revoked-while-running"]
        wrong = {
            "no revoke row": ["act\trevoke\tdelivered"],
            "another attempt": [
                "act\trevoke\tdelivered",
                f"revoke\t{'cd' * 32}\t{REQUEST}\t{RCA1}\tcancelled",
            ],
            "not cancelled": [
                "act\trevoke\tdelivered",
                f"revoke\t{AGR1}\t{REQUEST}\t{RCA1}\tcompleted",
            ],
            "no act row": [f"revoke\t{AGR1}\t{REQUEST}\t{RCA1}\tcancelled"],
            "no RCU1 and RCA1": ["act\trevoke\tdelivered", f"revoke\t{AGR1}\tcancelled"],
            "no RCA1": ["act\trevoke\tdelivered", f"revoke\t{AGR1}\t{REQUEST}\tcancelled"],
            "short RCU1 request": [
                "act\trevoke\tdelivered",
                f"revoke\t{AGR1}\t{'cd' * 8}\t{RCA1}\tcancelled",
            ],
            "short RCA1": [
                "act\trevoke\tdelivered",
                f"revoke\t{AGR1}\t{REQUEST}\t{'ef' * 8}\tcancelled",
            ],
            "extra field": [
                "act\trevoke\tdelivered",
                f"revoke\t{AGR1}\t{REQUEST}\t{RCA1}\tcancelled\textra",
            ],
            "extra row": [*act_rows(case), "act\trevoke\tdelivered"],
        }
        for name, rows in wrong.items():
            self.write_acting(case, **{"act-report": text(rows)})
            self.assertEqual(self.judged(case)["failure"], "malformed_evidence", name)

    def test_a_provider_that_does_not_cancel_on_revoke_fails(self) -> None:
        case = CASES["revoked-while-running"]
        completed = perfect(CASES["watchdog-expiry"]) + ["release1\tpresent"]
        self.write_acting(case, **{"execute-report": text(completed)})
        self.assertEqual(self.judged(case)["failure"], "outcome")

    def test_a_cancel_that_lands_after_the_watchdog_fails_on_the_terminal_code(self) -> None:
        case = CASES["cancel-while-running"]
        report = perfect(case, code=6)
        self.write_acting(case, **{"execute-report": text(report)})
        self.assertEqual(self.judged(case)["failure"], "terminal_code")

    def test_a_revoke_before_admission_must_be_refused_not_executed(self) -> None:
        case = CASES["revoked-before-admission"]
        self.write_acting(case, **{"execute-report": text(perfect(CASE))})
        self.assertEqual(self.judged(case)["failure"], "outcome")
        self.write_acting(case, **{"execute-report": text(["execute\trefused\tCleanupFailed"])})
        self.assertEqual(self.judged(case)["failure"], "refusal")

    def test_a_refusal_without_a_request_identity_is_unproven(self) -> None:
        case = CASES["missing-host-feature"]
        self.write_acting(case, **{"execute-report": text(refusal(case, None))})
        verdict = self.judged(case)
        self.assertEqual(verdict["status"], "unproven")
        self.assertIn("no request identity", verdict["reason"])

    def test_a_refusal_with_an_identity_and_a_leak_fails(self) -> None:
        case = CASES["missing-host-feature"]
        self.write_acting(case, leftovers="leak\tmount\t/run/x\n")
        self.assertEqual(self.judged(case)["failure"], "resource_leak")

    def test_a_refusal_report_adds_only_a_request_identity(self) -> None:
        bad = [
            ["execute\trefused\tX", "request\tNOT"],
            ["execute\trefused\tX", f"request\t{REQUEST}\textra"],
            ["execute\trefused\tX", "outcome\tCompleted"],
            ["execute\trefused\tX", f"request\t{REQUEST}", f"request\t{REQUEST}"],
            ["execute\tfailed\tX", f"request\t{REQUEST}"],
        ]
        for lines in bad:
            with self.assertRaises(CHECKER.EvidenceError, msg=lines):
                CHECKER.parse_report(lines)
        shown = CHECKER.parse_report(["execute\trefused\tX", f"request\t{REQUEST}"])
        self.assertEqual(shown, {"kind": "refused", "detail": "X", "request": REQUEST})

    def test_an_act_report_in_a_case_that_does_not_act_is_unexpected(self) -> None:
        self.write_case(CASE, perfect(CASE), leftovers=CLEAN_TEXT)
        (self.root / "filesystem-escape" / "act-report").write_text("x\n")
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        verdict = next(v for v in verdicts if v["id"] == "filesystem-escape")
        self.assertEqual(verdict["failure"], "malformed_evidence")


class ConcurrentCaseTests(TempTestCase):
    def judged(self) -> dict:
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        return next(v for v in verdicts if v["id"] == "concurrent-attempts")

    def attempt(self, index: int) -> pathlib.Path:
        return self.root / "concurrent-attempts" / f"attempt-{index}"

    def test_eight_distinct_completed_attempts_overlapping_pass(self) -> None:
        self.write_concurrent()
        verdict = self.judged()
        self.assertEqual(verdict["status"], "passed")
        self.assertEqual(verdict["timings"], {"stage": 1.0})

    def test_a_missing_attempt_has_no_evidence(self) -> None:
        self.write_concurrent(count=7)
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "no_evidence")
        self.assertEqual(verdict["shown"], "7 reports and 7 intervals of 8")
        self.attempt(8).mkdir()
        self.assertEqual(self.judged()["shown"], "7 reports and 7 intervals of 8")

    def test_an_attempt_without_its_report_or_interval_has_no_evidence(self) -> None:
        self.write_concurrent()
        (self.attempt(3) / "execute-report").unlink()
        self.assertEqual(self.judged()["shown"], "7 reports and 8 intervals of 8")
        self.write_concurrent()
        (self.attempt(3) / "interval").unlink()
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "no_evidence")
        self.assertEqual(verdict["shown"], "8 reports and 7 intervals of 8")

    def test_an_empty_concurrent_directory_has_no_evidence_not_not_run(self) -> None:
        (self.root / "concurrent-attempts").mkdir()
        self.assertEqual(self.judged()["failure"], "no_evidence")

    def test_an_attempt_with_another_outcome_fails_and_names_the_attempt(self) -> None:
        self.write_concurrent()
        report = perfect(CASES["task-exhaustion"], code=5)
        report[3] = f"agr1\t{3:064x}"
        (self.attempt(3) / "execute-report").write_text(text(report))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "outcome")
        self.assertTrue(verdict["shown"].startswith("attempt 3: "), verdict["shown"])

    def test_an_attempt_without_an_identity_fails(self) -> None:
        self.write_concurrent()
        (self.attempt(2) / "execute-report").write_text(text(perfect(CONCURRENT)[:3]))
        self.assertEqual(self.judged()["failure"], "attempt_identity")

    def test_attempts_that_share_an_identity_fail(self) -> None:
        self.write_concurrent()
        (self.attempt(2) / "execute-report").write_text(text(attempt_report(1)))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "attempt_identity")
        self.assertEqual(verdict["shown"], "attempts share an identity")

    def test_one_attempt_disjoint_from_the_rest_is_serialized(self) -> None:
        def later(index: int) -> str:
            return interval_row(index, 5000, 6000) if index == 8 else interval_text(index)

        self.write_concurrent(intervals=later)
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "serialized")
        self.assertEqual(verdict["shown"], "at most 7 of 8 exchanges overlapped")

    def test_attempts_run_one_after_another_are_serialized(self) -> None:
        self.write_concurrent(intervals=lambda index: interval_row(index, index * 10, index * 10 + 5))
        verdict = self.judged()
        self.assertEqual(verdict["shown"], "at most 1 of 8 exchanges overlapped")

    def test_an_attempt_that_starts_when_another_ends_did_not_overlap_it(self) -> None:
        def touching(index: int) -> str:
            return interval_row(index, 200, 300) if index == 1 else interval_row(index, 100, 200)

        self.write_concurrent(intervals=touching)
        self.assertEqual(self.judged()["failure"], "serialized")

    def test_a_live_unit_that_no_attempt_reported_is_malformed(self) -> None:
        foreign = {index: (10.0 + index, 100.0 + index) for index in range(1, 8)}
        foreign[99] = (10.0, 100.0)
        self.write_concurrent(live=live_text(foreign))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn(f"pigloros-attempt-{attempt_identity(99)}", verdict["shown"])
        self.assertIn("no attempt reported", verdict["shown"])

    def test_a_reported_attempt_without_a_unit_is_malformed(self) -> None:
        self.write_concurrent(live=live_text({i: (10.0 + i, 100.0 + i) for i in range(2, 9)}))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn(f"no unit pigloros-attempt-{attempt_identity(1)}", verdict["shown"])

    def test_attempts_that_report_one_identity_are_malformed(self) -> None:
        self.write_concurrent(intervals=lambda index: interval_row(index, 1, 9) if index != 2
                              else interval_row(1, 1, 9))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertEqual(verdict["shown"], "the attempts share an attempt identity")

    def test_exchanges_that_overlap_while_the_live_attempts_do_not_are_serialized(self) -> None:
        one_after_another = {index: (index * 20.0, index * 20.0 + 15.0) for index in range(1, 9)}
        self.write_concurrent(live=live_text(one_after_another))
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "serialized")
        self.assertEqual(verdict["shown"], "at most 1 of 8 live attempts overlapped")

    def test_one_live_attempt_that_ran_alone_is_serialized(self) -> None:
        spans = {index: (10.0 + index, 100.0 + index) for index in range(1, 9)}
        spans[8] = (500.0, 510.0)
        self.write_concurrent(live=live_text(spans))
        self.assertEqual(self.judged()["shown"], "at most 7 of 8 live attempts overlapped")

    def test_live_attempts_that_touch_end_to_start_did_not_overlap(self) -> None:
        spans = {index: (10.0, 20.0) for index in range(1, 9)}
        spans[1] = (20.0, 30.0)
        self.write_concurrent(live=live_text(spans))
        self.assertEqual(self.judged()["failure"], "serialized")

    def test_a_concurrent_case_without_its_live_units_has_no_evidence(self) -> None:
        self.write_concurrent()
        (self.root / "concurrent-attempts" / "live").unlink()
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "no_evidence")
        self.assertEqual(verdict["shown"], "the guest recorded no live attempt units")

    def test_live_units_that_are_not_exactly_the_attempts_are_malformed(self) -> None:
        unit = "pigloros-attempt-{:032x}.service"
        seven = live_text({index: (10.0, 100.0) for index in range(1, 8)})
        nine = live_text({index: (10.0, 100.0) for index in range(1, 10)})
        no_end = live_text().replace("Deactivated successfully", "Reloaded")
        no_start = live_text().replace("Started " + unit.format(1), "Reached " + unit.format(1))
        backwards = live_text({index: (100.0, 10.0) for index in range(1, 9)})
        for name, content in {
            "seven": seven, "nine": nine, "no end": no_end, "no start": no_start,
            "backwards": backwards, "empty": "\n",
        }.items():
            with self.subTest(name=name):
                self.write_concurrent(live=content)
                self.assertEqual(self.judged()["failure"], "malformed_evidence")

    def test_a_unit_counts_its_first_start_and_first_end_only(self) -> None:
        extra = "[   500.000000] guest systemd[1]: pigloros-attempt-{:032x}.service: Failed with result 'x'.\n"
        self.write_concurrent(live=live_text() + extra.format(1))
        self.assertEqual(self.judged()["status"], "passed")

    def test_intervals_that_share_only_one_instant_overlap(self) -> None:
        def staggered(index: int) -> str:
            return interval_row(index, index, index + 8)

        self.write_concurrent(intervals=staggered)
        self.assertEqual(self.judged()["status"], "passed")

    def test_a_malformed_interval_or_leftovers_or_report_fails_the_case(self) -> None:
        for name, content in (
            ("interval", "interval\t1\n"),
            ("interval", f"interval\t5\t5\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t9\t5\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t08\t90\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t-1\t90\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t+1\t90\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t1\t{'9' * 20}\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t\t9\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t\u0661\t9\t{attempt_identity(1)}\n"),
            ("interval", f"peak\t1\t9\t{attempt_identity(1)}\n"),
            ("interval", f"interval\t1\t9\t{attempt_identity(1)}\ninterval\t1\t9\t{attempt_identity(1)}\n"),
            ("interval", "interval\t1\t9\n"),
            ("interval", "interval\t1\t9\tnot-an-identity\n"),
            ("interval", f"interval\t1\t9\t{'A' * 32}\n"),
            ("interval", f"interval\t1\t9\t{attempt_identity(1)}\textra\n"),
            ("leftovers", "dirty\n"),
            ("execute-report", "mystery\n"),
        ):
            self.write_concurrent()
            target = self.attempt(1) if name != "leftovers" else self.root / "concurrent-attempts"
            (target / name).write_bytes(content.encode("utf-8"))
            verdict = self.judged()
            self.assertEqual(verdict["failure"], "malformed_evidence", (name, content))

    def test_a_leak_fails_and_missing_cleanup_is_unproven(self) -> None:
        self.write_concurrent(leftovers="leak\tunit\tpos-1.service\n")
        self.assertEqual(self.judged()["failure"], "resource_leak")
        (self.root / "concurrent-attempts" / "leftovers").unlink()
        self.assertEqual(self.judged()["status"], "unproven")

    def test_an_unexpected_file_or_attempt_directory_is_malformed(self) -> None:
        for extra in ("attempt-9", "attempt-0", "execute-report", "overlap", "stray"):
            self.write_concurrent()
            (self.root / "concurrent-attempts" / extra).mkdir()
            self.assertEqual(self.judged()["failure"], "malformed_evidence", extra)
            (self.root / "concurrent-attempts" / extra).rmdir()

    def test_an_attempt_directory_holds_only_the_execute_files_and_interval(self) -> None:
        self.write_concurrent()
        attempt = self.attempt(4)
        (attempt / "leftovers").write_text("clean\n")
        self.assertEqual(self.judged()["failure"], "malformed_evidence")
        (attempt / "leftovers").unlink()
        for name in ("execute-stderr", "execute-status", "runtime-output"):
            (attempt / name).write_text("diagnostic\n")
        self.assertEqual(self.judged()["status"], "passed")
        (attempt / "runtime-output").unlink()
        (attempt / "runtime-output").mkdir()
        self.assertEqual(self.judged()["failure"], "malformed_evidence")

    def test_an_attempt_directory_that_cannot_be_opened_fails_the_case(self) -> None:
        self.write_concurrent()
        attempt = self.attempt(5)
        for child in attempt.iterdir():
            child.unlink()
        attempt.rmdir()
        os.symlink(self.root, attempt)
        verdict = self.judged()
        self.assertEqual(verdict["failure"], "malformed_evidence")
        self.assertIn("cannot be opened", verdict["shown"])

    def test_the_widest_canonical_interval_is_accepted(self) -> None:
        def widest(index: int) -> str:
            return interval_row(index, 0, 10**19 - 1) if index == 1 else interval_text(index)

        self.write_concurrent(intervals=widest)
        self.assertEqual(self.judged()["status"], "passed")

    def test_the_single_execute_file_set_is_what_the_guest_producer_writes(self) -> None:
        expected = {"execute-report", "execute-stderr", "execute-status"}
        expected |= {"runtime-output", "timings", "leftovers"}
        self.assertEqual(set(CHECKER.CASE_FILES), expected)

    def test_the_sweep_counts_the_most_intervals_sharing_an_instant(self) -> None:
        self.assertEqual(CHECKER.max_overlap([(1, 5), (2, 6), (3, 7)]), 3)
        self.assertEqual(CHECKER.max_overlap([(1, 5), (5, 9)]), 1)
        self.assertEqual(CHECKER.max_overlap([(1, 2), (3, 4), (3, 9), (8, 12)]), 2)


class PresentDirectoryTests(TempTestCase):
    """A directory the guest created is judged: a crashed driver never reads as not run."""

    def run_all_allowed(self) -> tuple[int, str]:
        arguments = [str(MANIFEST_PATH), str(self.root), "--allow-not-run", "control,admission,concurrent"]
        status, out, _ = run_main(arguments)
        return status, out

    def test_a_control_directory_with_only_its_act_report_fails_as_no_evidence(self) -> None:
        self.passing_directory()
        case = CASES["cancel-while-running"]
        self.write_files(
            self.root / case["id"], {"act-report": text(act_rows(case)), "leftovers": CLEAN_TEXT}
        )
        status, out = self.run_all_allowed()
        self.assertEqual(status, 1)
        self.assertIn("failed    cancel-while-running no_evidence", out)

    def test_an_admission_directory_without_its_report_fails_as_no_evidence(self) -> None:
        self.passing_directory()
        case = CASES["revoked-before-admission"]
        self.write_files(self.root / case["id"], {"act-report": text(act_rows(case))})
        status, out = self.run_all_allowed()
        self.assertEqual(status, 1)
        self.assertIn("failed    revoked-before-admission no_evidence", out)

    def test_a_concurrent_directory_with_an_attempt_missing_its_report_fails(self) -> None:
        self.passing_directory()
        self.write_concurrent()
        (self.root / "concurrent-attempts" / "attempt-6" / "execute-report").unlink()
        status, out = self.run_all_allowed()
        self.assertEqual(status, 1)
        self.assertIn("failed    concurrent-attempts", out)

    def test_an_empty_concurrent_directory_fails_the_exit_even_when_allowed(self) -> None:
        self.passing_directory()
        (self.root / "concurrent-attempts").mkdir()
        status, out = self.run_all_allowed()
        self.assertEqual(status, 1)
        self.assertIn("failed    concurrent-attempts no_evidence", out)


class ReleaseStateTests(TempTestCase):
    def judged(self, case: dict) -> dict:
        verdicts = CHECKER.judge_directory(MANIFEST, self.root)
        return next(v for v in verdicts if v["id"] == case["id"])

    def test_the_release_state_must_match_the_act(self) -> None:
        wrong = {
            "cancel-before-release": "present",
            "cancel-while-running": "absent",
            "revoked-while-running": "absent",
        }
        for case_id, state in wrong.items():
            case = CASES[case_id]
            report = perfect(case) + [f"release1\t{state}"]
            self.write_acting(case, **{"execute-report": text(report)})
            verdict = self.judged(case)
            self.assertEqual(verdict["failure"], "release_state", case_id)
            self.assertIn(f"release1 {state}, expected", verdict["shown"])

    def test_a_missing_release_row_is_a_release_state_failure(self) -> None:
        case = CASES["cancel-before-release"]
        self.write_acting(case, **{"execute-report": text(perfect(case))})
        verdict = self.judged(case)
        self.assertEqual(verdict["failure"], "release_state")
        self.assertIn("not reported", verdict["shown"])

    def test_a_broker_crash_needs_no_release_row(self) -> None:
        self.write_acting(CASES["broker-crash-recovery"])
        self.assertEqual(self.judged(CASES["broker-crash-recovery"])["status"], "passed")


if __name__ == "__main__":
    unittest.main()
