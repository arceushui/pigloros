#!/usr/bin/env python3
"""Judge the provider conformance cases that the QEMU guest ran (#216).

The guest records raw evidence only: for each case it ran, the lines of the
`execute` report, its timings and the resources it left behind. This checker
owns every judgement. It is table-driven from the committed case manifest
(crates/pos-conformance/tests/vectors/provider-cases-v1.json), which the
conformance suite states and a Rust test keeps equal to its code, so the
expected outcome of a case is never written down a second time here.

A case is judged exactly as the suite judges one attempt (pos-conformance
`evaluate`): the SPY1 outcome must equal the expected one; the terminal code,
the last operational event when it is one of the terminal codes 0 to 10, must
be one of the expected codes (and absent when none are expected); a refusal
needs one of the expected SPE1 codes; the attempt must name its identity (the
AGR1 digest); and no resource may remain. Nothing is softened: an outcome that
differs fails the case, a case that ran with no report fails as `no_evidence`,
evidence that is not exactly well formed fails as `malformed_evidence`, and a
case without cleanup evidence is `unproven`, not passed. A matching refusal is
also `unproven` until its report carries a request row (a shape check only: the
row is not compared with the request the guest issued). A
`timings` file that is malformed or repeats a name turns a case that would have
passed or been unproven into a failed `malformed_evidence`, and is a note on a
case that already failed.

The manifest is pinned: its SHA-256 (canonical JSON) must equal PINNED_SHA256,
so a manifest that omits, adds or edits a case is refused, and a run must judge
at least one single-execute case. Changing the vector means changing the pin.

Usage: check_provider_conformance.py MANIFEST CASES_DIRECTORY
           [--allow-not-run RUNNER,...]   (once)
           [--require-run CASE,...]       (once)

CASES_DIRECTORY must exist and holds one plain directory per case that ran,
named by its id, with only these plain files:

- `execute-report`, the lines of the execute mode; a refusal may add the one
  row `request<TAB>HEX32`, the request identity the refusal answers (32
  lower-case hex digits; the judge does not know the issued request);
- `execute-stderr`, `execute-status` and `runtime-output` (the runtime
  process's own stdout and stderr), the guest's own diagnostics (not
  judged and not read: only that each is a plain file is checked);
- `timings`, lines `NAME<TAB>SECONDS`;
- `leftovers`, the cleanup evidence: exactly the one row `clean` when nothing
  leaked, or one row `leak<TAB>KIND<TAB>DETAIL` per leaked resource (KIND is
  mount, umount-failure, unit or cgroup). An empty or truncated file is
  malformed. The part-2b collector writes it; absent means `unproven`.

A control or admission case (its manifest `act` is set) adds `act-report`: the
row `act<TAB>ACT<TAB>delivered`, ACT being the manifest's act, for a cancel
also the row `sca1<TAB>recorded` (the provider's authenticated SCA1, which
acknowledges the recorded cancellation, arrived before its answer), and for
the broker kill also the row `broker<TAB>restarted`. Without it the case fails as
`no_evidence`; any other content is `malformed_evidence`. The execute report's
`release1` row must say `absent` for a cancel before release and `present` for
a cancel or a revoke while running, else the case fails as `release_state`. A revoke
also adds the row `revoke<TAB>AGR1<TAB>RCU1_REQUEST<TAB>RCA1_DIGEST<TAB>cancelled`. AGR1 is
the digest of the execute report's own `agr1` row, RCU1_REQUEST the request identity of the
revocation (32 hex digits) and RCA1_DIGEST the BLAKE3 of the signed RCA1 frame as received, not
the record's own self-digest (64 hex digits): the revocation, with no cancellation request
before it, is what ended the attempt cancelled.

A concurrent case holds no execute files of its own. It holds one directory
`attempt-N` (N from 1 to the manifest's attempts) per attempt, each with the
four execute files above and `interval`, and the case-level `timings`,
`leftovers` and `live`. `interval` is the one row
`interval<TAB>START_NS<TAB>END_NS<TAB>ATTEMPT_HEX32`: the guest's monotonic
clock when the attempt's exchange began and when it ended, as canonical
integers (digits, no leading zero, at most 19 digits) with START less than END,
and the attempt's identity (32 lower-case hex digits). It spans the whole
exchange, transport included, so it does not show the attempts running at once.
`live` is the guest manager's own journal of the attempt units (PID 1's
`pigloros-attempt-HEX32` lines, in its monotonic clock): the unit's `Started`
line and the first of its `Main process exited`, `Deactivated successfully` or
`Failed with result` lines mark when an attempt was running. The judge requires
exactly one unit, named `pigloros-attempt-` and the attempt identity, for each
attempt the intervals report, each with a start and an end (a unit that no
attempt reported, or an attempt without a unit, is malformed evidence), and
sweeps both the intervals and the live spans itself: all of each must share
one instant (ends before starts at an equal time), or the case fails as
`serialized`. Every attempt is judged against the case's expectation
and the attempts must name distinct identities (the AGR1 digest).

A case without a directory is listed as `not run` with its reason when its
runner is not single-execute, and a `not run` case fails the exit status
unless its runner is named by --allow-not-run. A directory that exists is
always judged, one without its execute report (or, for a concurrent case,
without every attempt's report and interval row) fails as `no_evidence`, so an
allowance never hides a failing case. --require-run names cases that must have run whatever
their runner allows: one that is `not run` fails the exit status. Exit status: 0 all
passed, 1 a case failed, is unproven or is not run, 2 the input is unusable.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any

TERMINAL_CODE_LIMIT = 10
MAX_EVIDENCE_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
# The SHA-256 of the canonical JSON (sorted keys, no spaces) of the committed
# provider-cases-v1.json: the 19 cases this judge is written for.
PINNED_SHA256 = "4af06c3b30babe948c9d682eeb3220d906365fab23ec06f8fc6b5e86c5829f91"
DIGEST = re.compile(r"^[0-9a-f]{64}$")
HEX = re.compile(r"^[0-9a-f]+$")
IDENTIFIER = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SECONDS = re.compile(r"^[0-9]+(\.[0-9]+)?$")
LEAK_KINDS = ("mount", "umount-failure", "unit", "cgroup")
REQUEST = re.compile(r"^[0-9a-f]{32}$")
EXECUTE_REPORT = "execute-report"
DIAGNOSTIC_FILES = ("execute-stderr", "execute-status", "runtime-output")
# The files of a single-execute case directory.
CASE_FILES = (EXECUTE_REPORT, *DIAGNOSTIC_FILES, "timings", "leftovers")
ATTEMPT_PREFIX = "attempt-"

# The release1 row an acting case's report must show, by manifest act.
RELEASE_BY_ACT = {"cancel-before-release": "absent", "cancel": "present", "revoke": "present"}
# The rows that follow the act row of a cancel (the provider's SCA1 arrived before its answer)
# and of a broker kill (the restarted provider's reconciliation finished).
ACT_CONFIRMATION = {
    "cancel-before-release": ["sca1\trecorded"],
    "cancel": ["sca1\trecorded"],
    "broker-kill": ["broker\trestarted"],
}
MAX_NS_DIGITS = 19

SINGLE_EXECUTE = "single-execute"
CONCURRENT = "concurrent"
# The runners whose cases stay `not run` until the guest records evidence for them.
NOT_RUN_REASONS = {
    "control": "the guest recorded no control exchange",
    "admission": "the guest recorded no refusal before any attempt",
    CONCURRENT: "the guest recorded no concurrent attempts",
}
SHOWN_LIMIT = 200


class ConformanceError(RuntimeError):
    """The manifest or the input directory is unusable."""


class EvidenceError(ConformanceError):
    """One piece of case evidence is not exactly well formed."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ConformanceError(message)


def _validate_expect(case_id: str, expect: Any) -> None:
    _require(isinstance(expect, dict), f"case {case_id}: expect is not an object")
    codes = expect.get("codes")
    _require(isinstance(codes, list), f"case {case_id}: expect.codes is not a list")
    kind = expect.get("kind")
    if kind == "terminal":
        _require(isinstance(expect.get("outcome"), str), f"case {case_id}: no expected outcome")
        _require(
            all(type(code) is int for code in codes),
            f"case {case_id}: a terminal code is not an integer",
        )
    elif kind == "refused":
        _require(
            bool(codes) and all(isinstance(code, str) and code for code in codes),
            f"case {case_id}: a refusal code is not a name",
        )
    else:
        raise ConformanceError(f"case {case_id}: unknown expect kind {kind!r}")


def _validate_case(case: Any, seen: set[str]) -> None:
    _require(isinstance(case, dict), "a manifest case is not an object")
    for key in ("id", "runner", "attempts", "arguments", "expect", "act"):
        _require(key in case, f"manifest case {case.get('id')!r} lacks {key}")
    case_id = case["id"]
    _require(
        isinstance(case_id, str) and IDENTIFIER.match(case_id) is not None,
        f"manifest case id {case_id!r} is not a plain identifier",
    )
    _require(case_id not in seen, f"manifest case id {case_id} is not unique")
    seen.add(case_id)
    runner = case["runner"]
    _require(
        runner == SINGLE_EXECUTE or runner in NOT_RUN_REASONS,
        f"case {case_id}: unknown runner {runner!r}",
    )
    attempts = case["attempts"]
    _require(type(attempts) is int and attempts >= 1, f"case {case_id}: attempts is not a count")
    _require(
        runner == CONCURRENT or attempts == 1,
        f"case {case_id}: only a concurrent case runs more than one attempt",
    )
    _require(
        runner != CONCURRENT or attempts >= 2,
        f"case {case_id}: a concurrent case runs several attempts",
    )
    act = case["act"]
    acting = runner in ("control", "admission")
    _require(
        acting == (isinstance(act, str) and IDENTIFIER.match(act) is not None),
        f"case {case_id}: act must be a plain name exactly for a control or admission case",
    )
    _require(acting or act is None, f"case {case_id}: act is set on a case that does not act")
    _require(isinstance(case["arguments"], list), f"case {case_id}: arguments not a list")
    _validate_expect(case_id, case["expect"])


def validate_manifest(manifest: Any) -> dict[str, Any]:
    _require(isinstance(manifest, dict), "the provider case manifest is not an object")
    _require(manifest.get("version") == 1, "unsupported provider case manifest")
    cases = manifest.get("cases")
    _require(isinstance(cases, list) and cases, "the provider case manifest has no cases")
    seen: set[str] = set()
    for case in cases:
        _validate_case(case, seen)
    _require(
        any(case["runner"] == SINGLE_EXECUTE for case in cases),
        "the provider case manifest has no single-execute case to judge",
    )
    return manifest


def load_manifest(path: pathlib.Path) -> dict[str, Any]:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_MANIFEST_BYTES + 1)
        _require(len(data) <= MAX_MANIFEST_BYTES, "the provider case manifest is too large")
        manifest = json.loads(data.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise ConformanceError(f"cannot read the provider case manifest: {error}") from error
    validate_manifest(manifest)
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    _require(digest == PINNED_SHA256, "the case manifest does not match the pinned manifest digest")
    return manifest


def read_evidence(directory_fd: int, name: str) -> str | None:
    """The text of one evidence file, None when absent; strict and bounded."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        reason = "a symbolic link" if error.errno == errno.ELOOP else error.strerror
        raise EvidenceError(f"{name} cannot be read: {reason}") from error
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise EvidenceError(f"{name} is not a plain file")
    with os.fdopen(descriptor, "rb") as handle:
        data = handle.read(MAX_EVIDENCE_BYTES + 1)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"{name} exceeds {MAX_EVIDENCE_BYTES} bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise EvidenceError(f"{name} is not ASCII") from error
    if any(char not in "\n\t" and not " " <= char <= "~" for char in text):
        raise EvidenceError(f"{name} holds a control character")
    return text


def check_plain_file(directory_fd: int, name: str) -> None:
    """A diagnostic file is not read: when present it must be a plain file."""
    try:
        mode = os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return
    except OSError as error:
        raise EvidenceError(f"{name} cannot be inspected: {error.strerror}") from error
    if not stat.S_ISREG(mode):
        raise EvidenceError(f"{name} is not a plain file")


def split_lines(text: str, name: str) -> list[str]:
    """The newline-terminated rows of a file; no blank row is allowed."""
    if not text:
        return []
    if not text.endswith("\n"):
        raise EvidenceError(f"{name} ends inside a row")
    rows = text[:-1].split("\n")
    if "" in rows:
        raise EvidenceError(f"{name} holds a blank row")
    return rows


def _parse_events(value: str) -> list[int]:
    if not value:
        return []
    events = []
    for part in value.split(","):
        canonical = part == "0" or not part.startswith("0")
        digits = part.isascii() and part.isdigit() and len(part) <= 3
        if not (digits and canonical and int(part) <= 255):
            raise EvidenceError(f"events holds {part!r}, not an event code")
        events.append(int(part))
    return events


def _check_row(row: list[str]) -> tuple[Any, ...]:
    """The key of one evidence row of an executed report; unknown shapes are refused."""
    name, fields = row[0], row[1:]
    if name in ("ready1", "release1") and len(fields) == 1 and fields[0] in ("present", "absent"):
        return (name,)
    if name in ("rqe1", "koe1", "tme2") and len(fields) == 1 and HEX.match(fields[0]):
        return (name,)
    if name == "outcome" and len(fields) == 1 and fields[0]:
        return (name,)
    if name in ("events", "agr1") and len(fields) == 1:
        return (name,)
    if name == "output" and len(fields) == 2 and fields[0].isascii() and fields[0].isdigit():
        return (name,) if DIGEST.match(fields[1]) else ()
    if name == "raw" and len(fields) == 2 and fields[0] in ("agr1", "spr1", "spy1"):
        return (name, fields[0]) if DIGEST.match(fields[1]) else ()
    if name == "raw" and len(fields) == 3 and fields[0] == "sau1":
        index = fields[1]
        digit = index.isascii() and index.isdigit()
        return (name, "sau1", index) if digit and DIGEST.match(fields[2]) else ()
    return ()


def parse_report(lines: list[str]) -> dict[str, Any]:
    """The facts of an execute report: its kind, outcome, events and AGR1."""
    rows = [line.split("\t") for line in lines]
    if not rows or len(rows[0]) < 2 or rows[0][0] != "execute":
        raise EvidenceError("the report does not begin with an execute row")
    kind, extra = rows[0][1], rows[0][2:]
    if kind in ("refused", "failed") and len(extra) == 1 and extra[0]:
        return _short_report(kind, extra[0], rows[1:])
    if kind == "unreportable" and not extra and len(rows) == 1:
        return {"kind": kind}
    if kind != "executed" or extra:
        raise EvidenceError(f"the execute row {rows[0]!r} is not a known report")
    return _executed_report(rows[1:])


def _short_report(kind: str, detail: str, rest: list[list[str]]) -> dict[str, Any]:
    """A refusal or failure report; only a refusal may add its request identity."""
    report: dict[str, Any] = {"kind": kind, "detail": detail}
    if not rest:
        return report
    if kind == "refused" and len(rest) == 1 and rest[0][0] == "request" and len(rest[0]) == 2:
        if not REQUEST.match(rest[0][1]):
            raise EvidenceError("the request row is not a 32 digit identity")
        return {**report, "request": rest[0][1]}
    raise EvidenceError(f"the {kind} report holds an unexpected row {rest[0][0]!r}")


def _executed_report(rows: list[list[str]]) -> dict[str, Any]:
    """The facts of the evidence rows that follow an `execute executed` row."""
    report: dict[str, Any] = {"kind": "executed"}
    seen: set[tuple[Any, ...]] = set()
    for row in rows:
        key = _check_row(row)
        if not key:
            raise EvidenceError(f"unknown or malformed report row {row[0]!r}")
        if key in seen:
            raise EvidenceError(f"duplicate report row {row[0]!r}")
        seen.add(key)
        if row[0] == "outcome":
            report["outcome"] = row[1]
        elif row[0] == "release1":
            report["release1"] = row[1]
        elif row[0] == "events":
            report["events"] = _parse_events(row[1])
        elif row[0] == "agr1":
            report["agr1"] = row[1]
    for required in ("outcome", "events"):
        if required not in report:
            raise EvidenceError(f"the executed report has no {required} row")
    return report


def parse_leftovers(lines: list[str]) -> list[str]:
    """The leaked resources, each `KIND: DETAIL`; none after the row `clean`."""
    if lines == ["clean"]:
        return []
    if not lines:
        raise EvidenceError("leftovers is empty: it must say `clean` or list the leaks")
    leaked = []
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 3 or fields[0] != "leak" or fields[1] not in LEAK_KINDS or not fields[2]:
            raise EvidenceError(f"malformed leftovers row {line!r}")
        leaked.append(f"{fields[1]}: {fields[2]}")
    return leaked


def terminal_code(events: list[int]) -> int | None:
    """The last event when it is a terminal code; lifecycle codes precede it."""
    if events and events[-1] <= TERMINAL_CODE_LIMIT:
        return events[-1]
    return None


def _outcome_failure(expected: dict[str, Any], report: dict[str, Any]) -> str | None:
    if expected["kind"] == "refused":
        if report["kind"] != "refused":
            return "outcome"
        return None if report["detail"] in expected["codes"] else "refusal"
    if report["kind"] != "executed" or report["outcome"] != expected["outcome"]:
        return "outcome"
    code = terminal_code(report["events"])
    allowed = expected["codes"]
    if code is None:
        return "terminal_code" if allowed else None
    return None if code in allowed else "terminal_code"


def _shown(report: dict[str, Any]) -> str:
    if report["kind"] == "executed":
        events = ",".join(str(code) for code in report["events"])
        return f"executed {report['outcome']} events {events}"
    return f"{report['kind']} {report.get('detail', '')}".strip()[:SHOWN_LIMIT]


def _failed(verdict: dict[str, Any], failure: str, shown: str) -> dict[str, Any]:
    return {**verdict, "status": "failed", "failure": failure, "shown": shown}


def _not_run(case: dict[str, Any]) -> dict[str, Any]:
    reason = NOT_RUN_REASONS[case["runner"]]
    return {"id": case["id"], "status": "not run", "runner": case["runner"], "reason": reason}


def _act_shown(act: str, agr1: str | None, rows: list[str]) -> bool:
    """Whether `rows` show `act` delivered with the confirmation its kind needs."""
    expected = [f"act\t{act}\tdelivered"]
    if act == "revoke":
        fields = rows[1].split("\t") if len(rows) == 2 else []
        revoke = (
            len(fields) == 5
            and fields[0] == "revoke"
            and fields[1] == agr1
            and REQUEST.match(fields[2]) is not None
            and DIGEST.match(fields[3]) is not None
            and fields[4] == "cancelled"
        )
        return rows[:1] == expected and revoke
    return rows == expected + ACT_CONFIRMATION.get(act, [])


def judge_case(
    case: dict[str, Any],
    lines: list[str] | None,
    leftovers: list[str] | None = None,
    act: list[str] | None = None,
) -> dict[str, Any]:
    """The verdict of one case that executes one attempt: passed, failed, unproven or not run."""
    verdict: dict[str, Any] = {"id": case["id"]}
    if lines is None and case["runner"] != SINGLE_EXECUTE:
        return _not_run(case)
    if lines is None:
        return _failed(verdict, "no_evidence", "the guest recorded no execute-report")
    if case["act"] is not None and act is None:
        return _failed(verdict, "no_evidence", "the guest recorded no act-report")
    try:
        report = parse_report(lines)
        leaked = None if leftovers is None else parse_leftovers(leftovers)
        if case["act"] is not None and not _act_shown(case["act"], report.get("agr1"), act):
            raise EvidenceError(f"the act-report does not show {case['act']} delivered")
    except EvidenceError as error:
        return _failed(verdict, "malformed_evidence", str(error)[:SHOWN_LIMIT])
    return _judge_evidence(verdict, case["expect"], report, leaked, RELEASE_BY_ACT.get(case["act"]))


def _attempt_failure(expected: dict[str, Any], report: dict[str, Any]) -> str | None:
    failure = _outcome_failure(expected, report)
    if failure is None and expected["kind"] == "terminal":
        if not DIGEST.match(report.get("agr1", "")):
            return "attempt_identity"
    return failure


def _cleanup_verdict(
    verdict: dict[str, Any], leaked: list[str] | None, unproven: str | None
) -> dict[str, Any]:
    """Pass a case that matched: a leak fails it, missing proof leaves it unproven."""
    if leaked:
        return _failed(verdict, "resource_leak", "; ".join(leaked)[:SHOWN_LIMIT])
    if leaked is None and unproven is None:
        unproven = "no cleanup evidence shows zero leaked resources"
    if unproven is not None:
        return {**verdict, "status": "unproven", "reason": unproven}
    return {**verdict, "status": "passed"}


def _judge_evidence(
    verdict: dict[str, Any],
    expected: dict[str, Any],
    report: dict[str, Any],
    leaked: list[str] | None,
    release: str | None = None,
) -> dict[str, Any]:
    failure = _attempt_failure(expected, report)
    if failure is not None:
        return _failed(verdict, failure, _shown(report))
    if release is not None and report.get("release1") != release:
        shown = f"release1 {report.get('release1', 'not reported')}, expected {release}"
        return _failed(verdict, "release_state", shown)
    unproven = None
    if expected["kind"] == "refused" and "request" not in report:
        unproven = "the report carries no request identity (the row is only shape-checked)"
    return _cleanup_verdict(verdict, leaked, unproven)


def _parse_ns(value: str) -> int:
    canonical = value == "0" or not value.startswith("0")
    if not (value.isdigit() and len(value) <= MAX_NS_DIGITS and canonical):
        raise EvidenceError(f"interval holds {value!r}, not a canonical nanosecond count")
    return int(value)


def parse_interval(lines: list[str]) -> tuple[int, int, str]:
    """The monotonic start and end of one attempt and its attempt identity, from the one row."""
    fields = lines[0].split("\t") if len(lines) == 1 else []
    if len(fields) != 4 or fields[0] != "interval" or not REQUEST.match(fields[3]):
        raise EvidenceError(
            "interval is not the one row `interval<TAB>START_NS<TAB>END_NS<TAB>ATTEMPT_HEX32`"
        )
    start, end = _parse_ns(fields[1]), _parse_ns(fields[2])
    if start >= end:
        raise EvidenceError("interval does not end after it starts")
    return start, end, fields[3]


LIVE_MOMENT = r"^\[\s*(\d+)\.(\d{6})\] \S+ systemd\[1\]: "
LIVE_UNIT = r"(pigloros-attempt-[0-9a-f]{32})\.service"
LIVE_START = re.compile(LIVE_MOMENT + r"Started " + LIVE_UNIT + r"\.$")
LIVE_END = re.compile(
    LIVE_MOMENT + LIVE_UNIT + r": (?:Main process exited|Deactivated successfully|Failed with result)"
)


def parse_live(lines: list[str], identities: list[str]) -> list[tuple[int, int]]:
    """The microsecond span in which each attempt unit ran, from the manager's journal lines.

    The units must be exactly those of the attempt identities the attempts reported.
    """
    starts: dict[str, int] = {}
    ends: dict[str, int] = {}
    for line in lines:
        for pattern, moments in ((LIVE_START, starts), (LIVE_END, ends)):
            found = pattern.match(line)
            if found:
                moments.setdefault(found[3], int(found[1]) * 1_000_000 + int(found[2]))
    if set(starts) != set(ends):
        raise EvidenceError("live has an attempt unit without a start or an end")
    expected = {f"pigloros-attempt-{identity}" for identity in identities}
    if len(expected) != len(identities):
        raise EvidenceError("the attempts share an attempt identity")
    for unit in sorted(set(starts) - expected):
        raise EvidenceError(f"live shows the unit {unit}, which no attempt reported")
    for unit in sorted(expected - set(starts)):
        raise EvidenceError(f"live shows no unit {unit} for a reported attempt")
    spans = [(starts[unit], ends[unit]) for unit in starts]
    if any(start >= end for start, end in spans):
        raise EvidenceError("live has an attempt unit that does not end after it starts")
    return spans


def max_overlap(intervals: list[tuple[int, int]]) -> int:
    """The most intervals that share one instant; an end frees its slot before a start."""
    events = sorted([(start, 1) for start, _ in intervals] + [(end, -1) for _, end in intervals])
    running = peak = 0
    for _, step in events:
        running += step
        peak = max(peak, running)
    return peak


def judge_concurrent(
    case: dict[str, Any],
    attempts: list[dict[str, list[str] | None]],
    case_files: dict[str, list[str] | None],
) -> dict[str, Any]:
    """The verdict of a case that runs several attempts at once."""
    verdict: dict[str, Any] = {"id": case["id"]}
    reported = [attempt["report"] for attempt in attempts if attempt["report"] is not None]
    timed = [attempt["interval"] for attempt in attempts if attempt["interval"] is not None]
    if len(reported) != case["attempts"] or len(timed) != case["attempts"]:
        shown = f"{len(reported)} reports and {len(timed)} intervals of {case['attempts']}"
        return _failed(verdict, "no_evidence", shown)
    if case_files["live"] is None:
        return _failed(verdict, "no_evidence", "the guest recorded no live attempt units")
    leftovers = case_files["leftovers"]
    try:
        reports = [parse_report(lines) for lines in reported]
        leaked = None if leftovers is None else parse_leftovers(leftovers)
        intervals = [parse_interval(lines) for lines in timed]
        live = parse_live(case_files["live"], [identity for _, _, identity in intervals])
    except EvidenceError as error:
        return _failed(verdict, "malformed_evidence", str(error)[:SHOWN_LIMIT])
    peaks = (max_overlap([(start, end) for start, end, _ in intervals]), max_overlap(live))
    return _judge_concurrent(verdict, case, reports, peaks, leaked)


def _judge_concurrent(
    verdict: dict[str, Any],
    case: dict[str, Any],
    reports: list[dict[str, Any]],
    peaks: tuple[int, int],
    leaked: list[str] | None,
) -> dict[str, Any]:
    for index, report in enumerate(reports, 1):
        failure = _attempt_failure(case["expect"], report)
        if failure is not None:
            return _failed(verdict, failure, f"attempt {index}: {_shown(report)}")
    identities = {report.get("agr1") for report in reports}
    if len(identities) != len(reports):
        return _failed(verdict, "attempt_identity", "attempts share an identity")
    for peak, what in zip(peaks, ("exchanges", "live attempts")):
        if peak != case["attempts"]:
            shown = f"at most {peak} of {case['attempts']} {what} overlapped"
            return _failed(verdict, "serialized", shown)
    return _cleanup_verdict(verdict, leaked, None)


def parse_timings(lines: list[str]) -> dict[str, float]:
    timings: dict[str, float] = {}
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 2 or not fields[0] or not SECONDS.match(fields[1]):
            raise EvidenceError(f"malformed timings row {line!r}")
        if fields[0] in timings:
            raise EvidenceError(f"duplicate timings row {fields[0]!r}")
        timings[fields[0]] = float(fields[1])
    return timings


def _open_directory(name: str | pathlib.Path, *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(name, flags, dir_fd=dir_fd)


def _check_case_directories(manifest: dict[str, Any], root_fd: int) -> None:
    """Refuse a cases directory that is not a plain tree of known case ids."""
    known = {c["id"] for c in manifest["cases"]}
    try:
        for name in sorted(os.listdir(root_fd)):
            if name not in known:
                raise ConformanceError(f"{name!r} is not a case id")
            mode = os.stat(name, dir_fd=root_fd, follow_symlinks=False).st_mode
            if not stat.S_ISDIR(mode):
                raise ConformanceError(f"{name!r} is not a plain directory")
    except OSError as error:
        raise ConformanceError(f"cannot read the cases directory: {error.strerror}") from error


def _read_files(
    directory_fd: int,
    text_names: tuple[str, ...],
    plain_names: tuple[str, ...],
    tolerated: tuple[str, ...] = (),
) -> dict[str, list[str] | None]:
    """The rows of every text file in a directory, None where absent; no other file."""
    known = set(text_names) | set(plain_names) | set(tolerated)
    extra = sorted(set(os.listdir(directory_fd)) - known)
    if extra:
        raise EvidenceError(f"unexpected case file {extra[0]!r}")
    files: dict[str, list[str] | None] = {}
    for name in text_names:
        text = read_evidence(directory_fd, name)
        files[name] = None if text is None else split_lines(text, name)
    for name in plain_names:
        check_plain_file(directory_fd, name)
    return files


def _open_evidence_directory(parent_fd: int, name: str) -> int | None:
    """The descriptor of an evidence directory, None when the guest recorded none."""
    try:
        return _open_directory(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise EvidenceError(f"the case directory cannot be opened: {error.strerror}") from error


def _attempt_names(case: dict[str, Any]) -> tuple[str, ...]:
    return tuple(f"{ATTEMPT_PREFIX}{index}" for index in range(1, case["attempts"] + 1))


def _read_attempts(case_fd: int, case: dict[str, Any]) -> list[dict[str, list[str] | None]]:
    """The report and interval of each attempt directory, None where the guest wrote none."""
    reports: list[dict[str, list[str] | None]] = []
    for name in _attempt_names(case):
        attempt_fd = _open_evidence_directory(case_fd, name)
        if attempt_fd is None:
            reports.append({"report": None, "interval": None})
            continue
        try:
            files = _read_files(attempt_fd, (EXECUTE_REPORT, "interval"), DIAGNOSTIC_FILES)
        finally:
            os.close(attempt_fd)
        reports.append({"report": files[EXECUTE_REPORT], "interval": files["interval"]})
    return reports


def _read_case_files(case_fd: int, case: dict[str, Any]) -> dict[str, Any]:
    if case["runner"] == CONCURRENT:
        names = ("timings", "leftovers", "live")
        files: dict[str, Any] = _read_files(case_fd, names, (), _attempt_names(case))
        return {**files, "attempts": _read_attempts(case_fd, case)}
    names = (EXECUTE_REPORT, "timings", "leftovers")
    if case["act"] is not None:
        names += ("act-report",)
    return _read_files(case_fd, names, DIAGNOSTIC_FILES)


def _read_case(root_fd: int, case: dict[str, Any]) -> dict[str, Any] | None:
    """The evidence of a case, None when the guest recorded no directory for it."""
    case_fd = _open_evidence_directory(root_fd, case["id"])
    if case_fd is None:
        return None
    try:
        return _read_case_files(case_fd, case)
    except OSError as error:
        raise EvidenceError(f"the case directory cannot be read: {error.strerror}") from error
    finally:
        os.close(case_fd)


def judge_directory(manifest: dict[str, Any], directory: pathlib.Path) -> list[dict[str, Any]]:
    try:
        root_fd = _open_directory(directory)
    except OSError as error:
        raise ConformanceError(
            f"cannot open the cases directory {str(directory)!r}: {error.strerror}"
        ) from error
    try:
        _check_case_directories(manifest, root_fd)
        return [_judge_entry(case, root_fd) for case in manifest["cases"]]
    finally:
        os.close(root_fd)


def _judge_files(case: dict[str, Any], files: dict[str, Any] | None) -> dict[str, Any]:
    if files is None:
        return judge_case(case, None)
    if case["runner"] != CONCURRENT and files[EXECUTE_REPORT] is None:
        return _failed({"id": case["id"]}, "no_evidence", "the guest recorded no execute-report")
    if case["runner"] == CONCURRENT:
        return judge_concurrent(case, files["attempts"], files)
    return judge_case(case, files[EXECUTE_REPORT], files["leftovers"], files.get("act-report"))


def _judge_entry(case: dict[str, Any], root_fd: int) -> dict[str, Any]:
    try:
        files = _read_case(root_fd, case)
    except EvidenceError as error:
        return _failed({"id": case["id"]}, "malformed_evidence", str(error)[:SHOWN_LIMIT])
    verdict = _judge_files(case, files)
    if files is None or files["timings"] is None:
        return verdict
    try:
        verdict["timings"] = parse_timings(files["timings"])
    except EvidenceError as error:
        if verdict["status"] != "failed":
            return _failed({"id": case["id"]}, "malformed_evidence", str(error)[:SHOWN_LIMIT])
        verdict["note"] = str(error)[:SHOWN_LIMIT]
    return verdict


def render(verdicts: list[dict[str, Any]]) -> str:
    rows = []
    for verdict in verdicts:
        detail = verdict.get("reason") or verdict.get("failure", "")
        shown = f" ({verdict['shown']})" if "shown" in verdict else ""
        note = f" [{verdict['note']}]" if "note" in verdict else ""
        total = sum(verdict.get("timings", {}).values())
        timing = f" {total:.1f}s" if "timings" in verdict else ""
        rows.append(f"{verdict['status']:9} {verdict['id']}{timing} {detail}{shown}{note}".rstrip())
    return "\n".join(rows)


def exit_status(
    verdicts: list[dict[str, Any]], allow_not_run: frozenset[str], required: frozenset[str]
) -> int:
    for verdict in verdicts:
        if verdict["status"] in ("failed", "unproven"):
            return 1
        if verdict["status"] == "not run" and (
            verdict["runner"] not in allow_not_run or verdict["id"] in required
        ):
            return 1
    return 0


def _runners(value: str) -> frozenset[str]:
    runners = value.split(",")
    unknown = [runner for runner in runners if runner not in NOT_RUN_REASONS]
    if unknown:
        allowed = ", ".join(sorted(NOT_RUN_REASONS))
        raise argparse.ArgumentTypeError(f"cannot allow {unknown[0]!r}; use {allowed}")
    return frozenset(runners)


def _case_ids(value: str) -> frozenset[str]:
    return frozenset(value.split(","))


class _Once(argparse.Action):
    """Store the value, refusing a second occurrence of the option."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} may be given only once")
        setattr(namespace, self.dest, values)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check_provider_conformance.py",
        description="Judge the provider conformance cases that the guest ran.",
        allow_abbrev=False,
    )
    parser.add_argument("manifest", type=pathlib.Path)
    parser.add_argument("cases_directory", type=pathlib.Path)
    parser.add_argument(
        "--allow-not-run",
        type=_runners,
        action=_Once,
        default=None,
        metavar="RUNNER,...",
        help="runners whose cases may stay `not run` without failing the exit status",
    )
    parser.add_argument(
        "--require-run",
        type=_case_ids,
        action=_Once,
        default=None,
        metavar="CASE,...",
        help="cases that must have run, whatever --allow-not-run says",
    )
    return parser


def main(arguments: list[str]) -> int:
    try:
        options = _parser().parse_args(arguments)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else 2
    try:
        manifest = load_manifest(options.manifest)
        verdicts = judge_directory(manifest, options.cases_directory)
    except ConformanceError as error:
        print(f"check_provider_conformance: {error}", file=sys.stderr)
        return 2
    required = options.require_run or frozenset()
    unknown = sorted(required - {case["id"] for case in manifest["cases"]})
    if unknown:
        print(f"check_provider_conformance: {unknown[0]!r} is not a case id", file=sys.stderr)
        return 2
    print(render(verdicts))
    return exit_status(verdicts, options.allow_not_run or frozenset(), required)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
