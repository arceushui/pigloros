#!/usr/bin/env python3
"""Tests for the release parity program, with fakes for systemd, /proc, HTTP and the store."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from signal import SIGHUP, SIGTERM, getsignal, raise_signal
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import epf1_budget_tool as tool
import epf1_parity_tool as parity
from check_gateway_contract import OPENAPI, PROBLEM_TYPES, Contract, load, parameter_errors
from generate_pmf1_golden_vectors import blake3
from test_epf1_budget_tool import (
    DIGEST,
    KEY_FILE_ID,
    OTHER_KEY_FILE_ID,
    OTHER_PRINCIPAL,
    PID,
    ULID,
    FakeHost,
    authority_state,
    contents,
    copy_of,
    drop_ins,
    grant,
    note_key_files,
    principal_document,
    provision,
)

ROOT = parity.ROOT
LISTS = ROOT / parity.DIRECTORY
ACTOR = "01JC0GATEWAYF1XTVREACT0R00"
SOCIETY = "01JC0GATEWAYW90S0C1ETY0001"
TIMELINE = "01JC0GATEWAYW9PAR1TYT1ME00"
FACTUAL = "01JC0GATEWAYW9PAR1TYFACT00"
FORK = "01JC0GATEWAYW9PAR1TYF0RK00"
MEMBERS = ("01JC0GATEWAYW9PAR1TYF0RK01", "01JC0GATEWAYW9PAR1TYF0RK02")
HORIZON = 3
CUT_TICK = 1
# Two made-up machine IDs, one for each host.
MACHINE_IDS = {"local": "1a" * 16, "air-gapped": "2b" * 16}
EPF1S = {
    "deterministic-local": b"deterministic-local record",
    "deterministic-air-gapped": b"deterministic-air-gapped record",
    "replay-local": b"replay record",
    "replay-air-gapped": b"replay record",
}


def text(value: str) -> bytes:
    return bytes([0x60 + len(value)]) + value.encode()


def cbor(value: object) -> bytes:
    """The CBOR of an export member: the items that the program decodes."""

    def head(major: int, argument: int) -> bytes:
        if argument < 24:
            return bytes([major << 5 | argument])
        return bytes([major << 5 | 25]) + argument.to_bytes(2, "big")

    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, dict):
        pairs = b"".join(cbor(key) + cbor(each) for key, each in value.items())
        return head(5, len(value)) + pairs
    return head(4, len(value)) + b"".join(map(cbor, value))


def replay_inputs(*plugins: dict) -> bytes:
    """An `EXP1` member with one record for each of these `plugin_versions`."""
    records = [
        {"format_version": 1, "input_digest": [7, 300], "plugin_versions": each} for each in plugins
    ]
    entries = [[bytes(16), 3, cbor(record), 0, bytes(32)] for record in records]
    return cbor(["EXP1", 1, bytes(16), None, entries, []])


def signal(dimension: str, value: float) -> bytes:
    """The canonical CBOR of one area Event: every value here fits a half float."""
    half = struct.pack(">e", value)
    assert struct.unpack(">e", half)[0] == value
    pairs = (
        ("dimension", text(dimension)),
        ("value", b"\xf9" + half),
        ("subject", b"\xf6"),
        ("object", b"\xf6"),
    )
    return b"\xa4" + b"".join(text(key) + encoded for key, encoded in pairs)


def area_values(signal_a: float) -> list[tuple[float, float, float]]:
    """The society area rules of the contract: B and C follow the Tick before."""
    a = b = 0.0
    ticks = []
    for _ in range(HORIZON):
        a, b, c = signal_a, 0.5 * a, 0.75 * b
        ticks.append((a, b, c))
    return ticks


def area_events(signal_a: float) -> list[dict]:
    events = []
    for tick in area_values(signal_a):
        for area, dimension, value in zip("abc", ("trust", "opinion", "economy"), tick):
            events.append(
                {
                    "id": f"E{signal_a}-{len(events)}",
                    "entity": SOCIETY,
                    "event_type": f"society.signal.area_{area}",
                    "seq": 2 + len(events),
                    "payload": {
                        "dimension": dimension,
                        "value": value,
                        "subject": None,
                        "object": None,
                    },
                    "payload_hex": signal(dimension, value).hex(),
                }
            )
    return events


def problem(status: int, code: str, retryable: bool = False) -> tuple[int, dict]:
    return status, {"status": status, "code": code, "retryable": retryable}


def make_store(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(directory / "gateway.db")) as database, database:
        database.execute("CREATE TABLE timelines (id TEXT)")
        database.execute("CREATE TABLE events (event_id TEXT, schema_version INTEGER)")
    provision(directory)
    note_key_files(directory, KEY_FILE_ID)
    (directory / tool.KEY_FILE).write_bytes(b"keys")
    (directory / f"{tool.KEY_FILE}.lock").write_bytes(b"")


class ParityGateway:
    """Answers the routes of the three lists as the contract states them."""

    def __init__(self, store: Path, mode: str) -> None:
        self.store = store
        self.deterministic = f"deterministic-{mode}-v1"
        self.profiles = {
            self.deterministic: blake3(EPF1S[f"deterministic-{mode}"]).hex(),
            "replay-v1": blake3(EPF1S[f"replay-{mode}"]).hex(),
        }
        # Changes of one answer or of the Events a Timeline lists, set by a test.
        self.changes: dict = {}
        self.asked: list[tuple[str, str]] = []
        self.page = 100
        self.schema_version = 1
        self.reset()

    def reset(self) -> None:
        """A restored store: nothing was asked of it yet."""
        self.factual: list[dict] = []
        self.erased = False
        self.erasure_polls = 0

    def execution_profile(self, profile: str) -> dict:
        return {
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": profile,
            "profile_digest": self.profiles[profile],
        }

    def append(self, path: str, body: dict) -> dict:
        number = len(self.factual)
        self.factual.append(
            {
                "id": f"F{number}",
                "entity": ACTOR,
                "event_type": "world.action.v1",
                "seq": number + 1,
                "payload": {"event": number, "of": path.rsplit("/", 1)[1], "body": body},
                "payload_hex": (b"payload-" + bytes([0xA0 + number]) * 12).hex(),
            }
        )
        return {}

    def events(self, path: str) -> dict:
        split = urlsplit(path)
        timeline = split.path.split("/")[3]
        from_seq = int(parse_qs(split.query)["from_seq"][0])
        forks = {FORK: 0.25, MEMBERS[0]: 0.25, MEMBERS[1]: -0.75}
        events = area_events(forks[timeline]) if timeline in forks else list(self.factual)
        change = self.changes.get(("events", timeline))
        if change:
            events = change(events)
        with contextlib.closing(sqlite3.connect(self.store / "gateway.db")) as database, database:
            database.executemany(
                "INSERT INTO events VALUES (?, ?)",
                [(event["id"], self.schema_version) for event in events],
            )
        rest = [event for event in events if event["seq"] >= from_seq]
        following = rest[self.page]["seq"] if len(rest) > self.page else None
        return {"events": rest[: self.page], "next_from_seq": following, "next_cursor": None}

    def member(self, timeline: str, **extra) -> dict:
        return {
            **extra,
            "timeline_id": timeline,
            "state": "complete",
            "recomputed_through_tick": CUT_TICK + HORIZON,
            "failure": None,
        }

    def resource(self) -> dict:
        return {
            "replay_claim": "exact",
            "execution_profile": self.execution_profile(self.deterministic),
        }

    def route(self, method: str, path: str, body: dict) -> tuple[str, int, object]:
        parts = urlsplit(path).path.split("/")[2:]
        if parts[-1] == "events":
            return "events", 200, self.events(path)
        if parts[0] == "timelines" and parts[-1] in ("actions", "signals"):
            return "append", 201, self.append(path, body)
        if parts == ["timelines"]:
            return "timeline", 201, {"id": TIMELINE, "head": 0}
        if parts == ["session"]:
            return "session", 200, {"consents": [{"consent_ref": ULID, "state": "granted"}]}
        if parts[0] in ("preferences", "option-specs"):
            return parts[0], 201, {"id": ULID, "digest": DIGEST}
        if parts == ["scenario-rooms"]:
            return "room", 201, {"id": ULID, "revision": 1, "provenance": {"digest": DIGEST}}
        if parts[0] == "decision-previews":
            return self.preview(method, parts)
        if parts[0] == "forks":
            return "fork-read", 200, {**self.member(FORK), **self.resource()}
        if parts[0] == "ensembles":
            members = [
                self.member(MEMBERS[0], condition="ordinary"),
                self.member(MEMBERS[1], condition="adversarial"),
            ]
            return "ensemble-read", 200, {"state": "complete", "forks": members, **self.resource()}
        if parts[0] == "replays":
            return self.replay(method, body)
        return self.personal(method, parts)

    def preview(self, method: str, parts: list[str]) -> tuple[str, int, object]:
        if parts[-1] == "actions":
            return "simulated-action", 201, {"timeline_id": FACTUAL, "seq": 1}
        if parts[-1] in ("forks", "ensembles"):
            return parts[-1], 202, {"operation_id": ULID}
        if method == "POST":
            return "preview", 202, {"operation_id": ULID}
        return "preview-read", 200, {"state": "committed"}

    def replay(self, method: str, body: dict) -> tuple[str, int, object]:
        if method == "POST":
            if not self.erased:
                return "replay", 202, {"operation_id": ULID}
            if body["expected_manifest_digest"] == DIGEST:
                return "old-manifest", *problem(404, "not-found-or-unavailable")
            return "new-manifest", *problem(409, "artifact-missing")
        if self.erased:
            return "replay-after", *problem(410, "deleted")
        return "replay-read", 200, {
            "state": "complete",
            "verification_outcome": "verified-exact",
            "replay_claim": "exact",
            "timeline_id": TIMELINE,
            "execution_profile": self.execution_profile("replay-v1"),
        }

    def personal(self, method: str, parts: list[str]) -> tuple[str, int, object]:
        """The export and erasure routes under `/v1/me`."""
        if parts[1] == "erasures":
            if method == "POST":
                self.erased = True
                return "erasure", 202, {"operation_id": ULID}
            self.erasure_polls += 1
            state = "destruction-dispatched" if self.erasure_polls == 1 else "partial-failure"
            classes = [{"class": "client-cache-signal", "required": 1, "positive": 1}]
            acknowledgements = {"required": 1, "positive": 1, "classes": classes}
            return "erasure-read", 200, {"state": state, "acknowledgements": acknowledgements}
        if method == "POST":
            return "export", 202, {"operation_id": ULID}
        if parts[-2] == "members":
            name = "member-after" if self.erased else "member"
            if parts[-1] == "0":
                return name, 200, replay_inputs({"world": "1.0.0"})
            if self.erased:
                return name, *problem(403, "deleted")
            return name, 200, b"".join(bytes.fromhex(e["payload_hex"]) for e in self.factual)
        manifest = {"digest": "cd" * 32 if self.erased else DIGEST, "signature": "signed"}
        return "export-after" if self.erased else "export-read", 200, {
            "state": "degraded" if self.erased else "exported",
            "next_cursor": None,
            "member_count": 2,
            "repro_manifest": manifest,
        }

    def answer(self, method: str, path: str, body: bytes | None) -> tuple[int, dict, bytes]:
        request = json.loads(body) if body else {}
        name, status, document = self.route(method, path, request)
        self.asked.append((name, path))
        headers: dict = {}
        change = self.changes.get(name)
        if change:
            status, headers, document = change(status, copy.deepcopy(document))
        data = document if isinstance(document, bytes) else json.dumps(document).encode()
        return status, headers, data


class ParityHost(FakeHost):
    """The budget tests' host, with the parity program's store and Gateway."""

    def __init__(self, base: Path, mode: str) -> None:
        super().__init__(base, 6 if mode == "air-gapped" else 5)
        shutil.rmtree(self.store)
        shutil.rmtree(self.prepared)
        make_store(self.store)
        make_store(self.prepared)
        (self.store / "trust-state.db").write_bytes(b"trust")
        self.gateway = ParityGateway(self.store, mode)
        self.started: list[str] = []
        self.machine_id = base / "machine-id"
        self.machine_id.write_text(f"{MACHINE_IDS[mode]}\n")

    def systemctl(self, *arguments: str) -> str:
        if arguments == ("start", tool.SERVICE):
            self.started.append(tool.tree_digest(self.store))
            self.gateway.reset()
            self.write_status(1)
        return super().systemctl(*arguments)

    def shut_down(self) -> None:
        (self.proc / str(PID) / "status").unlink(missing_ok=True)

    def exchange(self, namespace_pid, method, path, headers, body, timeout):
        self.namespaces.add(namespace_pid)
        return self.gateway.answer(method, path, body)


def replace(**values):
    """A change of an answer's document members."""
    return lambda status, document: (status, {}, {**document, **values})


def answer(status: int, document: object, headers: dict | None = None):
    return lambda *_: (status, headers or {}, document)


def first(times: int, change):
    """`change` for the first `times` answers only."""
    seen = [0]

    def changed(status, document):
        seen[0] += 1
        return change(status, document) if seen[0] <= times else (status, {}, document)

    return changed


def edit(index: int, **values):
    return lambda events: [
        {**event, **values} if at == index else event for at, event in enumerate(events)
    ]


def fork_member(index: int, **values):
    def changed(status, document):
        document["forks"][index].update(values)
        return status, {}, document

    return changed


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.table = self.base / "table"
        self.table.mkdir()
        for name, data in EPF1S.items():
            (self.table / f"{name}.epf1").write_bytes(data)

    def host(self, mode: str = "local") -> ParityHost:
        return ParityHost(Path(tempfile.mkdtemp(dir=self.base)), mode)

    def run_host(self, host: ParityHost, mode: str = "local") -> dict:
        records = self.base / "records"
        return parity.run(host, mode, host.prepared, self.table, records, True, "release-host")

    def both(self) -> list[dict]:
        return [self.run_host(self.host(mode), mode) for mode in parity.MODES]

    def assert_fails(self, name: str, message: str, changes: dict) -> dict:
        """The list `name` fails with `message`, and so do the record and the judge."""
        host = self.host()
        host.gateway.changes = changes
        record = self.run_host(host)
        entry = record["lists"][name]
        self.assertEqual("failed", entry["status"], entry)
        self.assertIn(message, entry["failure"])
        self.assertEqual("failed", record["status"])
        self.assertIn(name, record["failure"])
        self.assertEqual(["trust-state.db"], [path.name for path in host.store.iterdir()])
        problems = "\n".join(parity.judge([record]))
        self.assertIn(f"local: the {name} list failed", problems)
        return entry


class RunTests(Fixture):
    def test_both_hosts_pass(self) -> None:
        records = self.both()
        for record in records:
            self.assertEqual(("passed", None), (record["status"], record["failure"]), record)
            self.assertEqual(list(parity.LISTS), list(record["lists"]))
            self.assertEqual(
                {"fork": "VerifiedExact", "ensemble": "VerifiedExact"},
                record["lists"]["fork"]["verdicts"],
            )
            for name in ("replay", "erasure"):
                self.assertEqual({}, record["lists"][name]["verdicts"])
        self.assertEqual([], parity.judge(records))
        identity = records[0]["identity"]
        self.assertEqual(
            blake3(EPF1S["replay-local"]).hex(), identity["epf1_digests"]["replay-local"]
        )
        self.assertEqual(parity.suite_digests(), identity["suite"])
        written = {
            record["mode"]: record
            for record in (
                json.loads(path.read_text()) for path in (self.base / "records").glob("*.json")
            )
        }
        self.assertEqual({"local": records[0], "air-gapped": records[1]}, written)

    def test_each_list_starts_restored_and_the_written_state_is_removed(self) -> None:
        host = self.host()
        (host.store / "gateway.db-wal").write_bytes(b"old")
        (host.store / "resident-keys.v1.new").write_bytes(b"old")
        self.assertEqual("passed", self.run_host(host)["status"])
        self.assertEqual([tool.tree_digest(host.prepared)] * len(parity.LISTS), host.started)
        self.assertEqual(["trust-state.db"], [path.name for path in host.store.iterdir()])
        # The copy went with the key file; the second place stays set up.
        self.assertEqual([tool.MARK], os.listdir(host.place))
        self.assertFalse(host.held)

    def test_each_list_has_to_write_the_copy(self) -> None:
        record = self.run_host(self.host())
        self.assertEqual(
            [True] * len(parity.LISTS),
            [entry["copy_written"] for entry in record["lists"].values()],
        )
        record["lists"]["replay"]["copy_written"] = False
        self.assertIn(
            "local: the replay list was run without a copy of the key file",
            parity.judge([record]),
        )
        host = self.host()
        (host.place / tool.COPY).write_bytes(copy_of())
        host.writes_copy = False
        record = self.run_host(host)
        self.assertEqual("failed", record["status"])
        for entry in record["lists"].values():
            self.assertIn("no copy of the trial's key file was written", entry["failure"])
            self.assertIs(False, entry["copy_written"])

    def test_air_gapped_requests_are_made_in_the_service_namespace(self) -> None:
        for mode, expected in (("local", {None}), ("air-gapped", {PID})):
            host = self.host(mode)
            self.assertEqual("passed", self.run_host(host, mode)["status"])
            self.assertEqual(expected, host.namespaces)

    def test_every_page_of_events_is_read(self) -> None:
        host = self.host()
        host.gateway.page = 2
        self.assertEqual("passed", self.run_host(host)["status"])
        asked = [path for name, path in host.gateway.asked if name == "events" and FORK in path]
        self.assertEqual(5, len(asked), asked)
        self.assertTrue(asked[0].endswith("?from_seq=2"), asked)
        self.assert_fails(
            "fork", "the pages do not advance", {"events": replace(next_from_seq=2)}
        )

    def test_refusals_change_nothing(self) -> None:
        def unit(host):
            host.unit.write_text("changed")

        def keys(host):
            (host.prepared / tool.KEY_FILE).unlink()

        def table(host):
            (self.table / "replay-local.epf1").rename(self.table / "kept")

        def running(host):
            host.state["ActiveState"] = "active"

        def python(host):
            host.python = (3, 11)

        for message, spoil in (
            ("not the shipped", unit),
            ("holds no resident-keys.v1", keys),
            ("holds no replay-local.epf1", table),
            ("stop it first", running),
            ("3.12", python),
        ):
            host = self.host()
            before = tool.tree_digest(host.store)
            spoil(host)
            with self.subTest(message), self.assertRaisesRegex(tool.Refused, message):
                self.run_host(host)
            self.assertEqual(before, tool.tree_digest(host.store))
            self.assertEqual([], host.started)
            if (self.table / "kept").exists():
                (self.table / "kept").rename(self.table / "replay-local.epf1")
        host = self.host()
        for message, arguments in (
            ("--replace-store", (host.prepared, self.table, self.base / "records", False)),
            ("must lie outside", (host.prepared, self.table, host.store / "records", True)),
        ):
            with self.subTest(message), self.assertRaisesRegex(tool.Refused, message):
                parity.run(host, "local", *arguments, "ci")

    def test_a_program_that_changes_between_the_lists_fails(self) -> None:
        host = self.host()

        def swap(status, document):
            (host.proc / str(PID) / "exe").write_bytes(b"another program")
            return status, {}, document

        host.gateway.changes["fork-read"] = swap
        record = self.run_host(host)
        self.assertIn("changed between the lists", record["lists"]["replay"]["failure"])

    def test_an_interrupted_run_leaves_a_failed_record_and_no_written_state(self) -> None:
        host = self.host()

        def interrupt(status, document):
            raise KeyboardInterrupt

        host.gateway.changes["fork-read"] = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_host(host)
        self.assertEqual("inactive", host.state["ActiveState"])
        self.assertEqual(["trust-state.db"], [path.name for path in host.store.iterdir()])
        (written,) = (self.base / "records").glob("*.json")
        record = json.loads(written.read_text())
        self.assertEqual(("failed", "interrupted"), (record["status"], record["failure"]))

    def test_a_production_store_under_a_trial_credential_survives(self) -> None:
        def principal(host):
            provision(host.store, authority_state(grant(principal=OTHER_PRINCIPAL)))

        def events(host):
            with contextlib.closing(sqlite3.connect(host.store / "gateway.db")) as base, base:
                base.execute("INSERT INTO events VALUES ('its own', 1)")

        def copy(host):
            (host.place / tool.COPY).write_bytes(copy_of(OTHER_KEY_FILE_ID))

        def unmarked(host):
            (host.place / tool.MARK).unlink()

        for message, make in (
            ("another Principal or actor", principal),
            ("1 Timelines and Events that", events),
            ("not provably a copy of the trial's", copy),
            ("holds no resident-keys.v1.place", unmarked),
        ):
            host = self.host()
            make(host)
            before = contents(host.store)
            with self.subTest(message), self.assertRaisesRegex(tool.Refused, message):
                self.run_host(host)
            self.assertEqual(before, contents(host.store))
            self.assertEqual([], host.started)
            self.assertFalse((self.base / "records").exists())

    def test_a_stop_signal_removes_the_database_and_the_key_file(self) -> None:
        arguments = ["run", "--mode", "local", "--release-table", str(self.table)]
        arguments += ["--replace-store", "--origin", "ci", "--records"]
        for first_signal, second in (
            (SIGTERM, SIGHUP),
            (SIGHUP, SIGTERM),
        ):
            with self.subTest(first_signal.name):
                host = self.host()
                records = self.base / first_signal.name
                previous = [getsignal(each) for each in tool.STOP_SIGNALS]
                shut_down = host.shut_down

                def stopped_again() -> None:
                    shut_down()
                    raise_signal(second)

                def signalled(status, document):
                    # The second one arrives while the written state is being removed.
                    host.shut_down = stopped_again
                    raise_signal(first_signal)
                    return status, {}, document

                host.gateway.changes["fork-read"] = signalled
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    code = parity.main(
                        [*arguments, str(records), "--prepared", str(host.prepared)], host
                    )
                self.assertEqual((1, "interrupted\n"), (code, output.getvalue()))
                self.assertEqual(["trust-state.db"], [path.name for path in host.store.iterdir()])
                (written,) = records.glob("*.json")
                record = json.loads(written.read_text())
                self.assertEqual(("failed", "interrupted"), (record["status"], record["failure"]))
                self.assertEqual(previous, [getsignal(each) for each in tool.STOP_SIGNALS])

    def test_a_record_names_its_machine_only_by_a_digest(self) -> None:
        record = self.run_host(self.host())
        identifier = record["identity"]["host_sha256"]
        self.assertRegex(identifier, "^[0-9a-f]{64}$")
        self.assertNotIn(MACHINE_IDS["local"], json.dumps(record))
        plain = hashlib.sha256(MACHINE_IDS["local"].encode()).hexdigest()
        self.assertNotEqual(plain, identifier)
        self.assertEqual(identifier, self.run_host(self.host())["identity"]["host_sha256"])
        other = self.run_host(self.host("air-gapped"), "air-gapped")["identity"]["host_sha256"]
        self.assertNotEqual(identifier, other)

    def test_a_host_that_is_not_trial_state_is_refused(self) -> None:
        host = self.host()
        host.principal.write_text(principal_document("01JC0GATEWAY0THERPR1NC1PA1"))
        before = tool.tree_digest(host.store)
        with self.assertRaisesRegex(tool.Refused, "not the one of the workload"):
            self.run_host(host)
        self.assertEqual(before, tool.tree_digest(host.store))
        self.assertEqual([], host.started)

    def test_a_host_without_a_machine_id_is_refused(self) -> None:
        for content in (None, "", "uninitialized\n", "0" * 32, "1A" * 16):
            host = self.host()
            before = tool.tree_digest(host.store)
            if content is None:
                host.machine_id.unlink()
            else:
                host.machine_id.write_text(content)
            with self.subTest(content=content):
                with self.assertRaisesRegex(tool.Refused, "no host identifier"):
                    self.run_host(host)
                self.assertEqual(before, tool.tree_digest(host.store))
                self.assertEqual([], host.started)

    def test_a_restored_store_that_differs_from_the_prepared_one_fails(self) -> None:
        host = self.host()
        restore = tool.restore

        def spoiled(target, prepared) -> None:
            restore(target, prepared)
            (target.store / "left-over").write_bytes(b"not prepared")

        with mock.patch.object(tool, "restore", spoiled):
            record = self.run_host(host)
        for name in parity.LISTS:
            self.assertIn("differs from the prepared", record["lists"][name]["failure"])
        self.assertEqual([], host.started)

    def test_each_list_checks_again_what_it_restores(self) -> None:
        host = self.host()

        def appear(status, document):
            (host.prepared / "trust-state.db").write_bytes(b"an old trust state")
            return status, {}, document

        host.gateway.changes["fork-read"] = appear
        record = self.run_host(host)
        self.assertEqual("passed", record["lists"]["fork"]["status"])
        for name in ("replay", "erasure"):
            self.assertIn("never restored", record["lists"][name]["failure"])
        self.assertEqual(b"trust", (host.store / "trust-state.db").read_bytes())
        self.assertEqual(1, len(host.started))

    def test_the_service_is_checked_after_each_answer(self) -> None:
        host = self.host()
        processes = host.cgroups / "system.slice/gw/cgroup.procs"

        def extra(content: str):
            def changed(status, document):
                processes.write_text(content)
                return status, {}, document

            return changed

        # A second process that is gone again by the next answer.
        host.gateway.changes = {"room": extra(f"{PID}\n999\n"), "preview": extra(f"{PID}\n")}
        record = self.run_host(host)
        self.assertIn("not only the main process", record["lists"]["fork"]["failure"])
        self.assertNotIn("preview", [name for name, _ in host.gateway.asked])

    def test_a_gateway_that_cannot_stop_is_not_reported_as_passed(self) -> None:
        host = self.host()
        host.stop_fails = True
        record = self.run_host(host)
        self.assertEqual("failed", record["status"])
        self.assertIn("were not removed", record["failure"])
        self.assertIn("was not stopped", record["lists"]["fork"]["failure"])
        self.assertTrue((host.store / tool.KEY_FILE).exists())


def steps_of(entry: dict) -> list[str]:
    return [answer["step"] for answer in entry["answers"]]


def answered(entry: dict, step: str) -> dict:
    (found,) = [answer for answer in entry["answers"] if answer["step"] == step]
    return found


def outcomes(answer: dict) -> list[tuple]:
    return [(one["status"], one["values"]) for one in answer["members"]]


class AnswerTests(Fixture):
    """What the record of each list says the Gateway answered."""

    def plan(self, name: str) -> dict:
        return json.loads((LISTS / f"{name}.json").read_text())

    def test_each_http_step_has_an_answer_under_its_path_template(self) -> None:
        record = self.run_host(self.host())
        for name in parity.LISTS:
            entry = record["lists"][name]
            steps = [step for step in self.plan(name)["steps"] if "check" not in step]
            self.assertEqual([step["id"] for step in steps], steps_of(entry))
            for step, answer in zip(steps, entry["answers"]):
                path = step.get("path")
                if "events" in step:
                    path = f"/v1/timelines/{step['events']['timeline']}/events"
                self.assertEqual(
                    (step.get("method", "GET"), path), (answer["method"], answer["path"])
                )
                for one in answer.get("members", [answer]):
                    # An erased member answers `403` in place of its bytes.
                    wanted = {step.get("status", 200), 403 if step.get("erased_member") else 200}
                    self.assertIn(one["status"], wanted)
                    self.assertEqual(0, one["retries"])
        self.assertNotIn(ULID, json.dumps(record))

    def test_the_answers_hold_what_each_step_checks(self) -> None:
        record = self.run_host(self.host())
        replay = record["lists"]["replay"]
        self.assertNotIn("erased_search", replay)
        self.assertEqual(
            {
                "/state": "complete",
                "/verification_outcome": "verified-exact",
                "/replay_claim": "exact",
                "/timeline_id": "${timeline}",
                "/execution_profile/profile_kind": "epf1",
                "/execution_profile/state": "installed",
                "/execution_profile/profile_id": "replay-v1",
                "/execution_profile/profile_digest": blake3(EPF1S["replay-local"]).hex(),
            },
            answered(replay, "replay-finished")["values"],
        )
        fork = answered(record["lists"]["fork"], "fork-finished")["values"]
        self.assertEqual("complete", fork["/state"])
        erasure = record["lists"]["erasure"]
        self.assertEqual(
            {
                "/state": "partial-failure",
                "/acknowledgements/classes/client-cache-signal/positive": True,
            },
            answered(erasure, "erasure-finished")["values"],
        )
        self.assertEqual(2, answered(erasure, "export-page")["values"]["/member_count"])
        for step, status, code in (
            ("replay-after", 410, "deleted"),
            ("old-manifest", 404, "not-found-or-unavailable"),
            ("new-manifest", 409, "artifact-missing"),
        ):
            answer = answered(erasure, step)
            self.assertEqual((status, {"/code": code}), (answer["status"], answer["values"]))
        self.assertEqual([(200, {}), (200, {})], outcomes(answered(erasure, "export-members")))
        self.assertEqual(
            [(200, {}), (403, {"/code": "deleted"})],
            outcomes(answered(erasure, "export-members-after")),
        )
        # The erasure, two polls, four other requests and the two members.
        self.assertEqual(
            {"payloads": 4, "answers": 9, "members": 2, "found": False}, erasure["erased_search"]
        )

    def test_retries_are_counted_and_do_not_make_the_hosts_differ(self) -> None:
        retryable = answer(*problem(503, "temporarily-unavailable", True))
        host = self.host()
        host.gateway.changes = {name: first(2, retryable) for name in ("erasure", "member-after")}
        local = self.run_host(host)
        erasure = local["lists"]["erasure"]
        self.assertEqual(2, answered(erasure, "erasure")["retries"])
        self.assertEqual(202, answered(erasure, "erasure")["status"])
        members = answered(erasure, "export-members-after")["members"]
        self.assertEqual([2, 0], [one["retries"] for one in members])
        self.assertEqual(13, erasure["erased_search"]["answers"])
        air_gapped = self.run_host(self.host("air-gapped"), "air-gapped")
        self.assertEqual([], parity.judge([local, air_gapped]))

    def test_a_failed_list_keeps_its_answers_up_to_the_failing_one(self) -> None:
        deleted = (410, {"/code": "deleted"})
        for name, change, step, outcome in (
            (
                "replay-after",
                answer(*problem(404, "not-found-or-unavailable")),
                "replay-after",
                (404, {"/code": "not-found-or-unavailable"}),
            ),
            (
                "replay-after",
                answer(*problem(410, "revoked")),
                "replay-after",
                (410, {"/code": "revoked"}),
            ),
            (
                "erasure-read",
                replace(state="rejected"),
                "erasure-finished",
                (
                    200,
                    {
                        "/state": "rejected",
                        "/acknowledgements/classes/client-cache-signal/positive": True,
                    },
                ),
            ),
            (
                "old-manifest",
                answer(*problem(504, "temporarily-unavailable", True)),
                "old-manifest",
                (504, {"/code": "temporarily-unavailable"}),
            ),
        ):
            with self.subTest(step=step, outcome=outcome):
                host = self.host()
                host.gateway.changes[name] = change
                entry = self.run_host(host)["lists"]["erasure"]
                self.assertEqual("failed", entry["status"])
                self.assertEqual(step, steps_of(entry)[-1])
                last = entry["answers"][-1]
                self.assertEqual(outcome, (last["status"], last["values"]))
                if step == "old-manifest":
                    self.assertGreater(last["retries"], 0)
                    self.assertEqual(deleted, outcomes_of(entry, "replay-after"))
        host = self.host()
        host.gateway.changes["member-after"] = answer(*problem(404, "not-found-or-unavailable"))
        entry = self.run_host(host)["lists"]["erasure"]
        self.assertEqual("export-members-after", steps_of(entry)[-1])
        self.assertEqual(
            [(404, {"/code": "not-found-or-unavailable"})], outcomes(entry["answers"][-1])
        )

    def test_a_request_without_an_answer_is_recorded_without_a_status(self) -> None:
        host = self.host()

        def lost(status, document):
            raise ConnectionResetError("reset")

        host.gateway.changes["replay"] = lost
        entry = self.run_host(host)["lists"]["replay"]
        self.assertEqual("replay", steps_of(entry)[-1])
        self.assertIsNone(entry["answers"][-1]["status"])

    def test_a_polled_step_that_never_ends_keeps_its_last_state(self) -> None:
        host = self.host()
        host.gateway.changes["fork-read"] = replace(state="forking")
        last = self.run_host(host)["lists"]["fork"]["answers"][-1]
        self.assertEqual(("fork-finished", "forking"), (last["step"], last["values"]["/state"]))

    def test_a_found_payload_is_recorded_as_found_and_not_as_itself(self) -> None:
        payload = (b"payload-" + bytes([0xA2]) * 12).hex()
        host = self.host()
        host.gateway.changes["export-after"] = replace(detail=payload)
        entry = self.run_host(host)["lists"]["erasure"]
        self.assertTrue(entry["erased_search"]["found"])
        self.assertEqual("export-page-after", steps_of(entry)[-1])
        self.assertNotIn(payload, json.dumps(entry))

    def test_no_secret_or_payload_reaches_a_record(self) -> None:
        secret = "Secret-Token-123"
        events = {"events": [{"payload_hex": (b"payload-" * 4).hex()}], "token": secret}

        def cookie(status, document):
            body = {"code": f"{secret} leaked", "detail": secret, "token": secret}
            return 500, {"set-cookie": secret, "retry-after": secret}, body

        def profile(status, document):
            document["execution_profile"].update(profile_digest=secret, token=secret)
            return status, {}, document

        def classes(status, document):
            document["acknowledgements"]["classes"] = [{"class": secret, "positive": 1}]
            return status, {}, document

        def payload_code(status, document):
            return 500, {}, {"code": (b"payload-" * 4).hex()}

        cases = (
            {"export": cookie},
            {"export": payload_code},
            {"session": replace(consents=[{"consent_ref": ULID, "state": secret}])},
            {"export-read": replace(repro_manifest={"signature": secret, "digest": secret})},
            {"replay-read": profile},
            {"replay-read": replace(timeline_id=secret, state=secret)},
            {"erasure-read": classes},
            {"erasure": answer(500, events)},
            {"member": answer(200, secret.encode())},
            {"member-after": answer(500, f"{secret} payload-".encode())},
            {("events", TIMELINE): lambda found: [{**found[0], "payload": secret, "seq": 0}] * 101},
        )
        records = self.base / "records"
        for index, changes in enumerate(cases):
            with self.subTest(index):
                host = self.host()
                host.gateway.changes = changes
                record = self.run_host(host)
                self.assertEqual("failed", record["status"])
                written = records.glob(f"*{record['run_id']}.json")
                text = next(written).read_text()
                for kept_out in (secret, ULID, "payload-", b"payload-".hex()):
                    self.assertNotIn(kept_out, text)


def outcomes_of(entry: dict, step: str) -> tuple:
    found = answered(entry, step)
    return found["status"], found["values"]


class ContentTests(Fixture):
    """Each difference in what the comparison rule names makes a Fork `Diverged`."""

    def assert_diverged(self, resource: str, where: str, changes: dict) -> None:
        entry = self.assert_fails("fork", "Diverged: ", changes)
        other = "ensemble" if resource == "fork" else "fork"
        self.assertEqual("Diverged", entry["verdicts"][resource])
        self.assertEqual("VerifiedExact", entry["verdicts"][other])
        self.assertIn(where, entry["failure"])

    def test_changed_events(self) -> None:
        payload = signal("trust", 0.5).hex()
        for what, where, change in (
            ("payload", "ticks/0/0/payload_hex", edit(0, payload_hex=payload)),
            ("type", "ticks/1/1/event_type", edit(4, event_type="society.signal.area_c")),
            ("entity", "ticks/2/2/entity", edit(8, entity=ULID)),
            ("order", "ticks/0/0/event_type", lambda e: [e[1], e[0], *e[2:]]),
            ("missing last", "ticks/2 is", lambda e: e[:-1]),
            ("missing inside", "ticks/1/1/event_type", lambda e: [*e[:4], *e[5:]]),
            ("extra", "ticks is", lambda e: [*e, {**e[-1], "id": "extra", "seq": 99}]),
            ("none", "ticks is", lambda e: []),
        ):
            with self.subTest(what):
                self.assert_diverged("fork", f"/fork/members/0/{where}", {("events", FORK): change})
                self.assert_diverged(
                    "ensemble", f"/ensemble/members/1/{where}", {("events", MEMBERS[1]): change}
                )

    def test_a_changed_schema_version(self) -> None:
        host = self.host()
        host.gateway.schema_version = 2
        entry = self.run_host(host)["lists"]["fork"]
        self.assertEqual({"fork": "Diverged", "ensemble": "Diverged"}, entry["verdicts"])
        self.assertIn("schema_version is 2, not 1", entry["failure"])

    def test_an_event_that_the_store_does_not_hold(self) -> None:
        host = self.host()
        original = host.shut_down

        def forget() -> None:
            original()
            with contextlib.closing(sqlite3.connect(host.store / "gateway.db")) as base, base:
                base.execute("DELETE FROM events")

        host.shut_down = forget
        entry = self.run_host(host)["lists"]["fork"]
        self.assertIn("schema_version is null", entry["failure"])

    def test_changed_members(self) -> None:
        failure = {"code": "internal-safe-failure", "retryable": False}
        for name, value in (
            ("state", "incomplete"),
            ("recomputed_through_tick", CUT_TICK + HORIZON - 1),
            ("failure", failure),
        ):
            with self.subTest(name):
                change = {name: value}
                if name != "state":
                    self.assert_diverged(
                        "fork", f"/fork/members/0/{name}", {"fork-read": replace(**change)}
                    )
                self.assert_diverged(
                    "ensemble",
                    f"/ensemble/members/1/{name}",
                    {"ensemble-read": fork_member(1, **change)},
                )

    def test_changed_claims(self) -> None:
        for resource in ("fork", "ensemble"):
            with self.subTest(resource):
                self.assert_diverged(
                    resource,
                    f"/{resource}/replay_claim",
                    {f"{resource}-read": replace(replay_claim="structural-only")},
                )

    def test_ensemble_members_in_another_order_or_number(self) -> None:
        self.assert_diverged(
            "ensemble",
            "/ensemble/members/0/condition",
            {"ensemble-read": fork_member(0, condition="adversarial")},
        )

        def third(status, document):
            document["forks"].append(document["forks"][1])
            return status, {}, document

        self.assert_diverged("ensemble", "/ensemble/members is", {"ensemble-read": third})

    def test_a_member_without_a_timeline_diverges(self) -> None:
        self.assert_diverged(
            "fork", "/fork/members/0/", {"fork-read": replace(timeline_id=None)}
        )

    def test_a_fork_or_ensemble_that_does_not_end_complete(self) -> None:
        for step, route in (("fork-finished", "fork-read"), ("ensemble-finished", "ensemble-read")):
            for state in ("failed", "incomplete", "degraded"):
                with self.subTest(step=step, state=state):
                    message = f"{step}: /state is '{state}', expected 'complete'"
                    self.assert_fails("fork", message, {route: replace(state=state)})

    def test_a_fork_that_never_ends(self) -> None:
        self.assert_fails(
            "fork", "fork-finished: no terminal state", {"fork-read": replace(state="forking")}
        )

    def test_another_epf1(self) -> None:
        for name, route, profile in (
            ("fork", "fork-read", "deterministic-local-v1"),
            ("fork", "ensemble-read", "deterministic-local-v1"),
            ("replay", "replay-read", "replay-v1"),
        ):
            served = self.host().gateway.execution_profile(profile)
            for key, value in (
                ("profile_digest", DIGEST),
                ("profile_id", "live-local-v1"),
                ("state", "unavailable"),
            ):
                with self.subTest(route=route, key=key):
                    change = replace(execution_profile={**served, key: value})
                    self.assert_fails(name, "the execution profile is", {route: change})

    def test_an_export_whose_records_do_not_all_name_the_world_plugin(self) -> None:
        world = {"world": "1.0.0"}
        for member in (
            replay_inputs({}),
            replay_inputs({"society": "1.0.0"}),
            replay_inputs(world, {}),
            replay_inputs(),
            b"no records",
        ):
            with self.subTest(member):
                message = "export-names-world-plugin: the export's records do not all name"
                self.assert_fails("replay", message, {"member": answer(200, member)})

    def test_a_replay_that_is_not_verified_exact(self) -> None:
        for pointer, values in (
            ("/verification_outcome", {"verification_outcome": "diverged"}),
            ("/replay_claim", {"replay_claim": "structural-only"}),
            ("/state", {"state": "failed"}),
            ("/timeline_id", {"timeline_id": ULID}),
        ):
            with self.subTest(pointer):
                self.assert_fails("replay", pointer, {"replay-read": replace(**values)})

    def test_a_mismatch_names_the_placeholder_and_not_the_captured_id(self) -> None:
        change = {"replay-read": replace(timeline_id=ULID)}
        entry = self.assert_fails("replay", "expected '${timeline}'", change)
        self.assertNotIn(TIMELINE, entry["failure"])


# Each answer of the erasure list, the status it must have, and another answer.
ERASURE_ANSWERS = (
    ("erasure", 202, problem(409, "erasure-quota-exhausted")),
    ("erasure-read", 200, problem(404, "not-found-or-unavailable")),
    ("replay-after", 410, problem(404, "not-found-or-unavailable")),
    ("old-manifest", 404, problem(409, "artifact-missing")),
    ("export-after", 200, problem(404, "not-found-or-unavailable")),
    ("member-after", 200, problem(404, "not-found-or-unavailable")),
    ("new-manifest", 409, (202, {"operation_id": ULID})),
)


class ErasureTests(Fixture):
    def test_each_answer_replaced_by_another_code(self) -> None:
        for name, _, other in ERASURE_ANSWERS:
            with self.subTest(name):
                self.assert_fails("erasure", f"status {other[0]}", {name: answer(*other)})

    def test_an_error_code_replaced_under_the_same_status(self) -> None:
        for name, status in (("replay-after", 410), ("old-manifest", 404), ("new-manifest", 409)):
            with self.subTest(name):
                change = answer(*problem(status, "revoked"))
                self.assert_fails("erasure", "/code is 'revoked'", {name: change})
        change = answer(*problem(403, "revoked"))
        self.assert_fails("erasure", "status 403", {"member-after": change})

    def test_each_answer_replaced_by_a_retryable_one(self) -> None:
        for name, _, _ in ERASURE_ANSWERS:
            for status in (429, 503, 504):
                retryable = answer(*problem(status, "temporarily-unavailable", True))
                with self.subTest(name=name, status=status, lasting=True):
                    message = f"no answer but a retryable {status}"
                    self.assert_fails("erasure", message, {name: retryable})
            with self.subTest(name=name, lasting=False):
                host = self.host()
                host.gateway.changes[name] = first(2, retryable)
                record = self.run_host(host)
                self.assertEqual("passed", record["status"], record["failure"])
                self.assertGreaterEqual([each for each, _ in host.gateway.asked].count(name), 3)

    def test_retry_after_is_waited_for_and_a_lasting_refusal_is_not_retried(self) -> None:
        refused = problem(429, "resource-limit-exceeded", True)[1]
        host = self.host()
        host.gateway.changes["export"] = first(1, answer(429, refused, {"retry-after": "45"}))
        self.assertEqual("passed", self.run_host(host)["status"])
        self.assertGreaterEqual(host.clock, 45)
        host = self.host()
        host.gateway.changes["export"] = answer(429, refused, {"retry-after": "3600"})
        record = self.run_host(host)
        self.assertIn("retryable 429 within 120.0 s", record["lists"]["replay"]["failure"])
        self.assertLess(host.clock, 3600)
        for status, document in (
            (503, problem(503, "erasure-admissions-closed")[1]),
            (500, problem(500, "internal-safe-failure", True)[1]),
            (504, b"gateway timeout"),
            (503, ["not", "a", "problem"]),
        ):
            host = self.host()
            host.gateway.changes["erasure"] = answer(status, document)
            record = self.run_host(host)
            with self.subTest(status=status, document=document):
                self.assertIn(f"status {status}", record["lists"]["erasure"]["failure"])
                self.assertEqual(1, [name for name, _ in host.gateway.asked].count("erasure"))

    def test_an_erasure_that_does_not_end_as_a_local_one(self) -> None:
        classes = [{"class": "client-cache-signal", "required": 1, "positive": 0}]
        for message, values in (
            ("/state is 'rejected'", {"state": "rejected"}),
            ("/state is 'complete'", {"state": "complete"}),
            ("no terminal state", {"state": "awaiting-acknowledgements"}),
            (
                "no positive client-cache-signal",
                {"state": "partial-failure", "acknowledgements": {"classes": classes}},
            ),
            (
                "no positive client-cache-signal",
                {"state": "partial-failure", "acknowledgements": {"classes": []}},
            ),
        ):
            with self.subTest(values):
                self.assert_fails("erasure", message, {"erasure-read": replace(**values)})

    def test_an_erased_payload_in_an_answer(self) -> None:
        payload = b"payload-" + bytes([0xA2]) * 12

        def hexed(status, document):
            return status, {}, {**document, "detail": payload.hex()}

        def uppercase(status, document):
            return status, {}, {**document, "detail": payload.hex().upper()}

        def raw(status, document):
            return status, {}, b"member" + payload + b"end"

        def decoded(status, document):
            body = {"entity_id": ACTOR, "dimension": "trust", "value": 0.5}
            listed = [{"payload": {"event": 2, "of": "signals", "body": body}}]
            return status, {}, {**document, "events": listed}

        answers = ("erasure", "erasure-read", "replay-after", "old-manifest", "export-after",
                   "member-after", "new-manifest")
        self.assertEqual({name for name, _, _ in ERASURE_ANSWERS}, set(answers))
        for name, change in (
            *((name, raw if name == "member-after" else hexed) for name in answers),
            ("replay-after", uppercase),
            ("export-after", decoded),
        ):
            with self.subTest(name=name, change=change.__name__):
                self.assert_fails("erasure", "holds an erased payload", {name: change})

    def test_the_search_is_for_payloads_the_export_held(self) -> None:
        self.assert_fails(
            "erasure", "no member of the export holds", {"member": answer(200, b"something else")}
        )
        for change in (
            lambda events: [],
            lambda events: [{**events[0], "payload_hex": ""}],
        ):
            self.assert_fails("erasure", "no payload to erase", {("events", TIMELINE): change})


class JudgeTests(Fixture):
    @classmethod
    def setUpClass(cls) -> None:
        fixture = Fixture()
        fixture.setUp()
        cls.records = fixture.both()
        fixture.doCleanups()

    def judged(self, change) -> str:
        records = copy.deepcopy(self.records)
        change(records)
        return "\n".join(parity.judge(records))

    def test_the_passing_records_pass(self) -> None:
        self.assertEqual("", self.judged(lambda records: None))

    def test_a_missing_record(self) -> None:
        self.assertIn("no record of the air-gapped host", self.judged(lambda r: r.pop()))
        self.assertIn("no record of the local host", self.judged(lambda r: r.pop(0)))
        self.assertIn("two records of the local host", self.judged(lambda r: r.append(r[0])))
        self.assertIn("unknown record format or mode", self.judged(lambda r: r[0].update(format=2)))
        for name in parity.LISTS:
            self.assertIn(
                f"local: no record of the {name} list",
                self.judged(lambda r, name=name: r[0]["lists"].pop(name)),
            )

    def test_two_host_records_of_one_machine_do_not_pass(self) -> None:
        def same(origins):
            def change(records):
                for record, origin in zip(records, origins):
                    record["origin"] = origin
                records[1]["identity"]["host_sha256"] = records[0]["identity"]["host_sha256"]

            return change

        message = "the two records are of one machine"
        self.assertEqual(message, self.judged(same(("release-host", "release-host"))))
        self.assertIn(message, self.judged(same(("ci", "release-host"))))
        self.assertIn(message, self.judged(same(("release-host", "ci"))))
        self.assertEqual("", self.judged(same(("ci", "ci"))))

    def test_a_missing_host_identifier(self) -> None:
        for index, mode in enumerate(parity.MODES):
            for change in (
                lambda identity: identity.pop("host_sha256"),
                lambda identity: identity.update(host_sha256=None),
                lambda identity: identity.update(host_sha256=""),
            ):
                for origin in tool.ORIGINS:

                    def missing(records, index=index, change=change, origin=origin):
                        for record in records:
                            record["origin"] = origin
                        change(records[index]["identity"])

                    self.assertEqual(
                        f"{mode}: the record holds no host identifier", self.judged(missing)
                    )

    def judge_output(self, records: list[dict]) -> tuple[int, str]:
        paths = []
        for index, record in enumerate(records):
            paths.append(str(self.base / f"judged-{index}.json"))
            Path(paths[-1]).write_text(json.dumps(record))
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = parity.main(["judge", *paths])
        return code, output.getvalue()

    def test_judge_says_where_and_when_each_record_was_made(self) -> None:
        records = copy.deepcopy(self.records)
        said = [
            f"{record['mode']}: origin release-host, run_id {record['run_id']},"
            f" started_at {record['started_at']}"
            for record in records
        ]
        code, output = self.judge_output(records)
        self.assertEqual(0, code, output)
        self.assertEqual(said, output.splitlines()[:2])
        self.assertNotIn("one machine", output)
        for mode in parity.MODES:
            for line in (
                f"{mode} erasure: replay-after GET /v1/replays/${{replay}}:"
                ' 410 {"/code": "deleted"} retries 0',
                f"{mode} erasure: export-members-after GET"
                " /v1/me/exports/${export}/members/${index}:"
                ' 200 {} retries 0; 403 {"/code": "deleted"} retries 0',
                f'{mode} erasure: search for the erased payloads: {{"answers": 9,'
                ' "found": false, "members": 2, "payloads": 4}',
            ):
                self.assertIn(line, output.splitlines())
        records[1]["status"] = "failed"
        code, output = self.judge_output(records)
        self.assertEqual(1, code)
        self.assertEqual(said, output.splitlines()[:2])

    def test_judge_says_that_ci_records_of_one_machine_are_no_host_evidence(self) -> None:
        records = copy.deepcopy(self.records)
        for record in records:
            record["origin"] = "ci"
            record["identity"]["host_sha256"] = DIGEST
        code, output = self.judge_output(records)
        self.assertEqual(0, code, output)
        self.assertIn("origin ci, run_id", output)
        self.assertIn(
            "both records are of one machine, accepted for origin ci only: no host evidence",
            output,
        )

    def test_missing_shorter_or_longer_answers(self) -> None:
        for name in parity.LISTS:
            steps = len(self.records[0]["lists"][name]["answers"])
            for change, count in (
                (lambda entry: entry.pop("answers"), 0),
                (lambda entry: entry.update(answers=[]), 0),
                (lambda entry: entry["answers"].pop(), steps - 1),
                (lambda entry: entry["answers"].append(entry["answers"][-1]), steps + 1),
            ):
                with self.subTest(name=name, count=count):
                    found = self.judged(lambda r: change(r[0]["lists"][name]))
                    message = f"local: the {name} list records {count} answers, not {steps}"
                    self.assertIn(message, found)

    def assert_not_expected(self, name: str, step: str, what: str, change) -> None:
        for index, mode in enumerate(parity.MODES):
            with self.subTest(step=step, what=what, mode=mode):
                found = self.judged(lambda r: change(answered(r[index]["lists"][name], step)))
                wanted = f"{mode}: the {name} list answer of {step} is not what the list expects"
                self.assertIn(f"{wanted}: {what}", found)

    def test_an_answer_of_another_request(self) -> None:
        for key, value in (("step", "other"), ("method", "PUT"), ("path", "/v1/replays/x")):
            def change(records, key=key, value=value):
                records[0]["lists"]["replay"]["answers"][0][key] = value

            self.assertIn(
                "answer of timeline is not what the list expects: it is of another request",
                self.judged(change),
            )

    def test_an_answer_that_the_list_does_not_expect(self) -> None:
        def status(value):
            return lambda answer: answer.update(status=value)

        def value(pointer, found):
            return lambda answer: answer["values"].update({pointer: found})

        def without(pointer):
            return lambda answer: answer["values"].pop(pointer)

        def member(index, **values):
            return lambda answer: answer["members"][index].update(values)

        positive = "/acknowledgements/classes/client-cache-signal/positive"
        digest = "/execution_profile/profile_digest"
        profile = "/execution_profile/profile_id"
        for name, step, what, change in (
            ("replay", "action-1", "status 500, not 201", status(500)),
            ("fork", "fork-events-0", "status None, not 200", status(None)),
            ("erasure", "replay-after", "status 404, not 410", status(404)),
            ("erasure", "replay-after", "/code is 'revoked'", value("/code", "revoked")),
            ("erasure", "new-manifest", "/code is '(not recorded)'", without("/code")),
            ("erasure", "erasure-finished", f"{positive} is False", value(positive, False)),
            ("erasure", "erasure-finished", "/state is 'complete'", value("/state", "complete")),
            ("fork", "fork-finished", "/state is 'forking'", value("/state", "forking")),
            *(
                ("fork", step, f"/state is '{state}'", value("/state", state))
                for step in ("fork-finished", "ensemble-finished")
                for state in ("failed", "incomplete", "degraded")
            ),
            ("replay", "replay-finished", f"{digest} is", value(digest, DIGEST)),
            ("fork", "ensemble-finished", f"{profile} is", value(profile, "replay-v1")),
            ("replay", "timeline", "/code is 'x'", value("/code", "x")),
            ("erasure", "export-page", "/member_count is None", without("/member_count")),
            ("erasure", "export-page", "/member_count is 0", value("/member_count", 0)),
            ("erasure", "export-members", "member 0", member(0, status=403)),
            ("erasure", "export-members", "member 1", member(1, values={"/code": "deleted"})),
            ("erasure", "export-members-after", "member 1", member(1, status=404)),
            ("erasure", "export-members-after", "member 1", member(1, values={})),
            (
                "erasure",
                "export-members-after",
                "1 members, not 2",
                lambda answer: answer["members"].pop(),
            ),
            (
                "erasure",
                "export-members",
                "0 members, not 2",
                lambda answer: answer["members"].clear(),
            ),
        ):
            self.assert_not_expected(name, step, what, change)

    def test_an_erasure_list_without_a_complete_search(self) -> None:
        message = "local: the erasure list records no complete search for the erased payloads"
        for what, change in (
            ("missing", lambda entry: entry.pop("erased_search")),
            ("found", lambda entry: entry["erased_search"].update(found=True)),
            ("no verdict", lambda entry: entry["erased_search"].pop("found")),
            ("no payload", lambda entry: entry["erased_search"].update(payloads=0)),
            ("members", lambda entry: entry["erased_search"].update(members=1)),
            ("answers", lambda entry: entry["erased_search"].update(answers=7)),
        ):
            with self.subTest(what):
                found = self.judged(lambda r: change(r[0]["lists"]["erasure"]))
                self.assertIn(message, found)

    def test_hosts_that_were_answered_differently(self) -> None:
        def kept(records):
            # A member of an erased Timeline may be either, but alike on both hosts.
            entry = records[1]["lists"]["erasure"]
            after = answered(entry, "export-members-after")["members"][1]
            after.update(status=200, values={})

        self.assertEqual(
            "the hosts differ in the answers of the erasure list: /16/3/1/0 is 200, not 403",
            self.judged(kept),
        )

    def test_hosts_that_searched_for_another_number_of_payloads(self) -> None:
        def fewer(records):
            records[1]["lists"]["erasure"]["erased_search"].update(payloads=3)

        self.assertEqual(
            "the hosts differ in the answers of the erasure list: /18/0 is 3, not 4",
            self.judged(fewer),
        )

    def test_a_host_difference(self) -> None:
        def observed(records):
            member = records[1]["lists"]["fork"]["observed"]["fork"]["members"][0]
            member["recomputed_through_tick"] += 1

        found = self.judged(observed)
        self.assertIn("the hosts differ in the fork list: /fork/members/0/", found)
        self.assertIn("air-gapped: the fork list Diverged", found)
        for message, change in (
            ("differ in the program", lambda r: r[1]["identity"].update(binary_sha256=DIGEST)),
            ("differ in the origin", lambda r: r[1].update(origin="ci")),
            (
                "not the same bytes",
                lambda r: r[1]["identity"]["epf1_digests"].update({"replay-air-gapped": DIGEST}),
            ),
            (
                "not of this tree's parity program",
                lambda r: r[0]["identity"]["suite"]["expected_content"].clear(),
            ),
            ("local: failed: stopped", lambda r: r[0].update(status="failed", failure="stopped")),
        ):
            with self.subTest(message):
                self.assertIn(message, self.judged(change))

    def test_command_line(self) -> None:
        host = self.host()
        arguments = ["run", "--mode", "local", "--prepared", str(host.prepared)]
        arguments += ["--release-table", str(self.table), "--records", str(self.base / "out")]
        arguments += ["--origin", "ci"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(2, parity.main(arguments, host))
            self.assertEqual(0, parity.main([*arguments, "--replace-store"], host))
            host.gateway.changes["fork-read"] = replace(replay_claim="structural-only")
            self.assertEqual(1, parity.main([*arguments, "--replace-store"], host))
        self.assertIn("fork: failed RunFailed: Diverged", output.getvalue())
        paths = []
        for index, record in enumerate(self.records):
            paths.append(str(self.base / f"{index}.json"))
            Path(paths[-1]).write_text(json.dumps(record))
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(0, parity.main(["judge", *paths]))
            self.assertEqual(1, parity.main(["judge", paths[0]]))
            Path(paths[0]).write_text("{}")
            self.assertEqual(1, parity.main(["judge", *paths]))
            self.assertEqual(1, parity.main(["judge", str(self.base / "none.json")]))
        self.assertIn("the two hosts pass", output.getvalue())
        self.assertIn("not a record of this program", output.getvalue())


class SuiteTests(unittest.TestCase):
    """The committed lists, expected content and setup script."""

    def plan(self, name: str) -> dict:
        return json.loads((LISTS / f"{name}.json").read_text())

    def expected(self) -> dict:
        return json.loads((ROOT / parity.EXPECTED).read_text())

    def test_the_expected_content_is_what_the_area_rules_give(self) -> None:
        def member(signal_a: float, **condition) -> dict:
            keys = ("event_type", "entity", "payload_hex")
            events = [
                {"schema_version": 1, **{key: event[key] for key in keys}}
                for event in area_events(signal_a)
            ]
            return {
                **condition,
                "state": "complete",
                "recomputed_through_tick": CUT_TICK + HORIZON,
                "failure": None,
                "ticks": [events[at : at + 3] for at in range(0, len(events), 3)],
            }

        ensemble = [member(0.25, condition="ordinary"), member(-0.75, condition="adversarial")]
        self.assertEqual(
            {
                "fork": {
                    "fork": {"replay_claim": "exact", "members": [member(0.25)]},
                    "ensemble": {"replay_claim": "exact", "members": ensemble},
                }
            },
            self.expected(),
        )

    def test_the_ordinary_fork_is_the_one_of_the_committed_fixtures(self) -> None:
        member = self.expected()["fork"]["fork"]["members"][0]
        events = [event for tick in member["ticks"] for event in tick]
        # The Gateway's served test compares its `listEvents` with this example.
        served = json.loads(
            (ROOT / "contracts/gateway/v1/examples/events-counterfactual-fork.json").read_text()
        )["response"]["body"]["events"]
        keys = ("event_type", "entity", "payload_hex")
        self.assertEqual(
            [[event[key] for key in keys] for event in served],
            [[event[key] for key in keys] for event in events],
        )
        # The engine's accepted case, whose entity and Ticks are its own.
        engine = json.loads(
            (ROOT / "apps/pos-experiment/tests/fork_parity/ordinary.json").read_text()
        )["events"]
        self.assertEqual(
            [(e["event_type"], e["schema_version"], e["payload"]) for e in engine],
            [(e["event_type"], e["schema_version"], e["payload_hex"]) for e in events],
        )

    def test_the_area_values_are_those_the_contract_states(self) -> None:
        stated = " ".join((ROOT / "contracts/gateway/v1/README.md").read_text().split())
        section = stated.split("With `signal_a` set to 250,000", 1)[1].split("## Erasure")[0]
        triples = [
            tuple(float(value) for value in found.split(","))
            for found in re.findall(r"\((-?[\d.]+, -?[\d.]+, -?[\d.]+)\)", section)
        ]
        self.assertEqual([*area_values(0.25), *area_values(-0.75)], triples)

    def test_every_polled_step_expects_one_of_its_terminal_states(self) -> None:
        polled = []
        for name in parity.LISTS:
            for step in self.plan(name)["steps"]:
                if "until" not in step:
                    continue
                with self.subTest(list=name, step=step["id"]):
                    wanted = step.get("expect", {}).get(step["until"]["pointer"])
                    self.assertIn(wanted, step["until"]["terminal"])
                polled.append(step["id"])
        self.assertEqual(
            [
                "preview-committed",
                "fork-finished",
                "ensemble-finished",
                "replay-finished",
                "replay-finished",
                "erasure-finished",
            ],
            polled,
        )

    def test_the_lists_ask_for_what_the_expected_content_holds(self) -> None:
        steps = {step["id"]: step for step in self.plan("fork")["steps"]}
        conditions = steps["ensemble"]["body"]["conditions"]
        self.assertEqual(["ordinary", "adversarial"], [c["condition"] for c in conditions])
        sent = [steps["fork"]["body"]["interventions"], *(c["interventions"] for c in conditions)]
        self.assertEqual(
            [[("signal_a", 2, 250000)], [("signal_a", 2, 250000)], [("signal_a", 2, -750000)]],
            [[(i["field"], i["effective_tick"], i["value_micro"]) for i in each] for each in sent],
        )
        for name in ("fork", "ensemble"):
            self.assertEqual(HORIZON, steps[name]["body"]["horizon_ticks"])
        for name in ("replay", "erasure"):
            body = {step["id"]: step for step in self.plan(name)["steps"]}["replay"]["body"]
            self.assertEqual(
                ("${timeline}", "recorded-replay", "replay-v1"),
                (body["timeline_id"], body["reproducibility_class"], body["profile_id"]),
            )
        erasing = [
            name
            for name in parity.LISTS
            if any(step.get("erases") for step in self.plan(name)["steps"])
        ]
        self.assertEqual(["erasure"], erasing)

    def test_rows_use_the_shipped_drop_ins_of_their_mode(self) -> None:
        for name, rows in (("fork", ("5", "6")), ("replay", ("3", "4")), ("erasure", ("3", "4"))):
            plan = self.plan(name)
            self.assertEqual(set(rows), set(plan["rows"]))
            for row in rows:
                chosen = plan["rows"][row]
                self.assertEqual(drop_ins(int(row)), [ROOT / p for p in chosen["drop_ins"]])
                mode = "air-gapped" if tool.air_gapped(int(row)) else "local"
                kind = "deterministic" if name == "fork" else "replay"
                self.assertEqual(f"{kind}-{mode}", chosen["epf1"])
                profile = f"{kind}-{mode}-v1" if name == "fork" else "replay-v1"
                self.assertEqual(profile, chosen["variables"]["profile"])

    def test_steps_match_the_contract(self) -> None:
        contract = Contract(load(OPENAPI), load(PROBLEM_TYPES))
        sample = {"room_revision": 2, "factual_seq": 1, "member_count": 1, "index": 0}
        for name in parity.LISTS:
            plan = self.plan(name)
            for row, chosen in plan["rows"].items():
                variables = {**plan["variables"], **chosen["variables"], **sample}
                for step in plan["steps"]:
                    if "check" in step:
                        continue
                    for key in re.findall(r"\$\{(\w+)\}", json.dumps(step)):
                        variables.setdefault(key, DIGEST if "digest" in key else ULID)
                    with self.subTest(list=name, row=row, step=step["id"]):
                        method = step.get("method", "GET")
                        template = step.get("path", "/v1/timelines/${actor}/events")
                        _, operation = contract.operation_for(
                            method, tool.substitute(template, variables)
                        )
                        self.assertEqual("served", operation["x-pigloros-status"])
                        self.assertIn(str(step.get("status", 200)), operation["responses"])
                        headers = tool.substitute(step.get("headers", {}), variables)
                        errors = parameter_errors(operation, contract, "header", headers)
                        self.assertEqual([], errors)
                        body = operation.get("requestBody")
                        self.assertEqual(body is not None, "body" in step)
                        if body is not None:
                            schema = body["content"]["application/json"]["schema"]
                            sent = tool.substitute(step["body"], variables)
                            self.assertEqual([], contract.schema_errors(sent, schema))

    def test_the_setup_script_adds_only_the_erasure_operations(self) -> None:
        budget = (ROOT / "scripts/epf1_budgets/setup-store.sh").read_text()
        wrapper = (LISTS / "setup-store.sh").read_text()
        for operation in ("erasure.request", "erasure.read"):
            self.assertNotIn(operation, budget)
        run_line = 'bash "${SCRIPT}" "$@"'
        self.assertIn(run_line, wrapper)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for name in ("epf1_budgets", "epf1_parity"):
                (base / name).mkdir()
            script = base / "epf1_parity/setup-store.sh"

            def run(budget_text: str, wrapper_text: str) -> subprocess.CompletedProcess:
                (base / "epf1_budgets/setup-store.sh").write_text(budget_text)
                script.write_text(wrapper_text)
                command = ["bash", str(script), "save", "there"]
                return subprocess.run(command, capture_output=True, text=True)

            printed = run(budget, wrapper.replace(run_line, 'cat "${SCRIPT}"'))
            self.assertEqual(0, printed.returncode, printed.stderr)
            added = '  "erasure.request",\n  "erasure.read",\n'
            self.assertEqual(1, printed.stdout.count(f'  "ensemble.read",\n{added}]'))
            self.assertEqual(budget, printed.stdout.replace(added, ""))
            stub = "cat >/dev/null <<'END'\n  \"ensemble.read\",\nEND\necho \"ran $*\"\n"
            passed = run(stub, wrapper)
            self.assertEqual((0, "ran save there\n"), (passed.returncode, passed.stdout))
            refused = run("echo ran\n", wrapper)
            self.assertEqual((1, ""), (refused.returncode, refused.stdout))
            self.assertIn("no longer lists its operations", refused.stderr)

    def test_every_file_of_the_program_is_named(self) -> None:
        named = {path for paths in parity.SUITE.values() for path in paths}
        found = {
            path.relative_to(ROOT).as_posix()
            for path in LISTS.iterdir()
            if path.suffix in (".json", ".sh")
        }
        self.assertEqual(found, {path for path in named if path.startswith(f"{parity.DIRECTORY}/")})
        modules = {
            Path(module.__file__).resolve().relative_to(ROOT).as_posix()
            for module in (parity, tool, sys.modules["generate_pmf1_golden_vectors"])
        }
        self.assertEqual(modules, set(parity.SUITE["program"]))
        self.assertEqual(
            blake3((ROOT / parity.EXPECTED).read_bytes()).hex(),
            parity.suite_digests()["expected_content"][parity.EXPECTED],
        )


if __name__ == "__main__":
    unittest.main()
