#!/usr/bin/env python3
"""Tests for the EPF1 budget tool, with fakes for systemd, /proc, HTTP and the store."""

from __future__ import annotations

import contextlib
import copy
import http.server
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from signal import SIGHUP, SIGTERM, getsignal, raise_signal
from unittest import mock

import collect_host_facts
import epf1_budget_tool as tool
from check_gateway_contract import OPENAPI, PROBLEM_TYPES, Contract, load, parameter_errors

ROOT = tool.ROOT
LISTS = ROOT / "scripts/epf1_budgets"
PID = 4242
ULID = "01JC0GATEWAYW9EXAMP1E00001"
DIGEST = "ab" * 32
LIST_NAMES = ("live", "replay", "deterministic")
CLAIMED_REPLAY_EVENTS = 4
OTHER_PRINCIPAL = "01JC0GATEWAY0THERPR1NC1PA1"
OTHER_ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
KEY_FILE_ID = bytes(range(16))
OTHER_KEY_FILE_ID = bytes(range(16, 32))


def cbor(value) -> bytes:
    """The CBOR of the kinds that an authority record, a note or a copy holds."""
    if value is None:
        return b"\xf6"

    def head(major: int, argument: int) -> bytes:
        if argument < 24:
            return bytes([major << 5 | argument])
        return bytes([major << 5 | 27]) + argument.to_bytes(8, "big")

    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    return head(4, len(value)) + b"".join(map(cbor, value))


def ulid_bytes(text: str) -> bytes:
    number = 0
    for character in text:
        number = number * 32 + "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(character)
    return number.to_bytes(16, "big")


def grant(
    principal: str = tool.TRIAL_PRINCIPAL,
    actor: str = tool.TRIAL_ACTORS[0],
    grantee: str | None = None,
) -> bytes:
    """One root grant, in the field order of the Gateway's encoder."""

    def reference(identifier: str) -> list:
        return [b"PRN1", 1, ulid_bytes(identifier), "local"]

    scope = [["timeline"], ["read"], ["read"], ["gateway"], [ulid_bytes(actor)]]
    scope += [[], [], None, [0], 1, 1, []]
    fields = [b"CPG1", 1, bytes(32), reference(principal), [0, reference(grantee or principal)]]
    fields += ["local", scope, 1, (1 << 64) - 1, None, 0, 0, [], [], bytes(32), bytes(16), 1, 0]
    return cbor([*fields, None, bytes(32)])


def authority_state(*grants: bytes) -> bytes:
    """The APS1 state that records `grants`, by default the trial grant alone."""
    return cbor([b"APS1", 1, list(grants or (grant(),)), [], []])


def provision(store: Path, state: bytes | None = None, *, none: bool = False) -> None:
    """Record `state`, by default the trial grant, as provisioning does; with `none`, nothing."""
    with contextlib.closing(sqlite3.connect(store / "gateway.db")) as database, database:
        database.execute(
            "CREATE TABLE IF NOT EXISTS authority_state"
            " (singleton INTEGER PRIMARY KEY, schema_version INTEGER, state_cbor BLOB)"
        )
        database.execute("DELETE FROM authority_state")
        if not none:
            row = (state or authority_state(),)
            database.execute("INSERT INTO authority_state VALUES (1, 1, ?)", row)


def note_key_files(store: Path, *file_ids: bytes) -> None:
    """Note the Gateway's key files in the database, as a Gateway that served does."""
    notes = [{"file_id": list(file_id), "number": 1} for file_id in file_ids]
    with contextlib.closing(sqlite3.connect(store / "gateway.db")) as database, database:
        database.execute(
            "CREATE TABLE IF NOT EXISTS resident_records"
            " (kind INTEGER, record_key BLOB, record BLOB, PRIMARY KEY (kind, record_key))"
        )
        database.execute(
            "INSERT OR REPLACE INTO resident_records VALUES (1, x'00', ?)", (cbor(notes),)
        )


def copy_of(file_id: bytes = KEY_FILE_ID, *, magic: bytes = b"RKC1", holder: int = 0) -> bytes:
    """A copy of a key file at the second place, with made-up sealed parts."""
    header = [magic, 1, [32, 1, 3], holder, file_id, 7, bytes(32)]
    return cbor([*header, bytes(32), b"sealed", bytes(64)])


def make_second_place(directory: Path) -> Path:
    """A second place that a backup was set up on."""
    directory.mkdir()
    (directory / tool.MARK).write_bytes(b"PiglorOS.ResidentCopyPlace.v1")
    return directory


def contents(directory: Path) -> dict:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def make_store(directory: Path) -> None:
    """A stopped store with one Timeline of 5 Events, as the tool reads it."""
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(directory / "gateway.db")) as database, database:
        database.execute("CREATE TABLE timelines (id TEXT, fork_seq INTEGER, head_seq INTEGER)")
        database.execute("CREATE TABLE events (event_id TEXT, timeline_id TEXT, seq INTEGER)")
        database.execute("INSERT INTO timelines VALUES ('host', NULL, 5)")
        rows = [(f"event-{n}", n) for n in range(5)]
        database.executemany("INSERT INTO events VALUES (?, 'host', ?)", rows)
    provision(directory)
    note_key_files(directory, KEY_FILE_ID)


def add_events(database: Path, timeline: str, count: int, fork_seq: int | None = None) -> None:
    with contextlib.closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("INSERT INTO timelines VALUES (?, ?, ?)", (timeline, fork_seq, count))
        connection.executemany(
            "INSERT INTO events VALUES (?, ?, ?)",
            [(str(uuid.uuid4()), timeline, n) for n in range(count)],
        )


class FakeGateway:
    """Answers the workload routes and writes the Events a served store would hold."""

    def __init__(self, store: Path) -> None:
        self.store = store
        self.polls: dict[str, int] = {}
        self.horizon = 0
        self.counted: list[bytes] = []
        self.members = [b"manifest", b"events-member", b"revisions"]
        self.fork_state = "complete"
        self.member_state = "complete"
        self.fork_count = 2
        self.timeline = ULID
        self.signature = "signed"
        self.replay = {
            "state": "complete",
            "verification_outcome": "verified-exact",
            "replay_claim": "exact",
        }
        self.replay_requests: list[dict] = []

    def polled(self, path: str, state: str) -> str:
        self.polls[path] = self.polls.get(path, 0) + 1
        return "admitted" if self.polls[path] == 1 else state

    def answer(self, method: str, path: str, body: bytes | None) -> tuple[int, bytes]:
        request = json.loads(body) if body else {}
        status, document = self.route(method, path, request)
        data = document if isinstance(document, bytes) else json.dumps(document).encode()
        # A polled resource counts only the response that shows its terminal state.
        if not isinstance(document, dict) or document.get("state") != "admitted":
            self.counted.append(data)
        if method == "POST":
            add_events(self.store / "gateway.db", f"write-{len(self.counted)}", 1)
        return status, data

    def route(self, method: str, path: str, request: dict):
        database = self.store / "gateway.db"
        if method == "GET":
            return 200, self.read(path)
        if path.endswith("/actions") and path.startswith("/v1/decision-previews/"):
            return 201, {"timeline_id": ULID, "seq": 1}
        if path.endswith(("/actions", "/signals")):
            return 201, {}
        if path.endswith("/forks"):
            self.horizon = request["horizon_ticks"]
            add_events(database, "fork", 300, fork_seq=1)
            return 202, {"operation_id": "F"}
        if path.endswith("/ensembles"):
            self.horizon = request["horizon_ticks"]
            return 202, {"operation_id": "N"}
        if path.endswith("/revisions"):
            return 201, {"revision": 2, "provenance": {"digest": DIGEST}}
        if path == "/v1/scenario-rooms":
            descriptor = {"tick_duration_ms": request["descriptor"]["tick_duration_ms"]}
            room = {"id": ULID, "revision": 1, "descriptor": descriptor}
            return 201, {**room, "provenance": {"digest": DIGEST}}
        if path == "/v1/decision-previews":
            return 202, {"operation_id": ULID}
        if path == "/v1/me/exports":
            return 202, {"operation_id": ULID}
        if path == "/v1/replays":
            self.replay_requests.append(request)
            return 202, {"operation_id": ULID}
        if path == "/v1/timelines":
            return 201, {"id": self.timeline, "head": 0}
        return 201, {"id": ULID, "digest": DIGEST}

    def read(self, path: str):
        if path == "/v1/session":
            return {"consents": [{"consent_ref": ULID, "state": "granted"}]}
        if path.endswith("/events"):
            return {"events": [], "next_from_seq": None}
        if path.endswith("/projection"):
            return {"entries": []}
        if path.startswith("/v1/decision-previews/"):
            return {"state": self.polled(path, "committed")}
        if path.startswith("/v1/forks/"):
            return {"state": self.polled(path, self.fork_state), "horizon_ticks": self.horizon}
        if path.startswith("/v1/ensembles/"):
            forks = [{"state": "complete"}] * (self.fork_count - 1)
            forks.append({"state": self.member_state})
            state = self.polled(path, "complete")
            return {"state": state, "horizon_ticks": self.horizon, "forks": forks}
        if "/members/" in path:
            return self.members[int(path.rsplit("/", 1)[1])]
        if path.startswith("/v1/me/exports/"):
            return {
                "state": "exported",
                "next_cursor": None,
                "member_count": len(self.members),
                "repro_manifest": {"digest": DIGEST, "signature": self.signature},
            }
        if path.startswith("/v1/replays/"):
            return {**self.replay, "state": self.polled(path, self.replay["state"])}
        raise AssertionError(f"unexpected read {path}")


def exp1_member() -> tuple[bytes, dict[str, int]]:
    """The frozen `EXP1` member with records, and the Event count of each of its Timelines."""
    vectors = json.loads(
        (ROOT / "crates/pos-runtime/src/subject_export/export_v2_vectors.json").read_text()
    )
    for record in vectors["records"]:
        if record["record"] == "EXP1":
            member = bytes.fromhex(record["bytes"])
            if entries := tool.replay_records(member):
                return member, entries
    raise AssertionError("no EXP1 vector has a record")


def drop_ins(row: int) -> list[Path]:
    """The drop-ins of the row's mode: Local erasure, then positive registration."""
    prefix = "air-gapped-" if row % 2 == 0 else ""
    return [
        ROOT / f"deploy/systemd/drop-ins/{prefix}local-erasure.conf",
        LISTS / f"drop-ins/{prefix}positive-registration.conf",
    ]


def principal_document(principal: str = tool.TRIAL_PRINCIPAL) -> str:
    return f'principal_id = "{principal}"\nactor_entity_ids = ["{tool.TRIAL_ACTORS[0]}"]\n'


class FakeHost(tool.Host):
    """A tool.Host over a temporary directory, with a fake systemd and Gateway."""

    def __init__(self, base: Path, row: int) -> None:
        super().__init__(base / "store", base / "proc", base / "cgroup")
        make_store(self.store)
        self.principal = base / "principal.cred"
        self.principal.write_text(principal_document())
        (self.store / "trust-state.db").write_bytes(b"trust")
        (self.store / "trust-state.db-wal").write_bytes(b"wal")
        (self.store / "stale").mkdir()
        (self.store / "stale/file").write_bytes(b"from the last run")
        self.prepared = base / "prepared"
        make_store(self.prepared)
        (self.prepared / "sub").mkdir()
        (self.prepared / "sub/file").write_bytes(b"x" * 10)
        self.place = make_second_place(base / "second-place")
        self.writes_copy = True
        (self.proc / str(PID)).mkdir(parents=True)
        (self.proc / "swaps").write_text("Filename Type Size Used Priority\n")
        self.write_status(1)
        (self.proc / str(PID) / "exe").write_bytes(b"binary")
        (self.cgroups / "system.slice/gw").mkdir(parents=True)
        (self.cgroups / "system.slice/gw/cgroup.procs").write_text(f"{PID}\n")
        units = base / "units"
        (units / f"{tool.SERVICE}.d").mkdir(parents=True)
        self.unit = units / tool.SERVICE
        shutil.copyfile(tool.AIR_GAPPED_UNIT if row % 2 == 0 else tool.LOCAL_UNIT, self.unit)
        self.drop_in = units / f"{tool.SERVICE}.d" / "local-erasure.conf"
        registration = self.drop_in.with_name("positive-registration.conf")
        for source, target in zip(drop_ins(row), (self.drop_in, registration)):
            shutil.copyfile(source, target)
        self.gateway = FakeGateway(self.store)
        self.state = {
            "ActiveState": "inactive",
            "MainPID": "0",
            "NRestarts": "0",
            "ControlGroup": "/system.slice/gw",
            "Result": "success",
            "ExecMainCode": "1",
            "ExecMainStatus": "0",
            "FragmentPath": str(self.unit),
            "NeedDaemonReload": "no",
            "DropInPaths": f"{self.drop_in} {registration}",
        }
        self.calls: list[str] = []
        self.namespaces: set[int | None] = set()
        self.clock = 0.0
        self.monotonic = lambda: self.clock
        self.sleep = self.advance
        self.hook = lambda method, path: None
        self.health_failures = 1
        self.python = (3, 12)
        self.answered = 0
        self.has_peak = True
        self.stop_fails = False
        self.held = False
        self.holds = True

    def write_status(self, peak_kib: int) -> None:
        (self.proc / str(PID) / "status").write_text(f"Name:\tg\nVmHWM:\t    {peak_kib} kB\n")

    def advance(self, seconds: float) -> None:
        self.clock += seconds

    def run(self, *command: str) -> tuple[int, str, str]:
        assert command[:2] == ("systemd-creds", "decrypt"), command
        return 0, Path(command[-2]).read_text(), ""

    def systemd_run(self, *arguments: str) -> None:
        self.calls.append("hold")
        self.held = self.holds

    def systemctl(self, *arguments: str) -> str:
        if arguments == ("stop", tool.HOLDER):
            if not self.held:
                raise subprocess.CalledProcessError(5, "systemctl stop")
            self.calls.append("release")
            self.held = False
            return ""
        self.calls.append(arguments[0])
        if arguments[0] == "start":
            self.state.update(ActiveState="active", MainPID=str(PID))
            # A starting Gateway writes its copy to the second place.
            if self.writes_copy:
                (self.place / tool.COPY).write_bytes(copy_of())
        elif arguments[0] == "stop":
            if self.stop_fails:
                raise subprocess.CalledProcessError(1, "systemctl stop")
            if self.state["ActiveState"] == "active":
                self.shut_down()
            self.state.update(ActiveState="inactive", MainPID="0")
        names = arguments[-1].removeprefix("--property=").split(",")
        # systemd forgets the exit of a unit that nothing keeps loaded.
        forgotten = {} if self.held else {"ExecMainCode": "0", "ExecMainStatus": "0"}
        state = {**self.state, **forgotten}
        return "".join(f"{name}={state[name]}\n" for name in names if name in state)

    def shut_down(self) -> None:
        """A stopping Gateway still writes, and its process status goes away."""
        add_events(self.store / "gateway.db", "shutdown", 2)
        (self.store / "flushed-at-stop").write_bytes(b"f" * 100_000)
        # What the stopped store holds, before the run restores the prepared one.
        self.stopped = (tool.tree_size(self.store), tool.database_counts(self.store)[0])
        (self.proc / str(PID) / "status").unlink(missing_ok=True)

    def request(self, namespace_pid, method, path, headers, body, timeout):
        self.namespaces.add(namespace_pid)
        if path == "/health":
            if self.health_failures:
                self.health_failures -= 1
                raise ConnectionRefusedError
            return 200, b"{}"
        # The peak rises with every request, so an early read gives a lower value.
        self.answered += 1
        if self.has_peak:
            self.write_status(2000 + self.answered)
        self.hook(method, path)
        return self.gateway.answer(method, path, body)


class TrialStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Path(temporary.name, "store")
        self.store.mkdir()
        self.credential = Path(temporary.name, "principal.cred")
        self.credential.write_bytes(b"sealed")
        os.utime(self.credential, (1000, 1000))

    def put_keys(self, made: int) -> None:
        keys = self.store / tool.KEY_FILE
        keys.write_bytes(b"keys")
        os.utime(keys, (made, made))

    def refused(self, message: str) -> None:
        before = contents(self.store)
        with self.assertRaisesRegex(tool.Refused, message):
            tool.check_trial_store(self.store, self.credential)
        self.assertEqual(before, contents(self.store))

    def test_the_trial_grant_and_an_empty_store_pass(self) -> None:
        tool.check_trial_store(self.store, self.credential)
        make_store(self.store)
        self.put_keys(1)
        tool.check_trial_store(self.store, self.credential)

    def test_every_recorded_grant_must_be_the_trial_grant(self) -> None:
        make_store(self.store)
        provision(self.store, authority_state(grant(), grant()))
        tool.check_trial_store(self.store, self.credential)
        other = grant(principal=OTHER_PRINCIPAL)
        for name, grants in (
            ("a second grant", (grant(), other)),
            ("a first grant", (other, grant())),
            ("another grantee", (grant(grantee=OTHER_PRINCIPAL),)),
        ):
            with self.subTest(name):
                provision(self.store, authority_state(*grants))
                self.refused("another Principal or actor")

    def test_a_key_file_with_a_suffix_is_a_key_file(self) -> None:
        keys = self.store / f"{tool.KEY_FILE}.new"
        keys.write_bytes(b"keys")
        os.utime(keys, (999, 999))
        self.refused("older than the trial setup")

    def test_without_a_provisioned_principal_an_older_key_file_refuses(self) -> None:
        for provisioned in ("no database", "none recorded"):
            with self.subTest(provisioned):
                if provisioned == "none recorded":
                    make_store(self.store)
                    provision(self.store, none=True)
                self.put_keys(2000)
                tool.check_trial_store(self.store, self.credential)
                self.put_keys(999)
                self.refused("older than the trial setup")

    def test_what_cannot_be_read_refuses(self) -> None:
        database = self.store / "gateway.db"
        for state in (b"not CBOR", cbor([b"APS2", 1, []]), cbor([b"APS1", 1, [cbor([])]])):
            make_store(self.store)
            provision(self.store, state)
            with self.subTest(state):
                self.refused("can't read which Principal")
            database.unlink()
        database.write_bytes(b"not a database")
        self.refused("can't read which Principal")
        database.unlink()
        sqlite3.connect(database).close()
        self.refused("can't read which Principal")
        database.unlink()
        make_store(self.store)
        (self.store / "gateway.db-journal").write_bytes(b"")
        self.refused("leftover journal")

    def test_a_new_store_records_no_principal_and_holds_no_timeline(self) -> None:
        def new() -> int:
            with contextlib.redirect_stderr(io.StringIO()):
                return tool.main(["check-new-store", str(self.store)])

        self.assertEqual(2, new())
        make_store(self.store)
        self.assertEqual(2, new())
        provision(self.store, none=True)
        self.assertEqual(2, new())
        with contextlib.closing(sqlite3.connect(self.store / "gateway.db")) as database, database:
            database.execute("DELETE FROM timelines")
        self.assertEqual(0, new())
        provision(self.store, authority_state(grant(principal=OTHER_PRINCIPAL)))
        self.assertEqual(2, new())


class SecondPlaceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.store = self.base / "store"
        make_store(self.store)
        self.place = make_second_place(self.base / "second-place")
        self.copy = self.place / tool.COPY

    def test_the_trials_copies_are_named_and_only_them(self) -> None:
        self.assertEqual([], tool.trial_copies(self.place, self.store))
        self.copy.write_bytes(copy_of())
        unfinished = self.place / f"{tool.COPY}.new"
        unfinished.write_bytes(copy_of())
        self.assertEqual([self.copy, unfinished], tool.trial_copies(self.place, self.store))
        note_key_files(self.store, OTHER_KEY_FILE_ID, KEY_FILE_ID)
        self.assertEqual([self.copy, unfinished], tool.trial_copies(self.place, self.store))

    def test_anything_else_under_a_copys_name_is_refused_and_left(self) -> None:
        elsewhere = self.base / "trial-copy"
        elsewhere.write_bytes(copy_of())
        for name, content in (
            ("another key file", copy_of(OTHER_KEY_FILE_ID)),
            ("another holder", copy_of(holder=1)),
            ("another record", copy_of(magic=b"RKF1")),
            ("a short id", copy_of(KEY_FILE_ID[:8])),
            ("no array of ten", b"\x89" + copy_of()[1:]),
            ("a cut header", copy_of()[:12]),
            ("nothing", b""),
            ("not CBOR", b"made up"),
        ):
            with self.subTest(name):
                self.copy.write_bytes(content)
                with self.assertRaisesRegex(tool.Refused, "not provably a copy"):
                    tool.trial_copies(self.place, self.store)
                self.assertEqual(content, self.copy.read_bytes())
        for name, put in (
            ("a link", lambda: self.copy.symlink_to(elsewhere)),
            ("a directory", self.copy.mkdir),
        ):
            with self.subTest(name):
                self.copy.unlink()
                put()
                with self.assertRaisesRegex(tool.Refused, "not provably a copy"):
                    tool.trial_copies(self.place, self.store)

    def test_without_the_notes_no_copy_is_the_trials(self) -> None:
        self.copy.write_bytes(copy_of())
        database = self.store / "gateway.db"
        with contextlib.closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("DELETE FROM resident_records")
        with self.assertRaisesRegex(tool.Refused, "not provably a copy"):
            tool.trial_copies(self.place, self.store)
        database.unlink()
        with self.assertRaisesRegex(tool.Refused, "can't tell whose copy"):
            tool.trial_copies(self.place, self.store)
        self.assertEqual(copy_of(), self.copy.read_bytes())

    def test_the_shipped_files_name_the_second_place(self) -> None:
        for name in ("local-erasure.conf", "air-gapped-local-erasure.conf"):
            drop_in = (ROOT / "deploy/systemd/drop-ins" / name).read_text()
            self.assertIn(f" --resident-second-place {tool.SECOND_PLACE}\n", drop_in)
        script = (LISTS / "setup-store.sh").read_text()
        self.assertIn(f"readonly PLACE={tool.SECOND_PLACE}\n", script)
        self.assertIn(f"${{PLACE}}/{tool.COPY}", script)
        self.assertIn(str(tool.SECOND_PLACE), collect_host_facts.COMMANDS["second_place"])

    def test_only_a_copy_of_a_noted_key_file_counts_as_written(self) -> None:
        clock = [0.0]

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        host = tool.Host(self.store)
        host.place, host.monotonic, host.sleep = self.place, lambda: clock[0], sleep
        for content in (copy_of(OTHER_KEY_FILE_ID), b"made up"):
            self.copy.write_bytes(content)
            with self.assertRaisesRegex(tool.RunFailed, "no copy of the trial's key file"):
                tool.await_copy(host, self.store, 1)
        self.copy.write_bytes(copy_of())
        tool.await_copy(host, self.store, 1)


def list_of(row: int) -> str:
    return ("live", "replay", "deterministic")[(row - 1) // 2]


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(os.path.realpath(temporary.name))

    def host(self, row: int, base: Path | None = None) -> FakeHost:
        host = FakeHost(base or self.base, row)
        if row in (3, 4):
            member, entries = exp1_member()
            host.gateway.members = [b"manifest", member]
            claimed = CLAIMED_REPLAY_EVENTS
            host.gateway.timeline = next(t for t, events in entries.items() if events == claimed)
        return host

    def run_row(self, host: FakeHost, row: int, list_path: Path | None = None) -> dict:
        list_path = list_path or LISTS / f"{list_of(row)}.json"
        records = self.base / "records"
        return tool.run(host, list_path, row, host.prepared, records, True, "release-host")


class RunTests(Fixture):
    def test_every_row_passes(self) -> None:
        # The execution_steps of each row: requests, Events folded or Ticks.
        for row, steps, ticks in (
            (1, 20, 0),
            (2, 20, 0),
            (3, CLAIMED_REPLAY_EVENTS, 0),
            (4, CLAIMED_REPLAY_EVENTS, 0),
            (5, 360, 360),
            (6, 360, 360),
        ):
            with self.subTest(row=row):
                shutil.rmtree(self.base, ignore_errors=True)
                self.base.mkdir()
                host = self.host(row)
                record = self.run_row(host, row)
                self.assertEqual("passed", record["status"], record["failure"])
                values = record["values"]
                self.assertEqual((2000 + host.answered) * 1024, values["memory_bytes"])
                self.assertEqual(sum(map(len, host.gateway.counted)), values["output_bytes"])
                self.assertEqual(steps, values["execution_steps"])
                self.assertEqual(ticks * 100 * 1_000_000, values["simulation_time_ns"])
                self.assertEqual(0, values["host_calls"])
                self.assertEqual(1, host.calls.count("start"))
                # The holder is up from before the start until the exit has been read.
                order = [c for c in host.calls if c in ("hold", "start", "stop", "show", "release")]
                self.assertEqual(["hold", "start"], order[order.index("hold") :][:2])
                # The last look at the unit is the one before the store is restored.
                self.assertEqual(["stop", "show", "release", "show"], order[-4:])
                self.assertEqual(301 if ticks else 5, values["largest_timeline_events"])
                self.assertEqual(
                    (values["storage_bytes"], values["event_count"] + 5), host.stopped
                )
                self.assertEqual(tool.tree_digest(host.prepared), tool.tree_digest(host.store))
                self.assertEqual({PID if row % 2 == 0 else None}, host.namespaces)
                self.assertEqual(b"trust", (host.store / "trust-state.db").read_bytes())
                self.assertEqual(b"wal", (host.store / "trust-state.db-wal").read_bytes())
                self.assertFalse((host.store / "stale").exists())
                self.assertIs(True, record["copy_written"])
                # The restore after the run took this run's copy away.
                self.assertEqual([tool.MARK], os.listdir(host.place))
                written = list((self.base / "records").glob(f"row{row}-*.json"))
                self.assertEqual(record, json.loads(written[0].read_text()))

    def test_a_run_that_ends_any_way_restores_the_prepared_store(self) -> None:
        def broken(method: str, path: str) -> None:
            raise ValueError("made up")

        host = self.host(1)
        prepared = tool.tree_digest(host.prepared)
        host.hook = broken
        record = self.run_row(host, 1)
        self.assertEqual("ValueError: made up", record["failure"])
        self.assertEqual(prepared, tool.tree_digest(host.store))
        # So the next run does not refuse the host.
        host.hook = lambda method, path: None
        record = self.run_row(host, 1)
        self.assertEqual("passed", record["status"], record["failure"])

    def test_a_stop_signal_restores_the_prepared_store(self) -> None:
        for first, second in ((SIGTERM, SIGHUP), (SIGHUP, SIGTERM)):
            with self.subTest(first.name):
                shutil.rmtree(self.base, ignore_errors=True)
                self.base.mkdir()
                host = self.host(1)
                previous = [getsignal(each) for each in tool.STOP_SIGNALS]
                shut_down = host.shut_down

                def stopped_again(shut_down=shut_down, second=second) -> None:
                    shut_down()
                    raise_signal(second)

                def signalled(method, path, host=host, first=first, again=stopped_again):
                    # The second one arrives while the run is being ended.
                    add_events(host.store / "gateway.db", "written", 1)
                    host.shut_down = again
                    raise_signal(first)

                host.hook = signalled
                arguments = ["run", "--list", str(LISTS / "live.json"), "--row", "1"]
                arguments += ["--prepared", str(host.prepared), "--replace-store"]
                arguments += ["--records", str(self.base / "records"), "--origin", "ci"]
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    code = tool.main(arguments, host)
                self.assertEqual((1, "interrupted\n"), (code, output.getvalue()))
                self.assertEqual(tool.tree_digest(host.prepared), tool.tree_digest(host.store))
                (written,) = (self.base / "records").glob("*.json")
                record = json.loads(written.read_text())
                self.assertEqual(("failed", "interrupted"), (record["status"], record["failure"]))
                self.assertEqual(previous, [getsignal(each) for each in tool.STOP_SIGNALS])

    def test_a_store_that_cannot_be_restored_is_not_reported_as_passed(self) -> None:
        host = self.host(1)
        record = self.run_row(host, 1)
        self.assertEqual("passed", record["status"], record["failure"])
        restore, calls = tool.restore, []

        def once(*arguments) -> None:
            if calls:
                raise OSError("made up")
            calls.append(restore(*arguments))

        with mock.patch.object(tool, "restore", once):
            record = self.run_row(host, 1)
        self.assertEqual("failed", record["status"])
        self.assertEqual("the prepared store was not restored: made up", record["failure"])
        self.assertIsInstance(record["values"]["storage_bytes"], int)

    def test_every_run_has_to_write_the_copy_anew(self) -> None:
        host = self.host(1)
        # What an earlier run or the setup left, of the trial's key file.
        (host.place / tool.COPY).write_bytes(copy_of())
        (host.place / f"{tool.COPY}.new").write_bytes(copy_of())
        host.writes_copy = False
        record = self.run_row(host, 1)
        self.assertEqual("failed", record["status"])
        self.assertIn("no copy of the trial's key file was written", record["failure"])
        self.assertIs(False, record["copy_written"])
        self.assertEqual([tool.MARK], os.listdir(host.place))
        # The whole of the workload's time limit was given to the write.
        limit = json.loads((LISTS / "live.json").read_text())["timeout_ms"]
        self.assertGreaterEqual(host.clock, limit / 1000)

    def test_a_restore_that_finds_another_copy_keeps_it_and_fails_the_run(self) -> None:
        host = self.host(1)
        foreign = copy_of(OTHER_KEY_FILE_ID)

        def replaced(method: str, path: str) -> None:
            (host.place / f"{tool.COPY}.new").write_bytes(foreign)

        host.hook = replaced
        record = self.run_row(host, 1)
        self.assertEqual("failed", record["status"])
        self.assertIn("the prepared store was not restored", record["failure"])
        self.assertIn("not provably a copy of the trial's", record["failure"])
        self.assertEqual(foreign, (host.place / f"{tool.COPY}.new").read_bytes())
        # Nothing is removed while one of the two isn't the trial's.
        self.assertEqual(copy_of(), (host.place / tool.COPY).read_bytes())

    def test_event_count_is_the_rows_added(self) -> None:
        host = self.host(1)
        record = self.run_row(host, 1)
        self.assertEqual(host.stopped[1] - 5, record["values"]["event_count"])
        self.assertGreater(record["values"]["event_count"], 0)

    def test_refusals_change_nothing(self) -> None:
        def extra_event(host):
            database = sqlite3.connect(host.store / "gateway.db")
            with contextlib.closing(database), database:
                database.execute("INSERT INTO events VALUES ('its-own', 'host', 5)")

        def symlinked(host):
            real = host.store.rename(self.base / "real")
            host.store.symlink_to(real)

        cases = {
            "swap is on": lambda h: (h.proc / "swaps").write_text("Filename\n/swap file\n"),
            "is active": lambda h: h.state.update(ActiveState="active"),
            "is deactivating": lambda h: h.state.update(ActiveState="deactivating"),
            "is not the shipped": lambda h: h.unit.write_text("[Service]\n"),
            "drop-ins": lambda h: h.drop_in.write_text("[Service]\n"),
            "shipped deploy/systemd/piglor": lambda h: shutil.copyfile(
                tool.AIR_GAPPED_UNIT, h.unit
            ),
            "not a plain directory": symlinked,
            "holds no gateway.db": lambda h: (h.prepared / "gateway.db").unlink(),
            "holds no resident-keys.v1.place": lambda h: (h.place / tool.MARK).unlink(),
            "not provably a copy of the trial's": lambda h: (h.place / tool.COPY).write_bytes(
                copy_of(OTHER_KEY_FILE_ID)
            ),
            "never restored": lambda h: (h.prepared / "trust-state.db").write_bytes(b"x"),
            "neither a file": lambda h: (h.prepared / "link").symlink_to("/etc/passwd"),
            "answered no": lambda h: h.state.pop("FragmentPath"),
            "run systemctl daemon-reload": lambda h: h.state.update(NeedDaemonReload="yes"),
            "Python 3.12 or newer": lambda h: setattr(h, "python", (3, 11)),
            "not the one of the workload": lambda h: h.principal.write_text(
                principal_document("01JC0GATEWAY0THERPR1NC1PA1")
            ),
            "there is no credential": lambda h: h.principal.unlink(),
            "is not TOML": lambda h: h.principal.write_text("="),
            "can't open the credential": lambda h: setattr(
                h, "run", lambda *command: (1, "", "made up")
            ),
            "another Principal or actor": lambda h: provision(
                h.store, authority_state(grant(principal=OTHER_PRINCIPAL))
            ),
            "Principal or actor: this": lambda h: provision(
                h.store, authority_state(grant(actor=OTHER_ACTOR))
            ),
            "1 Timelines and Events that": lambda h: add_events(
                h.store / "gateway.db", "its own", 0
            ),
            # One Event more on a Timeline that the prepared store also has.
            "holds 1 Timelines and Events": extra_event,
        }
        for message, change in cases.items():
            with self.subTest(message):
                shutil.rmtree(self.base, ignore_errors=True)
                self.base.mkdir()
                host = self.host(1)
                change(host)
                before = contents(host.store)
                with self.assertRaisesRegex(tool.Refused, message):
                    self.run_row(host, 1)
                self.assertEqual(before, contents(host.store))
                self.assertTrue((host.store / "stale/file").exists())
                self.assertFalse((self.base / "records").exists())
                self.assertNotIn("start", host.calls)
                self.assertNotIn("stop", host.calls)

    def test_refusals_of_arguments(self) -> None:
        host = self.host(1)
        live = LISTS / "live.json"
        records = self.base / "records"
        for message, arguments in {
            "--replace-store": (live, 1, host.prepared, records, False),
            "outside": (live, 1, host.store / "stale", records, True),
            "records directory": (live, 1, host.prepared, host.store / "records", True),
            "holds no row 5": (live, 5, host.prepared, records, True),
        }.items():
            with self.subTest(message), self.assertRaisesRegex(tool.Refused, message):
                tool.run(host, *arguments, "release-host")
        self.assertTrue((host.store / "stale/file").exists())

    def test_distribution_drop_ins_are_only_recorded(self) -> None:
        host = self.host(1)
        distribution = self.base / "units/service.d"
        distribution.mkdir()
        (distribution / "10-default.conf").write_text("[Service]\n")
        host.state["DropInPaths"] += f" {distribution / '10-default.conf'}"
        record = self.run_row(host, 1)
        self.assertEqual("passed", record["status"], record["failure"])
        self.assertEqual(3, len(record["identity"]["drop_in_sha256"]))

    def assert_failed(self, message: str, change, row: int = 1) -> dict:
        shutil.rmtree(self.base, ignore_errors=True)
        self.base.mkdir()
        host = self.failed_host = self.host(row)
        change(host)
        record = self.run_row(host, row)
        self.assertEqual("failed", record["status"])
        self.assertRegex(record["failure"], message)
        self.assertIsNone(record["values"]["host_calls"])
        self.assertFalse(host.held, "the holder was left running")
        # Rows 1 and 2 define simulation_time_ns as 0; nothing else may stand for unread.
        measured = {**record["values"], "simulation_time_ns": None}
        self.assertNotIn(0, measured.values())
        self.assertEqual("stop", [c for c in host.calls if c != "show"][-1])
        self.assertEqual(1, len(list((self.base / "records").glob("*.json"))))
        return record

    def test_failed_runs_are_recorded(self) -> None:
        def at(path_end, action):
            def change(host):
                host.hook = lambda method, path: path.endswith(path_end) and action(host)

            return change

        def status(host):
            host.gateway.route = lambda *_: (409, {"code": "incompatible-profile"})

        def no_peak(host):
            host.has_peak = False
            (host.proc / str(PID) / "status").write_text("Name:g\n")

        restarted = at("/signals", lambda h: h.state.update(MainPID="1"))
        counted = at("/signals", lambda h: h.state.update(NRestarts="1"))
        forked = at(
            "/signals",
            lambda h: (h.cgroups / "system.slice/gw/cgroup.procs").write_text(f"{PID}\n99\n"),
        )
        unread = at("/signals", lambda h: (h.cgroups / "system.slice/gw/cgroup.procs").unlink())
        swapped = at("/members/2", lambda h: (h.proc / "swaps").write_text("Filename\n/s f\n"))
        for message, change in {
            "status 409, expected": status,
            "restarted or stopped": restarted,
            "NRestarts": counted,
            "not only the main process": forked,
            "FileNotFoundError": unread,
            "swap is on": swapped,
            "VmHWM is missing": no_peak,
            "did not stop cleanly": lambda h: h.state.update(ExecMainStatus="1"),
            "did not stop cleanly.*'ExecMainCode': '0'": lambda h: h.state.update(ExecMainCode="0"),
            "no main process": at_start(MainPID="0"),
            "did not answer /health": lambda h: setattr(h, "health_failures", 10**9),
        }.items():
            with self.subTest(message):
                self.assert_failed(message, change)

    def test_a_forgotten_exit_fails(self) -> None:
        record = self.assert_failed("did not stop cleanly", lambda h: setattr(h, "holds", False))
        self.assertIn("'ExecMainCode': '0'", record["failure"])

    def test_a_holder_left_by_an_interrupted_run_is_replaced(self) -> None:
        host = self.host(1)
        host.held = True
        record = self.run_row(host, 1)
        self.assertEqual("passed", record["status"], record["failure"])
        holder_calls = [c for c in host.calls if c in ("hold", "release")]
        self.assertEqual(["release", "hold", "release"], holder_calls)

    def test_the_holder_is_released_when_the_run_is_interrupted(self) -> None:
        def interrupt(method, path):
            raise KeyboardInterrupt

        host = self.host(1)
        host.hook = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_row(host, 1)
        self.assertFalse(host.held)

    def test_the_holder_is_a_unit_ordered_after_the_service(self) -> None:
        with mock.patch.object(tool.subprocess, "run") as run, tool.held(tool.Host()):
            pass
        commands = [call.args[0] for call in run.call_args_list]
        release = ["systemctl", "stop", "epf1-budget-holder.service"]
        hold = ["systemd-run", "--quiet", "--collect", "--unit=epf1-budget-holder.service"]
        hold += ["--property=After=piglor-gateway.service", "sleep", "infinity"]
        self.assertEqual([release, hold, release], commands)

    def test_the_service_is_checked_again_after_the_last_response(self) -> None:
        original = tool.Service.peak_memory
        for message, change in {
            "not only the main process": lambda h: (
                h.cgroups / "system.slice/gw/cgroup.procs"
            ).write_text(f"{PID}\n99\n"),
            "NRestarts": lambda h: h.state.update(NRestarts="1"),
        }.items():

            def peak_memory(service, change=change):
                peak = original(service)
                change(service.host)
                return peak

            with self.subTest(message), mock.patch.object(tool.Service, "peak_memory", peak_memory):
                self.assert_failed(message, lambda host: None)

    def test_a_failed_run_keeps_every_value_still_readable(self) -> None:
        def refuse_signals(host):
            original = host.gateway.route

            def route(method, path, request):
                if path.endswith("/signals"):
                    return 409, {"code": "incompatible-profile"}
                return original(method, path, request)

            host.gateway.route = route

        record = self.assert_failed("status 409", refuse_signals)
        values = record["values"]
        self.assertEqual(4, values["execution_steps"])
        self.assertGreater(values["output_bytes"], 0)
        self.assertGreater(values["memory_bytes"], 2000 * 1024)
        stopped = (values["storage_bytes"], values["event_count"] + 5)
        self.assertEqual(stopped, self.failed_host.stopped)
        self.assertEqual(5, values["largest_timeline_events"])

    def test_a_failed_run_leaves_what_it_cannot_read_null(self) -> None:
        def no_peak(host):
            host.has_peak = False
            (host.proc / str(PID) / "status").write_text("Name:g\n")

        values = self.assert_failed("VmHWM is missing", no_peak)["values"]
        self.assertIsNone(values["memory_bytes"])
        self.assertIsNotNone(values["event_count"])

        # A service that did not stop keeps its store closed.
        shutil.rmtree(self.base)
        self.base.mkdir()
        host = self.host(1)
        host.stop_fails = True
        record = self.run_row(host, 1)
        self.assertIn("the service was not stopped", record["failure"])
        self.assertIsNotNone(record["values"]["memory_bytes"])
        for name in ("storage_bytes", "event_count", "largest_timeline_events", "host_calls"):
            self.assertIsNone(record["values"][name], name)

    def test_a_record_is_never_left_half_written(self) -> None:
        original = json.dump
        written = []

        def dump(document, out, **options):
            written.append(document["status"])
            if len(written) > 1:
                out.write("{")
                raise OSError("the disk is full")
            original(document, out, **options)

        host = self.host(1)
        with mock.patch.object(json, "dump", dump), self.assertRaisesRegex(OSError, "disk"):
            self.run_row(host, 1)
        kept = json.loads(next((self.base / "records").glob("*.json")).read_text())
        self.assertEqual(("failed", "interrupted"), (kept["status"], kept["failure"]))

    def test_incomplete_members_and_endless_polls_fail(self) -> None:
        for message, change in {
            "fork-complete: /state is 'incomplete'": lambda h: setattr(
                h.gateway, "fork_state", "incomplete"
            ),
            "ensemble-complete: /forks/1/state": lambda h: setattr(
                h.gateway, "member_state", "failed"
            ),
            "no terminal state": lambda h: setattr(h.gateway, "fork_state", "forking"),
            "has 1 members, not the claimed 2": lambda h: setattr(h.gateway, "fork_count", 1),
            "has 3 members, not the claimed 2": lambda h: setattr(h.gateway, "fork_count", 3),
        }.items():
            with self.subTest(message):
                self.assert_failed(message, change, row=5)

    def test_interrupted_run_is_recorded(self) -> None:
        host = self.host(1)

        def interrupt(method, path):
            # A record exists while the run is still going.
            during = next((self.base / "records").glob("*.json"))
            self.assertEqual("failed", json.loads(during.read_text())["status"])
            raise KeyboardInterrupt

        host.hook = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_row(host, 1)
        written = json.loads(next((self.base / "records").glob("*.json")).read_text())
        self.assertEqual(("failed", "interrupted"), (written["status"], written["failure"]))
        self.assertEqual("inactive", host.state["ActiveState"])

    def test_a_store_that_differs_after_restore_fails(self) -> None:
        with mock.patch.object(tool, "restore", lambda host, prepared: None):
            host = self.host(1)
            (host.store / "extra").write_bytes(b"1")
            record = self.run_row(host, 1)
        self.assertIn("differs from the prepared store", record["failure"])


def at_start(**properties):
    """Change what systemd answers once the service has started."""

    def change(host):
        original = host.systemctl

        def systemctl(*arguments):
            answer = original(*arguments)
            if arguments[0] == "start":
                host.state.update(properties)
            return answer

        host.systemctl = systemctl

    return change


class ReplayTests(Fixture):
    """The Replay list against a Gateway whose export holds the frozen `EXP1` member."""

    def replay_run(self, change=lambda host: None, row: int = 3) -> dict:
        shutil.rmtree(self.base, ignore_errors=True)
        self.base.mkdir()
        host = self.host(row)
        change(host)
        return self.run_row(host, row)

    def test_the_replay_names_the_export_it_read(self) -> None:
        sent = []
        record = self.replay_run(lambda host: sent.append(host.gateway))
        self.assertEqual("passed", record["status"], record["failure"])
        self.assertEqual(
            {
                "export_id": ULID,
                "expected_manifest_digest": DIGEST,
                "timeline_id": sent[0].timeline,
                "reproducibility_class": "recorded-replay",
                "profile_id": "replay-v1",
                "minimum_replay_claim": "exact",
            },
            sent[0].replay_requests[0],
        )

    def test_a_replay_that_is_not_exact_fails(self) -> None:
        def answer(**members):
            return lambda host: host.gateway.replay.update(members)

        def other_timeline(events: int):
            def change(host):
                entries = exp1_member()[1]
                host.gateway.timeline = next(t for t, n in entries.items() if n == events)

            return change

        longer = next(n for n in exp1_member()[1].values() if n != CLAIMED_REPLAY_EVENTS)
        for message, change in {
            "replay-complete: /state is 'failed'": answer(state="failed"),
            "replay-complete: /state is 'degraded'": answer(state="degraded"),
            "replay-complete: no terminal state": answer(state="admitted"),
            "/verification_outcome is 'diverged'": answer(verification_outcome="diverged"),
            "/replay_claim is": answer(replay_claim="exact-authoritative-with-redacted-views"),
            "signature is 'unsigned'": lambda h: setattr(h.gateway, "signature", "unsigned"),
            "has no Timeline": lambda h: setattr(h.gateway, "timeline", ULID),
            "the EXP1 member has no Timeline": lambda h: setattr(
                h.gateway, "members", [b"manifest"]
            ),
            f"has {longer} Events, not the claimed 4": other_timeline(longer),
        }.items():
            with self.subTest(message):
                record = self.replay_run(change)
                self.assertEqual("failed", record["status"])
                self.assertIn(message, record["failure"])
                self.assertIsNone(record["values"]["execution_steps"])
                self.assertIsNone(record["values"]["host_calls"])

    def test_a_replay_of_fewer_events_than_claimed_fails(self) -> None:
        fewer = {t: n - 1 for t, n in exp1_member()[1].items()}
        shortened = mock.patch.object(tool, "replay_records", lambda member: fewer)
        self.addCleanup(mock.patch.stopall)
        record = self.replay_run(lambda host: shortened.start())
        self.assertEqual("failed", record["status"])
        self.assertIn("has 3 Events, not the claimed 4", record["failure"])

    def test_the_tool_requires_the_outcome_itself(self) -> None:
        """Also for a list that states no expected outcome."""
        plan = json.loads((LISTS / "replay.json").read_text())
        step = {"id": "replay", "replayed_timeline": "absent"}
        for state, outcome in (("failed", None), ("complete", "diverged")):
            workload = tool.Workload(plan, 3, mock.Mock())
            with self.subTest(state), self.assertRaisesRegex(tool.RunFailed, "the Replay ended"):
                workload.read(step, {"state": state, "verification_outcome": outcome})

    def test_a_replay_that_folded_nothing_is_not_counted(self) -> None:
        plan = json.loads((LISTS / "replay.json").read_text())
        workload = tool.Workload(plan, 3, mock.Mock())
        workload.output_bytes = 1
        with self.assertRaisesRegex(tool.RunFailed, "counted no execution_steps"):
            workload.values(3)

    def test_cbor_outside_the_subset_is_refused(self) -> None:
        for data in (b"\xa0", b"\x1c", b"\xf9\x00\x00"):
            with self.subTest(data), self.assertRaisesRegex(tool.RunFailed, "CBOR"):
                tool.cbor_item(data)
        self.assertEqual(([None, True, 300], 6), tool.cbor_item(b"\x83\xf6\xf5\x19\x01\x2c"))
        # A map is decoded only where one is asked for, at any depth.
        nested = b"\x81\xa1\x61a\xa0"
        self.assertEqual(([{"a": {}}], 5), tool.cbor_item(nested, maps=True))
        with self.assertRaisesRegex(tool.RunFailed, "CBOR"):
            tool.cbor_item(nested)


class ListTests(unittest.TestCase):
    """The workload lists use only served routes and requests the contract accepts."""

    def test_steps_match_the_contract(self) -> None:
        contract = Contract(load(OPENAPI), load(PROBLEM_TYPES))
        sample = {
            "tick_duration_ms": 100,
            "room_revision": 2,
            "factual_seq": 1,
            "member_count": 1,
            "index": 0,
        }
        for name in LIST_NAMES:
            plan = json.loads((LISTS / f"{name}.json").read_text())
            for row, chosen in plan["rows"].items():
                variables = {**plan["variables"], **chosen["variables"], **sample}
                for step in plan["steps"]:
                    for key in re.findall(r"\$\{(\w+)\}", json.dumps(step)):
                        value = DIGEST if key.endswith("digest") else ULID
                        variables.setdefault(key, value)
                    with self.subTest(list=name, row=row, step=step["id"]):
                        path = tool.substitute(step["path"], variables)
                        _, operation = contract.operation_for(step["method"], path)
                        self.assertEqual("served", operation["x-pigloros-status"])
                        self.assertIn(str(step["status"]), operation["responses"])
                        headers = tool.substitute(step.get("headers", {}), variables)
                        errors = parameter_errors(operation, contract, "header", headers)
                        self.assertEqual([], errors)
                        body = operation.get("requestBody")
                        self.assertEqual(body is not None, "body" in step)
                        if body is not None:
                            schema = body["content"]["application/json"]["schema"]
                            sent = tool.substitute(step["body"], variables)
                            self.assertEqual([], contract.schema_errors(sent, schema))

    def test_rows_and_claimed_maxima(self) -> None:
        live = json.loads((LISTS / "live.json").read_text())
        replay = json.loads((LISTS / "replay.json").read_text())
        self.assertEqual({"3", "4"}, set(replay["rows"]))
        deterministic = json.loads((LISTS / "deterministic.json").read_text())
        self.assertEqual({"1", "2"}, set(live["rows"]))
        self.assertEqual({"5", "6"}, set(deterministic["rows"]))
        claimed = deterministic["claimed_maxima"]
        steps = {step["id"]: step for step in deterministic["steps"]}
        self.assertEqual(claimed["horizon_ticks"], steps["fork"]["body"]["horizon_ticks"])
        self.assertEqual(claimed["horizon_ticks"], steps["ensemble"]["body"]["horizon_ticks"])
        conditions = steps["ensemble"]["body"]["conditions"]
        self.assertEqual(claimed["ensemble_forks"], len(conditions))
        self.assertIn("adversarial", [condition["condition"] for condition in conditions])
        self.assertEqual("set from the preliminary runs", claimed["timeline_events"])
        for plan in (live, replay):
            appended = [
                step
                for step in plan["steps"]
                if step["path"].startswith("/v1/timelines/${timeline}/") and step["method"] == "POST"
            ]
            self.assertEqual(plan["claimed_maxima"]["timeline_events"], len(appended))
        self.assertEqual(CLAIMED_REPLAY_EVENTS, replay["claimed_maxima"]["timeline_events"])

    def test_lists_and_setup_script_name_the_same_entities(self) -> None:
        script = (LISTS / "setup-store.sh").read_text()
        for name in LIST_NAMES:
            variables = json.loads((LISTS / f"{name}.json").read_text())["variables"]
            self.assertIn(f'actor_entity_ids = ["{variables["actor"]}"]', script)
            self.assertIn(f'bodies = ["{variables["body"]}"]', script)
            if "governance" in variables:
                self.assertIn(f'governance_record_id = "{variables["governance"]}"', script)
        for operation in ("export.create", "export.member.read", "replay.create", "replay.read"):
            self.assertIn(f'  "{operation}",\n', script)
        subprocess.run(["bash", "-n", str(LISTS / "setup-store.sh")], check=True)

    def test_save_leaves_no_half_copied_store(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            (base / "store").mkdir()
            (base / "store/gateway.db").write_bytes(b"db")
            (base / "store/trust-state.db").write_bytes(b"trust")
            (base / "place").mkdir()
            script = (LISTS / "setup-store.sh").read_text()
            # The test runs the script's own save stage on a temporary store, without root.
            for old, new in (
                ("readonly STORE=/var/lib/pigloros", f"readonly STORE={base / 'store'}"),
                ("readonly PLACE=/mnt/keys/gateway", f"readonly PLACE={base / 'place'}"),
                (
                    "readonly KEYS=/usr/local/sbin/piglor-gateway-resident-keys",
                    f"readonly KEYS={base / 'bin/keys'}",
                ),
                ("[[ ${EUID} -eq 0 ]]", "true"),
            ):
                self.assertIn(old, script)
                script = script.replace(old, new)
            (base / "setup.sh").write_text(script)
            (base / "bin").mkdir()

            def command(name: str, body: str) -> None:
                (base / "bin" / name).write_text(f"#!/bin/sh\n{body}\n")
                (base / "bin" / name).chmod(0o755)

            def save(target: str) -> subprocess.CompletedProcess:
                path = f"{base / 'bin'}:{os.environ['PATH']}"
                return subprocess.run(
                    ["bash", str(base / "setup.sh"), "save", target],
                    env={**os.environ, "PATH": path},
                    capture_output=True,
                    text=True,
                )

            command("systemctl", "exit 3")

            def status(*lines: str) -> None:
                command("keys", "\n".join(["cat <<'STATUS'", *lines, "STATUS"]))

            def refused(reason: str) -> None:
                done = save(str(base / "prepared"))
                self.assertNotEqual(0, done.returncode)
                self.assertIn(reason, done.stderr)
                self.assertEqual(["bin", "place", "setup.sh", "store"], sorted(os.listdir(base)))

            status("Check code: entered")
            refused("there is no copy of the key file")
            (base / "place" / tool.COPY).write_bytes(copy_of())
            for unproven in (
                ("Check code: not entered, so the backup isn't proven.",),
                ("Check code: entered", "No proven backup of the key file."),
                ("Backup: none. Set one up with set-up-backup.",),
            ):
                status(*unproven)
                refused("the backup isn't proven")
            command("keys", "echo 'Check code: entered'\nexit 1")
            self.assertNotEqual(0, save(str(base / "prepared")).returncode)
            self.assertFalse((base / "prepared").exists())
            status("Confirmed copy: number 3", "Check code: entered")

            command("cp", "exit 1")
            self.assertNotEqual(0, save(str(base / "prepared")).returncode)
            self.assertFalse((base / "prepared").exists())
            self.assertIn("left from a failed save", save(str(base / "prepared")).stderr)
            (base / "bin/cp").unlink()
            (base / "prepared.partial").rmdir()
            done = save(f"{base / 'prepared'}/")
            self.assertEqual(0, done.returncode, done.stderr)
            self.assertEqual(["gateway.db"], os.listdir(base / "prepared"))
            self.assertFalse((base / "prepared.partial").exists())

    def test_a_host_with_a_local_principal_keeps_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            credential = base / "credstore/pigloros.local-principal.cred"
            for path in (base / "store/gateway.db", credential):
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b"a person's")
            script = (LISTS / "setup-store.sh").read_text()
            # The script's own principal stage, on made-up directories and without root.
            for old, new in (
                ("readonly STORE=/var/lib/pigloros", f"readonly STORE={base / 'store'}"),
                (
                    "readonly CREDSTORE=/etc/credstore.encrypted",
                    f"readonly CREDSTORE={credential.parent}",
                ),
                ("[[ ${EUID} -eq 0 ]]", "true"),
            ):
                self.assertIn(old, script)
                script = script.replace(old, new)
            (base / "setup.sh").write_text(script)
            (base / "bin").mkdir()
            (base / "bin/systemctl").write_text("#!/bin/sh\nexit 3\n")
            (base / "bin/systemctl").chmod(0o755)
            done = subprocess.run(
                ["bash", str(base / "setup.sh"), "principal"],
                env={**os.environ, "PATH": f"{base / 'bin'}:{os.environ['PATH']}"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(0, done.returncode)
            self.assertIn("already has a Local Principal", done.stderr)
            self.assertEqual(b"a person's", credential.read_bytes())

    def test_no_trial_principal_is_made_on_a_store_that_is_not_new(self) -> None:
        for wrapper in (None, "epf1_parity", "epf1_acceptance"):
            with self.subTest(wrapper), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                for name in ("store", "credstore", "bin", "scripts/epf1_budgets"):
                    (base / name).mkdir(parents=True)
                shutil.copyfile(tool.__file__, base / "scripts/epf1_budget_tool.py")
                script = (LISTS / "setup-store.sh").read_text()
                for old, new in (
                    ("readonly STORE=/var/lib/pigloros", f"readonly STORE={base / 'store'}"),
                    (
                        "readonly CREDSTORE=/etc/credstore.encrypted",
                        f"readonly CREDSTORE={base / 'credstore'}",
                    ),
                    ("[[ ${EUID} -eq 0 ]]", "true"),
                ):
                    self.assertIn(old, script)
                    script = script.replace(old, new)
                run = base / "scripts/epf1_budgets/setup-store.sh"
                run.write_text(script)
                if wrapper:
                    (base / "scripts" / wrapper).mkdir()
                    run = base / "scripts" / wrapper / "setup-store.sh"
                    shutil.copyfile(ROOT / "scripts" / wrapper / "setup-store.sh", run)
                for name, body in (
                    ("systemctl", '[ "$1" != is-active ]'),
                    ("systemd-creds", 'for last; do :; done; : >"$last"'),
                ):
                    (base / "bin" / name).write_text(f"#!/bin/sh\n{body}\n")
                    (base / "bin" / name).chmod(0o755)
                (base / "bin/python3").symlink_to(sys.executable)

                def principal(run=run, base=base) -> subprocess.CompletedProcess:
                    return subprocess.run(
                        ["bash", str(run), "principal"],
                        env={**os.environ, "PATH": f"{base / 'bin'}:{os.environ['PATH']}"},
                        capture_output=True,
                        text=True,
                    )

                make_store(base / "store")
                before = contents(base / "store")
                done = principal()
                self.assertNotEqual(0, done.returncode)
                self.assertIn("records a Principal or holds a Timeline", done.stderr)
                self.assertEqual([], list((base / "credstore").iterdir()))
                self.assertEqual(before, contents(base / "store"))
                provision(base / "store", none=True)
                database = sqlite3.connect(base / "store/gateway.db")
                with contextlib.closing(database), database:
                    database.execute("DELETE FROM timelines")
                done = principal()
                self.assertEqual(0, done.returncode, done.stderr)
                self.assertTrue((base / "credstore/pigloros.local-principal.cred").exists())

    def test_rows_use_the_shipped_unit_and_drop_in_of_their_mode(self) -> None:
        for name in LIST_NAMES:
            for row, chosen in json.loads((LISTS / f"{name}.json").read_text())["rows"].items():
                with self.subTest(list=name, row=row):
                    mode = "air-gapped" if tool.air_gapped(int(row)) else "local"
                    unit = tool.AIR_GAPPED_UNIT if mode == "air-gapped" else tool.LOCAL_UNIT
                    paths = [ROOT / path for path in chosen["drop_ins"]]
                    self.assertEqual(drop_ins(int(row)), paths)
                    erasure, registration = (path.read_text() for path in paths)
                    for text in (unit.read_text(), erasure, registration):
                        self.assertIn(f"--profile gateway-mode-{mode}-v1 ", text)
                        self.assertNotIn("fork-", text)
                    self.assertIn("--require-local-erasure", erasure)
                    # Registration is the one change to the shipped drop-in's command.
                    (command,) = [
                        line for line in erasure.splitlines() if line.startswith("ExecStart=/")
                    ]
                    self.assertEqual(
                        ["[Service]", "ExecStart=", f"{command} --allow-positive-registration"],
                        [
                            line
                            for line in registration.splitlines()
                            if line and not line.startswith("#")
                        ],
                    )

    def test_hard_caps_match_the_source(self) -> None:
        source = (ROOT / "crates/pos-conformance/src/shared_primitives.rs").read_text()
        block = source.split("DETERMINISTIC_BUDGET_HARD_CAPS_V1: DeterministicBudgetV1")[1]
        block = block.split("};")[0]
        declared = {}
        for name, expression in re.findall(r"(\w+): ([\d_ *]+),", block):
            value = 1
            for factor in expression.split("*"):
                value *= int(factor)
            declared[name] = value
        self.assertEqual(declared, tool.HARD_CAPS)


def record(row: int, run: int, **values) -> dict:
    measured = {
        "memory_bytes": 3 * tool.MIB,
        "host_calls": 0,
        "event_count": 10,
        "output_bytes": 100,
        "storage_bytes": 2 * tool.MIB,
        "execution_steps": 20,
        "simulation_time_ns": 0,
        "largest_timeline_events": 4,
    }
    identity = {
        name: "a"
        for name in (
            "binary_sha256",
            "workload_sha256",
            "unit_sha256",
            "drop_in_sha256",
            "store_sha256",
            "setup_script_sha256",
        )
    }
    return {
        "format": tool.RECORD_FORMAT,
        "origin": "release-host",
        "run_id": f"{row}-{run}",
        "row": row,
        "started_at": f"{run}",
        "status": "passed",
        "failure": None,
        "identity": identity,
        "copy_written": True,
        "claimed_maxima": {"horizon_ticks": 120},
        "values": {**measured, **values},
    }


def runs(count: int = 5, rows=(1, 2, 5, 6), **values) -> list[dict]:
    return [record(row, run, **values) for row in rows for run in range(count)]


class SummaryTests(unittest.TestCase):
    def test_ceilings(self) -> None:
        records = runs(simulation_time_ns=7)
        records[0]["values"]["memory_bytes"] = 3 * tool.MIB + 1
        summary = tool.summarize(records)
        self.assertEqual(("a", "release-host"), (summary["binary_sha256"], summary["origin"]))
        chosen = summary["ceilings"]
        self.assertEqual(
            {
                "memory_bytes": 7 * tool.MIB,
                "cpu_fuel": 1_000_000_000,
                "host_calls": 1,
                "event_count": 20,
                "output_bytes": tool.MIB,
                "storage_bytes": 4 * tool.MIB,
                "execution_steps": 40,
                "simulation_time_ns": 7,
            },
            chosen["1"],
        )
        self.assertEqual(6 * tool.MIB, chosen["2"]["memory_bytes"])
        self.assertEqual((10, 20), (chosen["5"]["event_count"], chosen["5"]["execution_steps"]))
        self.assertEqual(chosen["5"], chosen["6"])

    def test_final_runs_of_another_origin_are_not_judged(self) -> None:
        chosen = tool.summarize(runs(rows=(1, 2)))
        final = runs(10, rows=(1, 2))
        tool.summarize(final, chosen)
        for item in final:
            item["origin"] = "ci"
        with self.assertRaisesRegex(tool.RunFailed, "origin 'ci', the ceilings of 'release-host'"):
            tool.summarize(final, chosen)

    def test_pair_takes_the_higher_row_and_the_longest_timeline(self) -> None:
        records = runs(rows=(5, 6))
        records[-1]["values"].update(memory_bytes=9 * tool.MIB, largest_timeline_events=500)
        chosen = tool.summarize(records)["ceilings"]
        self.assertEqual(18 * tool.MIB, chosen["5"]["memory_bytes"])
        self.assertEqual(500, chosen["6"]["event_count"])
        self.assertEqual(1, chosen["5"]["simulation_time_ns"])
        replay = tool.summarize(runs(rows=(3, 4)))["ceilings"]["3"]
        self.assertEqual((10, 20), (replay["event_count"], replay["execution_steps"]))

    def test_problems_fail_the_set(self) -> None:
        def changed(index, path, value, rows=(1, 2, 5, 6)):
            records = runs(rows=rows)
            target = records[index]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return records

        cases = {
            "no records": [],
            "unknown record format": changed(0, ["format"], 1),
            "made without a copy of the key file": changed(0, ["copy_written"], False),
            "row 1 run of 0: made without a copy": [
                {key: value for key, value in item.items() if key != "copy_written"}
                for item in runs()
            ],
            "failed: boom": [
                {**item, "status": "failed", "failure": "boom"} for item in runs()
            ],
            "unread values: memory_bytes": changed(0, ["values", "memory_bytes"], None),
            "host_calls is not 0": changed(0, ["values", "host_calls"], 1),
            "row 1 has 4 runs, not 5": runs()[1:],
            "binary_sha256 differs": changed(0, ["identity", "binary_sha256"], "b"),
            "origin differs": changed(0, ["origin"], "ci"),
            "row 1 store_sha256 differs": changed(0, ["identity", "store_sha256"], "b"),
            "row 2 drop_in_sha256 differs": changed(5, ["identity", "drop_in_sha256"], "b"),
            "rows 5 and 6 setup_script_sha256": changed(
                -1, ["identity", "setup_script_sha256"], "b"
            ),
            "rows 5 and 6 execution_steps differs": changed(
                -1, ["values", "execution_steps"], 21
            ),
            "rows 3 and 4 are a pair": runs(rows=(3,)),
            "reduce the workload": runs(output_bytes=33 * tool.MIB),
        }
        for message, records in cases.items():
            with self.subTest(message), self.assertRaisesRegex(tool.RunFailed, message):
                tool.summarize(records)

    def test_one_run_cannot_be_given_twice(self) -> None:
        def repeated(**changes):
            records = runs()
            records[1] = {**copy.deepcopy(records[0]), **changes}
            return records

        for what, records in {
            "the same record": repeated(),
            "the same run id": repeated(started_at="later"),
            "the same row and start": repeated(run_id="other"),
        }.items():
            with self.subTest(what), self.assertRaisesRegex(tool.RunFailed, "given twice"):
                tool.summarize(records)

    def test_a_final_set_is_tied_to_the_preliminary_one(self) -> None:
        chosen = tool.summarize(runs())
        for key in ("workload_sha256", "setup_script_sha256", "unit_sha256", "drop_in_sha256"):
            final = runs(10)
            for item in final:
                item["identity"][key] = "changed"
            message = f"{key} is not the preliminary"
            with self.subTest(key), self.assertRaisesRegex(tool.RunFailed, message):
                tool.summarize(final, chosen)
        final = runs(10)
        for item in final:
            item["claimed_maxima"] = {"horizon_ticks": 600}
        with self.assertRaisesRegex(tool.RunFailed, "claimed_maxima is not the preliminary"):
            tool.summarize(final, chosen)
        # A final run uses another binary and its own prepared store.
        final = runs(10)
        for item in final:
            item["identity"].update(binary_sha256="final", store_sha256="final")
        self.assertEqual(chosen, tool.summarize(final, chosen))
        del chosen["inputs"]["1"]
        with self.assertRaisesRegex(tool.RunFailed, "no ceilings for row 1"):
            tool.summarize(final, chosen)

    def test_a_longer_final_timeline_than_the_ceiling_fails(self) -> None:
        preliminary = runs(largest_timeline_events=500)
        chosen = tool.summarize(preliminary)
        self.assertEqual({"5": 500, "6": 500}, chosen["claimed_largest_timeline_events"])
        final = runs(10, largest_timeline_events=501)
        with self.assertRaisesRegex(tool.RunFailed, "Timeline of 501 Events is above"):
            tool.summarize(final, chosen)
        # Rows 1 and 2 have no such rule.
        tool.summarize(runs(10, rows=(1, 2), largest_timeline_events=501), chosen)

    def test_final_set_is_judged_against_the_ceilings(self) -> None:
        chosen = tool.summarize(runs())
        self.assertEqual(chosen, tool.summarize(runs(10), chosen))
        with self.assertRaisesRegex(tool.RunFailed, "has 5 runs, not 10"):
            tool.summarize(runs(), chosen)
        with self.assertRaisesRegex(tool.RunFailed, "output_bytes .* is above the ceiling"):
            tool.summarize(runs(10, output_bytes=2 * tool.MIB), chosen)
        missing = copy.deepcopy(chosen)
        del missing["ceilings"]["1"]
        with self.assertRaisesRegex(tool.RunFailed, "no ceilings for row 1"):
            tool.summarize(runs(10), missing)
        unequal = copy.deepcopy(chosen)
        unequal["ceilings"]["5"]["output_bytes"] *= 2
        with self.assertRaisesRegex(tool.RunFailed, "rows 5 and 6 must have equal ceilings"):
            tool.summarize(runs(10), unequal)
        fuel = copy.deepcopy(chosen)
        fuel["ceilings"]["1"].update(cpu_fuel=5, memory_bytes=0)
        with self.assertRaisesRegex(tool.RunFailed, "(?s)memory_bytes ceiling 0.*cpu_fuel must"):
            tool.summarize(runs(10), fuel)


class HostTests(Fixture):
    def test_the_host_reports_its_python(self) -> None:
        self.assertEqual(sys.version_info[:2], tool.Host().python)

    def test_systemctl_output_is_parsed(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout="ActiveState=active\nMainPID=7\n")
        with mock.patch.object(subprocess, "run", return_value=completed) as called:
            properties = tool.Host().properties("ActiveState", "MainPID")
        self.assertEqual({"ActiveState": "active", "MainPID": "7"}, properties)
        self.assertEqual(
            ["systemctl", "show", tool.SERVICE, "--property=ActiveState,MainPID"],
            called.call_args.args[0],
        )

    def test_requests_enter_and_leave_the_service_namespace(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["content-length"]))
                self.send_response(201)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *arguments) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        for name in ("self", str(PID)):
            (self.base / name / "ns").mkdir(parents=True)
            (self.base / name / "ns/net").write_text(name)
        host = tool.Host(proc=self.base)
        entered = []

        def setns(descriptor, kind):
            entered.append((os.pread(descriptor, 16, 0), kind))

        with mock.patch.object(tool, "ADDRESS", server.server_address), mock.patch.object(
            os, "setns", setns, create=True
        ):
            self.assertEqual((201, b"hi"), host.request(PID, "POST", "/", {}, b"hi", 5))
            self.assertEqual((201, b"yo"), host.request(None, "POST", "/", {}, b"yo", 5))
        kind = tool.CLONE_NEWNET
        self.assertEqual([(str(PID).encode(), kind), (b"self", kind)], entered)

    def test_the_wal_is_part_of_the_counted_copy(self) -> None:
        make_store(self.base / "live")
        connection = sqlite3.connect(self.base / "live/gateway.db")
        self.addCleanup(connection.close)
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        with connection:
            connection.execute("INSERT INTO events VALUES ('event-5', 'host', 5)")
        self.assertTrue((self.base / "live/gateway.db-wal").stat().st_size)
        self.assertEqual((6, 5), tool.database_counts(self.base / "live"))
        with connection:
            connection.execute("DELETE FROM timelines")
        with self.assertRaisesRegex(tool.RunFailed, "no Timeline"):
            tool.database_counts(self.base / "live")

    def test_command_line(self) -> None:
        host = self.host(1)
        arguments = [
            "run",
            "--list",
            str(LISTS / "live.json"),
            "--row",
            "1",
            "--prepared",
            str(host.prepared),
            "--records",
            str(self.base / "records"),
            "--origin",
            "ci",
        ]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(2, tool.main(arguments, host))
            self.assertEqual(0, tool.main([*arguments, "--replace-store"], host))
            host.state["ExecMainStatus"] = "1"
            self.assertEqual(1, tool.main([*arguments, "--replace-store"], host))
            records = [str(path) for path in sorted((self.base / "records").glob("*.json"))]
            self.assertEqual(1, tool.main(["summarize", *records]))
            chosen = self.base / "ceilings.json"
            files = []
            for run in range(10):
                files.append(str(self.base / f"final-{run}.json"))
                Path(files[-1]).write_text(json.dumps(record(1, run)))
            with contextlib.redirect_stdout(io.StringIO()) as summary:
                self.assertEqual(0, tool.main(["summarize", *files[:5]]))
            chosen.write_text(summary.getvalue())
            self.assertEqual(0, tool.main(["summarize", "--ceilings", str(chosen), *files]))
            for broken in ("{", "[]", '{"ceilings": {}}', '{"ceilings": {}, "inputs": []}'):
                chosen.write_text(broken)
                self.assertEqual(1, tool.main(["summarize", "--ceilings", str(chosen), *files]))
            self.assertEqual(1, tool.main(["summarize", str(chosen)]))
            origins = [json.loads(Path(path).read_text())["origin"] for path in records]
            self.assertEqual(["ci", "ci"], origins)
            unstated = arguments[: arguments.index("--origin")]
            for wrong in ([], ["--origin", "release"]):
                with self.assertRaises(SystemExit):
                    tool.main([*unstated, *wrong, "--replace-store"], host)
        self.assertEqual(5, output.getvalue().count("not a record or ceilings file"))
        self.assertIn("row 1: passed", output.getvalue())
        judged = "judged rows: 1\nMISSING rows, not judged: 2, 3, 4, 5, 6\n"
        self.assertIn(judged, output.getvalue())
        self.assertIn("the judged rows pass; binary_sha256 a\n", output.getvalue())
        self.assertIn("refused: restoring replaces", output.getvalue())


if __name__ == "__main__":
    unittest.main()
