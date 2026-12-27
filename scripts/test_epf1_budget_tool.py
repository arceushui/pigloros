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
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import epf1_budget_tool as tool
from check_gateway_contract import OPENAPI, PROBLEM_TYPES, Contract, load, parameter_errors

ROOT = tool.ROOT
LISTS = ROOT / "scripts/epf1_budgets"
PID = 4242
ULID = "01JC0GATEWAYW9EXAMP1E00001"
DIGEST = "ab" * 32


def make_store(directory: Path) -> None:
    """A stopped store with one Timeline of 5 Events, as the tool reads it."""
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(directory / "gateway.db")) as database, database:
        database.execute("CREATE TABLE timelines (id TEXT, fork_seq INTEGER, head_seq INTEGER)")
        database.execute("CREATE TABLE events (timeline_id TEXT, seq INTEGER)")
        database.execute("INSERT INTO timelines VALUES ('host', NULL, 5)")
        database.executemany("INSERT INTO events VALUES ('host', ?)", [(n,) for n in range(5)])


def add_events(database: Path, timeline: str, count: int, fork_seq: int | None = None) -> None:
    with contextlib.closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("INSERT INTO timelines VALUES (?, ?, ?)", (timeline, fork_seq, count))
        connection.executemany(
            "INSERT INTO events VALUES (?, ?)", [(timeline, n) for n in range(count)]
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
        if path == "/v1/timelines":
            return 201, {"id": ULID, "head": 0}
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
            forks = [{"state": "complete"}, {"state": self.member_state}]
            state = self.polled(path, "complete")
            return {"state": state, "horizon_ticks": self.horizon, "forks": forks}
        if "/members/" in path:
            return self.members[int(path.rsplit("/", 1)[1])]
        if path.startswith("/v1/me/exports/"):
            return {"state": "exported", "next_cursor": None, "member_count": len(self.members)}
        raise AssertionError(f"unexpected read {path}")


def drop_in(row: int) -> Path:
    prefix = "air-gapped-" if row % 2 == 0 else ""
    return ROOT / f"deploy/systemd/drop-ins/{prefix}local-erasure.conf"


class FakeHost(tool.Host):
    """A tool.Host over a temporary directory, with a fake systemd and Gateway."""

    def __init__(self, base: Path, row: int) -> None:
        super().__init__(base / "store", base / "proc", base / "cgroup")
        make_store(self.store)
        (self.store / "trust-state.db").write_bytes(b"trust")
        (self.store / "trust-state.db-wal").write_bytes(b"wal")
        (self.store / "stale").mkdir()
        (self.store / "stale/file").write_bytes(b"from the last run")
        self.prepared = base / "prepared"
        make_store(self.prepared)
        (self.prepared / "sub").mkdir()
        (self.prepared / "sub/file").write_bytes(b"x" * 10)
        (self.proc / str(PID)).mkdir(parents=True)
        (self.proc / "swaps").write_text("Filename Type Size Used Priority\n")
        (self.proc / str(PID) / "status").write_text("Name:\tg\nVmHWM:\t    2048 kB\n")
        (self.proc / str(PID) / "exe").write_bytes(b"binary")
        (self.cgroups / "system.slice/gw").mkdir(parents=True)
        (self.cgroups / "system.slice/gw/cgroup.procs").write_text(f"{PID}\n")
        units = base / "units"
        (units / f"{tool.SERVICE}.d").mkdir(parents=True)
        self.unit = units / tool.SERVICE
        shutil.copyfile(tool.AIR_GAPPED_UNIT if row % 2 == 0 else tool.LOCAL_UNIT, self.unit)
        self.drop_in = units / f"{tool.SERVICE}.d" / "local-erasure.conf"
        shutil.copyfile(drop_in(row), self.drop_in)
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
            "DropInPaths": str(self.drop_in),
        }
        self.calls: list[str] = []
        self.namespaces: set[int | None] = set()
        self.clock = 0.0
        self.monotonic = lambda: self.clock
        self.sleep = self.advance
        self.hook = lambda method, path: None
        self.health_failures = 1

    def advance(self, seconds: float) -> None:
        self.clock += seconds

    def systemctl(self, *arguments: str) -> str:
        self.calls.append(arguments[0])
        if arguments[0] == "start":
            self.state.update(ActiveState="active", MainPID=str(PID))
        elif arguments[0] == "stop":
            self.state.update(ActiveState="inactive", MainPID="0")
        names = arguments[-1].removeprefix("--property=").split(",")
        return "".join(f"{name}={self.state[name]}\n" for name in names if name in self.state)

    def request(self, namespace_pid, method, path, headers, body, timeout):
        self.namespaces.add(namespace_pid)
        if path == "/health":
            if self.health_failures:
                self.health_failures -= 1
                raise ConnectionRefusedError
            return 200, b"{}"
        self.hook(method, path)
        return self.gateway.answer(method, path, body)


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(os.path.realpath(temporary.name))

    def host(self, row: int) -> FakeHost:
        return FakeHost(self.base, row)

    def run_row(self, host: FakeHost, row: int, list_path: Path | None = None) -> dict:
        list_path = list_path or LISTS / ("live.json" if row <= 2 else "deterministic.json")
        return tool.run(host, list_path, row, host.prepared, self.base / "records", True)


class RunTests(Fixture):
    def test_every_row_with_a_list_passes(self) -> None:
        for row, requests, ticks in ((1, 20, 0), (2, 20, 0), (5, 11, 360), (6, 11, 360)):
            with self.subTest(row=row):
                shutil.rmtree(self.base, ignore_errors=True)
                self.base.mkdir()
                host = self.host(row)
                record = self.run_row(host, row)
                self.assertEqual("passed", record["status"], record["failure"])
                values = record["values"]
                self.assertEqual(2048 * 1024, values["memory_bytes"])
                self.assertEqual(sum(map(len, host.gateway.counted)), values["output_bytes"])
                self.assertEqual(ticks or requests, values["execution_steps"])
                self.assertEqual(ticks * 100 * 1_000_000, values["simulation_time_ns"])
                self.assertEqual(0, values["host_calls"])
                self.assertEqual(1, host.calls.count("start"))
                self.assertEqual(301 if ticks else 5, values["largest_timeline_events"])
                self.assertEqual({PID if row % 2 == 0 else None}, host.namespaces)
                self.assertEqual(b"trust", (host.store / "trust-state.db").read_bytes())
                self.assertEqual(b"wal", (host.store / "trust-state.db-wal").read_bytes())
                self.assertFalse((host.store / "stale").exists())
                self.assertEqual(tool.tree_size(host.store), values["storage_bytes"])
                written = list((self.base / "records").glob(f"row{row}-*.json"))
                self.assertEqual(record, json.loads(written[0].read_text()))

    def test_event_count_is_the_rows_added(self) -> None:
        host = self.host(1)
        record = self.run_row(host, 1)
        after = tool.database_counts(host.store)[0]
        self.assertEqual(after - 5, record["values"]["event_count"])
        self.assertGreater(record["values"]["event_count"], 0)

    def test_refusals_change_nothing(self) -> None:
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
            "never restored": lambda h: (h.prepared / "trust-state.db").write_bytes(b"x"),
            "neither a file": lambda h: (h.prepared / "link").symlink_to("/etc/passwd"),
            "answered no": lambda h: h.state.pop("FragmentPath"),
        }
        for message, change in cases.items():
            with self.subTest(message):
                shutil.rmtree(self.base, ignore_errors=True)
                self.base.mkdir()
                host = self.host(1)
                change(host)
                with self.assertRaisesRegex(tool.Refused, message):
                    self.run_row(host, 1)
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
                tool.run(host, *arguments)
        self.assertTrue((host.store / "stale/file").exists())

    def test_distribution_drop_ins_are_only_recorded(self) -> None:
        host = self.host(1)
        distribution = self.base / "units/service.d"
        distribution.mkdir()
        (distribution / "10-default.conf").write_text("[Service]\n")
        host.state["DropInPaths"] += f" {distribution / '10-default.conf'}"
        record = self.run_row(host, 1)
        self.assertEqual("passed", record["status"], record["failure"])
        self.assertEqual(2, len(record["identity"]["drop_in_sha256"]))

    def assert_failed(self, message: str, change, row: int = 1) -> dict:
        shutil.rmtree(self.base, ignore_errors=True)
        self.base.mkdir()
        host = self.host(row)
        change(host)
        record = self.run_row(host, row)
        self.assertEqual("failed", record["status"])
        self.assertRegex(record["failure"], message)
        self.assertIsNone(record["values"]["host_calls"])
        self.assertIsNone(record["values"]["event_count"])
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
            "VmHWM is missing": lambda h: (h.proc / str(PID) / "status").write_text("Name:g\n"),
            "did not stop cleanly": lambda h: h.state.update(ExecMainStatus="1"),
            "did not stop cleanly.*'ExecMainCode': '0'": lambda h: h.state.update(ExecMainCode="0"),
            "no main process": at_start(MainPID="0"),
            "did not answer /health": lambda h: setattr(h, "health_failures", 10**9),
        }.items():
            with self.subTest(message):
                self.assert_failed(message, change)

    def test_incomplete_members_and_endless_polls_fail(self) -> None:
        for message, change in {
            "fork-complete: /state is 'incomplete'": lambda h: setattr(
                h.gateway, "fork_state", "incomplete"
            ),
            "ensemble-complete: /forks/1/state": lambda h: setattr(
                h.gateway, "member_state", "failed"
            ),
            "no terminal state": lambda h: setattr(h.gateway, "fork_state", "forking"),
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


class ReplayFormatTests(Fixture):
    """Rows 3 and 4 have no list yet: the format must still express them."""

    def replay_list(self) -> Path:
        plan = json.loads((LISTS / "live.json").read_text())
        plan["steps"] = [
            {
                "id": "page",
                "method": "GET",
                "path": "/v1/me/exports/e",
                "status": 200,
                "capture": {"member_count": "/member_count"},
            },
            {
                "id": "member",
                "method": "GET",
                "path": "/v1/me/exports/e/members/${index}",
                "status": 200,
                "for_each_index": "member_count",
            },
            {
                "id": "replay",
                "method": "GET",
                "path": "/v1/forks/replay",
                "status": 200,
                "until": {"pointer": "/state", "terminal": ["complete", "failed"]},
                "replayed_timeline": "${timeline}",
            },
        ]
        chosen = str(drop_in(3).relative_to(ROOT))
        plan["rows"] = {"3": {"drop_ins": [chosen], "variables": {}}}
        directory = self.base / "lists"
        directory.mkdir()
        shutil.copy(LISTS / "setup-store.sh", directory)
        (directory / "replay.json").write_text(json.dumps(plan))
        return directory / "replay.json"

    def test_events_folded_come_from_the_frozen_exp1_member(self) -> None:
        vectors = json.loads(
            (ROOT / "crates/pos-runtime/src/subject_export/export_v2_vectors.json").read_text()
        )
        member = next(
            bytes.fromhex(record["bytes"])
            for record in vectors["records"]
            if record["record"] == "EXP1" and tool.replay_records(bytes.fromhex(record["bytes"]))
        )
        entries = tool.replay_records(member)
        timeline, events = next(iter(entries.items()))
        self.assertRegex(timeline, r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
        plan = self.replay_list()
        document = json.loads(plan.read_text())
        document["variables"]["timeline"] = timeline
        plan.write_text(json.dumps(document))
        for outcome, failure in (("verified-exact", None), ("diverged", "the Replay ended")):
            with self.subTest(outcome):
                shutil.rmtree(self.base / "host", ignore_errors=True)
                host = FakeHost(self.base / "host", 3)
                host.gateway.members = [b"manifest", member]
                replay = {"state": "complete", "verification_outcome": outcome}
                original = host.gateway.read
                host.gateway.read = lambda path: (
                    replay if path == "/v1/forks/replay" else original(path)
                )
                record = self.run_row(host, 3, plan)
                if failure:
                    self.assertIn(failure, record["failure"])
                else:
                    self.assertEqual("passed", record["status"], record["failure"])
                    self.assertEqual(events, record["values"]["execution_steps"])
        with self.assertRaisesRegex(tool.RunFailed, "no Timeline"):
            workload = tool.Workload(json.loads(plan.read_text()), 3, mock.Mock())
            step = {"id": "replay", "replayed_timeline": "absent"}
            workload.read(step, {"state": "complete", "verification_outcome": "verified-exact"})

    def test_cbor_outside_the_subset_is_refused(self) -> None:
        for data in (b"\xa0", b"\x1c", b"\xf9\x00\x00"):
            with self.subTest(data), self.assertRaisesRegex(tool.RunFailed, "CBOR"):
                tool.cbor_item(data)
        self.assertEqual(([None, True, 300], 6), tool.cbor_item(b"\x83\xf6\xf5\x19\x01\x2c"))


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
        for name in ("live", "deterministic"):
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
        appended = [s for s in live["steps"] if s["path"].startswith("/v1/timelines/${timeline}/")]
        writes = [s for s in appended if s["method"] == "POST"]
        self.assertEqual(live["claimed_maxima"]["timeline_events"], len(writes))

    def test_lists_and_setup_script_name_the_same_entities(self) -> None:
        script = (LISTS / "setup-store.sh").read_text()
        for name in ("live", "deterministic"):
            variables = json.loads((LISTS / f"{name}.json").read_text())["variables"]
            self.assertIn(f'actor_entity_ids = ["{variables["actor"]}"]', script)
            self.assertIn(f'governance_record_id = "{variables["governance"]}"', script)
            self.assertIn(f'bodies = ["{variables["body"]}"]', script)
        subprocess.run(["bash", "-n", str(LISTS / "setup-store.sh")], check=True)

    def test_rows_use_the_shipped_unit_and_drop_in_of_their_mode(self) -> None:
        for name in ("live", "deterministic"):
            for row, chosen in json.loads((LISTS / f"{name}.json").read_text())["rows"].items():
                with self.subTest(list=name, row=row):
                    mode = "air-gapped" if tool.air_gapped(int(row)) else "local"
                    unit = tool.AIR_GAPPED_UNIT if mode == "air-gapped" else tool.LOCAL_UNIT
                    paths = [ROOT / path for path in chosen["drop_ins"]]
                    self.assertEqual([drop_in(int(row))], paths)
                    for text in (unit.read_text(), paths[0].read_text()):
                        self.assertIn(f"--profile gateway-mode-{mode}-v1 ", text)
                        self.assertNotIn("fork-", text)
                    self.assertIn("--require-local-erasure", paths[0].read_text())

    def test_hard_caps_match_the_source(self) -> None:
        source = (ROOT / "crates/pos-conformance/src/profile_contract.rs").read_text()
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
        "format": 1,
        "row": row,
        "started_at": f"{run}",
        "status": "passed",
        "failure": None,
        "identity": identity,
        "values": {**measured, **values},
    }


def runs(count: int = 5, rows=(1, 2, 5, 6), **values) -> list[dict]:
    return [record(row, run, **values) for row in rows for run in range(count)]


class SummaryTests(unittest.TestCase):
    def test_ceilings(self) -> None:
        records = runs(simulation_time_ns=7)
        records[0]["values"]["memory_bytes"] = 3 * tool.MIB + 1
        chosen = tool.summarize(records)["ceilings"]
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
            "unknown record format": changed(0, ["format"], 2),
            "failed: boom": [
                {**item, "status": "failed", "failure": "boom"} for item in runs()
            ],
            "unread values: memory_bytes": changed(0, ["values", "memory_bytes"], None),
            "host_calls is not 0": changed(0, ["values", "host_calls"], 1),
            "row 1 has 4 runs, not 5": runs()[1:],
            "binary_sha256 differs": changed(0, ["identity", "binary_sha256"], "b"),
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
            connection.execute("INSERT INTO events VALUES ('host', 5)")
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
            preliminary = self.base / "preliminary.json"
            preliminary.write_text(json.dumps(record(1, 0)))
            five = [str(preliminary)] * 5
            with contextlib.redirect_stdout(io.StringIO()) as summary:
                self.assertEqual(0, tool.main(["summarize", *five]))
            chosen.write_text(summary.getvalue())
            self.assertEqual(0, tool.main(["summarize", "--ceilings", str(chosen), *five, *five]))
        self.assertIn("row 1: passed", output.getvalue())
        self.assertIn("refused: restoring replaces", output.getvalue())


if __name__ == "__main__":
    unittest.main()
