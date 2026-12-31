#!/usr/bin/env python3
"""Tests for the release acceptance program, with fakes for systemd, the Gateway and the client."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from signal import SIGHUP, SIGTERM, getsignal, raise_signal
from unittest import mock

import collect_host_facts as facts
import epf1_acceptance_tool as acceptance
import epf1_budget_tool as tool
import epf1_parity_tool as parity
from test_collect_host_facts import FakeHost as FactsHost

ROOT = acceptance.ROOT
PID = 4242
START = 1_800_000_000
MACHINE_ID = "1a" * 16
UNIT_DIRECTORY = "/usr/lib/systemd/system"
DROP_IN = f"/etc/systemd/system/{tool.SERVICE}.d/local-erasure.conf"
NET = {
    "dev": "Inter-|   Receive\n face |bytes\n    lo: 10 1\n",
    "route": "Iface Destination\n",
    "ipv6_route": "0000 80 0000 00 0000 00000100 00000001 00000000 80200001 lo\n",
    "if_inet6": "0001 01 80 10 80 lo\n",
    "fib_trie": "Main:\n  127.0.0.0\n",
    "igmp": "Idx Device\n1 lo : 1\n",
    "igmp6": "1 lo ff02\n",
}


class ApprovedFacts(FactsHost):
    """The collector's host, with network files that name interfaces."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.put("/etc/os-release", "ID=ubuntu\n")
        self.put("/proc/meminfo", "MemTotal: 8 kB\nSwapTotal: 0 kB\n")
        self.put("/proc/sys/net/ipv6/conf", "")
        for name, text in NET.items():
            self.put(f"/proc/42/net/{name}", text)
        self.put("/proc/42/status", "".join(f"{name}:\t0\n" for name in facts.STATUS_LINES))
        self.put(facts.PROGRAM, "program")
        self.answers[facts.COMMANDS["swap"]] = (0, "NAME TYPE SIZE USED PRIO\n/s file 2G 0B -2\n")


class CheckedHost(acceptance.Host):
    """A host for ``describe`` and ``check``."""

    def __init__(self, base: Path) -> None:
        super().__init__(base / "store", base / "proc", base / "cgroup", base / "root")
        self.facts = ApprovedFacts(base / "root")
        self.machine_id = base / "machine-id"
        self.machine_id.write_text(f"{MACHINE_ID}\n")
        self.units = {
            tool.SERVICE: [f"{UNIT_DIRECTORY}/{tool.SERVICE}", DROP_IN],
            acceptance.ADVANCE: [f"{UNIT_DIRECTORY}/{acceptance.ADVANCE}"],
        }
        for paths in self.units.values():
            for path in paths:
                self.facts.put(path, f"[Service]\n# {path}\n")
        self.reload = "no"
        self.pid = "0"

    def systemctl(self, *arguments: str) -> str:
        if arguments[0] == "list-unit-files":
            return "".join(f"{name} static -\n" for name in self.units)
        if arguments[1] == tool.SERVICE and arguments[2] == "--property=MainPID":
            return f"MainPID={self.pid}\n"
        fragment, *drop_ins = self.units[arguments[1]]
        return (
            f"FragmentPath={fragment}\nDropInPaths={' '.join(drop_ins)}\n"
            f"NeedDaemonReload={self.reload}\n"
        )

    def running(self, program: str) -> None:
        self.pid = str(PID)
        (self.proc / self.pid).mkdir(parents=True, exist_ok=True)
        (self.proc / self.pid / "exe").write_text(program)


class Temporary(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()


class CheckTests(Temporary):
    def setUp(self) -> None:
        super().setUp()
        self.host = CheckedHost(self.base)
        self.approved = acceptance.describe(self.host, "air-gapped")

    def assert_differs(self, *expected: str) -> None:
        self.assertEqual(list(expected), acceptance.check(self.host, self.approved))

    def command(self, *arguments: str) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = acceptance.main(list(arguments), self.host)
        return code, output.getvalue()

    def test_the_host_of_the_description_is_accepted(self) -> None:
        self.assert_differs()
        # What changes from one read to the next is not compared.
        for name in ("collected_at", "clock"):
            self.host.facts.answers[facts.COMMANDS[name]] = (0, "later\n")
        self.host.facts.answers[facts.COMMANDS["swap"]] = (
            0, "NAME TYPE SIZE USED PRIO\n/s file 2G 9M -2\n"
        )
        self.host.facts.put("/proc/42/net/dev", NET["dev"].replace("10 1", "99 7"))
        self.host.running("program")
        self.assert_differs()
        self.assertEqual(["lo"], self.approved["facts"]["net_dev"])
        self.assertEqual([], self.approved["facts"]["net_route"])
        self.assertNotIn("net_fib_trie", self.approved["facts"])

    def test_each_difference_is_refused_by_its_name(self) -> None:
        unit = f"{UNIT_DIRECTORY}/{tool.SERVICE}"
        added = f"/etc/systemd/system/{tool.SERVICE}.d/zz.conf"
        self.host.facts.put(facts.PROGRAM, "another program")
        self.assert_differs(f"the program {facts.PROGRAM}: not the approved one")
        self.host.facts.put(facts.PROGRAM, "program")
        self.host.running("replaced while running")
        self.assert_differs(f"the running program of {tool.SERVICE}: not the approved one")
        self.host.pid = "0"
        self.host.machine_id.write_text(f"{'2b' * 16}\n")
        self.assert_differs("the machine: not the approved one")
        self.host.machine_id.write_text(f"{MACHINE_ID}\n")
        self.host.facts.put(unit, "[Service]\nPrivateNetwork=no\n")
        self.assert_differs(f"unit file {unit}: differs from the approved record")
        self.host.facts.path(unit).unlink()
        self.assert_differs(f"unit file {unit}: can't be read")
        self.host.facts.put(unit, f"[Service]\n# {unit}\n")
        self.host.facts.put(added, "[Service]\n")
        self.host.units[tool.SERVICE].append(added)
        self.assert_differs(f"unit file {added}: on this host, not in the approved record")
        del self.host.units[tool.SERVICE][-2:]
        self.assert_differs(f"unit file {DROP_IN}: in the approved record, not on this host")
        self.host.units[tool.SERVICE].append(DROP_IN)
        self.host.reload = "yes"
        self.assert_differs(
            f"unit {acceptance.ADVANCE}: changed since systemd loaded it",
            f"unit {tool.SERVICE}: changed since systemd loaded it",
        )

    def test_each_changed_fact_is_refused_by_its_name(self) -> None:
        for name, change in (
            ("uname", lambda: self.host.facts.answers.update(
                {facts.COMMANDS["uname"]: (0, "another kernel\n")})),
            ("swap", lambda: self.host.facts.answers.update(
                {facts.COMMANDS["swap"]: (0, "NAME TYPE SIZE\n/t file 4G\n")})),
            ("net_dev", lambda: self.host.facts.put(
                "/proc/42/net/dev", NET["dev"] + "  eth0: 1 1\n")),
            ("net_route", lambda: self.host.facts.put(
                "/proc/42/net/route", NET["route"] + "eth0 0\n")),
        ):
            with self.subTest(name):
                self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
                change()
                self.assert_differs(f"fact {name}: differs from the approved record")
        self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
        self.host.facts.answers[facts.COMMANDS["uname"]] = (1, "")
        self.assert_differs("fact uname: can't be read")
        approved = copy.deepcopy(self.approved)
        del approved["facts"]["uname"]
        approved["facts"]["gone"] = "x"
        self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
        self.approved = approved
        self.assert_differs(
            "fact gone: in the approved record, not on this host",
            "fact uname: on this host, not in the approved record",
        )

    def test_the_command_line_accepts_and_refuses(self) -> None:
        target = self.base / "approved.json"
        described = ("describe", "--mode", "air-gapped", "--out", str(target))
        self.assertEqual((0, ""), self.command(*described))
        checked = ("check", "--approved", str(target))
        self.assertEqual((0, "this host is as approved\n"), self.command(*checked))
        self.host.facts.put(facts.PROGRAM, "another program")
        code, output = self.command(*checked)
        self.assertEqual(1, code)
        self.assertIn(f"the program {facts.PROGRAM}: not the approved one", output)
        self.assertIn("refused: this host differs", output)
        for change in (
            {"format": 2},
            {"mode": "other"},
            {"units": []},
            {"facts": []},
            {"note": "approved"},
        ):
            target.write_text(json.dumps({**self.approved, **change}))
            with self.subTest(change):
                code, output = self.command(*checked)
                self.assertEqual(2, code)
                self.assertIn("not an approved record", output)
        for text in ("{", "5"):
            target.write_text(text)
            with self.subTest(text):
                self.assertEqual(2, self.command(*checked)[0])

    def test_a_host_that_cannot_be_read_is_not_described(self) -> None:
        self.host.facts.answers[facts.COMMANDS["uname"]] = (1, "")
        self.host.facts.path(DROP_IN).unlink()
        self.host.facts.path(facts.PROGRAM).unlink()
        self.host.reload = "yes"
        code, output = self.command("describe", "--mode", "local", "--out", str(self.base / "a"))
        self.assertEqual(1, code)
        for message in (
            "can't be read: fact uname",
            f"can't be read: unit file {DROP_IN}",
            f"can't be read: the program {facts.PROGRAM}",
            f"changed since systemd loaded it: {tool.SERVICE}",
        ):
            self.assertIn(message, output)
        self.assertFalse((self.base / "a").exists())
        self.host.units = {}
        with self.assertRaisesRegex(tool.RunFailed, "any Gateway unit"):
            acceptance.describe(self.host, "local")


def make_store(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(directory / tool.DATABASE)) as database, database:
        database.execute("CREATE TABLE timelines (id TEXT)")
        database.execute("CREATE TABLE events (id TEXT)")
    (directory / parity.KEY_FILE).write_bytes(b"keys")
    (directory / acceptance.GENESIS).write_bytes(b"genesis")


def insert(store: Path, table: str) -> None:
    with contextlib.closing(sqlite3.connect(store / tool.DATABASE)) as database, database:
        database.execute(f"INSERT INTO {table} VALUES ('x')")


def answered(status: int, code: str | None = None, **members) -> tuple[int, dict]:
    return status, {**members, **({"code": code} if code else {})}


class GatewayHost(acceptance.Host):
    """A host whose systemd, Gateway and client behave as the release does.

    ``faults`` names the ways in which it does not.
    """

    def __init__(self, base: Path, mode: str) -> None:
        super().__init__(base / "store", base / "proc", base / "cgroup", base / "root")
        self.mode = mode
        self.margin = acceptance.DRIFT_MARGIN[mode]
        self.row = parity.plans_of(mode)["replay"][1]
        self.faults: set[str] = set()
        make_store(self.store)
        (self.store / "trust-state.db").write_bytes(b"trust")
        self.prepared = base / "prepared"
        make_store(self.prepared)
        self.machine_id = base / "machine-id"
        self.machine_id.write_text(f"{MACHINE_ID}\n")
        (self.proc / str(PID)).mkdir(parents=True)
        (self.proc / str(PID) / "exe").write_bytes(b"binary")
        (self.cgroups / "gw").mkdir(parents=True)
        (self.cgroups / "gw/cgroup.procs").write_text(f"{PID}\n")
        units = base / "units"
        self.drop_ins = units / f"{tool.SERVICE}.d"
        self.drop_ins.mkdir(parents=True)
        self.unit = units / tool.SERVICE
        shutil.copyfile(tool.AIR_GAPPED_UNIT if self.row % 2 == 0 else tool.LOCAL_UNIT, self.unit)
        plan = parity.plans_of(mode)["replay"][0]
        for name in plan["rows"][str(self.row)]["drop_ins"]:
            target = Path(name).name.removeprefix("air-gapped-")
            shutil.copyfile(ROOT / name, self.drop_ins / target)
        self.scratch = base / "scratch"
        closure = self.facts.path(acceptance.CLOSURE)
        closure.mkdir(parents=True)
        self.closure_other = base / "closure-other"
        self.closure_other.mkdir()
        for folder, label in ((closure, "approved"), (self.closure_other, "other")):
            (folder / "manifest.json").write_text(label)
            (folder / "evaluator").write_text("evaluator")
            (folder / "evaluator").chmod(0o755)
        self.clock = 0.0
        self.monotonic = lambda: self.clock
        self.sleep = self.pass_time
        self.now = lambda: START + self.clock
        self.python = (3, 12)
        self.state = {"ActiveState": "inactive", "MainPID": "0", "NRestarts": "0"}
        self.lines: dict[str, list[str]] = {}
        self.installed = None
        self.registered = False
        self.stored: dict[str, tuple[int, dict]] = {}
        self.calls: list[tuple] = []
        self.commands: list[list[str]] = []
        self.owned: list[tuple] = []
        self.namespaces: set[int | None] = set()
        self.hook = lambda path: None

    def pass_time(self, seconds: float) -> None:
        self.clock += seconds

    def own(self, path: Path, owner: int, group: int) -> None:
        self.owned.append((path.name, owner))

    def journal(self, unit: str) -> str:
        return "\n".join([] if "silent" in self.faults else self.lines.get(unit, []))

    # systemd

    def systemctl(self, *arguments: str) -> str:
        self.calls.append(arguments)
        command = arguments[0]
        if command == "show":
            drop_ins = " ".join(str(path) for path in sorted(self.drop_ins.iterdir()))
            shown = {
                **self.state,
                "ControlGroup": "/gw",
                "FragmentPath": str(self.unit),
                "DropInPaths": drop_ins,
                "NeedDaemonReload": "no",
            }
            return "".join(f"{name}={value}\n" for name, value in shown.items())
        if command == "reset-failed":
            raise subprocess.CalledProcessError(1, "reset-failed")
        if command == "stop":
            self.state.update(ActiveState="inactive", MainPID="0")
        elif command == "start":
            {
                acceptance.PROVISION: self.provision,
                acceptance.ADVANCE: self.advance,
                tool.SERVICE: self.serve,
            }[arguments[1]]()
        return ""

    def provision(self) -> None:
        self.installed = None
        self.stored = {}
        (self.store / "trust-state.db").write_bytes(b"trust")

    def advance(self) -> None:
        name = (self.store / acceptance.SUCCESSOR).read_text()
        refusal = None
        if name == "stale" and self.installed and "stale-accepted" not in self.faults:
            refusal = f"{acceptance.STALE}. The TPS1 is not confirmed as installed"
        if name == "expired" and self.expired() and "expired-accepted" not in self.faults:
            refusal = acceptance.EXPIRED
        if name in self.faults:
            refusal = "another reason"
        if refusal:
            self.lines[acceptance.ADVANCE] = [f"Error: {refusal}"]
            raise subprocess.CalledProcessError(1, "systemctl start")
        self.installed = name

    def expired(self) -> bool:
        return self.now() >= self.valid_through - self.margin

    def override(self) -> str:
        path = self.drop_ins / acceptance.OVERRIDE
        return path.read_text() if path.exists() else ""

    def serve(self) -> None:
        override = self.override()
        refusal = None
        if "PrivateNetwork=no" in override and "serves-interface" not in self.faults:
            refusal = f"air-gapped-no-route refused the Air-Gapped mode: {acceptance.INTERFACE}"
        if "CAP_NET_ADMIN" in override and "serves-capability" not in self.faults:
            refusal = f"air-gapped-no-route refused the Air-Gapped mode: {acceptance.CAPABILITY}"
        mismatched = False
        if "--bundle" in override:
            folder = self.scratch / "closure"
            if not (folder / "evaluator").exists() and "serves-missing" not in self.faults:
                refusal = f"{acceptance.BUNDLE} evaluator: missing"
            mismatched = (folder / "manifest.json").read_text() != "approved"
        if refusal:
            self.state.update(ActiveState="failed", MainPID="0")
            self.lines[tool.SERVICE] = [f"Error: {refusal}"]
            return
        refused = self.installed == "revoked" and "registers-revoked" not in self.faults
        refused |= mismatched and "registers-mismatch" not in self.faults
        self.registered = not refused
        line = acceptance.ACTIVE if self.registered else acceptance.INACTIVE.format(self.mode)
        self.lines[tool.SERVICE] = [f"piglor-gateway: {line}"]
        self.state.update(ActiveState="active", MainPID=str(PID))

    # The Gateway

    def exchange(self, namespace_pid, method, path, headers, body, timeout):
        self.namespaces.add(namespace_pid)
        self.hook(path)
        if self.state["ActiveState"] != "active":
            raise OSError("nothing answers")
        status, document = self.route(method, path, headers, json.loads(body or b"{}"))
        return status, {}, json.dumps(document).encode()

    def route(self, method: str, path: str, headers: dict, body: dict) -> tuple[int, dict]:
        if path == "/health":
            return answered(200)
        if path == "/v1/timelines":
            insert(self.store, "timelines")
            return answered(201, id="T")
        key = headers["Idempotency-Key"]
        if key in self.stored:
            if "retry-differs" in self.faults:
                return answered(201, seq=99)
            return self.stored[key]
        if "busy" in self.faults:
            self.faults.remove("busy")
            return 503, {"code": "temporarily-unavailable", "retryable": True}
        revoked = self.installed == "revoked" and "ignores-revocation" not in self.faults
        expired = self.installed == "expired" and self.expired() and "ignores-expiry" not in self.faults
        if not self.registered:
            return self.refuse(400, "unsupported-version")
        if revoked or expired:
            return self.refuse(409, "incompatible-profile")
        insert(self.store, "events")
        self.stored[key] = answered(201, seq=len(self.stored) + 1)
        return self.stored[key]

    def refuse(self, status: int, code: str) -> tuple[int, dict]:
        if "writes-when-refusing" in self.faults:
            insert(self.store, "events")
        return answered(status, code)

    # The client

    def execute(self, command: list[str], environment: dict) -> subprocess.CompletedProcess:
        self.commands.append(command)
        at = next(i for i, each in enumerate(command) if each.endswith("pigloros.py"))
        words = command[at + 1 : command.index("--actor")]
        step = words[0] if words[0] == "golden-path" else f"{words[0]} {words[1]}"
        data = {
            "session show": {},
            "timeline create": {"id": "T"},
            "action timeline": {},
            "export create": {"operation_id": "E"},
            "export get": {"repro_manifest": {"digest": "ab" * 32}},
            "replay create": {},
            "replay get": {
                "verification_outcome": "diverged"
                if "diverged" in self.faults
                else "verified-exact"
            },
            "golden-path": None,
        }[step]
        printed = [{"operation": step, "data": data, "replay_id": "R"}]
        code = 0
        if step == "golden-path":
            failed = "golden-failed" in self.faults
            problem = {"status": 409, "code": "incompatible-profile", "detail": "not recorded"}
            row = {"step": "preference", "status": "refused" if failed else "done", "id": "P"}
            printed = [
                {"operation": "createPreference", "step": "preference", "ok": False,
                 "problem": problem},
                {"operation": "goldenPath",
                 "data": {"outcome": "failed" if failed else "complete", "steps": [row]}},
            ]
            code = 9 if failed else 0
        if step in self.faults:
            printed, code = [{"operation": step, "ok": False, "problem": {"code": "x"}}], 3
        text = "\n".join(json.dumps(each, indent=2) for each in printed)
        return subprocess.CompletedProcess(command, code, text + "\n", "")


class RunTests(Temporary):
    def host(self, mode: str = "local") -> GatewayHost:
        host = GatewayHost(Path(tempfile.mkdtemp(dir=self.base)), mode)
        host.valid_through = START + acceptance.DRIFT_MARGIN[mode] + 90
        return host

    def successors(self, host: GatewayHost, **changes) -> Path:
        folder = Path(tempfile.mkdtemp(dir=self.base))
        document = {"format": 1}
        for name in ("revoked", "stale", "expired"):
            (folder / f"{name}.tps1").write_text(name)
            document[name] = {"file": f"{name}.tps1"}
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(host.valid_through))
        document["expired"]["valid_through"] = stamp
        target = folder / "successors.json"
        target.write_text(json.dumps({**document, **changes}))
        return target

    def run_host(self, host: GatewayHost, **changes) -> dict:
        arguments = {
            "host": host,
            "mode": host.mode,
            "prepared": host.prepared,
            "successors": self.successors(host),
            "closure_other": host.closure_other,
            "records": self.base / "records",
            "replace_store": True,
            "origin": "release-host",
        }
        return acceptance.run(**{**arguments, **changes})

    def assert_left_clean(self, host: GatewayHost) -> None:
        self.assertEqual([acceptance.GENESIS], sorted(path.name for path in host.store.iterdir()))
        self.assertFalse((host.drop_ins / acceptance.OVERRIDE).exists())
        self.assertFalse(host.scratch.exists())
        self.assertEqual("inactive", host.state["ActiveState"])

    def test_both_modes_pass_and_leave_the_host_clean(self) -> None:
        for mode, names, namespace in (
            ("local", 4, {None}),
            ("air-gapped", 8, {PID}),
        ):
            host = self.host(mode)
            host.faults.add("busy")
            record = self.run_host(host)
            with self.subTest(mode):
                self.assertEqual(("passed", None), (record["status"], record["failure"]), record)
                self.assertEqual(names, len(record["cases"]))
                self.assertEqual(namespace, host.namespaces)
                self.assert_left_clean(host)
                self.assertEqual(tool.digest(host.proc / str(PID) / "exe"), record["binary_sha256"])
                self.assertIn(("trust-policy-successor.tps1", host.prepared.stat().st_uid), host.owned)
                saved = [tool.load(path) for path in (self.base / "records").glob(f"*-{mode}-*")]
                self.assertEqual([record], saved)

    def test_the_record_holds_what_was_seen_and_no_answer(self) -> None:
        record = self.run_host(self.host())
        revoked = record["cases"]["revoked-successor"]["steps"]
        self.assertIn(
            {"step": "new action", "status": 409, "code": "incompatible-profile", "written": False},
            revoked,
        )
        self.assertIn({"step": "exact retry", "status": 201, "same_answer": True}, revoked)
        self.assertIn(
            {"step": "serve", "journal": "piglor-gateway: " + acceptance.INACTIVE.format("local")},
            revoked,
        )
        client = record["client"]["steps"]
        walk = next(each for each in client if each["step"] == "golden-path")
        self.assertEqual([{"step": "preference", "status": "done"}], walk["steps"])
        self.assertEqual("complete", walk["outcome"])
        self.assertEqual(
            [{"step": "preference", "operation": "createPreference", "status": 409,
              "code": "incompatible-profile"}],
            walk["refused"],
        )
        self.assertNotIn("not recorded", json.dumps(record))

    def test_the_client_runs_as_nobody_in_the_namespace(self) -> None:
        for mode, prefix in (("local", "setpriv"), ("air-gapped", "nsenter")):
            host = self.host(mode)
            self.run_host(host)
            with self.subTest(mode):
                first = host.commands[0]
                self.assertEqual(prefix, first[0])
                self.assertIn("--reuid=65534", first)
                self.assertIn("-I", first)
                self.assertEqual(mode == "air-gapped", str(PID) in first)
                self.assertEqual(8, len(host.commands))

    def assert_case_fails(self, mode: str, fault: str, case: str, message: str) -> None:
        host = self.host(mode)
        host.faults.add(fault)
        record = self.run_host(host)
        entry = record["client"] if case == "client" else record["cases"][case]
        self.assertEqual("failed", entry["status"], entry)
        self.assertIn(message, entry["failure"])
        self.assertEqual("failed", record["status"])
        self.assertIn(case, record["failure"])
        self.assert_left_clean(host)

    def test_each_trust_refusal_that_does_not_happen_fails(self) -> None:
        for fault, case, message in (
            ("ignores-revocation", "revoked-successor", "new action: observed"),
            ("ignores-revocation", "stale-successor", "new action: observed"),
            ("ignores-expiry", "expired-successor", "new action: observed"),
            ("writes-when-refusing", "revoked-successor", "'written': True"),
            ("retry-differs", "revoked-successor", "'same_answer': False"),
            ("registers-revoked", "revoked-successor", "did not say 'registration is inactive"),
            ("revoked", "revoked-successor", "'advance': 'refused'"),
            ("stale-accepted", "stale-successor", "advance stale: observed"),
            ("expired-accepted", "expired-file", "advance expired: observed"),
            ("silent", "expired-successor", "serve: piglor-gateway.service did not say"),
        ):
            with self.subTest(fault=fault, case=case):
                self.assert_case_fails("local", fault, case, message)

    def test_a_refusal_for_another_reason_fails(self) -> None:
        for fault, case in (("stale", "stale-successor"), ("expired", "expired-file")):
            with self.subTest(case):
                self.assert_case_fails("local", fault, case, "but ['Error: another reason']")

    def test_each_air_gapped_refusal_that_does_not_happen_fails(self) -> None:
        for fault, case, message in (
            ("serves-interface", "extra-interface", "'state': 'active'"),
            ("serves-capability", "extra-capability", "'state': 'active'"),
            ("serves-missing", "closure-missing", "'state': 'active'"),
            ("registers-mismatch", "closure-mismatch", "did not say 'registration is inactive"),
        ):
            with self.subTest(fault):
                self.assert_case_fails("air-gapped", fault, case, message)

    def test_each_client_failure_fails(self) -> None:
        for fault, message in (
            ("diverged", "replay verdict"),
            ("golden-failed", "golden_path: RunFailed: the client's golden-path ended with exit 9"),
            ("export get", "replay: RunFailed: the client's export get ended with exit 3"),
        ):
            with self.subTest(fault):
                self.assert_case_fails("local", fault, "client", message)

    def test_the_walkthrough_runs_after_a_failed_replay(self) -> None:
        host = self.host()
        host.faults.add("timeline create")
        record = self.run_host(host)
        steps = [each["step"] for each in record["client"]["steps"] if "exit" in each]
        self.assertEqual(["session show", "timeline create", "golden-path"], steps)

    def test_a_closure_drop_in_without_a_bundle_fails(self) -> None:
        host = self.host("air-gapped")
        (host.drop_ins / "positive-registration.conf").write_text("[Service]\nExecStart=/x\n")
        cases = acceptance.Run(host, host.mode, host.prepared, {}, host.closure_other)
        cases.drop_ins = [host.drop_ins / "positive-registration.conf"]
        with self.assertRaisesRegex(tool.RunFailed, "does not serve"):
            cases.bundled(host.closure_other)

    def test_a_changed_program_fails_the_next_case(self) -> None:
        host = self.host()

        def replace(path: str) -> None:
            (host.proc / str(PID) / "exe").write_bytes(b"replaced" + str(host.clock).encode())

        host.hook = replace
        record = self.run_host(host)
        failures = [entry["failure"] for entry in record["cases"].values() if entry["failure"]]
        self.assertTrue(any("the program changed" in failure for failure in failures), record)

    def test_each_unfit_host_or_input_is_refused(self) -> None:
        def refused(message: str, host: GatewayHost, **changes) -> None:
            before = tool.tree_digest(host.store)
            with self.assertRaisesRegex(tool.Refused, message):
                self.run_host(host, **changes)
            self.assertEqual(before, tool.tree_digest(host.store))

        host = self.host()
        host.python = (3, 11)
        refused("Python 3.12", host)
        host = self.host()
        (host.drop_ins / "extra.conf").write_text("[Service]\n")
        refused("not exactly", host)
        host = self.host()
        refused("pass --replace-store", host, replace_store=False)
        for name in (parity.KEY_FILE, acceptance.GENESIS):
            host = self.host()
            (host.prepared / name).unlink()
            refused(f"holds no {name}", host)
        host = self.host()
        refused("outside", host, records=host.store / "records")
        for valid_through in (START - 1, START + acceptance.MAX_WAIT + 60):
            host = self.host()
            host.valid_through = valid_through
            refused("sign a new one", host)
        host = self.host("air-gapped")
        refused("another whole closure", host, closure_other=None)
        refused("another whole closure", host, closure_other=self.base)
        host = self.host()
        for changes, message in (
            ({"format": 2}, "not a successor list"),
            ({"extra": {}}, "not a successor list"),
            ({"stale": {"file": "stale.tps1", "key": "x"}}, "stale names"),
            ({"revoked": {"file": "gone.tps1"}}, "there is no file"),
            ({"expired": {"file": "expired.tps1", "valid_through": "soon"}}, "soon"),
        ):
            refused(message, host, successors=self.successors(host, **changes))
        refused("No such file", host, successors=self.base / "gone.json")

    def command(self, host: GatewayHost) -> tuple[int, str]:
        output = io.StringIO()
        arguments = ["run", "--mode", host.mode, "--prepared", str(host.prepared)]
        arguments += ["--successors", str(self.successors(host))]
        arguments += ["--records", str(self.base / "records"), "--replace-store"]
        arguments += ["--origin", "ci"]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = acceptance.main(arguments, host)
        return code, output.getvalue()

    def test_the_command_line_runs_and_reports(self) -> None:
        code, output = self.command(self.host())
        self.assertEqual(0, code, output)
        self.assertIn("revoked-successor: passed\n", output)
        self.assertIn("client: passed\nlocal: passed\n", output)
        host = self.host()
        host.faults.add("diverged")
        code, output = self.command(host)
        self.assertEqual(1, code, output)
        self.assertIn("local: failed failed: client", output)
        host = self.host()
        host.python = (3, 11)
        self.assertEqual((2, "refused: Python 3.12 or newer is needed\n"), self.command(host))

    def test_a_signal_still_cleans_up_and_leaves_a_failed_record(self) -> None:
        for number in (SIGTERM, SIGHUP):
            before = getsignal(number)
            host = self.host()

            def stop(path: str, number=number, host=host) -> None:
                host.hook = lambda _: None
                raise_signal(number)

            host.hook = stop
            shutil.rmtree(self.base / "records", ignore_errors=True)
            code, output = self.command(host)
            with self.subTest(number):
                self.assertEqual((1, "interrupted\n"), (code, output))
                self.assert_left_clean(host)
                record = tool.load(next((self.base / "records").glob("*.json")))
                self.assertEqual(("failed", "interrupted"), (record["status"], record["failure"]))
                self.assertEqual(before, getsignal(number))

    def test_a_failed_removal_fails_the_run(self) -> None:
        host = self.host()
        with mock.patch.object(parity, "remove_state", side_effect=OSError("busy")):
            record = self.run_host(host)
        self.assertEqual("failed", record["status"])
        self.assertIn("not cleaned up: busy", record["failure"])


class HostTests(Temporary):
    def test_the_journal_is_read_by_the_last_start(self) -> None:
        host = acceptance.Host(self.base / "store")
        done = subprocess.CompletedProcess([], 0, "line\n", "")
        with (
            mock.patch.object(host, "systemctl", return_value="abc\n"),
            mock.patch.object(acceptance.subprocess, "run", return_value=done) as ran,
        ):
            self.assertEqual("line\n", host.journal(tool.SERVICE))
        self.assertIn("_SYSTEMD_INVOCATION_ID=abc", ran.call_args.args[0])
        self.assertIn("--namespace=*", ran.call_args.args[0])

    def test_a_command_is_run_with_only_its_environment(self) -> None:
        done = acceptance.Host().execute(["/usr/bin/env"], {"HOME": "/nowhere"})
        self.assertEqual("HOME=/nowhere\n", done.stdout)


class SetupScriptTests(Temporary):
    def test_it_adds_the_three_operations_to_the_budget_script(self) -> None:
        folder = self.base / "scripts"
        for name in ("epf1_acceptance", "epf1_budgets"):
            (folder / name).mkdir(parents=True)
        script = folder / "epf1_acceptance/setup-store.sh"
        shutil.copyfile(ROOT / "scripts/epf1_acceptance/setup-store.sh", script)
        budget = folder / "epf1_budgets/setup-store.sh"

        def run(text: str) -> subprocess.CompletedProcess:
            budget.write_text(text)
            return subprocess.run(["bash", str(script)], capture_output=True, text=True)

        done = run('cat <<\'END\'\n  "ensemble.read",\nEND\n')
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual(
            ['"ensemble.read",', '"consent.revoke",', '"erasure.request",', '"erasure.read",'],
            done.stdout.split(),
        )
        done = run("true\n")
        self.assertEqual(1, done.returncode)
        self.assertIn("no longer lists its operations", done.stderr)
        committed = (ROOT / "scripts/epf1_budgets/setup-store.sh").read_text()
        self.assertEqual(1, committed.count('  "ensemble.read",\n'))


class ClientCommandTests(unittest.TestCase):
    """The commands the program sends must be ones the committed client takes."""

    def test_the_client_parses_each_command(self) -> None:
        sys.path.insert(0, str(acceptance.CLIENT))
        self.addCleanup(sys.path.remove, str(acceptance.CLIENT))
        from pigloros_client.cli import build_parser

        ulid = "01JC0GATEWAYF1XTVREACT0R00"
        common = ["--actor", ulid, "--state-dir", "/s"]
        for words in (
            ["session", "show"],
            ["timeline", "create", "--name", "acceptance"],
            ["action", "timeline", ulid, "--file", "a.json"],
            ["export", "create", "--acknowledge-external-copies"],
            ["export", "get", ulid],
            ["replay", "create", "--export", ulid, "--manifest-digest", "ab" * 32,
             "--timeline", ulid],
            ["replay", "get", ulid, "--wait"],
            ["golden-path", "--run-id", "acceptance", "--acknowledge-erasure",
             "--acknowledge-external-copies", "--wait-timeout", "120"],
        ):
            with self.subTest(words):
                parsed = build_parser().parse_args([*words, *common])
                self.assertEqual(ulid, parsed.actor)


if __name__ == "__main__":
    unittest.main()
