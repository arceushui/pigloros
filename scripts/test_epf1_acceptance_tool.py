#!/usr/bin/env python3
"""Tests for the release acceptance program, with fakes for systemd, the Gateway and the client."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from signal import SIGHUP, SIGTERM, getsignal, raise_signal
from unittest import mock

import collect_host_facts as facts
import epf1_acceptance_tool as acceptance
import epf1_budget_tool as tool
import epf1_parity_tool as parity
from test_collect_host_facts import FakeHost as FactsHost
from test_epf1_budget_tool import (
    KEY_FILE_ID,
    OTHER_KEY_FILE_ID,
    OTHER_PRINCIPAL,
    authority_state,
    copy_of,
    grant,
    make_second_place,
    note_key_files,
    principal_document,
    provision,
)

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


CLOCK = "Timezone=Etc/UTC\nNTP=yes\nNTPSynchronized=yes\n"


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
        self.answers[facts.COMMANDS["clock"]] = (0, CLOCK)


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
        self.host.facts.answers[facts.COMMANDS["collected_at"]] = (0, "later\n")
        self.host.facts.put("/proc/42/net/dev", NET["dev"].replace("10 1", "99 7"))
        self.host.running("program")
        self.assert_differs()

    def test_the_synchronisation_state_of_the_clock_is_not_compared(self) -> None:
        def answer(timezone: str, synchronised: str) -> None:
            clock = f"Timezone={timezone}\nNTPSynchronized={synchronised}\n"
            self.host.facts.answers[facts.COMMANDS["clock"]] = (0, clock)

        answer("Etc/UTC", "no")
        self.approved = acceptance.describe(self.host, "air-gapped")
        answer("Etc/UTC", "yes")
        self.assert_differs()
        answer("Asia/Singapore", "no")
        self.assert_differs("fact clock differs")

    def test_each_difference_is_refused_by_its_name(self) -> None:
        unit = f"{UNIT_DIRECTORY}/{tool.SERVICE}"
        added = f"/etc/systemd/system/{tool.SERVICE}.d/zz.conf"
        program = f"the program {facts.PROGRAM}: not the approved one"
        self.host.facts.put(facts.PROGRAM, "another program")
        self.assert_differs(program, "fact gateway_sha256 differs")
        self.host.facts.put(facts.PROGRAM, "program")
        self.host.running("replaced while running")
        self.assert_differs(f"the running program of {tool.SERVICE}: not the approved one")
        self.host.pid = "0"
        self.host.machine_id.write_text(f"{'2b' * 16}\n")
        self.assert_differs("the machine: not the approved one")
        self.host.machine_id.write_text(f"{MACHINE_ID}\n")
        self.host.facts.put(unit, "[Service]\nPrivateNetwork=no\n")
        self.assertIn(f"unit file {unit} differs", acceptance.check(self.host, self.approved))
        self.host.facts.path(unit).unlink()
        self.assertIn(f"unit file {unit}: can't be read", acceptance.check(self.host, self.approved))
        self.host.facts.put(unit, f"[Service]\n# {unit}\n")
        self.host.facts.put(added, "[Service]\n")
        self.host.units[tool.SERVICE].append(added)
        self.assert_differs(f"unit file {added} is only in the second")
        del self.host.units[tool.SERVICE][-2:]
        self.assert_differs(f"unit file {DROP_IN} is only in the first")
        self.host.units[tool.SERVICE].append(DROP_IN)
        self.host.reload = "yes"
        self.assert_differs(
            f"unit {acceptance.ADVANCE}: changed since systemd loaded it",
            f"unit {tool.SERVICE}: changed since systemd loaded it",
        )

    def test_a_program_that_cannot_be_read_never_matches(self) -> None:
        self.host.facts.path(facts.PROGRAM).unlink()
        self.approved["binary_sha256"] = None
        self.approved["facts"]["gateway_sha256"] = None
        self.assert_differs(
            f"the program {facts.PROGRAM}: not the approved one",
            "fact gateway_sha256: can't be read",
        )

    def test_each_changed_fact_is_refused_by_its_name(self) -> None:
        def answer(name: str, text: str):
            return lambda: self.host.facts.answers.update({facts.COMMANDS[name]: (0, text)})

        def table(name: str, line: str):
            return lambda: self.host.facts.put(f"/proc/42/net/{name}", NET[name] + line)

        for name, change in (
            ("uname", answer("uname", "another kernel\n")),
            ("swap", answer("swap", "NAME TYPE SIZE PRIO\n/t file 4G -2\n")),
            ("clock", answer("clock", CLOCK.replace("NTP=yes", "NTP=no"))),
            ("clock", answer("clock", CLOCK.replace("Etc/UTC", "Europe/Paris"))),
            ("data_filesystem_bytes", answer("data_filesystem_bytes", "2048\n")),
            ("net_dev", table("dev", "\n  eth0: 1 1")),
            ("net_route", table("route", "eth0 0\n")),
        ):
            with self.subTest(name):
                self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
                change()
                self.assert_differs(f"fact {name} differs")
        self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
        self.host.facts.answers[facts.COMMANDS["uname"]] = (1, "")
        self.assert_differs("fact uname: can't be read")
        approved = copy.deepcopy(self.approved)
        del approved["facts"]["uname"]
        approved["facts"]["gone"] = "x"
        self.host = CheckedHost(Path(tempfile.mkdtemp(dir=self.base)))
        self.approved = approved
        self.assert_differs("fact gone is only in the first", "fact uname is only in the second")

    def test_the_command_line_accepts_refuses_and_records(self) -> None:
        target = self.base / "approved.json"
        described = ("describe", "--mode", "air-gapped", "--out", str(target))
        self.assertEqual((0, ""), self.command(*described))
        records = self.base / "records"
        checked = ("check", "--approved", str(target), "--records", str(records))
        self.assertEqual((0, "this host is as approved\n"), self.command(*checked))
        (record,) = map(tool.load, records.glob("check-air-gapped-*.json"))
        self.assertEqual(("passed", []), (record["status"], record["differences"]))
        self.assertEqual(tool.digest(target), record["approved_sha256"])
        shutil.rmtree(records)
        self.host.facts.put(facts.PROGRAM, "another program")
        code, output = self.command(*checked)
        self.assertEqual(1, code)
        self.assertIn(f"the program {facts.PROGRAM}: not the approved one", output)
        self.assertIn("refused: this host differs", output)
        (record,) = map(tool.load, records.glob("*.json"))
        self.assertEqual("failed", record["status"])
        self.assertIn("fact gateway_sha256 differs", record["differences"])
        inside = str(self.host.store / "records")
        code, output = self.command("check", "--approved", str(target), "--records", inside)
        self.assertEqual(2, code)
        self.assertIn("outside", output)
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
        database.execute("CREATE TABLE events (event_id TEXT)")
        database.execute("INSERT INTO timelines VALUES ('consent')")
        database.execute("INSERT INTO events VALUES ('grant')")
    provision(directory)
    note_key_files(directory, KEY_FILE_ID)
    (directory / tool.KEY_FILE).write_bytes(b"keys")
    (directory / acceptance.GENESIS).write_bytes(b"genesis")


def make_trust_state(store: Path, current: bytes = b"genesis") -> None:
    path = store / acceptance.TRUST_DATABASE
    with contextlib.closing(sqlite3.connect(path)) as database, database:
        database.execute("CREATE TABLE deployment_trust_state (exact_bytes BLOB)")
        database.execute("INSERT INTO deployment_trust_state VALUES (?)", (current,))


def insert(store: Path, table: str, identifier: str | None = None) -> None:
    with contextlib.closing(sqlite3.connect(store / tool.DATABASE)) as database, database:
        database.execute(f"INSERT INTO {table} VALUES (?)", (identifier or str(uuid.uuid4()),))


class GatewayFacts(ApprovedFacts):
    """The facts of the fake release host: its units lie outside the made-up root."""

    def __init__(self, base: Path, host: "GatewayHost") -> None:
        # The base class writes its files through ``path``.
        self.base = str(base)
        self.host = host
        super().__init__(base / "root")
        for name, text in NET.items():
            self.put(f"/proc/{PID}/net/{name}", text)
        self.put(f"/proc/{PID}/status", "".join(f"{n}:\t0\n" for n in facts.STATUS_LINES))

    def path(self, name: str) -> Path:
        return Path(name) if name.startswith(self.base) else super().path(name)

    def run(self, command: tuple[str, ...]) -> tuple[int, str]:
        if command[-3:] == ("-p", "MainPID", "--value"):
            return 0, f"{self.host.state['MainPID']}\n"
        if command[-3:] == ("-p", "FragmentPath", "--value"):
            return 0, f"{self.host.unit}\n"
        return super().run(command)


def action_statuses() -> tuple[int, int]:
    """The status of a committed action and of its exact retry, as the contract states them."""
    contract = tool.load(ROOT / "contracts/gateway/v1/openapi.json")
    responses = contract["paths"]["/v1/timelines/{timeline_id}/actions"]["post"]["responses"]
    found = {
        answer["description"].startswith("An exact retry"): int(status)
        for status, answer in responses.items()
        if status.startswith("2")
    }
    return found[False], found[True]


COMMITTED, REPEATED = action_statuses()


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
        make_trust_state(self.store)
        self.prepared = base / "prepared"
        make_store(self.prepared)
        self.place = make_second_place(base / "second-place")
        self.principal = base / "principal.cred"
        self.principal.write_text(principal_document())
        self.facts = GatewayFacts(base, self)
        self.facts.put(facts.PROGRAM, "binary")
        # What each provisioning of the trust state found in the store.
        self.provisioned: list[tuple] = []
        self.namespaces_made: dict[str, list[str]] = {}
        self.ips: list[tuple[str, ...]] = []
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
        closure.mkdir(parents=True, exist_ok=True)
        self.closure_other = base / "closure-other"
        self.closure_other.mkdir()
        for folder, label in ((closure, "approved"), (self.closure_other, "other")):
            (folder / "manifest.json").write_text(label)
            (folder / "LICENSE").write_text("license")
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
        self.stored: dict[str, dict] = {}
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
        if command == "list-unit-files":
            return f"{tool.SERVICE} static -\n"
        if command == "show" and "--property=MainPID" in arguments:
            return f"MainPID={self.state['MainPID']}\n"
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
        # The unit refuses a store that exists.
        if (self.store / acceptance.TRUST_DATABASE).exists():
            raise subprocess.CalledProcessError(1, "systemctl start")
        self.provisioned.append(acceptance.written(self.store))
        self.installed = None
        self.stored = {}
        make_trust_state(self.store)

    def run(self, *command: str) -> tuple[int, str, str]:
        if command[0] == "systemd-creds":
            return 0, self.principal.read_text(), ""
        self.ips.append(command)
        verb = command[1:-1] if command[1] == "netns" else command[3:5]
        if command[1:3] == ("netns", "add"):
            if "no-netns" in self.faults:
                return 1, "", "no permission\n"
            self.namespaces_made[command[3]] = []
        elif command[1:3] == ("netns", "del"):
            if command[3] not in self.namespaces_made or "netns-stays" in self.faults:
                return 1, "", "cannot remove\n"
            del self.namespaces_made[command[3]]
        else:
            assert verb == ("link", "add"), command
            self.namespaces_made[command[2]].append(command[-1])
        return 0, "", ""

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
        # A second interface is there only in the namespace that has one.
        joined = "NetworkNamespacePath=/run/netns/" in override and "PrivateNetwork=no" in override
        second = joined and self.namespaces_made.get(override.strip().rsplit("/", 1)[1])
        if second == ["dummy"] and "serves-interface" not in self.faults:
            refusal = f"air-gapped-no-route refused the Air-Gapped mode: {acceptance.INTERFACE}"
        if "CAP_NET_ADMIN" in override and "serves-capability" not in self.faults:
            refusal = f"air-gapped-no-route refused the Air-Gapped mode: {acceptance.CAPABILITY}"
        mismatched = False
        if "--bundle" in override:
            folder = self.scratch / "closure"
            if "copy-refused" in self.faults:
                refusal = f"{acceptance.BUNDLE} manifest.json: is not a manifest record"
            if not (folder / "LICENSE").exists() and "serves-missing" not in self.faults:
                named = "other" if "names-another" in self.faults else "LICENSE"
                refusal = f"{acceptance.BUNDLE} {named}: is missing or does not open without a link"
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
        if mismatched and "no-closure-line" not in self.faults:
            self.lines[tool.SERVICE].append(f"piglor-gateway: {acceptance.UNVERIFIED}")
        if "writes-no-copy" not in self.faults:
            (self.place / tool.COPY).write_bytes(copy_of())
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
            return answered(500 if "health" in self.faults else 200)
        if path == "/v1/timelines":
            insert(self.store, "timelines")
            return answered(201, id="T")
        key = headers["Idempotency-Key"]
        if key in self.stored:
            late = "retry-differs-after-restart" in self.faults and not self.registered
            if "retry-differs" in self.faults or late:
                return answered(REPEATED, seq=99)
            status = COMMITTED if "retry-is-new" in self.faults else REPEATED
            return status, self.stored[key]
        if "busy" in self.faults:
            self.faults.remove("busy")
            return 503, {"code": "temporarily-unavailable", "retryable": True}
        revoked = self.installed == "revoked" and "ignores-revocation" not in self.faults
        expired = self.installed == "expired" and self.expired() and "ignores-expiry" not in self.faults
        if not self.registered and "accepts-unregistered" not in self.faults:
            return self.refuse(400, "unsupported-version")
        if revoked or expired:
            return self.refuse(409, "incompatible-profile")
        insert(self.store, "events")
        self.stored[key] = {"seq": len(self.stored) + 1}
        return REPEATED if "new-is-retry" in self.faults else COMMITTED, self.stored[key]

    def refuse(self, status: int, code: str) -> tuple[int, dict]:
        if "writes-when-refusing" in self.faults:
            insert(self.store, "events")
        return answered(status, code)

    # The client

    def execute(self, command: list[str], environment: dict) -> subprocess.CompletedProcess:
        self.commands.append(command)
        if "timeout" in self.faults:
            raise subprocess.TimeoutExpired(command, acceptance.CLIENT_TIMEOUT)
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

    def approval(self, host: GatewayHost, **changes) -> Path:
        """The record that the owner approved, of the running host."""
        before = dict(host.state)
        host.state.update(ActiveState="active", MainPID=str(PID))
        document = acceptance.describe(host, host.mode)
        host.state = before
        target = Path(tempfile.mkdtemp(dir=self.base)) / "approved.json"
        target.write_text(json.dumps({**document, **changes}))
        return target

    def run_host(self, host: GatewayHost, **changes) -> dict:
        if "approved_path" not in changes:
            changes["approved_path"] = self.approval(host)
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
        # The copy went with the key file; the second place stays set up.
        self.assertEqual([tool.MARK], os.listdir(host.place))
        self.assertEqual({}, host.namespaces_made)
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
                self.assertRegex(record["approved_sha256"], "^[0-9a-f]{64}$")
                # Every case starts from the prepared store and no trust state.
                self.assertEqual([(1, 1)] * (names), host.provisioned[:names])
                self.assertIn(("trust-policy-successor.tps1", host.prepared.stat().st_uid), host.owned)
                saved = [tool.load(path) for path in (self.base / "records").glob(f"*-{mode}-*")]
                self.assertEqual([record], saved)
        self.assertIn(("ip", "netns", "add", acceptance.NETNS), host.ips)
        self.assertIn(
            ("ip", "-n", acceptance.NETNS, "link", "add", "pigloros0", "type", "dummy"), host.ips
        )

    def test_a_case_whose_gateway_serves_has_to_write_the_copy(self) -> None:
        record = self.run_host(self.host("air-gapped"))
        # A case that only sees a start refused has no Gateway to write one.
        self.assertEqual(
            {"extra-interface", "extra-capability"},
            {name for name, case in record["cases"].items() if not case["copy_written"]},
        )
        host = self.host()
        (host.place / tool.COPY).write_bytes(copy_of())
        host.faults.add("writes-no-copy")
        record = self.run_host(host)
        case = record["cases"]["revoked-successor"]
        self.assertEqual(("failed", False), (case["status"], case["copy_written"]), case)
        self.assertIn("no copy of the trial's key file was written", case["failure"])
        self.assert_left_clean(host)

    def test_a_copy_that_is_not_the_trials_is_refused_and_survives(self) -> None:
        for message, break_place in (
            (
                "not provably a copy of the trial's",
                lambda place: (place / tool.COPY).write_bytes(copy_of(OTHER_KEY_FILE_ID)),
            ),
            ("holds no resident-keys.v1.place", lambda place: (place / tool.MARK).unlink()),
        ):
            host = self.host()
            break_place(host.place)
            before = {path.name: path.read_bytes() for path in host.place.iterdir()}
            with self.subTest(message):
                self.assert_survives(host, message)
                after = {path.name: path.read_bytes() for path in host.place.iterdir()}
                self.assertEqual(before, after)

    def test_the_record_holds_what_was_seen_and_no_answer(self) -> None:
        record = self.run_host(self.host())
        revoked = record["cases"]["revoked-successor"]["steps"]
        self.assertIn(
            {"step": "new action", "status": 409, "code": "incompatible-profile", "written": False},
            revoked,
        )
        self.assertEqual((201, 200), (COMMITTED, REPEATED))
        self.assertIn({"step": "accepted", "status": 201}, revoked)
        for step in ("exact retry", "exact retry after the restart"):
            self.assertIn({"step": step, "status": 200, "same_answer": True}, revoked)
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
            ("retry-differs-after-restart", "revoked-successor", "exact retry after the restart"),
            ("retry-is-new", "revoked-successor", "exact retry: observed {'status': 201"),
            ("new-is-retry", "expired-successor", "accepted: observed {'status': 200}"),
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
            ("copy-refused", "closure-missing", "has no main process"),
            ("copy-refused", "closure-mismatch", "has no main process"),
            (
                "names-another",
                "closure-missing",
                "the Air-Gapped bundle closure is refused: LICENSE: is missing",
            ),
            ("registers-mismatch", "closure-mismatch", "did not say 'registration is inactive"),
            ("no-closure-line", "closure-mismatch", "did not say 'live-air-gapped-v1 is not"),
            ("accepts-unregistered", "closure-mismatch", "new action: observed"),
            ("no-netns", "extra-interface", "ip netns add pigloros-acceptance: no permission"),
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
        cases = acceptance.Run(host, host.mode, host.prepared, {}, host.closure_other, {})
        cases.drop_ins = [host.drop_ins / "positive-registration.conf"]
        with self.assertRaisesRegex(tool.RunFailed, "does not serve"):
            cases.bundled(host.closure_other)

    def test_a_namespace_that_stays_fails_the_run(self) -> None:
        host = self.host("air-gapped")
        host.faults.add("netns-stays")
        record = self.run_host(host)
        self.assertEqual("failed", record["status"])
        self.assertIn("not cleaned up: ip netns del pigloros-acceptance", record["failure"])

    def test_a_client_that_does_not_end_is_recorded_without_its_command(self) -> None:
        host = self.host()
        host.faults.add("timeout")
        record = self.run_host(host)
        failure = record["client"]["failure"]
        self.assertIn("the client's session show did not end within 600 s", failure)
        self.assertIn("the client's golden-path did not end within 600 s", failure)
        self.assertNotIn(host.commands[0][-3], json.dumps(record))
        self.assertNotIn("pigloros.py", json.dumps(record))

    def test_a_program_other_than_the_approved_one_fails(self) -> None:
        host = self.host()

        def replace(path: str) -> None:
            (host.proc / str(PID) / "exe").write_bytes(b"replaced")

        approved = self.approval(host)
        host.hook = replace
        record = self.run_host(host, approved_path=approved)
        failures = [entry["failure"] for entry in record["cases"].values() if entry["failure"]]
        self.assertTrue(any("not the approved one" in each for each in failures), record)

    def contents(self, host: GatewayHost) -> dict:
        return {path.name: path.read_bytes() for path in host.store.iterdir()}

    def assert_survives(self, host: GatewayHost, message: str, **changes) -> None:
        """A refused run changes nothing, and starts no unit."""
        before = self.contents(host)
        with self.assertRaisesRegex(tool.Refused, message):
            self.run_host(host, **changes)
        self.assertEqual(before, self.contents(host))
        self.assertNotIn("start", [call[0] for call in host.calls])

    def test_a_production_store_is_refused_and_survives(self) -> None:
        host = self.host()
        host.principal.write_text(principal_document("01JC0GATEWAY0THERPR1NC1PA1"))
        self.assert_survives(host, "not the one of the workload lists' setup")
        host = self.host()
        host.principal.unlink()
        self.assert_survives(host, "there is no credential pigloros.local-principal")
        host = self.host()
        provision(host.store, authority_state(grant(principal=OTHER_PRINCIPAL)))
        self.assert_survives(host, "another Principal or actor")
        for table in ("events", "timelines"):
            host = self.host()
            insert(host.store, table)
            with self.subTest(table):
                self.assert_survives(host, "holds 1 Timelines and Events that")
        host = self.host()
        (host.store / tool.DATABASE).unlink()
        os.utime(host.store / tool.KEY_FILE, (1, 1))
        self.assert_survives(host, "older than the trial setup")
        host = self.host()
        (host.store / tool.DATABASE).write_bytes(b"not a database")
        self.assert_survives(host, "can't read which Principal")
        host = self.host()
        (host.prepared / tool.DATABASE).write_bytes(b"not a database")
        self.assert_survives(host, "can't be compared")

    def test_a_trust_state_of_a_deployment_is_refused_and_survives(self) -> None:
        host = self.host()
        (host.store / acceptance.TRUST_DATABASE).unlink()
        make_trust_state(host.store, b"a successor with revocations")
        self.assert_survives(host, "another TPS1 than the trust-policy-genesis.tps1")
        host = self.host()
        (host.store / f"{acceptance.TRUST_DATABASE}-journal").write_bytes(b"")
        self.assert_survives(host, "leftover journal")
        host = self.host()
        (host.store / acceptance.TRUST_DATABASE).write_bytes(b"not a database")
        self.assert_survives(host, "can't be compared")
        host = self.host()
        (host.store / acceptance.TRUST_DATABASE).unlink()
        (host.store / f"{acceptance.TRUST_DATABASE}-wal").write_bytes(b"")
        self.assert_survives(host, "can't be compared")

    def test_a_store_without_state_is_taken(self) -> None:
        host = self.host()
        for name in (tool.DATABASE, tool.KEY_FILE, acceptance.TRUST_DATABASE):
            (host.store / name).unlink()
        self.assertEqual("passed", self.run_host(host)["status"])

    def test_a_host_that_differs_from_the_approved_record_is_refused(self) -> None:
        for mode in ("local", "air-gapped"):
            host = self.host(mode)
            approved = self.approval(host, binary_sha256="0" * 64)
            before = self.contents(host)
            with self.subTest(mode):
                with self.assertRaisesRegex(tool.Refused, "differs from the approved record"):
                    self.run_host(host, approved_path=approved)
                self.assertEqual(before, self.contents(host))
                self.assertEqual("inactive", host.state["ActiveState"])
        other = self.approval(self.host("air-gapped"))
        self.assert_survives(self.host(), "not one of mode local", approved_path=other)
        self.assert_survives(self.host(), "No such file", approved_path=self.base / "gone")
        host = self.host("air-gapped")
        approved = self.approval(host)
        host.faults.add("health")
        before = self.contents(host)
        with self.assertRaisesRegex(tool.Refused, "can't be checked"):
            self.run_host(host, approved_path=approved)
        self.assertEqual(before, self.contents(host))

    def test_an_early_failure_leaves_the_store(self) -> None:
        host = self.host()
        (host.store / tool.KEY_FILE).write_bytes(b"its own keys")
        before = self.contents(host)
        host.scratch.write_text("a file where the scratch directory goes")
        with self.assertRaises(FileExistsError):
            self.run_host(host)
        self.assertEqual(before, self.contents(host))

    def test_a_signal_before_the_first_restore_leaves_the_store(self) -> None:
        for number in (SIGTERM, SIGHUP):
            host = self.host()
            (host.store / tool.KEY_FILE).write_bytes(b"its own keys")
            before = self.contents(host)
            systemctl = host.systemctl

            def stop(*arguments: str, number=number, host=host, systemctl=systemctl) -> str:
                if arguments[0] == "stop":
                    host.systemctl = systemctl
                    raise_signal(number)
                return systemctl(*arguments)

            host.systemctl = stop
            code, output = self.command(host)
            with self.subTest(number):
                self.assertEqual((1, "interrupted\n"), (code, output))
                self.assertEqual(before, self.contents(host))

    def test_each_unfit_host_or_input_is_refused(self) -> None:
        def refused(message: str, host: GatewayHost, **changes) -> None:
            self.assert_survives(host, message, **changes)

        host = self.host()
        host.python = (3, 11)
        refused("Python 3.12", host)
        host = self.host()
        (host.drop_ins / "extra.conf").write_text("[Service]\n")
        refused("not exactly", host)
        host = self.host()
        refused("pass --replace-store", host, replace_store=False)
        for name in (tool.KEY_FILE, acceptance.GENESIS):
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
        arguments += ["--approved", str(self.approval(host))]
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
