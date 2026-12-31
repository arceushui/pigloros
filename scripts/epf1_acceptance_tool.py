#!/usr/bin/env python3
"""Check an installed Gateway against its approved record, and see it refuse.

Usage:
  sudo python3 epf1_acceptance_tool.py describe --mode local|air-gapped --out FILE
  sudo python3 epf1_acceptance_tool.py check --approved FILE --records DIR
  sudo python3 epf1_acceptance_tool.py run --mode local|air-gapped --approved FILE
      --prepared DIR --successors FILE [--closure-other DIR] --records DIR
      --replace-store --origin release-host|ci

``describe`` writes what this host has; it approves nothing. ``check`` refuses,
by name, every difference between an approved record and this host. ``run``
takes only an approved host with trial state, sees the installed Gateway refuse
each negative case and runs the clean-room client against it, and at its end
removes the database, the key file and the trust state store.
``scripts/epf1_acceptance/README.md`` describes the files.

Needs Python 3.12 or newer, on Linux.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import collect_host_facts as facts
import epf1_budget_tool as tool
import epf1_parity_tool as parity

ROOT = tool.ROOT
FORMAT = 1
MODES = facts.MODES
CLIENT = ROOT / "clients/clean-room-cli"
UNITS = "piglor-gateway*"
ADVANCE = "piglor-gateway-trust-policy-advance.service"
PROVISION = "piglor-gateway-trust-state-provision.service"
GENESIS = "trust-policy-genesis.tps1"
SUCCESSOR = "trust-policy-successor.tps1"
TRUST_DATABASE = "trust-state.db"
# The namespace, with a second interface, that the extra-interface case gives the unit.
NETNS = "pigloros-acceptance"
INTERFACE_NAME = "pigloros0"
# Sorts after the drop-ins of a list, so its settings win.
OVERRIDE = "zz-epf1-acceptance.conf"
CLOSURE = "/usr/share/pigloros/closure"
MANIFEST = "manifest.json"
# The margin before its expiry from which an Air-Gapped host refuses a TPS1.
DRIFT_MARGIN = {"local": 0, "air-gapped": 86400}
MAX_WAIT = 3600
TIMEOUT = 60
CLIENT_TIMEOUT = 600
# The client runs as nobody: it needs no right of the host.
CLIENT_ID = 65534

STALE = "TPS1 epoch or predecessor is stale"
EXPIRED = "the TPS1 is expired or too close to its expiry. Nothing was saved"
ACTIVE = "registration is active"
INACTIVE = "registration is inactive: the execution profile live-{}-v1 is not installed"
INTERFACE = "an interface other than lo or a fallback tunnel device exists"
CAPABILITY = "the process holds a network capability"
BUNDLE = "the Air-Gapped bundle closure is refused:"
UNVERIFIED = (
    "live-air-gapped-v1 is not installed: the Air-Gapped bundle closure is not verified for it"
)
PRODUCT_LINES = ("Error: ", "piglor-gateway: ")

APPROVED_MEMBERS = {"format", "mode", "host_sha256", "binary_sha256", "units", "facts"}


class Host(tool.Host):
    """The installed Gateway's machine."""

    def __init__(
        self,
        store: Path = tool.STORE_DIRECTORY,
        proc: Path = Path("/proc"),
        cgroups: Path = Path("/sys/fs/cgroup"),
        root: Path = Path("/"),
    ) -> None:
        super().__init__(store, proc, cgroups)
        self.facts = facts.Host(root)
        self.drop_ins = Path(f"/etc/systemd/system/{tool.SERVICE}.d")
        self.scratch = Path("/run/pigloros-acceptance")
        self.now = time.time

    def journal(self, unit: str) -> str:
        """What the last start of ``unit`` wrote, in any journal namespace."""
        invocation = self.systemctl("show", "--property=InvocationID", "--value", unit).strip()
        command = ["journalctl", "--namespace=*", "--no-pager", "--output=cat"]
        command.append(f"_SYSTEMD_INVOCATION_ID={invocation}")
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout

    def execute(self, command: list[str], environment: dict) -> subprocess.CompletedProcess:
        return subprocess.run(
            command, capture_output=True, text=True, timeout=CLIENT_TIMEOUT, env=environment
        )

    def own(self, path: Path, owner: int, group: int) -> None:
        os.chown(path, owner, group)


def unit_digests(host: Host) -> tuple[dict, list[str]]:
    """The SHA-256 of every Gateway unit and drop-in, and the units changed since loaded."""
    listed = host.systemctl("list-unit-files", UNITS, "--no-legend", "--plain")
    digests: dict[str, str | None] = {}
    changed = []
    for name in sorted(line.split()[0] for line in listed.splitlines() if line.strip()):
        output = host.systemctl(
            "show", name, "--property=FragmentPath,DropInPaths,NeedDaemonReload"
        )
        shown = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if shown.get("NeedDaemonReload") != "no":
            changed.append(name)
        for path in [shown.get("FragmentPath", ""), *shown.get("DropInPaths", "").split()]:
            digests[path] = facts.file_sha256(host.facts, path)
    return digests, changed


def described(host: Host, mode: str) -> tuple[dict, list[str]]:
    """This host in the form of an approved record, and the units changed since loaded."""
    found = facts.collect(host.facts, mode)["facts"]
    units, changed = unit_digests(host)
    document = {
        "format": FORMAT,
        "mode": mode,
        "host_sha256": parity.host_identifier(host.machine_id),
        "binary_sha256": found["gateway_sha256"],
        "units": units,
        "facts": found,
    }
    return document, changed


def describe(host: Host, mode: str) -> dict:
    document, changed = described(host, mode)
    unread = [f"fact {name}" for name, value in document["facts"].items() if value is None]
    unread += [f"unit file {path}" for path, value in document["units"].items() if value is None]
    if document["binary_sha256"] is None:
        unread.append(f"the program {facts.PROGRAM}")
    if not document["units"]:
        unread.append("any Gateway unit")
    if unread or changed:
        problems = [f"can't be read: {name}" for name in unread]
        problems += [f"changed since systemd loaded it: {name}" for name in changed]
        raise tool.RunFailed("\n".join(problems))
    return document


def compared(what: str, approved: dict, found: dict) -> list[str]:
    """Every difference by name; a value that can't be read here is one."""
    unread = {name for name, value in found.items() if value is None}
    rest = facts.differences(
        *({n: v for n, v in side.items() if n not in unread} for side in (approved, found))
    )
    lines = [f"{what} {name}: can't be read" for name in sorted(unread)]
    return lines + [f"{what} {line}" for line in rest]


def check(host: Host, approved: dict) -> list[str]:
    """Every difference between ``approved`` and this host, each by its name."""
    if (
        not isinstance(approved, dict)
        or set(approved) != APPROVED_MEMBERS
        or approved["format"] != FORMAT
        or approved["mode"] not in MODES
        or not isinstance(approved["units"], dict)
        or not isinstance(approved["facts"], dict)
    ):
        raise tool.Refused(f"not an approved record of format {FORMAT}")
    found, changed = described(host, approved["mode"])
    problems = []
    if found["host_sha256"] != approved["host_sha256"]:
        problems.append("the machine: not the approved one")
    binary = found["binary_sha256"]
    if binary is None or binary != approved["binary_sha256"]:
        problems.append(f"the program {facts.PROGRAM}: not the approved one")
    pid = host.properties("MainPID")["MainPID"]
    if pid != "0" and tool.digest(host.proc / pid / "exe") != approved["binary_sha256"]:
        problems.append(f"the running program of {tool.SERVICE}: not the approved one")
    problems += [f"unit {name}: changed since systemd loaded it" for name in changed]
    problems += compared("unit file", approved["units"], found["units"])
    problems += compared("fact", approved["facts"], found["facts"])
    return problems


def load_approved(path: Path) -> dict:
    try:
        return tool.load(path)
    except (OSError, ValueError) as error:
        raise tool.Refused(f"{path}: {error}") from error


def refuse_records_in_the_store(host: Host, records: Path) -> None:
    if Path(os.path.realpath(records)).is_relative_to(host.store):
        raise tool.Refused(f"the records directory must lie outside {host.store}")


def record_path(records: Path, name: str, at: datetime, run_id: str) -> Path:
    return records / f"{name}-{at:%Y%m%dT%H%M%S.%fZ}-{run_id}.json"


def checked(host: Host, approved_path: Path, records: Path) -> list[str]:
    """``check``, with its result written into ``records``."""
    refuse_records_in_the_store(host, records)
    approved = load_approved(approved_path)
    problems = check(host, approved)
    at = datetime.now(timezone.utc)
    record = {
        "format": FORMAT,
        "mode": approved["mode"],
        "checked_at": at.isoformat(),
        "host_sha256": parity.host_identifier(host.machine_id),
        "approved_sha256": tool.digest(approved_path),
        "status": "failed" if problems else "passed",
        "differences": problems,
    }
    records.mkdir(parents=True, exist_ok=True)
    target = record_path(records, f"check-{approved['mode']}", at, uuid.uuid4().hex)
    tool.write_record(target, record)
    return problems


def store_ids(directory: Path) -> set[tuple[str, str]]:
    """The Timeline and Event IDs of the database of a stopped store."""
    with tool.database_copy(directory) as database:
        return {
            *(("Timeline", row[0]) for row in database.execute("SELECT id FROM timelines")),
            *(("Event", row[0]) for row in database.execute("SELECT event_id FROM events")),
        }


def check_only_prepared(store: Path, prepared: Path) -> None:
    """Refuse a store or a trust state that holds what the prepared store lacks.

    A store without a database and a key file passes, and so does one without a
    trust state. Anything that can't be read or compared refuses.
    """
    database_files = (f"{tool.DATABASE}-", parity.KEY_FILE)
    try:
        names = {path.name for path in store.iterdir()}
        if any(n == tool.DATABASE or n.startswith(database_files) for n in names):
            lacking = store_ids(store) - store_ids(prepared)
            if lacking:
                raise tool.Refused(
                    f"{store} holds {len(lacking)} Timelines and Events that {prepared} lacks:"
                    " it is not the prepared store's trial state"
                )
        if names & tool.TRUST_FILES:
            if f"{TRUST_DATABASE}-journal" in names:
                raise tool.Refused("the trust state store has a leftover journal")
            with tool.database_copy(store, TRUST_DATABASE) as database:
                stored = database.execute(
                    "SELECT exact_bytes FROM deployment_trust_state"
                ).fetchall()
            if stored != [((prepared / GENESIS).read_bytes(),)]:
                raise tool.Refused(
                    f"the trust state store holds another TPS1 than the {GENESIS} of"
                    f" {prepared}: it is not the prepared store's trial state"
                )
    except (OSError, sqlite3.Error) as error:
        raise tool.Refused(
            f"{store} can't be compared with {prepared}: {type(error).__name__}: {error}"
        ) from error


def instant(text: str) -> float:
    parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    return parsed.replace(tzinfo=timezone.utc).timestamp()


def read_successors(path: Path) -> dict:
    """The successor files that the inputs file names, and when the short one expires."""
    wanted = {"revoked": {"file"}, "stale": {"file"}, "expired": {"file", "valid_through"}}
    try:
        document = tool.load(path)
        if set(document) != {"format", *wanted} or document["format"] != FORMAT:
            raise ValueError(f"not a successor list of format {FORMAT}")
        for name, members in wanted.items():
            if set(document[name]) != members:
                raise ValueError(f"{name} names {sorted(document[name])}, not {sorted(members)}")
        found = {name: path.parent / document[name]["file"] for name in wanted}
        found["valid_through"] = instant(document["expired"]["valid_through"])
    except (OSError, ValueError, TypeError) as error:
        raise tool.Refused(f"{path}: {error}") from error
    for name in wanted:
        if not found[name].is_file():
            raise tool.Refused(f"there is no file {found[name]}")
    return found


def readable(*paths: Path) -> None:
    """Let every user read the files and enter the directories, and no one else write."""
    for path in paths:
        executable = path.is_dir() or path.stat().st_mode & 0o111
        path.chmod(0o755 if executable else 0o644)


def written(store: Path) -> tuple[int, int]:
    """The Event and Timeline rows of the store."""
    with tool.database_copy(store) as database:
        events, timelines = (
            database.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("events", "timelines")
        )
    return events, timelines


def documents(text: str) -> list:
    """The JSON documents that the client printed, one after another."""
    decoder = json.JSONDecoder()
    rest, found = text.strip(), []
    while rest:
        document, end = decoder.raw_decode(rest)
        found.append(document)
        rest = rest[end:].lstrip()
    return found


class Run:
    """The cases of one host, and what the current one has seen."""

    def __init__(
        self,
        host: Host,
        mode: str,
        prepared: Path,
        successors: dict,
        closure_other: Path | None,
        approved: dict,
    ) -> None:
        self.host = host
        self.mode = mode
        self.prepared = prepared
        self.successors = successors
        self.closure_other = closure_other
        self.plan, self.row = parity.plans_of(mode)["replay"]
        self.drop_ins = [ROOT / name for name in self.plan["rows"][str(self.row)]["drop_ins"]]
        self.approved = approved
        self.binary = None
        # Set before the first restore: only then does the end of the run remove state.
        self.restored = False
        self.namespace_added = False
        self.steps: list[dict] = []
        self.service = None
        self.variables: dict = {}
        self.first: object = None

    # What was seen.

    def see(self, step: str, expected: dict, observed: dict) -> None:
        self.steps.append({"step": step, **observed})
        if observed != expected:
            raise tool.RunFailed(f"{step}: observed {observed}, expected {expected}")

    def said(self, step: str, unit: str, words: str) -> None:
        """The product's line, of the last start of ``unit``, that holds ``words``."""
        deadline = self.host.monotonic() + 20
        while True:
            lines = self.host.journal(unit).splitlines()
            line = next((line for line in lines if words in line), None)
            if line is not None or self.host.monotonic() >= deadline:
                break
            self.host.sleep(0.5)
        self.steps.append({"step": step, "journal": line})
        if line is None:
            product = [each for each in lines if each.startswith(PRODUCT_LINES)]
            raise tool.RunFailed(f"{step}: {unit} did not say {words!r}, but {product}")

    # The host.

    def stop(self) -> None:
        self.host.systemctl("stop", tool.SERVICE)
        self.service = None

    def start_unit(self, unit: str) -> None:
        # Also forgets the earlier starts, which systemd limits.
        with contextlib.suppress(subprocess.CalledProcessError):
            self.host.systemctl("reset-failed", unit)
        self.host.systemctl("start", unit)

    def configure(self, override: str | None) -> None:
        path = self.host.drop_ins / OVERRIDE
        if override is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(override, encoding="utf-8")
        self.host.systemctl("daemon-reload")

    def remove_trust_state(self) -> None:
        for name in tool.TRUST_FILES:
            (self.host.store / name).unlink(missing_ok=True)

    def fresh(self) -> None:
        """The prepared store and a trust state from the genesis TPS1."""
        self.stop()
        self.configure(None)
        self.restored = True
        tool.restore(self.host, self.prepared)
        self.remove_trust_state()
        self.start_unit(PROVISION)

    def serve(self, override: str | None = None, registration: str = ACTIVE) -> None:
        self.configure(override)
        self.start_unit(tool.SERVICE)
        self.service = tool.Service(self.host, namespaced=tool.air_gapped(self.row))
        binary = tool.digest(self.host.proc / str(self.service.pid) / "exe")
        if binary != self.approved.get("binary_sha256"):
            raise tool.RunFailed("the program is not the approved one")
        self.binary = binary
        self.service.await_health(TIMEOUT, 0.1)
        self.said("serve", tool.SERVICE, registration)

    def refused_start(self, override: str, words: str) -> None:
        self.configure(override)
        self.start_unit(tool.SERVICE)
        deadline = self.host.monotonic() + TIMEOUT
        while True:
            state = self.host.properties("ActiveState")["ActiveState"]
            if state in ("failed", "inactive") or self.host.monotonic() >= deadline:
                break
            self.host.sleep(0.5)
        self.see("start", {"state": "failed"}, {"state": state})
        self.said("reason", tool.SERVICE, words)

    def approval(self) -> list[str]:
        """``check`` on this host before anything is replaced.

        The Air-Gapped network facts are read from inside the running service.
        """
        if self.mode != "air-gapped":
            return check(self.host, self.approved)
        try:
            self.start_unit(tool.SERVICE)
            tool.Service(self.host, namespaced=True).await_health(TIMEOUT, 0.1)
            return check(self.host, self.approved)
        except (OSError, subprocess.CalledProcessError, tool.RunFailed) as error:
            raise tool.Refused(f"the approved record can't be checked: {error}") from error
        finally:
            self.stop()

    # The second interface.

    def ip(self, *arguments: str) -> None:
        code, _, err = self.host.run("ip", *arguments)
        if code != 0:
            raise tool.RunFailed(f"ip {' '.join(arguments)}: {err.strip()}")

    def remove_namespace(self) -> None:
        if self.namespace_added:
            self.ip("netns", "del", NETNS)
            self.namespace_added = False

    # The requests.

    def send(self, step: dict, headers: dict, body: dict) -> tuple[int, dict]:
        namespace_pid = self.service.pid if self.service.namespaced else None
        path = tool.substitute(step["path"], self.variables)
        headers = {**headers, "content-type": "application/json"}
        data = json.dumps(body).encode()
        deadline = self.host.monotonic() + TIMEOUT
        while True:
            status, answered, content = self.host.exchange(
                namespace_pid, step["method"], path, headers, data, TIMEOUT
            )
            delay = parity.retry_delay(status, answered, content, 0.1)
            if delay is None or self.host.monotonic() + delay > deadline:
                return status, json.loads(content)
            self.host.sleep(delay)

    def step_of(self, name: str) -> tuple[dict, dict, dict]:
        """A step of the parity Replay list, with its headers and body filled in."""
        step = next(step for step in self.plan["steps"] if step["id"] == name)
        headers = tool.substitute(step.get("headers", {}), self.variables)
        return step, headers, tool.substitute(step["body"], self.variables)

    def action(self, number: int) -> tuple[int, dict]:
        step, headers, body = self.step_of("action-1")
        headers["Idempotency-Key"] = f"acceptance-action-{number}"
        body["payload"]["tick"] = number
        return self.send(step, headers, body)

    def timeline(self) -> None:
        self.variables = dict(self.plan["variables"])
        status, document = self.send(*self.step_of("timeline"))
        self.see("timeline", {"status": 201}, {"status": status})
        self.variables["timeline"] = document["id"]

    def accepted(self, step: str, number: int) -> None:
        status, document = self.action(number)
        self.see(step, {"status": 201}, {"status": status})
        if number == 1:
            self.first = document

    def refused(self, step: str, number: int, status: int, code: str) -> None:
        """A new action is refused and writes nothing."""
        before = written(self.host.store)
        answered, document = self.action(number)
        observed = {"status": answered, "code": document.get("code")}
        observed["written"] = written(self.host.store) != before
        self.see(step, {"status": status, "code": code, "written": False}, observed)

    def retried(self, step: str) -> None:
        """An exact retry of the accepted action is answered 200 with what was stored."""
        status, document = self.action(1)
        observed = {"status": status, "same_answer": document == self.first}
        self.see(step, {"status": 200, "same_answer": True}, observed)

    def advance(self, name: str, refusal: str | None = None) -> None:
        """Install a successor TPS1 through its unit, or see it refused."""
        target = self.host.store / SUCCESSOR
        target.unlink(missing_ok=True)
        shutil.copyfile(self.successors[name], target)
        target.chmod(0o600)
        owner = self.host.store.stat()
        self.host.own(target, owner.st_uid, owner.st_gid)
        try:
            self.start_unit(ADVANCE)
            result = "installed"
        except subprocess.CalledProcessError:
            result = "refused"
        wanted = "installed" if refusal is None else "refused"
        self.see(f"advance {name}", {"advance": wanted}, {"advance": result})
        if refusal is not None:
            self.said(f"advance {name} reason", ADVANCE, refusal)

    def prologue(self) -> None:
        self.serve()
        self.timeline()
        self.accepted("accepted", 1)

    # The cases.

    def expired(self) -> None:
        self.prologue()
        self.advance("expired")
        self.accepted("accepted before the expiry", 2)
        expiry = self.successors["valid_through"] - DRIFT_MARGIN[self.mode]
        self.host.sleep(max(0, expiry - self.host.now()) + 2)
        self.refused("new action", 3, 409, "incompatible-profile")
        self.retried("exact retry")

    def expired_file(self) -> None:
        self.prologue()
        self.advance("expired", EXPIRED)
        self.accepted("new action", 2)

    def revoked(self) -> None:
        self.prologue()
        self.advance("revoked")
        self.refused("new action", 2, 409, "incompatible-profile")
        self.retried("exact retry")
        self.stop()
        self.serve(registration=INACTIVE.format(self.mode))
        self.refused("new action after the restart", 3, 400, "unsupported-version")
        self.retried("exact retry after the restart")

    def stale(self) -> None:
        self.prologue()
        self.advance("revoked")
        # A successor without the revocation must not take its place.
        self.advance("stale", STALE)
        self.refused("new action", 2, 409, "incompatible-profile")

    def extra_interface(self) -> None:
        # One that a killed run left.
        self.host.run("ip", "netns", "del", NETNS)
        self.ip("netns", "add", NETNS)
        self.namespace_added = True
        self.ip("-n", NETNS, "link", "add", INTERFACE_NAME, "type", "dummy")
        override = "[Service]\nPrivateNetwork=no\n"
        self.refused_start(f"{override}NetworkNamespacePath=/run/netns/{NETNS}\n", INTERFACE)

    def extra_capability(self) -> None:
        override = "[Service]\nCapabilityBoundingSet=CAP_NET_ADMIN\n"
        self.refused_start(override + "AmbientCapabilities=CAP_NET_ADMIN\n", CAPABILITY)

    def bundled(self, source: Path) -> tuple[Path, str]:
        """A copy of the closure at ``source``, and the settings that serve it."""
        folder = self.host.scratch / "closure"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(source, folder)
        readable(self.host.scratch, folder, *folder.rglob("*"))
        registration = self.drop_ins[-1].read_text(encoding="utf-8")
        command = next(
            line for line in registration.splitlines() if line.startswith("ExecStart=/")
        )
        if f"--bundle {CLOSURE}" not in command:
            raise tool.RunFailed(f"{self.drop_ins[-1].name} does not serve {CLOSURE}")
        command = command.replace(f"--bundle {CLOSURE}", f"--bundle {folder}")
        return folder, f"[Service]\nExecStart=\n{command}\n"

    def served_copy(self) -> tuple[Path, str]:
        """A copy of the installed closure that the Gateway is seen to register with."""
        folder, override = self.bundled(self.host.facts.path(CLOSURE))
        self.serve(override)
        self.stop()
        return folder, override

    def closure_missing(self) -> None:
        folder, override = self.served_copy()
        member = min(
            path.relative_to(folder).as_posix()
            for path in folder.rglob("*")
            if path.is_file() and path.name != MANIFEST
        )
        (folder / member).unlink()
        self.refused_start(override, f"{BUNDLE} {member}: is missing")

    def closure_mismatch(self) -> None:
        _, override = self.served_copy()
        self.bundled(self.closure_other)
        self.serve(override, registration=INACTIVE.format(self.mode))
        self.said("closure", tool.SERVICE, UNVERIFIED)
        self.timeline()
        self.refused("new action", 1, 400, "unsupported-version")

    def cases(self) -> dict:
        # The short successor comes first: it is signed just before the run.
        cases = {
            "expired-successor": self.expired,
            "expired-file": self.expired_file,
            "revoked-successor": self.revoked,
            "stale-successor": self.stale,
        }
        if self.mode == "air-gapped":
            cases.update(
                {
                    "extra-interface": self.extra_interface,
                    "extra-capability": self.extra_capability,
                    "closure-missing": self.closure_missing,
                    "closure-mismatch": self.closure_mismatch,
                }
            )
        return cases

    # The clean-room client.

    def client_folder(self) -> tuple[Path, Path]:
        """A copy of the client that nobody may run, and its state directory."""
        folder, state = self.host.scratch / "client", self.host.scratch / "state"
        for each in (folder, state):
            shutil.rmtree(each, ignore_errors=True)
        ignored = shutil.ignore_patterns("tests", "provenance", "__pycache__")
        shutil.copytree(CLIENT, folder, ignore=ignored)
        readable(self.host.scratch, folder, *folder.rglob("*"))
        state.mkdir(mode=0o700)
        self.host.own(state, CLIENT_ID, CLIENT_ID)
        return folder, state

    def command(self, step: str, arguments: list[str], client: tuple[Path, Path]) -> list:
        """One command of the client as its own process; records no answer but its codes."""
        folder, state = client
        command = ["setpriv", f"--reuid={CLIENT_ID}", f"--regid={CLIENT_ID}", "--clear-groups"]
        if self.service.namespaced:
            # Only the unit's network namespace reaches the Gateway.
            command = ["nsenter", "--target", str(self.service.pid), "--net", "--", *command]
        command += ["--", sys.executable, "-I", str(folder / "pigloros.py"), *arguments]
        command += ["--actor", self.plan["variables"]["actor"], "--state-dir", str(state)]
        try:
            done = self.host.execute(command, {"HOME": str(state), "PATH": "/usr/bin:/bin"})
        except subprocess.TimeoutExpired:
            # The exception's text holds the command, with the IDs among its arguments.
            raise tool.RunFailed(
                f"the client's {step} did not end within {CLIENT_TIMEOUT} s"
            ) from None
        entry = {"step": step, "exit": done.returncode}
        self.steps.append(entry)
        printed = documents(done.stdout)
        refused = [each for each in printed if each.get("ok") is False]
        if refused:
            entry["refused"] = [
                {
                    "step": each.get("step"),
                    "operation": each.get("operation"),
                    "status": each.get("problem", {}).get("status"),
                    "code": each.get("problem", {}).get("code"),
                }
                for each in refused
            ]
        if printed and printed[-1].get("operation") == "goldenPath":
            summary = printed[-1]["data"]
            entry["outcome"] = summary["outcome"]
            entry["steps"] = [
                {"step": each["step"], "status": each["status"]} for each in summary["steps"]
            ]
        if done.returncode != 0:
            raise tool.RunFailed(f"the client's {step} ended with exit {done.returncode}")
        return printed

    def replay(self, client: tuple[Path, Path]) -> None:
        """A Replay of an export of one action, with the client's own commands."""

        def data(step: str, *arguments: str) -> dict:
            return self.command(step, list(arguments), client)[-1]["data"]

        data("session show", "session", "show")
        timeline = data("timeline create", "timeline", "create", "--name", "acceptance")["id"]
        self.variables = {**self.plan["variables"], "timeline": timeline}
        action = self.host.scratch / "action.json"
        action.write_text(json.dumps(self.step_of("action-1")[2]), encoding="utf-8")
        readable(action)
        data("action timeline", "action", "timeline", timeline, "--file", str(action))
        export = data("export create", "export", "create", "--acknowledge-external-copies")
        export = export["operation_id"]
        manifest = data("export get", "export", "get", export)["repro_manifest"]["digest"]
        printed = self.command(
            "replay create",
            ["replay", "create", "--export", export, "--manifest-digest", manifest,
             "--timeline", timeline],
            client,
        )
        read = data("replay get", "replay", "get", printed[-1]["replay_id"], "--wait")
        observed = {"verification_outcome": read.get("verification_outcome")}
        self.see("replay verdict", {"verification_outcome": "verified-exact"}, observed)

    def golden_path(self, client: tuple[Path, Path]) -> None:
        arguments = ["golden-path", "--run-id", "acceptance", "--acknowledge-erasure"]
        arguments += ["--acknowledge-external-copies", "--wait-timeout", "120"]
        self.command("golden-path", arguments, client)

    def client_journey(self) -> None:
        """The Replay commands, then the whole walkthrough, which ends by erasing."""
        self.serve()
        client = self.client_folder()
        failures = []
        for part in (self.replay, self.golden_path):
            try:
                part(client)
            except Exception as error:  # the walkthrough runs after a failed Replay too
                failures.append(f"{part.__name__}: {type(error).__name__}: {error}")
        if failures:
            raise tool.RunFailed("; ".join(failures))

    def attempt(self, case) -> dict:
        """Run one case from a fresh host; every failure is recorded."""
        self.steps = []
        entry = {"status": "failed", "failure": None, "steps": self.steps}
        try:
            self.fresh()
            case()
            entry["status"] = "passed"
        except Exception as error:  # every failure of a case is recorded
            entry["failure"] = f"{type(error).__name__}: {error}"
        return entry

    def clean_up(self) -> None:
        """Remove what the run wrote: the override, the scratch files and the namespace,
        and, once the prepared store was restored, the state.
        """
        self.stop()
        self.configure(None)
        if self.restored:
            parity.remove_state(self.host)
            self.remove_trust_state()
            (self.host.store / SUCCESSOR).unlink(missing_ok=True)
        shutil.rmtree(self.host.scratch, ignore_errors=True)
        self.remove_namespace()


def refuse_unfit(run: Run, records: Path, replace_store: bool) -> None:
    """Refuse the run before anything is replaced or removed."""
    host, closure_other = run.host, run.closure_other
    if host.python < tool.MINIMUM_PYTHON:
        raise tool.Refused("Python 3.12 or newer is needed")
    if not isinstance(run.approved, dict) or run.approved.get("mode") != run.mode:
        raise tool.Refused(f"the approved record is not one of mode {run.mode}")
    try:
        tool.check_unit(host, run.row, run.drop_ins)
        tool.check_restore(host, run.prepared, replace_store)
    except tool.RunFailed as error:
        raise tool.Refused(str(error)) from error
    for name in (parity.KEY_FILE, GENESIS):
        if not (run.prepared / name).is_file():
            raise tool.Refused(f"{run.prepared} holds no {name}")
    refuse_records_in_the_store(host, records)
    wait = run.successors["valid_through"] - DRIFT_MARGIN[run.mode] - host.now()
    if not 0 < wait <= MAX_WAIT:
        raise tool.Refused(
            f"the short successor expires in {wait:.0f} s, not within {MAX_WAIT} s: sign a new one"
        )
    if run.mode == "air-gapped" and (
        closure_other is None or not (closure_other / MANIFEST).is_file()
    ):
        raise tool.Refused("an Air-Gapped run needs --closure-other with another whole closure")
    tool.check_trial_principal(host.run, host.principal)
    check_only_prepared(host.store, run.prepared)
    problems = run.approval()
    if problems:
        raise tool.Refused("\n".join(["this host differs from the approved record", *problems]))


def run(
    host: Host,
    mode: str,
    prepared: Path,
    successors: Path,
    closure_other: Path | None,
    records: Path,
    replace_store: bool,
    origin: str,
    approved_path: Path,
) -> dict:
    """Every negative case and the client on this host; refusals raise first."""
    found = read_successors(successors)
    approved = load_approved(approved_path)
    cases = Run(host, mode, prepared, found, closure_other, approved)
    refuse_unfit(cases, records, replace_store)
    records.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    record = {
        "format": FORMAT,
        "run_id": uuid.uuid4().hex,
        "mode": mode,
        "origin": origin,
        "started_at": started.isoformat(),
        "status": "failed",
        "failure": "interrupted",
        "host_sha256": parity.host_identifier(host.machine_id),
        "approved_sha256": tool.digest(approved_path),
        "binary_sha256": None,
        "successor_sha256": {
            name: tool.digest(found[name]) for name in ("revoked", "stale", "expired")
        },
        "cases": {},
        "client": None,
    }
    target = record_path(records, f"acceptance-{mode}", started, record["run_id"])
    tool.write_record(target, record)
    try:
        host.scratch.mkdir(mode=0o755, exist_ok=True)
        for name, case in cases.cases().items():
            record["cases"][name] = cases.attempt(case)
            tool.write_record(target, record)
        record["client"] = cases.attempt(cases.client_journey)
        entries = {**record["cases"], "client": record["client"]}
        failed = [name for name, entry in entries.items() if entry["status"] != "passed"]
        record["failure"] = f"failed: {', '.join(failed)}" if failed else None
        record["status"] = "failed" if failed else "passed"
    finally:
        record["binary_sha256"] = cases.binary
        # A second signal must not cut the removal short.
        with parity.handling(signal.SIG_IGN, signal.SIGINT, *parity.STOP_SIGNALS):
            try:
                cases.clean_up()
            except Exception as error:  # a host that keeps the written state does not pass
                record["status"] = "failed"
                record["failure"] = f"not cleaned up: {error}; {record['failure']}"
            tool.write_record(target, record)
    return record


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    what = commands.add_parser("describe", help="write what this host has")
    what.add_argument("--mode", choices=MODES, required=True)
    what.add_argument("--out", type=Path, required=True)
    compare = commands.add_parser("check", help="refuse any difference from an approved record")
    for name in ("--approved", "--records"):
        compare.add_argument(name, type=Path, required=True)
    ran = commands.add_parser("run", help="see the negative cases and run the client")
    ran.add_argument("--mode", choices=MODES, required=True)
    for name in ("--approved", "--prepared", "--successors", "--records"):
        ran.add_argument(name, type=Path, required=True)
    ran.add_argument("--closure-other", type=Path)
    ran.add_argument("--replace-store", action="store_true")
    ran.add_argument("--origin", choices=tool.ORIGINS, required=True)
    return parser.parse_args(arguments)


def main(arguments: list[str], host: Host | None = None) -> int:
    options = parse_arguments(arguments)
    host = host or Host()
    try:
        if options.command == "describe":
            tool.write_record(options.out, describe(host, options.mode))
            return 0
        if options.command == "check":
            problems = checked(host, options.approved, options.records)
            if problems:
                print("the first is the approved record, the second this host")
                print("\n".join(problems))
            print("refused: this host differs" if problems else "this host is as approved")
            return 1 if problems else 0
        with parity.handling(parity.interrupt, *parity.STOP_SIGNALS):
            record = run(
                host,
                options.mode,
                options.prepared,
                options.successors,
                options.closure_other,
                options.records,
                options.replace_store,
                options.origin,
                options.approved,
            )
        for name, entry in {**record["cases"], "client": record["client"]}.items():
            print(f"{name}: {entry['status']} {entry['failure'] or ''}".rstrip())
        print(f"{record['mode']}: {record['status']} {record['failure'] or ''}".rstrip())
        return 0 if record["status"] == "passed" else 1
    except tool.Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except tool.RunFailed as error:
        print(error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
