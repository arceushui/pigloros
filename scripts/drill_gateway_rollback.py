#!/usr/bin/env python3
"""Rehearse a rollback by restore with two Gateway programs.

    drill_gateway_rollback.py <prior program> <new program> [--work <directory>]

It works on a database of its own, in an empty directory, and prints one JSON
report. It needs a host that never had a Gateway, systemd 255 and Linux 6.4 or
newer, and root or passwordless sudo, because the Local Principal is provisioned
under a transient systemd unit. It backs up and restores with
``deploy/systemd/piglor-gateway-database.py``. The prior program must be a build
that puts a store version in its database.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_STATE = (Path("/var/lib/pigloros"), Path("/var/lib/pigloros-owner-store"))
REAL_STATE = (*INSTALL_STATE, Path("/var/lib/private"))
PROFILE = "gateway-mode-local-v1"
PRINCIPAL_UNIT = "piglor-gateway-local-principal-provision"
ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
PRINCIPAL = f"""principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["{ACTOR}"]
operations = ["session.read", "timeline.create", "timeline.events.read", \
"timeline.signals.append", "preference.create", "preference.read"]
"""
# A Timeline, a signal on it and a Preference.
WRITES = 3
APPEND_ONLY = "python3 scripts/check_gateway_contract.py --append-only origin/main"
LIMITS = (
    "Shows that the v1 reads made with these two programs are the same after a rollback by "
    "restore. Doesn't show that the prior program can read newer data, that nothing is "
    "lost, or anything about routes that answer 409."
)


def load_database_tool():
    path = ROOT / "deploy/systemd/piglor-gateway-database.py"
    spec = importlib.util.spec_from_file_location("gateway_database", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sys.dont_write_bytecode = True
tool = load_database_tool()


class DrillError(Exception):
    """A refusal or a failed step."""


def gateway_units(run: Callable, command: str, *options: str) -> str:
    """What one ``systemctl`` listing says about Gateway units; refuses if it failed."""
    done = run(
        ["/usr/bin/systemctl", command, "--no-legend", *options, "piglor-gateway*"],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    found, complaint = done.stdout.strip(), done.stderr.strip()
    # list-unit-files exits 1, silently, when nothing matches.
    nothing = command == "list-unit-files" and done.returncode == 1 and not (found or complaint)
    if done.returncode != 0 and not nothing:
        raise DrillError(f"systemctl {command} failed, so the host can't be checked: {complaint}")
    return found


def require_bare_host(run: Callable = subprocess.run, state: tuple = INSTALL_STATE) -> None:
    """Refuse a host that has, or may have, a Gateway."""
    installed = gateway_units(run, "list-unit-files")
    loaded = gateway_units(run, "list-units", "--all", "--plain")
    if installed or loaded:
        raise DrillError("this host has a Gateway unit: use a throwaway host")
    for path in state:
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise DrillError(f"{path} can't be checked: {error}") from None
        raise DrillError(f"{path} exists: use a throwaway host")


def require_throwaway(work: Path) -> None:
    """Refuse a directory that could hold a real install."""
    resolved = work.resolve()
    if any(resolved == real or real in resolved.parents for real in REAL_STATE):
        raise DrillError(f"{work} belongs to a real install")
    if resolved.exists() and (not resolved.is_dir() or any(resolved.iterdir())):
        raise DrillError(f"{work} isn't an empty directory")


def provision_under_systemd(program: Path, database: Path, document: Path) -> None:
    """The one-shot command, which accepts only its own unit's credentials."""
    sudo = [] if os.geteuid() == 0 else ["sudo"]
    command = [
        *sudo,
        "systemd-run",
        f"--unit={PRINCIPAL_UNIT}",
        "--collect",
        "--wait",
        "--pipe",
        "--quiet",
        f"--property=User={pwd.getpwuid(os.getuid()).pw_name}",
        f"--property=LoadCredential=pigloros.local-principal:{document}",
        "--",
        str(program),
        "provision-local-principal",
        str(database),
    ]
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=sys.stderr)


class Client:
    """The public API of a served Gateway."""

    def __init__(self, port: int) -> None:
        self.port = port

    def request(
        self, method: str, path: str, body: dict | None = None, key: str | None = None
    ) -> tuple[int, bytes]:
        headers = {"x-piglor-actor-entity": ACTOR}
        if body is not None:
            headers["content-type"] = "application/json"
        if key is not None:
            headers["Idempotency-Key"] = key
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(method, path, body and json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def created(self, path: str, body: dict, key: str | None = None) -> dict:
        status, answer = self.request("POST", path, body, key)
        if status != 201:
            raise DrillError(f"POST {path} answered {status}: {answer[:200]!r}")
        return json.loads(answer)

    def write(self, label: str) -> list[str]:
        """Make the writes of one round; returns the paths that read them."""
        timeline = self.created("/v1/timelines", {"name": f"drill-{label}"})
        signal = {"entity_id": ACTOR, "dimension": "trust", "value": 0.5}
        self.created(f"/v1/timelines/{timeline['id']}/signals", signal)
        preference = self.created(
            "/v1/preferences",
            {"schema_version": 1, "weights": [{"dimension": "nature", "weight_micro": 800000}]},
            key=f"drill-{label}",
        )
        return [
            f"/v1/timelines/{timeline['id']}/events",
            f"/v1/preferences/{preference['id']}/revisions/1",
        ]

    def answers(self, paths: list[str]) -> dict:
        answers = {}
        for path in paths:
            status, body = self.request("GET", path)
            answers[path] = {"status": status, "sha256": hashlib.sha256(body).hexdigest()}
        return answers


def all_read(answers: dict) -> bool:
    return all(answer["status"] == 200 for answer in answers.values())


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_until_healthy(process: subprocess.Popen, client: Client, log: Path) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log.read_text(errors="replace")[-500:]
            raise DrillError(f"the program exited {process.returncode}: {tail}")
        with contextlib.suppress(OSError, http.client.HTTPException):
            if client.request("GET", "/health")[0] == 200:
                return
        time.sleep(0.2)
    raise DrillError("the program didn't become healthy in 60 seconds")


@contextlib.contextmanager
def serving(program: Path, database: Path, log: Path) -> Iterator[Client]:
    """Serve ``database`` with ``program`` until the block ends."""
    port = free_port()
    command = [str(program), "serve", "--profile", PROFILE, f"127.0.0.1:{port}", str(database)]
    with log.open("ab") as output:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
            env={"PATH": "/usr/bin:/bin"},
        )
        try:
            client = Client(port)
            wait_until_healthy(process, client, log)
            yield client
        finally:
            process.terminate()
            try:
                process.wait(60)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    if process.returncode != 0:
        raise DrillError(f"{program} exited {process.returncode} when stopped")


def drill_host(database: Path, program: Path):
    """The database tool's view of the throwaway database: no root, no units."""

    def systemctl(*arguments: str) -> str:
        return "" if arguments[0] == "list-units" else f"serve --profile {PROFILE}"

    return tool.Host(
        database=database,
        key_file=database.parent / "resident-keys.v1",
        binary=program,
        euid=lambda: 0,
        become=lambda _user: None,
        systemctl=systemctl,
    )


class Rehearsal:
    """The steps of one drill; each returns whether it passed and what it saw."""

    def __init__(self, prior: Path, new: Path, work: Path, provision: Callable) -> None:
        self.prior, self.new, self.work, self.provision = prior, new, work, provision
        self.database = work / "state/gateway.db"
        self.log = work / "gateway.log"
        self.digests: dict = {}
        self.contract_version = None
        for directory in ("state", "backups", "upgraded", "upgraded-run"):
            (work / directory).mkdir(mode=0o700, parents=True)

    def prior_serves(self) -> tuple[bool, dict]:
        # A first serve binds the database, which provisioning needs.
        with serving(self.prior, self.database, self.log):
            pass
        document = self.work / "local-principal.toml"
        document.write_text(PRINCIPAL, encoding="utf-8")
        self.provision(self.prior, self.database, document)
        with serving(self.prior, self.database, self.log) as client:
            self.kept = ["/v1/session", *client.write("before")]
            self.before = client.answers(self.kept)
            session = json.loads(client.request("GET", "/v1/session")[1])
            self.contract_version = session.get("contract", {}).get("contract_version")
        return all_read(self.before), {"answers": self.before}

    def back_up(self) -> tuple[bool, dict]:
        host = drill_host(self.database, self.prior)
        self.backup = tool.back_up(host, self.work / "backups")
        self.digests["before"] = tool.check_backup(self.backup)["mode_profile"]["digest"]
        return True, {}

    def new_serves(self) -> tuple[bool, dict]:
        with serving(self.new, self.database, self.log) as client:
            seen = client.answers(self.kept)
            self.added = client.write("after")
            added = client.answers(self.added)
        self.upgraded = tool.back_up(
            drill_host(self.database, self.new), self.work / "upgraded"
        )
        self.digests["upgraded"] = tool.check_backup(self.upgraded)["mode_profile"]["digest"]
        return seen == self.before and all_read(added), {"answers": {**seen, **added}}

    def restore(self) -> tuple[bool, dict]:
        # As in the runbook: restore while the new program is still the installed one.
        host = drill_host(self.database, self.new)
        with contextlib.redirect_stdout(sys.stderr):
            tool.restore(host, self.backup, without_resident_keys=True)
        return True, {}

    def prior_serves_restored(self) -> tuple[bool, dict]:
        with serving(self.prior, self.database, self.log) as client:
            seen = client.answers(self.kept)
            gone = client.answers(self.added)
            status, body = client.request("GET", "/v2/session")
        refused = (status, json.loads(body).get("code")) == (400, "unsupported-version")
        # A Gateway answers 503, not 404, for the Events of a Timeline it doesn't
        # have, so the missing Preference is what shows that the writes are gone.
        statuses = {answer["status"] for answer in gone.values()}
        lost = 404 in statuses and statuses <= {404, 503}
        answers = {**seen, **gone, "/v2/session": {"status": status}}
        return seen == self.before and lost and refused, {"answers": answers}

    def prior_on_upgraded(self) -> str:
        """For information: whether the prior program opens the newer database."""
        copy = self.work / "upgraded-run/gateway.db"
        tool.copy_plain(self.upgraded, copy)
        opened = False
        try:
            with serving(self.prior, copy, self.log):
                opened = True
        except DrillError as error:
            print(f"the prior program on the upgraded database: {error}", file=sys.stderr)
        return "opened" if opened else "refused"


FAILURES = (
    DrillError,
    tool.Refused,
    OSError,
    ValueError,
    http.client.HTTPException,
    subprocess.SubprocessError,
)

STEPS = (
    ("prior program serves and takes writes", Rehearsal.prior_serves),
    ("back up", Rehearsal.back_up),
    ("new program serves the same database", Rehearsal.new_serves),
    ("restore the backup", Rehearsal.restore),
    ("prior program serves the restored database", Rehearsal.prior_serves_restored),
)


def rehearse(prior: Path, new: Path, work: Path, provision: Callable) -> dict:
    """Run every step; after one that didn't pass, the rest are skipped and nothing is claimed."""
    rehearsal = Rehearsal(prior, new, work, provision)
    steps = []
    stopped = False
    for name, action in STEPS:
        step = {"step": name, "result": "skipped"}
        steps.append(step)
        if stopped:
            continue
        try:
            passed, seen = action(rehearsal)
        except FAILURES as error:
            step.update(result="fail", error=str(error))
            stopped = True
        else:
            step.update(result="pass" if passed else "fail", **seen)
            stopped = not passed
    upgraded = "skipped" if stopped else rehearsal.prior_on_upgraded()
    programs = {"prior": tool.sha256(prior), "new": tool.sha256(new)}
    return {
        "drill": "gateway-rollback",
        "result": "pass" if all(step["result"] == "pass" for step in steps) else "fail",
        "programs": programs,
        "same-program": programs["prior"] == programs["new"],
        "mode_profile_digests": rehearsal.digests,
        "contract_version": rehearsal.contract_version,
        "steps": steps,
        "writes_lost": None if stopped else WRITES,
        "prior_program_on_upgraded_database": upgraded,
        "also_run": APPEND_ONLY,
        "limits": LIMITS,
    }


def main(
    argv: list[str] | None = None,
    provision: Callable = provision_under_systemd,
    bare_host: Callable[[], None] = require_bare_host,
) -> int:
    parser = argparse.ArgumentParser(description="Rehearse a rollback by restore.")
    parser.add_argument("prior", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--work", type=Path, help="an empty directory; default: a new one")
    arguments = parser.parse_args(argv)
    prior, new = arguments.prior.resolve(), arguments.new.resolve()
    try:
        for program in (prior, new):
            if not program.is_file():
                raise DrillError(f"there is no program {program}")
        bare_host()
        if arguments.work is not None:
            require_throwaway(arguments.work)
        work = arguments.work or Path(tempfile.mkdtemp(prefix="gateway-rollback-drill-"))
        print(f"working in {work.resolve()}", file=sys.stderr)
        report = rehearse(prior, new, work.resolve(), provision)
    except (DrillError, OSError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
