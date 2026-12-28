#!/usr/bin/env python3
"""Back up, restore and roll back an installed Gateway under real systemd.

Usage: check_gateway_restore_systemd.py <piglor-gateway> <sign-conformance-report>

It rehearses a rollback on the bare runner, then installs the shipped Local and
Air-Gapped units in turn and shows what a restore does to an erasure. It removes
every Gateway file of the host, so it runs only on a throwaway CI runner with
passwordless sudo.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

from check_resident_keys_systemd import (
    BINARY,
    CREDENTIALS,
    DATABASE,
    KEY_FILE,
    ROOT,
    SCRIPT,
    STATE,
    TIMEOUT,
    UNITS,
    check,
    exists,
    keys,
    root,
    set_up_local_erasure,
)

DATABASE_TOOL = "/usr/local/sbin/piglor-gateway-database"
UNIT = "piglor-gateway.service"
BACKUPS = "/mnt/drill-backup"
ADDRESS = "http://127.0.0.1:8080"
ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
PRINCIPAL = f"""\
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["{ACTOR}"]
operations = ["session.read", "timeline.create", "timeline.events.read", \
"timeline.signals.append", "erasure.request", "erasure.read"]
"""
SERVE_UNITS = {
    "local": ("piglor-gateway.service", "drop-ins/local-erasure.conf"),
    "air-gapped": ("air-gapped/piglor-gateway.service", "drop-ins/air-gapped-local-erasure.conf"),
}
RECEIPTED = ("partial-failure", "complete")
TO_REPEAT = "Erasures still to be repeated: "
LOCK_REFUSED = "store execution-mode lock is unavailable"
# Kills the installed script, as a power cut would, once it reaches a step.
KILLED_RESTORE = """
import importlib.machinery, importlib.util, os, signal, sys
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader("gateway_database", sys.argv[1])
tool = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
sys.modules[loader.name] = tool
loader.exec_module(tool)
def reached(step):
    if step == sys.argv[2]:
        os.kill(os.getpid(), signal.SIGKILL)
tool.main(["restore", sys.argv[3]], tool.Host(reached=reached))
raise SystemExit("the restore wasn't stopped")
"""


def said(*command: str) -> str:
    """The standard output of a command run as root, whatever its exit code."""
    done = subprocess.run(["sudo", *command], capture_output=True, text=True, timeout=TIMEOUT)
    return done.stdout.strip()


def reset_host() -> None:
    """Removes every Gateway unit, file and credential, also of earlier steps."""
    check(os.environ.get("CI") == "true", "this drill runs only on a CI runner")
    for line in said("systemctl", "list-units", "--all", "--plain", "--no-legend",
                     "piglor-gateway*").splitlines():
        said("systemctl", "stop", line.split()[0])
    gone = (
        f"{UNITS}/piglor-gateway*", f"{CREDENTIALS}/pigloros.*", STATE, BACKUPS,
        "/etc/pigloros", "/run/pigloros", "/etc/systemd/journald@pigloros.conf",
        BINARY, SCRIPT, DATABASE_TOOL,
    )
    root("bash", "-c", f"rm -rf {' '.join(gone)}")
    root("systemctl", "daemon-reload")
    said("systemctl", "reset-failed", "piglor-gateway*")


def rehearse_rollback(gateway: str) -> None:
    """The rollback drill, with one program as both: a real prior one isn't chosen yet."""
    done = subprocess.run(
        [str(ROOT / "scripts/drill_gateway_rollback.py"), gateway, gateway],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    print(done.stdout + done.stderr, flush=True)
    check(done.returncode == 0, "the rollback drill failed")
    report = json.loads(done.stdout)
    check(report["result"] == "pass" and report["same-program"], "unexpected drill report")
    check(report["prior_program_on_upgraded_database"] == "opened", "the copy wasn't opened")


def install(gateway: str, mode: str) -> None:
    if not said("getent", "passwd", "pigloros"):
        root("useradd", "--system", "--user-group", "--no-create-home", "pigloros")
    root("install", "-m", "0755", gateway, BINARY)
    for source, target in (
        ("piglor-gateway-resident-keys.sh", SCRIPT),
        ("piglor-gateway-database.py", DATABASE_TOOL),
    ):
        root("install", "-m", "0755", str(ROOT / "deploy/systemd" / source), target)
    for source, target in (
        (SERVE_UNITS[mode][0], f"{UNITS}/{UNIT}"),
        ("journald@pigloros.conf", "/etc/systemd/journald@pigloros.conf"),
    ):
        root("install", "-m", "0644", str(ROOT / "deploy/systemd" / source), target)
    root("install", "-d", "-m", "0700", CREDENTIALS)
    root("install", "-d", "-o", "pigloros", "-g", "pigloros", "-m", "0700", BACKUPS)
    root("systemctl", "daemon-reload")


def shown(unit: str, name: str) -> str:
    return said("systemctl", "show", f"--property={name}", "--value", unit)


def logged(unit: str, expected: str) -> None:
    """Waits until the last run of ``unit`` has ``expected`` in its journal."""
    invocation = f"_SYSTEMD_INVOCATION_ID={shown(unit, 'InvocationID')}"
    for _ in range(40):
        text = said("journalctl", "--namespace=*", "--no-pager", "-o", "cat", invocation)
        if expected in text:
            return
        time.sleep(0.5)
    raise AssertionError(f"{unit} didn't say {expected!r}:\n{text}")


class Gateway:
    """The installed Gateway, reached as its mode allows."""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    def call(
        self, method: str, path: str, body: dict | None = None, key: str | None = None
    ) -> tuple[int, bytes] | None:
        """The answer's status and body; ``None`` if nothing answers."""
        command = ["curl", "--silent", "--max-time", "30", "--request", method,
                   "--header", f"x-piglor-actor-entity: {ACTOR}", "--write-out", "\n%{http_code}"]
        if body is not None:
            command += ["--header", "content-type: application/json", "--data", json.dumps(body)]
        if key is not None:
            command += ["--header", f"Idempotency-Key: {key}"]
        command.append(f"{ADDRESS}{path}")
        if self.mode == "air-gapped":
            # Only the unit's network namespace reaches it.
            command = ["sudo", "nsenter", "--target", shown(UNIT, "MainPID"), "--net", *command]
        done = subprocess.run(command, capture_output=True, timeout=TIMEOUT)
        if done.returncode != 0:
            return None
        content, _, status = done.stdout.rpartition(b"\n")
        return int(status), content

    def answer(self, status: int, method: str, path: str, *body) -> dict:
        found = self.call(method, path, *body)
        check(found is not None, f"{method} {path} got no answer")
        check(found[0] == status, f"{method} {path} answered {found[0]}: {found[1][:300]!r}")
        return json.loads(found[1])

    def start(self) -> None:
        # Also clears the start limit, which this drill would reach.
        said("systemctl", "reset-failed", UNIT)
        root("systemctl", "start", UNIT)
        for _ in range(120):
            found = self.call("GET", "/health")
            if found is not None and found[0] == 200:
                return
            check(shown(UNIT, "ActiveState") != "failed", "the Gateway failed to start")
            time.sleep(0.5)
        raise AssertionError("the Gateway didn't become healthy")

    def stop(self) -> None:
        root("systemctl", "stop", UNIT)

    def timeline(self, name: str) -> str:
        """A Timeline with one signal of the actor; returns its Events path."""
        made = self.answer(201, "POST", "/v1/timelines", {"name": name})
        signal = {"entity_id": ACTOR, "dimension": "trust", "value": 0.5}
        self.answer(201, "POST", f"/v1/timelines/{made['id']}/signals", signal)
        return f"/v1/timelines/{made['id']}/events"

    def events(self, path: str) -> bytes:
        found = self.call("GET", path)
        check(found is not None and found[0] == 200, f"{path} isn't readable: {found}")
        return found[1]

    def erased(self, path: str) -> None:
        check(self.answer(403, "GET", path)["code"] == "deleted", f"{path} isn't erased")

    def absent(self, path: str) -> None:
        """The Events of a Timeline that the database doesn't have answer 503 or 404."""
        found = self.call("GET", path)
        print(f"a Timeline the restore removed: {found}", flush=True)
        check(found is not None and found[0] in (404, 503), f"{path} is still there")

    def request_erasure(self, key: str) -> str:
        body = {"scope": "private-subject-data", "impact_acknowledged": True}
        return self.answer(202, "POST", "/v1/me/erasures", body, key)["operation_id"]

    def erase(self, key: str) -> None:
        """Asks for the actor's erasure and waits for its first receipt."""
        erasure = f"/v1/me/erasures/{self.request_erasure(key)}"
        for _ in range(120):
            if self.answer(200, "GET", erasure)["state"] in RECEIPTED:
                return
            time.sleep(0.5)
        raise AssertionError(f"erasure {key} got no receipt")

    def repeating(self, events: str) -> None:
        """Every route but health and the erasure routes is closed."""
        self.answer(200, "GET", "/health")
        for method, path, *body in (
            ("GET", "/v1/session"),
            ("GET", events),
            ("GET", "/v2/session"),
            ("POST", "/v1/timelines", {"name": "closed"}),
        ):
            code = self.answer(503, method, path, *body)["code"]
            check(code == "erasure-repeat-required", f"{method} {path} is {code}")

    def opens(self) -> None:
        for _ in range(120):
            found = self.call("GET", "/v1/session")
            if found is not None and found[0] == 200:
                return
            time.sleep(0.5)
        raise AssertionError("the routes stayed closed")


def database_tool(*arguments: str, code: int = 0) -> str:
    done = subprocess.run(
        ["sudo", DATABASE_TOOL, *arguments], capture_output=True, text=True, timeout=TIMEOUT
    )
    output = done.stdout + done.stderr
    print(f"$ database {' '.join(arguments)}\n{output}[exit {done.returncode}]", flush=True)
    check(done.returncode == code, f"{arguments} exited {done.returncode}, not {code}")
    return output


def back_up() -> str:
    saved = database_tool("back-up", BACKUPS).splitlines()[0].removeprefix("Saved ")
    database_tool("check", saved)
    return saved


def to_repeat() -> str:
    found = [line for line in keys("status").splitlines() if line.startswith(TO_REPEAT)]
    check(len(found) == 1, "status doesn't say what has to be repeated")
    return found[0].removeprefix(TO_REPEAT)


def owntracks_status() -> subprocess.CompletedProcess:
    command = ["sudo", "runuser", "-u", "pigloros", "--", BINARY, "owntracks", "status", DATABASE]
    return subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT)


def status_beside_the_gateway(gateway: Gateway, events: str) -> None:
    """``owntracks status`` reads under the shared lock and leaves the Gateway serving."""
    done = owntracks_status()
    check("OwnTracks status: unpaired" in done.stdout, f"unexpected: {done.stdout}{done.stderr}")
    gateway.events(events)
    gateway.answer(200, "GET", "/v1/session")


def set_up(gateway: Gateway, signer_tool: str, work: str) -> None:
    mode = gateway.mode
    # A first serve binds the database, which provisioning needs.
    gateway.start()
    gateway.stop()
    set_up_local_erasure(signer_tool, work, mode=mode, principal=PRINCIPAL)
    drop_in = f"{UNITS}/{UNIT}.d"
    root("mkdir", "-p", drop_in)
    source = str(ROOT / "deploy/systemd" / SERVE_UNITS[mode][1])
    root("install", "-m", "0644", source, f"{drop_in}/local-erasure.conf")
    root("systemctl", "daemon-reload")
    gateway.start()
    if mode == "air-gapped":
        outside = subprocess.run(["curl", "--silent", "--max-time", "5", f"{ADDRESS}/health"],
                                 capture_output=True, timeout=TIMEOUT)
        check(outside.returncode != 0, "the Air-Gapped Gateway answers the host's network")


def crash_leaves_a_whole_backup(gateway: Gateway, events: str) -> tuple[str, bytes]:
    before = gateway.events(events)
    root("systemctl", "kill", "--signal=KILL", UNIT)
    for _ in range(60):
        if shown(UNIT, "ActiveState") == "failed":
            break
        time.sleep(0.5)
    check(said("stat", "-c", "%s", f"{DATABASE}-wal") not in ("", "0"), "the crash left no WAL")
    backup = back_up()
    root("systemctl", "reset-failed", UNIT)
    return backup, before


def without_resident_keys(gateway: Gateway, events: str) -> None:
    """A host without a key file: a restore undoes an erasure and nothing asks."""
    backup, before = crash_leaves_a_whole_backup(gateway, events)
    gateway.start()
    later = gateway.timeline("after-the-backup")
    gateway.erase("no-keys")
    gateway.erased(events)
    gateway.stop()
    # A start after the erasure: without a key file it records nothing outside.
    gateway.start()
    gateway.stop()
    refused = database_tool("restore", backup, code=1)
    check("there is no resident key file" in refused, "restored without a key file")
    database_tool("restore", "--without-resident-keys", backup)
    gateway.start()
    check(gateway.events(events) == before, "the erased data didn't come back as it was")
    gateway.answer(200, "GET", "/v1/session")
    gateway.absent(later)
    gateway.stop()


def with_resident_keys(gateway: Gateway, events: str) -> str:
    """What a key file makes the Gateway ask for again; returns the last backup."""
    keys("switch-on", DATABASE)
    check(exists(KEY_FILE), "no key file")
    # The first start with the key file notes it in the database.
    gateway.start()
    gateway.stop()
    backup = back_up()
    gateway.start()
    before = gateway.events(events)

    # No Gateway start since the erasure, and the actor has no person key.
    gateway.erase("not-yet-recorded")
    gateway.erased(events)
    gateway.stop()
    database_tool("restore", backup)
    gateway.start()
    check(gateway.events(events) == before, "the erased data didn't come back as it was")
    gateway.answer(200, "GET", "/v1/session")
    check(to_repeat() == "0", "an unrecorded erasure was asked for")

    gateway.erase("recorded")
    gateway.stop()
    # This start writes the erasure into the key file.
    gateway.start()
    gateway.erased(events)
    gateway.stop()
    database_tool("restore", backup)
    gateway.start()
    gateway.repeating(events)
    check(to_repeat() == "1", "status doesn't count the erasure to repeat")
    # It stays closed over a restart.
    gateway.stop()
    gateway.start()
    gateway.repeating(events)
    gateway.erase("repeated")
    gateway.opens()
    gateway.erased(events)
    for _ in range(60):
        if to_repeat() == "0":
            break
        time.sleep(1)
    check(to_repeat() == "0", "status still counts a repeated erasure")
    gateway.stop()
    return backup


def interrupted_restore(gateway: Gateway, events: str, backup: str) -> None:
    """The link of a stopped restore, against the installed program and units."""
    killed = subprocess.run(
        ["sudo", "/usr/bin/python3", "-I", "-c", KILLED_RESTORE, DATABASE_TOOL, "cleared",
         backup],
        capture_output=True, text=True, timeout=TIMEOUT,
    )
    check(killed.returncode in (-9, 137), f"the restore wasn't killed: {killed.stderr}")
    link = said("readlink", DATABASE)
    check(link.startswith("restore-interrupted/replaced-"), f"no marker: {link!r}")
    saved = f"{STATE}/{link.split('/')[1]}"

    root("systemctl", "start", UNIT)
    for _ in range(120):
        if shown(UNIT, "ActiveState") == "failed":
            break
        time.sleep(0.5)
    logged(UNIT, LOCK_REFUSED)
    root("systemctl", "reset-failed", UNIT)
    # The provisioning command refuses an existing output file before the database.
    root("rm", "-f", f"{STATE}/local-erasure-bundle.elb1")
    for step, expected in (
        ("local-principal", LOCK_REFUSED),
        ("local-erasure", "store is not bound to a gateway execution mode"),
    ):
        unit = f"piglor-gateway-{step}-provision.service"
        done = subprocess.run(["sudo", "systemctl", "start", unit], timeout=TIMEOUT)
        check(done.returncode != 0, f"{unit} ran over the link")
        logged(unit, expected)
        root("systemctl", "reset-failed", unit)
    status = owntracks_status()
    check(status.returncode != 0 and LOCK_REFUSED in status.stderr, "status read the link")
    check("There is no database" in keys("confirm-database", DATABASE, code=1), "a key command ran")
    refused = database_tool("back-up", BACKUPS, code=1)
    check("was interrupted" in refused, "a link was backed up")
    check(said("readlink", DATABASE) == link, "something replaced the link")

    # The same restore again finishes it, on a database that lacks a recorded erasure.
    finished = database_tool("restore", backup)
    check("An interrupted restore" in finished, "the earlier restore wasn't named")
    gateway.start()
    gateway.repeating(events)
    gateway.stop()
    # The copy that the link named gets the database from before back.
    database_tool("restore", saved)
    gateway.start()
    gateway.answer(200, "GET", "/v1/session")
    gateway.erased(events)
    gateway.stop()


def run_mode(mode: str, gateway_binary: str, signer_tool: str) -> None:
    print(f"== {mode} ==", flush=True)
    install(gateway_binary, mode)
    gateway = Gateway(mode)
    with tempfile.TemporaryDirectory() as work:
        set_up(gateway, signer_tool, work)
    events = gateway.timeline("kept")
    status_beside_the_gateway(gateway, events)
    without_resident_keys(gateway, events)
    backup = with_resident_keys(gateway, events)
    interrupted_restore(gateway, events, backup)


def main() -> None:
    gateway, signer_tool = (str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:3])
    reset_host()
    try:
        rehearse_rollback(gateway)
        for mode in SERVE_UNITS:
            reset_host()
            run_mode(mode, gateway, signer_tool)
    finally:
        journal = said("journalctl", "--namespace=*", "--no-pager", "--boot",
                       "--unit=piglor-gateway*")
        print(journal[-40000:], flush=True)
    reset_host()
    print("gateway restore drill passed")


if __name__ == "__main__":
    main()
