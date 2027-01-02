#!/usr/bin/env python3
"""Back up, restore and roll back an installed Gateway under real systemd.

Usage: check_gateway_restore_systemd.py <piglor-gateway> <sign-conformance-report>

It rehearses a rollback on the bare runner, then installs the shipped Local and
Air-Gapped units in turn and shows what a restore does to an erasure. Where the
operator runbook gives commands for what it does, it runs the runbook's own. It
removes every Gateway file of the host, so it runs only on a throwaway CI runner
with passwordless sudo.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

from check_resident_keys_systemd import (
    BINARY,
    CLOSURE_FIXTURE,
    CLOSURE_HOME,
    CREDENTIALS,
    DATABASE,
    KEY_FILE,
    MANIFEST,
    ROOT,
    SCRIPT,
    STATE,
    TIMEOUT,
    UNITS,
    check,
    digest,
    exists,
    install_closure,
    keys,
    root,
    set_up_local_erasure,
)

DATABASE_TOOL = "/usr/local/sbin/piglor-gateway-database"
UNIT = "piglor-gateway.service"
BACKUPS = "/mnt/drill-backup"
COPIES = "/mnt/drill-copied"
PREVIOUS = "/root/previous"
RUNBOOK = ROOT / "docs/gateway-operator-runbook.md"
HEALTH = "## Start, stop, is it healthy"
ERASURE_LINE = "route=/v1/me/erasures status=202"
ADDRESS = "http://127.0.0.1:8080"
ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
OTHER_ACTOR = "01JC0GATEWAYQ0CA1ACT0R0001"
# A name that only the content of a Preference holds.
SEALED_WORD = "sealed-drill-dimension"
# The name stored for every Timeline that a client creates: clear text of a backup.
CLEAR_WORD = "client"
TIMELINE_NAME = "named-drill-timeline"
PRINCIPAL = f"""\
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["{ACTOR}", "{OTHER_ACTOR}"]
operations = ["session.read", "timeline.create", "timeline.events.read", \
"timeline.signals.append", "erasure.request", "erasure.read", "preference.create", \
"preference.read"]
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


def runbook_blocks(heading: str, count: int) -> list[str]:
    """The ``bash`` blocks of the runbook under ``heading``, in order."""
    body = RUNBOOK.read_text("utf-8").split(f"\n{heading}\n", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"^ *```bash\n(.*?)\n *```$", body, re.MULTILINE | re.DOTALL)
    check(len(blocks) == count, f"{heading} has {len(blocks)} blocks, not {count}")
    return [textwrap.dedent(block) for block in blocks]


def run_block(
    block: str,
    *,
    work: str = "/",
    saved: str = "",
    old: str = "",
    backups: str = BACKUPS,
    code: int = 0,
) -> str:
    """Runs a block of the runbook as root, in ``work``, with this run's backup and digest."""
    if saved:
        block = block.replace("/mnt/backup/gateway/gateway-<UTC time>.db", saved)
    block = block.replace("/mnt/backup/gateway", backups)
    if old:
        block = block.replace("<old digest>", old)
    check("<UTC time>" not in block, f"no backup to name in:\n{block}")
    check("<old digest>" not in block, f"no digest to type in:\n{block}")
    done = subprocess.run(
        ["sudo", "bash", "-ec", block], cwd=work, capture_output=True, text=True, timeout=TIMEOUT
    )
    output = done.stdout + done.stderr
    print(f"$ {block}\n{output}[exit {done.returncode}]", flush=True)
    check(done.returncode == code, f"the block exited {done.returncode}, not {code}")
    return output


def reset_host() -> None:
    """Removes every Gateway unit, file and credential, also of earlier steps."""
    check(os.environ.get("CI") == "true", "this drill runs only on a CI runner")
    for line in said("systemctl", "list-units", "--all", "--plain", "--no-legend",
                     "piglor-gateway*").splitlines():
        said("systemctl", "stop", line.split()[0])
    gone = (
        f"{UNITS}/piglor-gateway*", f"{CREDENTIALS}/pigloros.*", STATE, BACKUPS,
        "/etc/pigloros", "/run/pigloros", "/etc/systemd/journald@pigloros.conf",
        f"{UNITS}/multi-user.target.wants/piglor-gateway*", BINARY, SCRIPT, DATABASE_TOOL,
        COPIES, PREVIOUS, CLOSURE_HOME,
    )
    root("bash", "-c", f"rm -rf {' '.join(gone)}")
    root("systemctl", "daemon-reload")
    said("systemctl", "reset-failed", "piglor-gateway*")


def rehearse_rollback(gateway: str, signer_tool: str) -> None:
    """The rollback drill, with one program as both: CI builds no prior one."""
    done = subprocess.run(
        [str(ROOT / "scripts/drill_gateway_rollback.py"), gateway, gateway, signer_tool],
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
    if mode == "air-gapped":
        install_closure()
    root("install", "-d", "-m", "0700", CREDENTIALS)
    run_block(runbook_blocks("## Back up", 3)[0])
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

    def __init__(self, mode: str, actor: str = ACTOR) -> None:
        self.mode = mode
        self.actor = actor

    def call(
        self, method: str, path: str, body: dict | None = None, key: str | None = None
    ) -> tuple[int, bytes] | None:
        """The answer's status and body; ``None`` if nothing answers."""
        command = ["curl", "--silent", "--max-time", "30", "--request", method,
                   "--header", f"x-piglor-actor-entity: {self.actor}", "--write-out", "\n%{http_code}"]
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

    def preference(self, key: str) -> str:
        """A Preference of the actor; returns the path of its first revision."""
        weights = [{"dimension": SEALED_WORD, "weight_micro": 800000}]
        body = {"schema_version": 1, "weights": weights}
        made = self.answer(201, "POST", "/v1/preferences", body, key)
        return f"/v1/preferences/{made['id']}/revisions/1"

    def deleted(self, path: str) -> None:
        check(self.answer(410, "GET", path)["code"] == "deleted", f"{path} isn't deleted")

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
        if found[0] == 503:
            # Any other 503 would say nothing about the Timeline.
            code = json.loads(found[1])["code"]
            check(code == "temporarily-unavailable", f"{path} is {code}")

    def request_erasure(self, key: str) -> str:
        body = {"scope": "private-subject-data", "impact_acknowledged": True}
        return self.answer(202, "POST", "/v1/me/erasures", body, key)["operation_id"]

    def erase(self, key: str) -> str:
        """Asks for the actor's erasure and waits for its first receipt."""
        erasure = f"/v1/me/erasures/{self.request_erasure(key)}"
        for _ in range(120):
            if self.answer(200, "GET", erasure)["state"] in RECEIPTED:
                return erasure
            time.sleep(0.5)
        raise AssertionError(f"erasure {key} got no receipt")

    def final(self, erasure: str) -> None:
        """Waits until the key file holds the erasure."""
        for _ in range(120):
            if self.answer(200, "GET", erasure)["deletion_final"] is True:
                return
            time.sleep(0.5)
        raise AssertionError(f"{erasure} never became final")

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


def saved_backup(output: str) -> str:
    saved = [line for line in output.splitlines() if line.startswith("Saved ")]
    check(len(saved) == 1, "no backup was made")
    return saved[0].removeprefix("Saved ")


def back_up() -> str:
    """The runbook's backup, which leaves the Gateway started, and its check."""
    _, make, verify = runbook_blocks("## Back up", 3)
    said("systemctl", "reset-failed", UNIT)
    saved = saved_backup(run_block(make))
    run_block(verify, saved=saved)
    return saved


def restore(gateway: Gateway, backup: str, *, record: bool) -> None:
    """The runbook's restore; with ``record``, the restart that it says to make first."""
    local, air_gapped, replace = runbook_blocks("## Restore", 3)
    said("systemctl", "reset-failed", UNIT)
    if record:
        run_block(air_gapped if gateway.mode == "air-gapped" else local)
    run_block(replace, saved=backup)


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
        for block in (runbook_blocks(HEALTH, 4)[2], runbook_blocks("## What to watch", 3)[1]):
            check('"ok":true' in run_block(block), "the runbook didn't reach the Gateway")


def crash_leaves_a_whole_backup(gateway: Gateway) -> str:
    root("systemctl", "kill", "--signal=KILL", UNIT)
    for _ in range(60):
        if shown(UNIT, "ActiveState") == "failed":
            break
        time.sleep(0.5)
    check(said("stat", "-c", "%s", f"{DATABASE}-wal") not in ("", "0"), "the crash left no WAL")
    return back_up()


def without_resident_keys(gateway: Gateway) -> None:
    """A host without a key file takes no person's data, and a restore there undoes
    an erasure without anything asking for it."""
    refused = gateway.answer(409, "POST", "/v1/timelines", {"name": "refused"})
    check(refused["code"] == "incompatible-profile", f"refused as {refused['code']}")
    kept = gateway.erase("before-the-backup")
    status_beside_the_gateway(gateway, kept)
    # The receipt is written after the erasure empties the log, so only a backup
    # that holds the log gives it back.
    receipt = gateway.answer(200, "GET", kept)
    backup = crash_leaves_a_whole_backup(gateway)
    gateway.start()
    later = gateway.erase("no-keys")
    gateway.stop()
    # A start after the erasure: without a key file it records nothing outside.
    gateway.start()
    gateway.stop()
    refused = database_tool("restore", backup, code=1)
    check("there is no resident key file" in refused, "restored without a key file")
    restore_as_on_a_lost_host(backup)
    gateway.start()
    check(gateway.answer(200, "GET", kept) == receipt, "the erasure didn't come back as it was")
    gateway.answer(404, "GET", later)
    gateway.answer(200, "GET", "/v1/session")
    gateway.stop()


def restore_as_on_a_lost_host(backup: str) -> None:
    """A backup that was copied by hand is root's until the runbook's step."""
    root("install", "-d", "-m", "0700", COPIES)
    root("cp", backup, f"{backup}.manifest.json", COPIES)
    copied = f"{COPIES}/{pathlib.Path(backup).name}"
    refused = database_tool("restore", "--without-resident-keys", copied, code=1)
    check("Permission denied" in refused, "the copy was refused for another reason")
    (block,) = runbook_blocks("## Lost host", 1)
    run_block(block, saved=copied, backups=COPIES)


def upgrade(gateway: Gateway, binary: str) -> tuple[str, str]:
    """The runbook's upgrade, to the same program; returns its backup and the old digest."""
    chain, _, start = runbook_blocks("## Upgrade", 3)
    with tempfile.TemporaryDirectory() as work:
        shutil.copy(binary, pathlib.Path(work) / "piglor-gateway")
        # A backup that fails stops the chain before anything is kept or installed.
        run_block(chain, work=work, backups="/mnt/absent", code=1)
        check(not exists(PREVIOUS), "the chain went on after a failed backup")
        output = run_block(chain, work=work)
    old = re.findall(rf"^([0-9a-f]{{64}})  {PREVIOUS}/piglor-gateway$", output, re.MULTILINE)
    check(len(old) == 1, "the upgrade didn't print the old digest")
    check(exists(f"{PREVIOUS}/units/{UNIT}.d/local-erasure.conf"), "the drop-in wasn't saved")
    said("systemctl", "reset-failed", UNIT)
    run_block(start)
    gateway.answer(200, "GET", "/v1/session")
    return saved_backup(output), old[0]


def closure_moves_with_the_program(gateway: Gateway, binary: str) -> None:
    """The runbook's closure blocks: an upgrade replaces the folder, a rollback puts it back."""
    chain, replace, _ = runbook_blocks("## Upgrade", 3)
    put_back = runbook_blocks("## Roll back", 7)[3]
    present, saved = f"{CLOSURE_HOME}/closure", f"{PREVIOUS}/closure"
    old = digest(f"{present}/{MANIFEST}")
    text = (CLOSURE_FIXTURE / MANIFEST).read_bytes().replace(b'"0.0.0"', b'"0.0.1"')
    with tempfile.TemporaryDirectory() as work:
        shutil.copy(binary, pathlib.Path(work) / "piglor-gateway")
        release = pathlib.Path(work) / "closure"
        shutil.copytree(CLOSURE_FIXTURE, release)
        (release / MANIFEST).write_bytes(text)
        run_block(chain, work=work)
        run_block(replace, work=work)
        new = digest(f"{present}/{MANIFEST}")
        check(new != old, "the new closure isn't in place")
        check(digest(f"{saved}/{MANIFEST}") == old, "the old closure wasn't saved")
        check(not exists(f"{present}/closure"), "the closure was put inside the old one")
    gateway.start()
    gateway.stop()
    # A second rollback run finds the same saved closure.
    for _ in range(2):
        run_block(put_back)
        check(digest(f"{present}/{MANIFEST}") == old, "the old closure wasn't put back")
        check(not exists(f"{present}/closure"), "the closure was put inside the new one")
    gateway.start()


def roll_back(gateway: Gateway, saved: str, old: str) -> None:
    """The runbook's rollback, in its order, from a Gateway whose units an upgrade changed."""
    record, disable, units, _, restore_and_start = runbook_blocks("## Roll back", 7)[:5]
    added = (f"{UNITS}/{UNIT}.d/added-by-upgrade.conf", f"{UNITS}/piglor-gateway-added.service")
    mark = "# changed by the upgrade"
    changed = f"{UNITS}/{UNIT}"
    root("bash", "-c", f"echo '{mark}' >> {changed} && touch {' '.join(added)}")
    said("systemctl", "reset-failed", UNIT)
    for block in (record, disable, units):
        run_block(block)
    check(not exists(f"{UNITS}/{UNIT}.d/{UNIT}.d"), "the old units were put in the wrong place")
    check(said("grep", "-c", mark, changed) == "0", "the old unit wasn't put back")
    check(not any(exists(path) for path in added), "a unit file that was added is still there")

    # A saved program that isn't the old one stops the block before it changes anything.
    program, aside = f"{PREVIOUS}/piglor-gateway", f"{PREVIOUS}/aside"
    present = digest(DATABASE)
    root("cp", "-p", program, aside)
    root("bash", "-c", f"echo >> {program}")
    run_block(restore_and_start, saved=saved, old=old, code=1)
    check(digest(DATABASE) == present, "a wrong saved program still restored")
    check(shown(UNIT, "UnitFileState") == "disabled", "a wrong saved program was enabled")
    root("mv", aside, program)

    run_block(restore_and_start, saved=saved, old=old)
    check(shown(UNIT, "UnitFileState") == "enabled", "the unit wasn't enabled again")


def with_resident_keys(gateway: Gateway, binary: str) -> tuple[str, str]:
    """What a key file makes the Gateway ask for again; returns the kept
    Events route and the last backup."""
    keys("switch-on", DATABASE)
    check(exists(KEY_FILE), "no key file")
    # The first start with the key file notes it in the database.
    gateway.start()
    gateway.stop()
    backup = back_up()
    gateway.start()

    # The actor has no person key, so no key step records this erasure. The
    # Gateway records it while it serves, and no restart is needed.
    keyless = gateway.erase("without-a-key")
    gateway.final(keyless)
    gateway.stop()
    restore(gateway, backup, record=False)
    gateway.start()
    gateway.answer(404, "GET", keyless)
    code = gateway.answer(503, "GET", "/v1/session")["code"]
    check(code == "erasure-repeat-required", f"the session is {code}")
    check(to_repeat() == "1", "status doesn't count the erasure to repeat")
    gateway.erase("without-a-key-again")
    gateway.opens()
    for _ in range(60):
        if to_repeat() == "0":
            break
        time.sleep(1)
    check(to_repeat() == "0", "status still counts a repeated erasure")

    events = gateway.timeline("kept")
    status_beside_the_gateway(gateway, events)
    before = gateway.events(events)
    gateway.stop()
    backup = back_up()
    gateway.start()

    # A restore brings back the data of its backup and nothing written after it.
    later = gateway.timeline("after-the-backup")
    gateway.stop()
    restore(gateway, backup, record=False)
    gateway.start()
    check(gateway.events(events) == before, "the data didn't come back as it was")
    gateway.absent(later)

    if gateway.mode == "local":
        # The rollback's own restart writes the erasure into the key file.
        saved, old = upgrade(gateway, binary)
        watch = runbook_blocks("## What to watch", 3)[2]
        # The journal still has the lines of the earlier erasures.
        earlier = run_block(watch).count(ERASURE_LINE)
        gateway.erase("recorded")
        for _ in range(20):
            if run_block(watch).count(ERASURE_LINE) > earlier:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("the runbook doesn't find the erasure in the journal")
        roll_back(gateway, saved, old)
    else:
        gateway.erase("recorded")
        # The restore's own restart writes the erasure into the key file.
        restore(gateway, backup, record=True)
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
    return events, backup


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


def sealed_preferences(gateway: Gateway) -> None:
    """A Preference is sealed under its subject's key, which an erasure destroys."""
    gateway.stop()
    keys("switch-on", DATABASE)
    gateway.start()
    gateway.timeline(TIMELINE_NAME)
    path = gateway.preference("sealed")
    check(SEALED_WORD.encode() in gateway.events(path), "the Preference doesn't hold the word")
    gateway.stop()
    backup = back_up()
    content = root("cat", backup, capture_output=True).stdout
    # Without this, a search that can't see clear text would pass the next check.
    check(CLEAR_WORD.encode() in content, "the backup's clear text isn't found")
    for sealed in (SEALED_WORD, TIMELINE_NAME):
        check(sealed.encode() not in content, f"the backup holds {sealed} in clear")
    gateway.start()
    gateway.final(gateway.erase("sealed"))
    gateway.deleted(path)
    gateway.stop()
    # No start since the erasure: destroying the key already recorded it.
    database_tool("restore", backup)
    gateway.start()
    gateway.repeating(path)
    check(to_repeat() == "1", "status doesn't count the erasure to repeat")
    gateway.erase("sealed-again")
    gateway.opens()
    gateway.deleted(path)

    # A lost key file: what no new key opens reads as deleted.
    other = Gateway(gateway.mode, OTHER_ACTOR)
    kept = other.preference("kept")
    other.events(kept)
    gateway.stop()
    root("rm", KEY_FILE)
    report = keys("start-again-without-old-file", DATABASE)
    check("that no key opens, erased now: 1." in report, "the lost revision wasn't counted")
    gateway.start()
    other.deleted(kept)
    gateway.stop()


def run_sealed(gateway_binary: str, signer_tool: str) -> None:
    print("== sealed Preferences ==", flush=True)
    install(gateway_binary, "local")
    gateway = Gateway("local")
    with tempfile.TemporaryDirectory() as work:
        set_up(gateway, signer_tool, work)
    sealed_preferences(gateway)


def run_mode(mode: str, gateway_binary: str, signer_tool: str) -> None:
    print(f"== {mode} ==", flush=True)
    install(gateway_binary, mode)
    gateway = Gateway(mode)
    with tempfile.TemporaryDirectory() as work:
        set_up(gateway, signer_tool, work)
    if mode == "air-gapped":
        closure_moves_with_the_program(gateway, gateway_binary)
    without_resident_keys(gateway)
    events, backup = with_resident_keys(gateway, gateway_binary)
    interrupted_restore(gateway, events, backup)


def main() -> None:
    gateway, signer_tool = (str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:3])
    reset_host()
    try:
        rehearse_rollback(gateway, signer_tool)
        for mode in SERVE_UNITS:
            reset_host()
            run_mode(mode, gateway, signer_tool)
        reset_host()
        run_sealed(gateway, signer_tool)
    finally:
        journal = said("journalctl", "--namespace=*", "--no-pager", "--boot",
                       "--unit=piglor-gateway*")
        print(journal[-40000:], flush=True)
    reset_host()
    print("gateway restore drill passed")


if __name__ == "__main__":
    main()
