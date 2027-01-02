#!/usr/bin/env python3
"""Measure the EPF1 budgets of the Gateway release rows, and judge a set of runs.

`run` is one run of one row on its release VM, as root: it restores the prepared
store, starts the shipped serve unit, sends the workload list, stops the unit,
restores the prepared store again and writes one JSON record. It refuses a host
whose state is not trial state. Every run is made with a backup of the trial's key
file: a restore removes the copy at the second place, and a run fails unless the
Gateway writes it anew. `check-new-store` refuses a store that records a Principal
or holds a Timeline, for `setup-store.sh`. `summarize` takes records: without
`--ceilings` it chooses the ceilings from a
preliminary set, with it it judges a final set against them.

A value that cannot be read is recorded as null and fails the run; it is never 0.
Needs Python 3.12 or newer, on Linux.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# A host installs one of the two shipped serve units, both under this name.
SERVICE = "piglor-gateway.service"
# Refers to the service during a run: systemd unloads a stopped unit that nothing
# refers to, and forgets how it exited.
HOLDER = "epf1-budget-holder.service"
LOCAL_UNIT = ROOT / "deploy/systemd" / SERVICE
AIR_GAPPED_UNIT = ROOT / "deploy/systemd/air-gapped" / SERVICE
STORE_DIRECTORY = Path("/var/lib/pigloros")
# The trust state store is provisioned once per build and never restored.
TRUST_FILES = frozenset(f"trust-state.db{suffix}" for suffix in ("", "-wal", "-shm", "-journal"))
DATABASE = "gateway.db"
KEY_FILE = "resident-keys.v1"
# The second place that the shipped erasure drop-ins name, and what a Gateway keeps there.
SECOND_PLACE = Path("/mnt/keys/gateway")
COPY = f"{KEY_FILE}.copy"
# Left by setting the backup up; a Gateway writes no copy to a directory without it.
MARK = f"{KEY_FILE}.place"
COPIES = (COPY, f"{COPY}.new")
CREDENTIAL_STORE = "/etc/credstore.encrypted"
PRINCIPAL_CREDENTIAL = "pigloros.local-principal"
# The Local Principal that epf1_budgets/setup-store.sh provisions, and no other setup.
TRIAL_PRINCIPAL = "01JC0GATEWAYQ0CA1PR1NC1PA1"
TRIAL_ACTORS = ["01JC0GATEWAYF1XTVREACT0R00"]
# The signals that end a run as an interrupt does, so that it still cleans up.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP)
ADDRESS = ("127.0.0.1", 8080)
CLONE_NEWNET = 0x40000000  # linux/sched.h
RECORD_FORMAT = 2
# Where a run was made: a row's release VM, or the scheduled CI run, whose values
# choose no release ceiling.
ORIGINS = ("release-host", "ci")
# `os.setns` arrived in 3.12.
MINIMUM_PYTHON = (3, 12)

BUDGETS = (
    "memory_bytes",
    "cpu_fuel",
    "host_calls",
    "event_count",
    "output_bytes",
    "storage_bytes",
    "execution_steps",
    "simulation_time_ns",
)
MEASURED = tuple(name for name in BUDGETS if name != "cpu_fuel")
# `DETERMINISTIC_BUDGET_HARD_CAPS_V1` of crates/pos-conformance.
HARD_CAPS = dict(
    zip(
        BUDGETS,
        (1 << 30, 1_000_000_000, 1_000_000, 1_000_000, 64 << 20, 1 << 30, 1_000_000_000,
         86_400_000_000_000),
    )
)
MIB = 1 << 20
ROWS = range(1, 7)
PAIRS = ((3, 4), (5, 6))
PRELIMINARY_RUNS = 5
FINAL_RUNS = 10
# What a final run must share with the preliminary run that chose its ceilings.
ROW_INPUTS = ("workload_sha256", "setup_script_sha256", "unit_sha256", "drop_in_sha256")
# The slots that every run of both paired rows must agree on.
PAIR_EQUAL = ("host_calls", "event_count", "execution_steps", "simulation_time_ns")


class Refused(Exception):
    """The run did not start and nothing was changed, except after a removal or a reload
    that failed in `reset_trial_host.py`.
    """


class RunFailed(Exception):
    """A started run failed, or a set of records does not pass."""


# What reading a store that is damaged or of another layout raises.
UNREADABLE = (OSError, sqlite3.Error, ValueError, TypeError, IndexError, KeyError, RunFailed)


class Host:
    """The machine under measurement."""

    def __init__(
        self,
        store: Path = STORE_DIRECTORY,
        proc: Path = Path("/proc"),
        cgroups: Path = Path("/sys/fs/cgroup"),
    ) -> None:
        self.store = store
        self.proc = proc
        self.cgroups = cgroups
        self.machine_id = Path("/etc/machine-id")
        self.principal = Path(CREDENTIAL_STORE, f"{PRINCIPAL_CREDENTIAL}.cred")
        self.place = SECOND_PLACE
        self.python = sys.version_info[:2]
        self.sleep = time.sleep
        self.monotonic = time.monotonic

    def systemctl(self, *arguments: str) -> str:
        return subprocess.run(
            ["systemctl", *arguments], check=True, capture_output=True, text=True
        ).stdout

    def run(self, *command: str) -> tuple[int, str, str]:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace")
        return done.returncode, done.stdout, done.stderr

    def systemd_run(self, *arguments: str) -> None:
        subprocess.run(["systemd-run", *arguments], check=True, capture_output=True, text=True)

    def properties(self, *names: str) -> dict[str, str]:
        output = self.systemctl("show", SERVICE, f"--property={','.join(names)}")
        found = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        missing = [name for name in names if name not in found]
        if missing:
            raise RunFailed(f"systemctl show answered no {', '.join(missing)}")
        return found

    @contextlib.contextmanager
    def network_namespace(self, pid: int):
        """Make sockets in the network namespace of `pid`."""
        own = os.open(self.proc / "self/ns/net", os.O_RDONLY)
        try:
            other = os.open(self.proc / str(pid) / "ns/net", os.O_RDONLY)
            try:
                os.setns(other, CLONE_NEWNET)
                try:
                    yield
                finally:
                    os.setns(own, CLONE_NEWNET)
            finally:
                os.close(other)
        finally:
            os.close(own)

    def request(
        self,
        namespace_pid: int | None,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, bytes]:
        status, _, data = self.exchange(namespace_pid, method, path, headers, body, timeout)
        return status, data

    def exchange(
        self,
        namespace_pid: int | None,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes]:
        """`request` with the response's headers, their names in lower case."""
        namespace = (
            contextlib.nullcontext()
            if namespace_pid is None
            else self.network_namespace(namespace_pid)
        )
        with namespace:
            connection = http.client.HTTPConnection(*ADDRESS, timeout=timeout)
            try:
                connection.request(method, path, body, headers)
                response = connection.getresponse()
                answered = {name.lower(): value for name, value in response.getheaders()}
                return response.status, answered, response.read()
            finally:
                connection.close()


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def regular_files(directory: Path) -> list[Path]:
    """Every regular file under `directory`; anything else but a directory is refused."""

    def unreadable(error: OSError) -> None:
        raise error

    found = []
    for parent, directories, names in os.walk(directory, onerror=unreadable):
        for name in [*directories, *names]:
            path = Path(parent, name)
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                found.append(path)
            elif not stat.S_ISDIR(mode):
                raise RunFailed(f"{path} is neither a file nor a directory")
    return sorted(found)


def tree_size(directory: Path) -> int:
    """The total length of the regular files, the trust state store included."""
    return sum(path.lstat().st_size for path in regular_files(directory))


def tree_digest(directory: Path) -> str:
    """One digest of a store's names and contents, without the trust state store."""
    total = hashlib.sha256()
    for path in regular_files(directory):
        if path.name not in TRUST_FILES:
            total.update(f"{path.relative_to(directory)}\0{digest(path)}\n".encode())
    return total.hexdigest()


@contextlib.contextmanager
def database_copy(directory: Path, database_name: str = DATABASE):
    """A database of a stopped store, opened read-only on a copy with its `-wal` file."""
    with tempfile.TemporaryDirectory() as scratch:
        for name in (database_name, f"{database_name}-wal"):
            if name == database_name or (directory / name).exists():
                shutil.copyfile(directory / name, Path(scratch, name))
        uri = f"{Path(scratch, database_name).as_uri()}?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as database:
            yield database


def database_counts(directory: Path) -> tuple[int, int]:
    """The Event rows of a stopped store, and the Events of its longest Timeline.

    A Timeline's length counts the Events it inherits.
    """
    with database_copy(directory) as database:
        events = database.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        longest = database.execute(
            "SELECT MAX(COALESCE(fork_seq, 0) + head_seq) FROM timelines"
        ).fetchone()[0]
    if longest is None:
        raise RunFailed("the store holds no Timeline")
    return events, longest


@contextlib.contextmanager
def handling(handler, *numbers: signal.Signals):
    """`handler` for these signals, and the handlers of before afterwards."""
    previous = [(number, signal.signal(number, handler)) for number in numbers]
    try:
        yield
    finally:
        for number, old in previous:
            signal.signal(number, old)


def interrupt(number: int, frame) -> None:
    raise KeyboardInterrupt


def check_swap_off(host: Host) -> None:
    lines = (host.proc / "swaps").read_text(encoding="utf-8").split("\n")
    if any(line.strip() for line in lines[1:]):
        raise RunFailed("swap is on")


def credential_document(run, credential: Path, name: str) -> dict:
    """The TOML of the encrypted credential ``name``; ``run`` runs one command of the host."""
    code, out, err = run("systemd-creds", "decrypt", f"--name={name}", str(credential), "-")
    if code != 0:
        raise Refused(f"can't open the credential {name}: {err.strip()}")
    try:
        return tomllib.loads(out)
    except tomllib.TOMLDecodeError as error:
        raise Refused(f"the credential {name} is not TOML: {error}") from error


def recorded_grants(store: Path) -> list[tuple[str, str, list[str]]]:
    """The grantor, the grantee and the actors of each grant that a stopped store records."""
    with database_copy(store) as database:
        states = database.execute("SELECT state_cbor FROM authority_state").fetchall()
    grants = []
    for (state,) in states:
        magic, version, encoded = cbor_item(state)[0][:3]
        if (magic, version) != (b"APS1", 1):
            raise ValueError("an unknown authority record")
        for each in encoded:
            fields = cbor_item(each)[0]
            grantor, (_, grantee), scope = fields[3], fields[4], fields[6]
            actors = [ulid_text(actor) for actor in scope[4]]
            grants.append((ulid_text(grantor[2]), ulid_text(grantee[2]), actors))
    return grants


def check_trial_store(store: Path, credential: Path) -> None:
    """Refuse a store provisioned with another Principal or other actors.

    A store that is provisioned with none passes only without a key file older than the
    trial setup's ``credential``.
    """
    try:
        names = sorted(path.name for path in store.iterdir()) if store.is_dir() else []
        if f"{DATABASE}-journal" in names:
            raise Refused(f"{store / DATABASE} has a leftover journal")
        grants = recorded_grants(store) if DATABASE in names else []
        older = [
            name
            for name in names
            if not grants
            and name.startswith(KEY_FILE)
            and (store / name).lstat().st_mtime < credential.stat().st_mtime
        ]
    except UNREADABLE as error:
        raise Refused(
            f"can't read which Principal {store} is provisioned with:"
            f" {type(error).__name__}: {error}"
        ) from error
    trial = (TRIAL_PRINCIPAL, TRIAL_PRINCIPAL, TRIAL_ACTORS)
    if any(grant != trial for grant in grants):
        raise Refused(
            f"{store} is provisioned with another Principal or actor: this is not trial state"
        )
    if older:
        raise Refused(
            f"{store} records no Local Principal and holds {', '.join(older)}, older than the"
            " trial setup: this is not trial state"
        )


def check_trial_state(run, credential: Path, store: Path) -> None:
    """Refuse a host whose credential or whose stopped store is not the trial setup's.

    Every tool that replaces or removes a store asks this first.
    """
    if not credential.exists():
        raise Refused(
            f"there is no credential {PRINCIPAL_CREDENTIAL}, so nothing shows that this state"
            " is trial state; remove it by hand"
        )
    principal = credential_document(run, credential, PRINCIPAL_CREDENTIAL)
    stated = (principal.get("principal_id"), principal.get("actor_entity_ids"))
    if stated != (TRIAL_PRINCIPAL, TRIAL_ACTORS):
        raise Refused(
            "the Local Principal of this host is not the one of the workload lists' setup"
            " script: this is not trial state"
        )
    check_trial_store(store, credential)


def store_ids(directory: Path) -> set[tuple[str, str]]:
    """The Timeline and Event IDs of the database of a stopped store."""
    with database_copy(directory) as database:
        return {
            *(("Timeline", each) for (each,) in database.execute("SELECT id FROM timelines")),
            *(("Event", each) for (each,) in database.execute("SELECT event_id FROM events")),
        }


def check_only_prepared(store: Path, prepared: Path) -> None:
    """Refuse a database that holds a Timeline or an Event that ``prepared`` lacks.

    A store without a database and a key file passes.
    """
    database_files = (f"{DATABASE}-", KEY_FILE)
    try:
        if not any(
            path.name == DATABASE or path.name.startswith(database_files)
            for path in store.iterdir()
        ):
            return
        lacking = store_ids(store) - store_ids(prepared)
    except UNREADABLE as error:
        raise Refused(
            f"{store} can't be compared with {prepared}: {type(error).__name__}: {error}"
        ) from error
    if lacking:
        raise Refused(
            f"{store} holds {len(lacking)} Timelines and Events that {prepared} lacks:"
            " it is not the prepared store's trial state"
        )


def check_new_store(store: Path) -> None:
    """Refuse a store that records a Principal or holds a Timeline."""
    try:
        grants = recorded_grants(store)
        with database_copy(store) as database:
            timelines = database.execute("SELECT COUNT(*) FROM timelines").fetchone()[0]
    except UNREADABLE as error:
        raise Refused(f"can't read {store}: {type(error).__name__}: {error}") from error
    if grants or timelines:
        raise Refused(f"{store} records a Principal or holds a Timeline: it is not new")


def noted_key_files(store: Path) -> set[bytes]:
    """The ids of the Gateway's key files that the database of a stopped store notes."""
    with database_copy(store) as database:
        # The notes of the key files, under the Gateway's holder code.
        found = database.execute(
            "SELECT record FROM resident_records WHERE kind = 1 AND record_key = x'00'"
        ).fetchall()
    return {
        bytes(note["file_id"])
        for (record,) in found
        for note in cbor_item(record, maps=True)[0]
    }


def copy_file_id(path: Path) -> bytes | None:
    """The key file id in the clear header of the copy at `path`; None for anything else."""
    if path.is_symlink() or not path.is_file():
        return None
    with path.open("rb") as copy:
        head = copy.read(64)
    fields, at = [], 1
    try:
        # An `RKC1` of the Gateway: magic, version, suite, holder and file id come first.
        for _ in range(5):
            field, at = cbor_item(head, at)
            fields.append(field)
    except UNREADABLE:
        return None
    magic, version, _, holder, file_id = fields
    if (head[:1], magic, version, holder) != (b"\x8a", b"RKC1", 1, 0) or len(file_id) != 16:
        return None
    return file_id


def trial_copies(place: Path, trial_store: Path) -> list[Path]:
    """The copies at the second place, each of a key file that `trial_store` notes.

    Refuses anything else under a copy's name: nothing then shows that it is the trial's.
    """
    found = [place / name for name in COPIES if os.path.lexists(place / name)]
    if not found:
        return found
    try:
        noted = noted_key_files(trial_store)
        ids = [copy_file_id(path) for path in found]
    except UNREADABLE as error:
        raise Refused(
            f"can't tell whose copy is at {place}: {type(error).__name__}: {error};"
            " nothing there is removed"
        ) from error
    for path, file_id in zip(found, ids):
        if file_id not in noted:
            raise Refused(
                f"{path} is not provably a copy of the trial's key file, so it is left;"
                " see what it is and remove it by hand"
            )
    return found


def check_second_place(host: Host, prepared: Path) -> None:
    """Refuse a second place that isn't set up, or that holds a copy that isn't the trial's."""
    mark = host.place / MARK
    if mark.is_symlink() or not mark.is_file():
        raise Refused(
            f"{host.place} holds no {MARK}: mount the second place's disk there and set the"
            " backup up"
        )
    trial_copies(host.place, prepared)


def await_copy(host: Host, prepared: Path, timeout: float) -> None:
    """Wait for the running Gateway's copy of the trial's key file at the second place.

    The restore removed the earlier one, so the Gateway has written this one since.
    """
    noted = noted_key_files(prepared)
    deadline = host.monotonic() + timeout
    while copy_file_id(host.place / COPY) not in noted:
        if host.monotonic() >= deadline:
            raise RunFailed(
                f"no copy of the trial's key file was written to {host.place} in {timeout} s"
            )
        host.sleep(0.1)


def check_restore(host: Host, prepared: Path, replace_store: bool) -> None:
    """Refuse anything but replacing the stopped Gateway's own store directory."""
    if not replace_store:
        raise Refused(f"restoring replaces {host.store}: pass --replace-store")
    state = host.properties("ActiveState")["ActiveState"]
    if state not in ("inactive", "failed"):
        raise Refused(f"{SERVICE} is {state}: stop it first")
    store = host.store
    if store.is_symlink() or not store.is_dir() or Path(os.path.realpath(store)) != store:
        raise Refused(f"{store} is not a plain directory")
    source = Path(os.path.realpath(prepared))
    if source.is_relative_to(store) or store.is_relative_to(source):
        raise Refused(f"the prepared store must lie outside {store}")
    files = regular_files(source)
    if source / DATABASE not in files:
        raise Refused(f"{prepared} holds no {DATABASE}")
    if any(path.name in TRUST_FILES for path in files):
        raise Refused(f"{prepared} holds the trust state store, which is never restored")


def restore(host: Host, prepared: Path) -> None:
    """Replace the store's contents, keeping the trust state store and the owner.

    The copy of the trial's key file goes first: it may be newer than the prepared key file,
    which the Gateway then refuses to start with.
    """
    for copy in trial_copies(host.place, prepared):
        copy.unlink()
    owner = host.store.stat()
    for entry in host.store.iterdir():
        if entry.name in TRUST_FILES:
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    for source in sorted(prepared.rglob("*")):
        target = host.store / source.relative_to(prepared)
        if source.is_dir():
            target.mkdir()
        else:
            shutil.copyfile(source, target)
        shutil.copymode(source, target)
        os.chown(target, owner.st_uid, owner.st_gid)


def air_gapped(row: int) -> bool:
    return row % 2 == 0


def check_unit(host: Host, row: int, drop_ins: list[Path]) -> dict:
    """Require the shipped serve unit of the row's mode with exactly the workload's drop-ins.

    Drop-ins of other directories (distribution defaults) are only recorded.
    """
    properties = host.properties("FragmentPath", "DropInPaths", "NeedDaemonReload")
    if properties["NeedDaemonReload"] != "no":
        raise Refused(f"the files of {SERVICE} changed: run systemctl daemon-reload")
    installed = [Path(path) for path in properties["DropInPaths"].split()]
    own = sorted(digest(path) for path in installed if path.parent.name == f"{SERVICE}.d")
    shipped = AIR_GAPPED_UNIT if air_gapped(row) else LOCAL_UNIT
    if digest(Path(properties["FragmentPath"])) != digest(shipped):
        raise Refused(f"the installed {SERVICE} is not the shipped {shipped.relative_to(ROOT)}")
    if own != sorted(digest(path) for path in drop_ins):
        names = ", ".join(str(path) for path in drop_ins)
        raise Refused(f"the drop-ins of {SERVICE} are not exactly: {names}")
    return {
        "unit_sha256": digest(Path(properties["FragmentPath"])),
        "drop_in_sha256": {str(path): digest(path) for path in installed},
    }


class Service:
    """The running Gateway, checked against restarts and extra processes."""

    def __init__(self, host: Host, namespaced: bool) -> None:
        self.host = host
        self.namespaced = namespaced
        properties = host.properties("MainPID", "ControlGroup")
        self.pid = int(properties["MainPID"])
        if not self.pid:
            raise RunFailed(f"{SERVICE} has no main process")
        self.cgroup = host.cgroups / properties["ControlGroup"].lstrip("/")

    def check(self) -> None:
        """The same main process, never restarted and alone in its cgroup."""
        properties = self.host.properties("ActiveState", "MainPID", "NRestarts")
        if properties != {"ActiveState": "active", "MainPID": str(self.pid), "NRestarts": "0"}:
            raise RunFailed(f"{SERVICE} restarted or stopped during the run: {properties}")
        processes = (self.cgroup / "cgroup.procs").read_text(encoding="utf-8").split()
        if processes != [str(self.pid)]:
            raise RunFailed(f"the service cgroup holds {processes}, not only the main process")

    def request(
        self, method: str, path: str, headers: dict, body: bytes | None, timeout: float
    ) -> tuple[int, bytes]:
        namespace_pid = self.pid if self.namespaced else None
        return self.host.request(namespace_pid, method, path, headers, body, timeout)

    def await_health(self, timeout: float, interval: float) -> None:
        deadline = self.host.monotonic() + timeout
        while True:
            try:
                if self.request("GET", "/health", {}, None, timeout)[0] == 200:
                    return
            except OSError:
                pass
            if self.host.monotonic() >= deadline:
                raise RunFailed(f"{SERVICE} did not answer /health in {timeout} s")
            self.host.sleep(interval)

    def peak_memory(self) -> int:
        status = (self.host.proc / str(self.pid) / "status").read_text(encoding="utf-8")
        found = re.search(r"^VmHWM:\s+([1-9]\d*) kB$", status, re.MULTILINE)
        if not found:
            raise RunFailed("VmHWM is missing from the process status")
        return int(found.group(1)) * 1024


def release(host: Host) -> None:
    # systemctl fails when there is no holder to stop.
    with contextlib.suppress(subprocess.CalledProcessError):
        host.systemctl("stop", HOLDER)


@contextlib.contextmanager
def held(host: Host):
    """Keep the service loaded with a unit of its own cgroup that is ordered after it."""
    release(host)  # An interrupted earlier run may have left one.
    host.systemd_run(
        "--quiet",
        "--collect",
        f"--unit={HOLDER}",
        f"--property=After={SERVICE}",
        "sleep",
        "infinity",
    )
    try:
        yield
    finally:
        release(host)


def stop(host: Host) -> None:
    """Stop the service and require an exit with status 0."""
    host.systemctl("stop", SERVICE)
    properties = host.properties("ActiveState", "Result", "ExecMainCode", "ExecMainStatus")
    clean = {"ActiveState": "inactive", "Result": "success"}
    # ExecMainCode 1 is CLD_EXITED; a forgotten unit state reads 0 and fails.
    if properties != {**clean, "ExecMainCode": "1", "ExecMainStatus": "0"}:
        raise RunFailed(f"{SERVICE} did not stop cleanly: {properties}")


def substitute(template, variables: dict):
    """Fill `${name}`; a string that is only a placeholder keeps the value's type."""
    if isinstance(template, dict):
        return {key: substitute(value, variables) for key, value in template.items()}
    if isinstance(template, list):
        return [substitute(item, variables) for item in template]
    if not isinstance(template, str):
        return template
    try:
        whole = re.fullmatch(r"\$\{(\w+)\}", template)
        if whole:
            return variables[whole.group(1)]
        return re.sub(r"\$\{(\w+)\}", lambda match: str(variables[match.group(1)]), template)
    except KeyError as error:
        raise RunFailed(f"the workload names no variable {error}") from error


def resolve(document, pointer: str):
    """The value at an RFC 6901 pointer (without `~` escapes)."""
    value = document
    try:
        for part in pointer.split("/")[1:]:
            value = value[int(part)] if isinstance(value, list) else value[part]
    except (KeyError, IndexError, ValueError, TypeError) as error:
        raise RunFailed(f"the response has no {pointer}") from error
    return value


def cbor_item(data: bytes, at: int = 0, *, maps: bool = False):
    """Decode the CBOR item at `at`: the subset an `EXP1` member or an EPF1 record uses.

    With ``maps``, also maps: a `ReproManifestV1` is one.
    """
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    if info >= 28:
        raise RunFailed("unsupported CBOR")
    size = 0 if info < 24 else 1 << (info - 24)
    argument = int.from_bytes(data[at : at + size], "big") if size else info
    at += size
    if major == 0:
        return argument, at
    if major in (2, 3):
        chunk = data[at : at + argument]
        return (chunk if major == 2 else chunk.decode()), at + argument
    if major == 4:
        items = []
        for _ in range(argument):
            item, at = cbor_item(data, at, maps=maps)
            items.append(item)
        return items, at
    if major == 5 and maps:
        pairs = {}
        for _ in range(argument):
            key, at = cbor_item(data, at, maps=maps)
            pairs[key], at = cbor_item(data, at, maps=maps)
        return pairs, at
    if major == 7 and argument in (20, 21, 22):
        return (False, True, None)[argument - 20], at
    raise RunFailed("unsupported CBOR")


def ulid_text(identifier: bytes) -> str:
    number = int.from_bytes(identifier, "big")
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    return "".join(alphabet[number >> shift & 31] for shift in range(125, -1, -5))


def exp1_entries(member: bytes) -> list:
    """The Timeline entries of an `EXP1` member; none for any other member."""
    if not member.startswith(b"\x86\x64EXP1"):
        return []
    record, _ = cbor_item(member)
    return record[4]


def replay_records(member: bytes) -> dict[str, int]:
    """The `event_count` of each Timeline, if `member` is an `EXP1` member."""
    return {ulid_text(entry[0]): entry[1] for entry in exp1_entries(member)}


def complete_ticks(kind: str, document: dict) -> int:
    """The Ticks of a finished Fork or ensemble; every member must be complete."""
    members = [document] if kind == "fork" else resolve(document, "/forks")
    states = [resolve(member, "/state") for member in members]
    if not states or set(states) != {"complete"}:
        raise RunFailed(f"the {kind} members are {states}, not all complete")
    return resolve(document, "/horizon_ticks") * len(members)


class Workload:
    """One row's requests against a running Gateway, and what they counted."""

    def __init__(self, plan: dict, row: int, service: Service) -> None:
        self.plan = plan
        self.row = row
        self.service = service
        self.variables = {**plan.get("variables", {}), **plan["rows"][str(row)]["variables"]}
        self.interval = plan["poll_interval_ms"] / 1000
        self.timeout = plan["timeout_ms"] / 1000
        self.requests = 0
        self.output_bytes = 0
        self.ticks = 0
        self.folded = 0
        self.replay_entries: dict[str, int] = {}

    def run(self) -> None:
        for step in self.plan["steps"]:
            count = step.get("for_each_index")
            if count is None:
                self.step(step, self.variables)
                continue
            for index in range(self.variables[count]):
                member = self.step(step, {**self.variables, "index": index})
                self.replay_entries.update(replay_records(member))

    def send(self, step: dict, variables: dict) -> bytes:
        headers = substitute(step.get("headers", {}), variables)
        body = None
        if "body" in step:
            headers["content-type"] = "application/json"
            body = json.dumps(substitute(step["body"], variables)).encode()
        status, data = self.service.request(
            step["method"], substitute(step["path"], variables), headers, body, self.timeout
        )
        self.service.check()
        if status != step["status"]:
            expected = step["status"]
            raise RunFailed(f"{step['id']}: status {status}, expected {expected}: {data[:500]!r}")
        return data

    def step(self, step: dict, variables: dict) -> bytes:
        """Send one request, polling it to its terminal state, and count it once."""
        data = self.send(step, variables)
        if "until" in step:
            deadline = self.service.host.monotonic() + self.timeout
            terminal = step["until"]["terminal"]
            while resolve(json.loads(data), step["until"]["pointer"]) not in terminal:
                if self.service.host.monotonic() >= deadline:
                    raise RunFailed(f"{step['id']}: no terminal state in {self.timeout} s")
                self.service.host.sleep(self.interval)
                data = self.send(step, variables)
        self.requests += 1
        self.output_bytes += len(data)
        if any(key in step for key in ("expect", "capture", "ticks", "replayed_timeline")):
            self.read(step, json.loads(data))
        return data

    def check_claimed_forks(self, document: dict) -> None:
        claimed = self.plan.get("claimed_maxima", {}).get("ensemble_forks")
        members = len(resolve(document, "/forks"))
        if members != claimed:
            raise RunFailed(f"the ensemble has {members} members, not the claimed {claimed}")

    def check_claimed_timeline(self, timeline: str) -> None:
        claimed = self.plan.get("claimed_maxima", {}).get("timeline_events")
        events = self.replay_entries[timeline]
        if events != claimed:
            raise RunFailed(f"the replayed Timeline has {events} Events, not the claimed {claimed}")

    def read(self, step: dict, document: dict) -> None:
        if step.get("ticks") == "ensemble":
            self.check_claimed_forks(document)
        for pointer, expected in substitute(step.get("expect", {}), self.variables).items():
            actual = resolve(document, pointer)
            if actual != expected:
                raise RunFailed(f"{step['id']}: {pointer} is {actual!r}, expected {expected!r}")
        for name, pointer in step.get("capture", {}).items():
            self.variables[name] = resolve(document, pointer)
        if "ticks" in step:
            self.ticks += complete_ticks(step["ticks"], document)
        if "replayed_timeline" in step:
            outcome = (resolve(document, "/state"), resolve(document, "/verification_outcome"))
            if outcome != ("complete", "verified-exact"):
                raise RunFailed(f"{step['id']}: the Replay ended {outcome}")
            timeline = substitute(step["replayed_timeline"], self.variables)
            if timeline not in self.replay_entries:
                raise RunFailed(f"{step['id']}: the EXP1 member has no Timeline {timeline}")
            self.check_claimed_timeline(timeline)
            self.folded += self.replay_entries[timeline]

    def counts(self, row: int) -> dict[str, int | None]:
        """Slots 4, 6 and 7 as counted so far; None for what has no count."""
        steps = self.requests if row <= 2 else self.folded if row <= 4 else self.ticks
        nanoseconds = 0
        if row >= 5:
            tick_ms = self.variables.get("tick_duration_ms")
            nanoseconds = self.ticks * tick_ms * 1_000_000 if self.ticks and tick_ms else None
        return {
            "output_bytes": self.output_bytes or None,
            "execution_steps": steps or None,
            "simulation_time_ns": nanoseconds,
        }

    def values(self, row: int) -> dict[str, int]:
        """The counts of a finished workload; each of them must exist."""
        counted = self.counts(row)
        missing = [name for name, value in counted.items() if value is None]
        if missing:
            raise RunFailed(f"the workload counted no {', '.join(missing)}")
        return counted


def read_database(values: dict, store: Path, prepared: Path) -> None:
    """Read the Event counts of the stopped store into `values`."""
    after, values["largest_timeline_events"] = database_counts(store)
    events = after - database_counts(prepared)[0]
    if events < 0:
        raise RunFailed("the store lost Events during the run")
    values["event_count"] = events


def read_what_is_left(
    host: Host, prepared: Path, service: Service | None, workload: Workload | None, values: dict
) -> None:
    """After a failure, read every raw value that still can be; the rest stay null."""
    if service is not None and values["memory_bytes"] is None:
        with contextlib.suppress(Exception):
            values["memory_bytes"] = service.peak_memory()
    if workload is not None:
        values.update(workload.counts(workload.row))
    with contextlib.suppress(Exception):
        host.systemctl("stop", SERVICE)
    # The store is opened only once the service is stopped.
    stopped = False
    with contextlib.suppress(Exception):
        stopped = host.properties("ActiveState")["ActiveState"] in ("inactive", "failed")
    if stopped:
        with contextlib.suppress(Exception):
            values["storage_bytes"] = tree_size(host.store)
        with contextlib.suppress(Exception):
            read_database(values, host.store, prepared)


def measure(host: Host, plan: dict, row: int, prepared: Path, record: dict) -> None:
    """Restore, start, run the workload, stop and read every value into `record`."""
    values = record["values"]
    restore(host, prepared)
    record["identity"]["store_sha256"] = tree_digest(host.store)
    if record["identity"]["store_sha256"] != tree_digest(prepared):
        raise RunFailed("the restored store differs from the prepared store")
    service = workload = None
    try:
        with held(host):
            host.systemctl("start", SERVICE)
            service = Service(host, namespaced=air_gapped(row))
            record["identity"]["binary_sha256"] = digest(host.proc / str(service.pid) / "exe")
            workload = Workload(plan, row, service)
            service.await_health(workload.timeout, workload.interval)
            service.check()
            workload.run()
            values.update(workload.values(row))
            await_copy(host, prepared, workload.timeout)
            record["copy_written"] = True
            check_swap_off(host)
            values["memory_bytes"] = service.peak_memory()
            service.check()
            stop(host)
        values["storage_bytes"] = tree_size(host.store)
        read_database(values, host.store, prepared)
    except Exception:
        read_what_is_left(host, prepared, service, workload, values)
        raise
    # Every cgroup check passed and no community Plugin host is linked.
    values["host_calls"] = 0


def write_record(target: Path, record: dict) -> None:
    """Replace the record as a whole, so it is never left half written."""
    partial = target.with_name(f"{target.name}.partial")
    with partial.open("w", encoding="utf-8") as out:
        json.dump(record, out, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(partial, target)


def run(
    host: Host,
    list_path: Path,
    row: int,
    prepared: Path,
    records: Path,
    replace_store: bool,
    origin: str,
) -> dict:
    """One run. Refusals raise before anything changes; a started run is recorded."""
    if host.python < MINIMUM_PYTHON:
        raise Refused("Python 3.12 or newer is needed")
    plan = json.loads(list_path.read_text(encoding="utf-8"))
    if str(row) not in plan["rows"]:
        raise Refused(f"{list_path} holds no row {row}")
    drop_ins = [ROOT / name for name in plan["rows"][str(row)]["drop_ins"]]
    try:
        check_swap_off(host)
        identity = check_unit(host, row, drop_ins)
        check_restore(host, prepared, replace_store)
        check_trial_state(host.run, host.principal, host.store)
        check_only_prepared(host.store, prepared)
        check_second_place(host, prepared)
    except RunFailed as error:
        raise Refused(str(error)) from error
    if Path(os.path.realpath(records)).is_relative_to(host.store):
        raise Refused(f"the records directory must lie outside {host.store}")
    identity["workload_sha256"] = digest(list_path)
    identity["setup_script_sha256"] = digest(list_path.parent / plan["setup_script"])
    records.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    record = {
        "format": RECORD_FORMAT,
        "run_id": uuid.uuid4().hex,
        "row": row,
        "origin": origin,
        "started_at": started.isoformat(),
        "status": "failed",
        "failure": "interrupted",
        "identity": identity,
        "copy_written": False,
        "claimed_maxima": plan.get("claimed_maxima", {}),
        "values": dict.fromkeys((*MEASURED, "largest_timeline_events")),
    }
    target = records / f"row{row}-{started:%Y%m%dT%H%M%S.%fZ}-{record['run_id']}.json"
    # Written before the run too, so a killed tool still leaves a failed record.
    write_record(target, record)
    try:
        measure(host, plan, row, prepared, record)
        record["status"], record["failure"] = "passed", None
    except Exception as error:  # every failure of a started run is recorded
        record["failure"] = f"{type(error).__name__}: {error}"
    finally:
        # A second signal must not cut the restore short.
        with handling(signal.SIG_IGN, signal.SIGINT, *STOP_SIGNALS):
            if record["status"] != "passed":
                try:
                    host.systemctl("stop", SERVICE)
                except (OSError, subprocess.CalledProcessError) as error:
                    record["failure"] += f"; the service was not stopped: {error}"
            # The next run refuses a store that holds what this one wrote.
            try:
                check_restore(host, prepared, True)
                restore(host, prepared)
            except Exception as error:  # a host that keeps the written state does not pass
                earlier = f"; {record['failure']}" if record["failure"] else ""
                record["status"] = "failed"
                record["failure"] = f"the prepared store was not restored: {error}{earlier}"
            write_record(target, record)
    return record


def round_up_mib(value: int) -> int:
    return -(-value // MIB) * MIB


def ceiling(budget: str, row: int, records: list[dict]) -> int:
    """The ceiling of one budget from the runs of one row or pair."""
    if budget == "cpu_fuel":
        return HARD_CAPS[budget]
    highest = max(record["values"][budget] for record in records)
    if budget in ("memory_bytes", "output_bytes", "storage_bytes"):
        highest = round_up_mib(2 * highest)
    elif budget in ("event_count", "execution_steps") and row <= 2:
        highest *= 2
    elif budget == "event_count" and row >= 5:
        longest = max(record["values"]["largest_timeline_events"] for record in records)
        highest = max(highest, longest)
    # A measured host_calls of 0 and every other 0 become 1: the format refuses 0.
    return max(highest, 1)


def same(records: list[dict], read, what: str) -> list[str]:
    found = {json.dumps(read(record), sort_keys=True) for record in records}
    return [f"{what} differs between runs: {sorted(found)}"] if len(found) > 1 else []


def run_name(record: dict) -> str:
    return f"row {record['row']} run of {record['started_at']}"


def inputs_of(record: dict) -> dict:
    """What the preliminary and the final set of a row must share."""
    identity = record["identity"]
    return {
        **{key: identity[key] for key in ROW_INPUTS},
        "claimed_maxima": record["claimed_maxima"],
    }


def set_problems(records: list[dict], runs: int) -> list[str]:
    """Why a set of records does not pass, apart from its ceilings."""
    problems = []
    seen = set()
    for record in records:
        name = run_name(record)
        keys = {("run_id", record["run_id"]), (record["row"], record["started_at"])}
        if seen & keys:
            problems.append(f"{name}: the same run is given twice")
        seen |= keys
        if record["format"] != RECORD_FORMAT or record["row"] not in ROWS:
            problems.append(f"{name}: unknown record format or row")
        if record["status"] != "passed":
            problems.append(f"{name}: failed: {record['failure']}")
        elif record.get("copy_written") is not True:
            problems.append(f"{name}: made without a copy of the key file")
        needed = (*MEASURED, "largest_timeline_events")
        unread = [key for key in needed if not isinstance(record["values"].get(key), int)]
        if unread:
            problems.append(f"{name}: unread values: {', '.join(unread)}")
        elif record["values"]["host_calls"] != 0:
            problems.append(f"{name}: host_calls is not 0")
    if problems:
        return problems
    problems += same(records, lambda r: r["identity"]["binary_sha256"], "binary_sha256")
    problems += same(records, lambda r: r["origin"], "origin")
    by_row = {row: [r for r in records if r["row"] == row] for row in ROWS}
    for row, group in by_row.items():
        if group and len(group) != runs:
            problems.append(f"row {row} has {len(group)} runs, not {runs}")
        for key in (*ROW_INPUTS, "store_sha256"):
            problems += same(group, lambda r, key=key: r["identity"][key], f"row {row} {key}")
        problems += same(group, lambda r: r["claimed_maxima"], f"row {row} claimed_maxima")
    for first, second in PAIRS:
        both = by_row[first] + by_row[second]
        if not both:
            continue
        pair = f"rows {first} and {second}"
        if not (by_row[first] and by_row[second]):
            problems.append(f"{pair} are a pair: both are needed")
        for key in ("workload_sha256", "setup_script_sha256"):
            problems += same(both, lambda r, key=key: r["identity"][key], f"{pair} {key}")
        for key in PAIR_EQUAL:
            problems += same(both, lambda r, key=key: r["values"][key], f"{pair} {key}")
    return problems


def summarize(records: list[dict], ceilings: dict | None = None) -> dict:
    """Choose the ceilings of a preliminary set, or judge a final set against them."""
    if not records:
        raise RunFailed("no records")
    problems = set_problems(records, PRELIMINARY_RUNS if ceilings is None else FINAL_RUNS)
    if problems:
        raise RunFailed("\n".join(problems))
    chosen = ceilings
    if ceilings is None:
        chosen = choose_ceilings(records)
    origin = records[0]["origin"]
    if origin != chosen["origin"]:
        problems.append(
            f"the runs are of origin {origin!r}, the ceilings of {chosen['origin']!r}"
        )
    for first, second in PAIRS:
        pair = [chosen["ceilings"].get(str(row)) for row in (first, second)]
        if None not in pair and pair[0] != pair[1]:
            problems.append(f"rows {first} and {second} must have equal ceilings")
    for row in sorted({record["row"] for record in records}):
        limits = chosen["ceilings"].get(str(row))
        inputs = chosen["inputs"].get(str(row))
        if limits is None or inputs is None:
            problems.append(f"no ceilings for row {row}")
            continue
        for name in BUDGETS:
            if not 1 <= limits[name] <= HARD_CAPS[name]:
                problems.append(
                    f"row {row} {name} ceiling {limits[name]} is outside 1..{HARD_CAPS[name]}:"
                    " reduce the workload and the claim"
                )
        if limits["cpu_fuel"] != HARD_CAPS["cpu_fuel"]:
            problems.append(f"row {row} cpu_fuel must be {HARD_CAPS['cpu_fuel']}")
        for record in records:
            if record["row"] == row:
                problems += run_problems(record, limits, inputs)
    if problems:
        raise RunFailed("\n".join(problems))
    return chosen


def choose_ceilings(records: list[dict]) -> dict:
    """The ceilings of a preliminary set, with what each row's runs were made of."""
    chosen = {"ceilings": {}, "inputs": {}, "claimed_largest_timeline_events": {}}
    chosen["binary_sha256"] = records[0]["identity"]["binary_sha256"]
    chosen["origin"] = records[0]["origin"]
    for row in sorted({record["row"] for record in records}):
        group_rows = next((pair for pair in PAIRS if row in pair), (row,))
        group = [record for record in records if record["row"] in group_rows]
        chosen["ceilings"][str(row)] = {name: ceiling(name, row, group) for name in BUDGETS}
        chosen["inputs"][str(row)] = inputs_of(next(r for r in group if r["row"] == row))
        if row >= 5:
            longest = max(record["values"]["largest_timeline_events"] for record in group)
            chosen["claimed_largest_timeline_events"][str(row)] = longest
    return chosen


def run_problems(record: dict, limits: dict, inputs: dict) -> list[str]:
    """Why one run does not pass against its row's ceilings and inputs."""
    name = run_name(record)
    found = [
        f"{name}: {key} is not the preliminary set's"
        for key, value in inputs_of(record).items()
        if value != inputs.get(key)
    ]
    found += [
        f"{name}: {budget} {record['values'][budget]} is above the ceiling {limits[budget]}"
        for budget in MEASURED
        if record["values"][budget] > limits[budget]
    ]
    longest = record["values"]["largest_timeline_events"]
    if record["row"] >= 5 and longest > limits["event_count"]:
        found.append(
            f"{name}: a Timeline of {longest} Events is above the event_count ceiling"
            f" {limits['event_count']}"
        )
    return found


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="one run of one row, as root on its VM")
    one.add_argument("--list", type=Path, required=True, help="the workload list")
    one.add_argument("--row", type=int, required=True, choices=ROWS)
    one.add_argument("--prepared", type=Path, required=True, help="the prepared store")
    one.add_argument("--records", type=Path, required=True, help="where the record goes")
    one.add_argument(
        "--replace-store", action="store_true", help=f"allow replacing {STORE_DIRECTORY}"
    )
    one.add_argument(
        "--origin",
        required=True,
        choices=ORIGINS,
        help="where this run is made: the row's release VM, or the scheduled CI run",
    )
    new = commands.add_parser("check-new-store", help="refuse a store that is not new")
    new.add_argument("store", type=Path, help="the stopped store directory")
    summary = commands.add_parser("summarize", help="choose ceilings, or judge a final set")
    summary.add_argument("--ceilings", type=Path, help="judge 10 runs per row against these")
    summary.add_argument("records", type=Path, nargs="+")
    return parser.parse_args(arguments)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def summarize_files(options: argparse.Namespace) -> int:
    """Summarize or judge the record files, refusing a file of any other shape."""
    try:
        records = [load(path) for path in options.records]
        if options.ceilings is None:
            print(json.dumps(summarize(records), indent=2))
            return 0
        ceilings = load(options.ceilings)
        judged = sorted({record["row"] for record in records})
        missing = [str(row) for row in ROWS if row not in judged]
        print(f"judged rows: {', '.join(map(str, judged))}")
        if missing:
            print(f"MISSING rows, not judged: {', '.join(missing)}")
        summarize(records, ceilings)
        print(f"the judged rows pass; binary_sha256 {records[0]['identity']['binary_sha256']}")
        return 0
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise RunFailed(f"not a record or ceilings file of this tool: {error!r}") from error


def main(arguments: list[str], host: Host | None = None) -> int:
    options = parse_arguments(arguments)
    try:
        if options.command == "check-new-store":
            check_new_store(options.store)
            return 0
        if options.command == "run":
            with handling(interrupt, *STOP_SIGNALS):
                record = run(
                    host or Host(),
                    options.list,
                    options.row,
                    options.prepared,
                    options.records,
                    options.replace_store,
                    options.origin,
                )
            print(f"row {record['row']}: {record['status']} {record['failure'] or ''}".rstrip())
            return 0 if record["status"] == "passed" else 1
        return summarize_files(options)
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except RunFailed as error:
        print(error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
