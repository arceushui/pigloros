#!/usr/bin/python3 -I
"""Back up, check and restore the Gateway database of this host.

``back-up`` and ``restore`` run as root with the Gateway stopped and do all file
work as the service user. They take the database and nothing else: never the
resident key file or a credential. ``restore`` never starts the Gateway.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import quote

FORMAT = "pigloros-gateway-backup"
MANIFEST_SUFFIX = ".manifest.json"
PARTIAL_COPY = ".gateway-backup.partial"
PARTIAL_MANIFEST = ".gateway-backup.manifest.partial"
RESTORING_SUFFIX = ".restoring"
SIDE_FILES = ("-wal", "-shm", "-journal")
SERVE_UNIT = "piglor-gateway.service"


class Refused(Exception):
    """A command that stops and leaves the database as it was."""


class Damaged(Refused):
    """A database that can't be read or fails its integrity checks."""


def systemctl(*arguments: str) -> str:
    """The output of one ``systemctl`` command."""
    done = subprocess.run(["systemctl", *arguments], capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"systemctl {arguments[0]} failed: {done.stderr.strip()}")
    return done.stdout


def become(user: str) -> None:
    """Give up root for good and go on as ``user``."""
    entry = pwd.getpwnam(user)
    os.setgroups([])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    os.umask(0o077)


def free_bytes(directory: Path) -> int:
    return shutil.disk_usage(directory).free


@dataclasses.dataclass(frozen=True)
class Host:
    """What the commands touch; the defaults are the installed host."""

    database: Path = Path("/var/lib/pigloros/gateway.db")
    key_file: Path = Path("/var/lib/pigloros/resident-keys.v1")
    binary: Path = Path("/usr/bin/piglor-gateway")
    user: str = "pigloros"
    euid: Callable[[], int] = os.geteuid
    become: Callable[[str], None] = become
    systemctl: Callable[..., str] = systemctl
    free_bytes: Callable[[Path], int] = free_bytes
    # Called after each step of a restore.
    reached: Callable[[str], None] = lambda _step: None


def require_root(host: Host) -> None:
    if host.euid() != 0:
        raise Refused("run this as root")


def require_stopped(host: Host) -> None:
    """Refuse while the Gateway or any of its one-shot units runs."""
    listing = host.systemctl(
        "list-units", "--all", "--plain", "--no-legend", "--full", "piglor-gateway*.service"
    )
    running = [
        fields[0]
        for fields in (line.split() for line in listing.splitlines())
        if fields[2] not in ("inactive", "failed")
    ]
    if running:
        raise Refused(f"stop these first: {', '.join(running)}")


def serve_profile(host: Host) -> str:
    """The execution-mode profile the installed serve unit names."""
    started = host.systemctl("show", "--property=ExecStart", "--value", SERVE_UNIT)
    found = re.search(r" --profile (gateway-mode-[a-z0-9-]+)", started)
    if found is None:
        raise Refused(f"{SERVE_UNIT} names no --profile: install the Gateway's unit first")
    return found.group(1)


def beside(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def remove_database(path: Path) -> None:
    for suffix in ("", *SIDE_FILES):
        beside(path, suffix).unlink(missing_ok=True)


def size_of(path: Path) -> int:
    return path.stat().st_size if path.is_file() else 0


def require_space(host: Host, directory: Path, needed: int) -> None:
    free = host.free_bytes(directory)
    if free < needed:
        raise Refused(f"{directory} has {free} bytes free and needs {needed}")


def sync(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        digest = hashlib.sha256()
        while block := source.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def write_private(path: Path, write: Callable) -> None:
    """Make ``path`` anew, mode 0600, fill it with ``write`` and sync it."""
    path.unlink(missing_ok=True)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        write(target)
        target.flush()
        os.fsync(target.fileno())


def copy_file(source: Path, target: Path) -> None:
    with source.open("rb") as reader:
        write_private(target, lambda writer: shutil.copyfileobj(reader, writer))


def sqlite_uri(path: Path, query: str) -> str:
    return f"file:{quote(str(path))}?{query}"


@contextlib.contextmanager
def store_lock(database: Path) -> Iterator[None]:
    """Hold the Gateway's own lock of ``database`` exclusively.

    The lock file is never made here: one owned by another user would block
    the next start.
    """
    path = beside(database, ".gateway-mode.lock")
    try:
        descriptor = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        raise Refused(
            f"there is no lock file {path}: start the Gateway once, stop it and try again"
        ) from None
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another process holds the database lock") from None
        yield
    finally:
        os.close(descriptor)


def inspect(path: Path) -> dict | None:
    """Check a database that is one file and return its mode binding."""
    try:
        with contextlib.closing(
            sqlite3.connect(sqlite_uri(path, "immutable=1"), uri=True)
        ) as store:
            integrity = store.execute("PRAGMA integrity_check").fetchall()
            orphans = store.execute("PRAGMA foreign_key_check").fetchall()
            if integrity != [("ok",)] or orphans:
                raise Damaged(f"{path} fails its integrity checks")
            bound = store.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'gateway_mode_binding'"
            ).fetchone()
            row = bound and store.execute(
                "SELECT profile_id, profile_digest, binding_epoch "
                "FROM gateway_mode_binding WHERE singleton = 1"
            ).fetchone()
    except sqlite3.DatabaseError as error:
        raise Damaged(f"{path} can't be read: {error}") from None
    return {"id": row[0], "digest": row[1].hex(), "binding_epoch": row[2]} if row else None


def timestamp() -> str:
    return f"{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%S.%fZ}"


def save_database(
    host: Host, database: Path, directory: Path, stem: str, *, require_binding: bool
) -> Path:
    """Copy ``database``, with what its WAL holds, to ``directory``."""
    partial = directory / PARTIAL_COPY
    partial_manifest = directory / PARTIAL_MANIFEST
    try:
        remove_database(partial)
        write_private(partial, lambda _target: None)
        try:
            with contextlib.closing(
                sqlite3.connect(sqlite_uri(database, "mode=rw"), uri=True)
            ) as source, contextlib.closing(sqlite3.connect(partial)) as target:
                source.backup(target)
        except sqlite3.DatabaseError as error:
            raise Damaged(f"{database} can't be copied: {error}") from None
        try:
            binding = inspect(partial)
        except Damaged:
            raise Damaged(f"{database} is damaged: its copy fails the checks") from None
        if binding is None and require_binding:
            raise Refused(f"{database} has no execution mode: no Gateway has served it")
        saved = directory / f"{stem}-{timestamp()}.db"
        manifest = {
            "format": FORMAT,
            "version": 1,
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "size": partial.stat().st_size,
            "sha256": sha256(partial),
            "gateway_sha256": sha256(host.binary),
            "mode_profile": binding,
        }
        text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        write_private(partial_manifest, lambda writer: writer.write(text.encode()))
        sync(partial)
        # The manifest goes first, so no backup is ever without one.
        os.replace(partial_manifest, beside(saved, MANIFEST_SUFFIX))
        os.replace(partial, saved)
        sync(directory)
    finally:
        remove_database(partial)
        partial_manifest.unlink(missing_ok=True)
    return saved


def read_manifest(backup: Path) -> dict:
    path = beside(backup, MANIFEST_SUFFIX)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        known = (manifest["format"], manifest["version"]) == (FORMAT, 1)
        for name in ("created", "size", "sha256", "gateway_sha256", "mode_profile"):
            manifest[name]
    except FileNotFoundError:
        raise Refused(f"there is no manifest {path}") from None
    except (ValueError, KeyError, TypeError):
        known = False
    if not known:
        raise Refused(f"{path} isn't a manifest of this program")
    return manifest


def check_backup(backup: Path) -> dict:
    """The manifest of a backup that matches it and is whole."""
    if not backup.is_file():
        raise Refused(f"there is no backup {backup}")
    manifest = read_manifest(backup)
    if (backup.stat().st_size, sha256(backup)) != (manifest["size"], manifest["sha256"]):
        raise Refused(f"{backup} doesn't match the size and digest in its manifest")
    binding = inspect(backup)
    if binding is None or binding != manifest["mode_profile"]:
        raise Refused(f"{backup} doesn't have the execution mode in its manifest")
    return manifest


def back_up(host: Host, directory: Path) -> Path:
    """Save the stopped Gateway's database in ``directory``."""
    require_root(host)
    require_stopped(host)
    host.become(host.user)
    database = Path(os.path.realpath(host.database))
    if not database.is_file():
        raise Refused(f"there is no database {database}")
    if not directory.is_dir():
        raise Refused(f"there is no directory {directory}")
    with store_lock(database):
        remove_database(directory / PARTIAL_COPY)
        require_space(host, directory, size_of(database) + size_of(beside(database, "-wal")))
        return save_database(host, database, directory, "gateway", require_binding=True)


def save_present(host: Host, database: Path) -> Path:
    """Save the database that a restore is about to replace.

    A damaged one is copied as it is, with its WAL.
    """
    try:
        return save_database(host, database, database.parent, "replaced", require_binding=False)
    except Damaged as damage:
        print(f"warning: {damage}: saving its files as they are", file=sys.stderr)
    saved = database.parent / f"replaced-{timestamp()}.damaged.db"
    for suffix in ("-wal", ""):
        source = beside(database, suffix)
        if source.is_file():
            copy_file(source, beside(saved, suffix))
    sync(database.parent)
    return saved


def settle(database: Path) -> None:
    """Move the WAL into the database, so that removing it loses nothing."""
    # A damaged database has been saved as it is and is about to be replaced.
    with contextlib.suppress(sqlite3.DatabaseError):
        with contextlib.closing(
            sqlite3.connect(sqlite_uri(database, "mode=rw"), uri=True)
        ) as store:
            store.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def require_key_file(host: Host, without_resident_keys: bool) -> None:
    if host.key_file.is_file():
        return
    if not without_resident_keys:
        raise Refused(
            f"there is no resident key file {host.key_file}. If this host has none, add "
            "--without-resident-keys: nothing then notices that a restore brings erased "
            "people back"
        )
    print(
        "warning: restoring without a resident key file: nothing notices that erased "
        "people come back",
        file=sys.stderr,
    )


def put_in_place(host: Host, backup: Path, manifest: dict, database: Path) -> Path | None:
    """Replace ``database`` by ``backup``; returns where the old one went.

    A stop after any step leaves the old or the new database whole, and
    running the restore again finishes it.
    """
    restoring = beside(database, RESTORING_SUFFIX)
    remove_database(restoring)
    remove_database(database.parent / PARTIAL_COPY)
    present = database.is_file()
    needed = manifest["size"]
    if present:
        # The saved copy, and what the checkpoint may add to the database.
        needed += size_of(database) + 2 * size_of(beside(database, "-wal"))
    require_space(host, database.parent, needed)
    saved = save_present(host, database) if present else None
    host.reached("saved")
    try:
        copy_file(backup, restoring)
        if sha256(restoring) != manifest["sha256"]:
            raise Refused(f"the copy of {backup} doesn't match its digest")
        host.reached("copied")
        if present:
            settle(database)
        # A WAL left beside another database would damage it.
        for suffix in SIDE_FILES:
            beside(database, suffix).unlink(missing_ok=True)
        sync(database.parent)
        host.reached("cleared")
        os.replace(restoring, database)
        host.reached("renamed")
        sync(database.parent)
    finally:
        restoring.unlink(missing_ok=True)
    return saved


def restore(host: Host, backup: Path, without_resident_keys: bool) -> Path | None:
    """Put ``backup`` in place of the stopped Gateway's database."""
    require_root(host)
    require_stopped(host)
    profile = serve_profile(host)
    host.become(host.user)
    require_key_file(host, without_resident_keys)
    database = Path(os.path.realpath(host.database))
    with store_lock(database):
        manifest = check_backup(backup)
        mode = manifest["mode_profile"]["id"]
        if mode != profile:
            raise Refused(f"the backup is of {mode} and {SERVE_UNIT} serves {profile}")
        saved = put_in_place(host, backup, manifest, database)
    report_restore(host, backup, manifest, saved)
    return saved


def report_restore(host: Host, backup: Path, manifest: dict, saved: Path | None) -> None:
    print(f"Restored {backup}, made {manifest['created']}. The Gateway is still stopped.")
    if manifest["gateway_sha256"] != sha256(host.binary):
        print(
            "Note: another program than the installed one made this backup. Never open a "
            "database with a program older than the one that last served it."
        )
    if saved is not None:
        print(f"The database from before is {saved}. It can bring erased people back.")
    print(
        "Every erasure and consent withdrawal made after the backup is undone.\n"
        "Next: systemctl start piglor-gateway, check /health, then follow\n"
        "'Restore' in the operator runbook."
    )


def run(arguments: argparse.Namespace, host: Host) -> None:
    if arguments.command == "back-up":
        saved = back_up(host, arguments.directory.absolute())
        print(f"Saved {saved}\nand {beside(saved, MANIFEST_SUFFIX)}")
    elif arguments.command == "check":
        if host.euid() == 0:
            host.become(host.user)
        manifest = check_backup(arguments.backup.absolute())
        mode = manifest["mode_profile"]["id"]
        print(f"The backup is whole: made {manifest['created']}, {mode}.")
    else:
        restore(host, arguments.backup.absolute(), arguments.without_resident_keys)


def parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="piglor-gateway-database",
        description="Back up, check and restore the Gateway database of this host.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("back-up").add_argument("directory", type=Path)
    commands.add_parser("check").add_argument("backup", type=Path)
    restoring = commands.add_parser("restore")
    restoring.add_argument("--without-resident-keys", action="store_true")
    restoring.add_argument("backup", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None, host: Host = Host()) -> int:
    try:
        run(parse(argv), host)
    except (Refused, OSError, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
