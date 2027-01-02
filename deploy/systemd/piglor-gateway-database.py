#!/usr/bin/python3 -I
"""Back up, check and restore the Gateway database of this host.

``back-up`` and ``restore`` run as root with the Gateway stopped and do all file
work as the service user. They take the database and nothing else: never the
resident key file or a credential. ``restore`` never starts the Gateway.

The files of the database are only read, without following links, until a copy
of them is whole and synced. SQLite opens private copies alone.

While a restore changes them, the database is a link that leads nowhere: the
Gateway and its commands refuse it, and SQLite can't open or create it.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime
import errno
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import sqlite3
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

FORMAT = "pigloros-gateway-backup"
# The manifest of a damaged database, saved file by file.
FILES_FORMAT = "pigloros-gateway-saved-files"
MANIFEST_SUFFIX = ".manifest.json"
PARTIAL_COPY = ".gateway-backup.partial"
PARTIAL_MANIFEST = ".gateway-backup.manifest.partial"
RESTORING_SUFFIX = ".restoring"
SIDE_FILES = ("-wal", "-shm", "-journal")
# The side files that can hold data; ``-shm`` is only an index.
DATA_FILES = ("-wal", "-journal")
# A side file as it was before SQLite took it into a saved copy.
FOUND = ".found"
# The first part of the link that stands for the database during a restore.
MARKER = "restore-interrupted"
MARKER_SUFFIX = ".marker.partial"
REPLACED = r"replaced-[0-9TZ.]+?(?:\.damaged)?\.db"
# What belongs to a saved copy beside its database file, which completes it.
SET_MEMBER = re.compile(rf"({REPLACED})(\.manifest\.json|(\.found)?-(wal|shm|journal))")
MANIFEST_ROOM = 1 << 16
SERVE_UNIT = "piglor-gateway.service"


class Refused(Exception):
    """A command that stops and leaves the database as it was."""


class Damaged(Refused):
    """A database that can't be read or fails its integrity checks."""


def systemctl(*arguments: str) -> str:
    """The output of one ``systemctl`` command."""
    # Run as root, so nothing of the caller's environment picks the program.
    done = subprocess.run(
        ["/usr/bin/systemctl", *arguments],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    if done.returncode != 0:
        raise Refused(f"systemctl {arguments[0]} failed: {done.stderr.strip()}")
    return done.stdout


def become(user: str) -> None:
    """Give up root for good and go on as ``user``, with an environment of its own."""
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        raise Refused(f"there is no user {user}") from None
    os.setgroups([])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    os.umask(0o077)
    # TMPDIR and SQLITE_TMPDIR would say where SQLite puts its temporary files.
    os.environ.clear()
    os.environ.update(HOME=entry.pw_dir, LOGNAME=user, PATH="/usr/bin:/bin", USER=user)


def free_bytes(directory: Path) -> int:
    return shutil.disk_usage(directory).free


@dataclasses.dataclass(frozen=True)
class Host:
    """What the commands touch; the defaults are the installed host."""

    database: Path = Path("/var/lib/pigloros/gateway.db")
    key_file: Path = Path("/var/lib/pigloros/resident-keys.v1")
    binary: Path = Path("/usr/bin/piglor-gateway")
    user: str = "pigloros"
    # Where a provenance key command keeps its lock.
    provenance_run: Path = Path("/run/piglor-provenance-keys")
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
    """Refuse while the Gateway, a one-shot unit of it or a key command runs."""
    listing = host.systemctl(
        "list-units",
        "--all",
        "--plain",
        "--no-legend",
        "--full",
        "piglor-gateway*.service",
        "piglor-inference-keys*.service",
    )
    running = []
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) < 4:
            raise Refused(f"can't tell what runs: systemctl answered {line!r}")
        if fields[2] not in ("inactive", "failed"):
            running.append(fields[0])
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


def remove(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def open_plain(path: Path, flags: int = os.O_RDONLY) -> int | None:
    """Open an ordinary file that has one name; ``None`` if there is none.

    A link could make a copy, or a write, reach the resident key file.
    """
    try:
        descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno != errno.ELOOP:
            raise
        raise Refused(f"{path} is a symbolic link") from None
    found = os.fstat(descriptor)
    if not stat.S_ISREG(found.st_mode) or found.st_nlink != 1:
        os.close(descriptor)
        raise Refused(f"{path} isn't an ordinary file with one name")
    return descriptor


def plain_size(path: Path) -> int | None:
    descriptor = open_plain(path)
    if descriptor is None:
        return None
    try:
        return os.fstat(descriptor).st_size
    finally:
        os.close(descriptor)


def blocks(reader: BinaryIO) -> Iterator[bytes]:
    while block := reader.read(1 << 20):
        yield block


def digest_of(path: Path) -> str | None:
    """The SHA-256 of an ordinary file; ``None`` if there is none."""
    descriptor = open_plain(path)
    if descriptor is None:
        return None
    digest = hashlib.sha256()
    with os.fdopen(descriptor, "rb") as reader:
        for block in blocks(reader):
            digest.update(block)
    return digest.hexdigest()


def sha256(path: Path) -> str:
    """The SHA-256 of a program, which may be reached through a link."""
    digest = hashlib.sha256()
    with path.open("rb") as reader:
        for block in blocks(reader):
            digest.update(block)
    return digest.hexdigest()


def write_new(path: Path, content: Iterable[bytes]) -> str:
    """Make ``path`` anew, mode 0600, and sync it; returns the digest of ``content``."""
    remove(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    digest = hashlib.sha256()
    try:
        for block in content:
            digest.update(block)
            left = memoryview(block)
            while left:
                left = left[os.write(descriptor, left) :]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return digest.hexdigest()


def copy_plain(source: Path, target: Path) -> str | None:
    """Copy a file, if there is one, and read the copy back; returns its digest."""
    descriptor = open_plain(source)
    if descriptor is None:
        return None
    with os.fdopen(descriptor, "rb") as reader:
        digest = write_new(target, blocks(reader))
    if digest_of(target) != digest:
        raise Refused(f"{target} doesn't read back as it was written")
    return digest


def sync_file(path: Path) -> None:
    descriptor = open_plain(path)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def move(source: Path, target: Path) -> None:
    os.replace(source, target)
    sync_directory(target.parent)


def state_database(host: Host) -> Path:
    """The database's path, resolved as the Gateway does except for its own name."""
    return Path(os.path.realpath(host.database.parent)) / host.database.name


def marker_of(database: Path) -> list[str] | None:
    """What an interrupted restore left in place of ``database``, if one did.

    The saved copy and its digest, then the backup and its digest.
    """
    if not database.is_symlink():
        return None
    first, *parts = os.readlink(database).split("/")
    if first != MARKER or len(parts) != 4 or not re.fullmatch(REPLACED, parts[0]):
        raise Refused(f"{database} is a symbolic link")
    return parts


def require_plain(database: Path, suffixes: tuple[str, ...] = ("", *SIDE_FILES)) -> None:
    for suffix in suffixes:
        plain_size(beside(database, suffix))


def data_digests(database: Path) -> dict[str, str]:
    """The digests of the files that hold data: the database and side files with content."""
    digests = {}
    for suffix in ("", *DATA_FILES):
        path = beside(database, suffix)
        size = plain_size(path)
        if size is not None and (size or not suffix):
            digests[suffix] = digest_of(path)
    return digests


def require_space(host: Host, directory: Path, needed: int) -> None:
    free = host.free_bytes(directory)
    if free < needed:
        raise Refused(f"{directory} has {free} bytes free and needs {needed}")


def space_for_copy(database: Path, more_copies: int) -> int:
    """The room a copy of ``database`` takes; its data side files are held more than once."""

    def size(suffix: str) -> int:
        return plain_size(beside(database, suffix)) or 0

    data = sum(size(suffix) for suffix in DATA_FILES)
    return size("") + size("-shm") + (1 + more_copies) * data + MANIFEST_ROOM


def clear_partials(directory: Path) -> None:
    """Remove what a run that stopped left half written."""
    partial = directory / PARTIAL_COPY
    found = (FOUND + suffix for suffix in DATA_FILES)
    for suffix in ("", *SIDE_FILES, *found):
        remove(beside(partial, suffix))
    remove(directory / PARTIAL_MANIFEST)


def clear_unfinished_sets(directory: Path) -> None:
    """Remove the files of a ``replaced-*`` set that never got its database."""
    for path in directory.glob("replaced-*"):
        member = SET_MEMBER.fullmatch(path.name)
        if member and not os.path.lexists(directory / member[1]):
            remove(path)


def sqlite_uri(path: Path, query: str) -> str:
    return f"file:{quote(str(path))}?{query}"


@contextlib.contextmanager
def store_lock(database: Path) -> Iterator[None]:
    """Hold the Gateway's own lock of ``database`` exclusively.

    The lock file is never made here: one owned by another user would block
    the next start.
    """
    path = beside(database, ".gateway-mode.lock")
    descriptor = open_plain(path, os.O_RDWR)
    if descriptor is None:
        raise Refused(
            f"there is no lock file {path}: start the Gateway once, stop it and try again"
        )
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("another process holds the database lock") from None
        yield
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def provenance_lock(run: Path) -> Iterator[None]:
    """Hold the lock that each provenance key command holds.

    Such a command reads the database and then changes keys to match it, in
    more than one unit.
    """
    run.mkdir(mode=0o711, exist_ok=True)
    descriptor = os.open(run / "lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("a provenance key command is running") from None
        yield
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def damage_of(path: Path) -> Iterator[None]:
    """Report SQLite's "corrupt" and "not a database" as :class:`Damaged`.

    Everything else, a full disk and an I/O error among it, stays an error.
    """
    try:
        yield
    except sqlite3.DatabaseError as error:
        # sqlite3 raises the class itself for those two and a subclass for the rest.
        if type(error) is not sqlite3.DatabaseError:
            raise
        raise Damaged(f"{path} can't be read: {error}") from None


def inspect(path: Path) -> dict | None:
    """Check a database that is one file and return its mode binding."""
    with damage_of(path), contextlib.closing(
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
    if not row:
        return None
    profile, digest, epoch = row
    if not (isinstance(profile, str) and isinstance(digest, bytes) and isinstance(epoch, int)):
        raise Damaged(f"{path} has an execution mode that can't be read")
    return {"id": profile, "digest": digest.hex(), "binding_epoch": epoch}


def consolidate(copy: Path) -> dict | None:
    """Move what the side files of a private copy hold into it, then inspect it."""
    data = [plain_size(beside(copy, suffix)) for suffix in DATA_FILES]
    # SQLite would drop the side files of an empty database.
    if plain_size(copy) == 0 and any(data):
        raise Damaged(f"{copy} is empty and has side files")
    with damage_of(copy), contextlib.closing(
        sqlite3.connect(sqlite_uri(copy, "mode=rw"), uri=True, timeout=0)
    ) as store:
        store.execute("PRAGMA synchronous = FULL")
        store.execute("PRAGMA schema_version").fetchone()
        busy, logged, moved = store.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy or logged != moved:
            raise Refused(f"the side files of {copy} couldn't all be moved into it")
    for suffix in SIDE_FILES:
        remove(beside(copy, suffix))
    return inspect(copy)


def stage(database: Path, staging: Path, suffixes: tuple[str, ...]) -> dict[str, str]:
    """Copy the files of ``database`` that exist beside ``staging``; returns their digests."""
    copied = {}
    for suffix in suffixes:
        digest = copy_plain(beside(database, suffix), beside(staging, suffix))
        if digest is not None:
            copied[suffix] = digest
    for suffix in suffixes:
        if digest_of(beside(database, suffix)) != copied.get(suffix):
            raise Refused(f"{beside(database, suffix)} changed while it was copied")
    return copied


def timestamp() -> str:
    return f"{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%S.%fZ}"


def write_manifest(saved: Path, manifest: dict) -> None:
    """Put the manifest of ``saved`` in place, which goes before the file itself."""
    partial = saved.parent / PARTIAL_MANIFEST
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    write_new(partial, [text.encode()])
    move(partial, beside(saved, MANIFEST_SUFFIX))


def publish(host: Host, copy: Path, saved: Path, binding: dict | None, source: dict) -> None:
    """Give a checked copy its name, with its manifest."""
    sync_file(copy)
    manifest = {
        "format": FORMAT,
        "version": 1,
        "created": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "size": plain_size(copy),
        "sha256": digest_of(copy),
        "gateway_sha256": sha256(host.binary),
        "mode_profile": binding,
        "saved_from": source,
    }
    write_manifest(saved, manifest)
    try:
        move(copy, saved)
    except OSError:
        if not saved.exists():
            remove(beside(saved, MANIFEST_SUFFIX))
        raise


def read_plain(path: Path) -> str | None:
    descriptor = open_plain(path)
    if descriptor is None:
        return None
    with os.fdopen(descriptor, encoding="utf-8") as reader:
        return reader.read()


def read_manifest(backup: Path) -> dict:
    path = beside(backup, MANIFEST_SUFFIX)
    try:
        text = read_plain(path)
        if text is None:
            raise Refused(f"there is no manifest {path}")
        manifest = json.loads(text)
        known = (manifest["format"], manifest["version"]) == (FORMAT, 1)
        for name in ("created", "size", "sha256", "gateway_sha256", "mode_profile"):
            manifest[name]
    except (ValueError, KeyError, TypeError):
        known = False
    if not known:
        raise Refused(f"{path} isn't a manifest of this program")
    return manifest


def check_backup(backup: Path) -> dict:
    """The manifest of a backup that matches it and is whole."""
    size = plain_size(backup)
    if size is None:
        raise Refused(f"there is no backup {backup}")
    manifest = read_manifest(backup)
    if (size, digest_of(backup)) != (manifest["size"], manifest["sha256"]):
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
    database = state_database(host)
    if marker_of(database) is not None:
        raise Refused(f"a restore of {database} was interrupted: run restore again first")
    require_plain(database)
    if plain_size(database) is None:
        raise Refused(f"there is no database {database}")
    if not directory.is_dir():
        raise Refused(f"there is no directory {directory}")
    with store_lock(database):
        copy = directory / PARTIAL_COPY
        clear_partials(directory)
        require_space(host, directory, space_for_copy(database, 1))
        try:
            source = stage(database, copy, ("", *DATA_FILES))
            try:
                binding = consolidate(copy)
            except Damaged as damage:
                raise Damaged(f"{database} is damaged: {damage}") from None
            if binding is None:
                raise Refused(f"{database} has no execution mode: no Gateway has served it")
            saved = directory / f"gateway-{timestamp()}.db"
            publish(host, copy, saved, binding, source)
        finally:
            clear_partials(directory)
    return saved


def save_files(database: Path, copy: Path, saved: Path, present: dict[str, str]) -> None:
    """Save every file of a damaged database as it is."""
    files = stage(database, copy, ("", *SIDE_FILES))
    manifest = {"format": FILES_FORMAT, "version": 1, "saved_from": present, "files": files}
    write_manifest(saved, manifest)
    # The database goes last: with it the set is complete.
    for suffix in (*SIDE_FILES, ""):
        if suffix in files:
            move(beside(copy, suffix), beside(saved, suffix))


def save_present(host: Host, database: Path, present: dict[str, str]) -> Path:
    """Save the database that a restore is about to replace, in its directory."""
    directory = database.parent
    copy = directory / PARTIAL_COPY
    name = f"replaced-{timestamp()}"
    try:
        copied = stage(database, copy, ("", *DATA_FILES))
        if any(copied.get(suffix) != digest for suffix, digest in present.items()):
            raise Refused(f"{database} changed while it was copied")
        try:
            binding = consolidate(copy)
        except Damaged as damage:
            print(
                f"warning: {database} is damaged ({damage}): saving its files as they are",
                file=sys.stderr,
            )
            clear_partials(directory)
            saved = directory / f"{name}.damaged.db"
            save_files(database, copy, saved, present)
        else:
            saved = directory / f"{name}.db"
            # SQLite drops what it can't use of a side file, so keep each as it was.
            for suffix in present:
                if suffix:
                    found = beside(copy, FOUND + suffix)
                    copy_plain(beside(database, suffix), found)
                    move(found, beside(saved, FOUND + suffix))
            publish(host, copy, saved, binding, present)
    finally:
        clear_partials(directory)
        clear_unfinished_sets(directory)
    return saved


def whole_copy(saved: Path) -> dict | None:
    """The manifest of a ``replaced-*`` copy whose files are all as it says."""
    try:
        manifest = json.loads(read_plain(beside(saved, MANIFEST_SUFFIX)) or "")
        if manifest["format"] == FILES_FORMAT:
            files = manifest["files"]
        else:
            files = {"": manifest["sha256"]}
        whole = "" in files and all(
            digest_of(beside(saved, suffix)) == digest for suffix, digest in files.items()
        )
    except (Refused, OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return manifest if whole else None


def find_saved(database: Path, present: dict[str, str]) -> Path | None:
    """A whole ``replaced-*`` copy made from exactly what ``present`` digests."""
    for saved in sorted(database.parent.glob("replaced-*.db")):
        # A marker takes no other name.
        if not re.fullmatch(REPLACED, saved.name):
            continue
        manifest = whole_copy(saved)
        if manifest and manifest.get("saved_from") == present:
            return saved
    return None


def marked_copy(database: Path, marker: list[str]) -> Path:
    """The saved copy a marker names, if it is still what it was."""
    name, digest = marker[:2]
    saved = database.parent / name
    if whole_copy(saved) is None or digest_of(saved) != digest:
        raise Refused(
            f"{saved}, which holds the database from before, is missing or changed. To restore "
            f"without it, remove {database} and its side files by hand"
        )
    return saved


def place_marker(database: Path, saved: Path, backup: Path, manifest: dict) -> None:
    """Put a link that leads nowhere in place of ``database``, in one step."""
    parts = (MARKER, saved.name, digest_of(saved), backup.name, manifest["sha256"])
    partial = beside(database, MARKER_SUFFIX)
    remove(partial)
    os.symlink("/".join(parts), partial)
    move(partial, database)


def require_key_file(host: Host, without_resident_keys: bool) -> None:
    if plain_size(host.key_file) is not None:
        return
    if not without_resident_keys:
        raise Refused(
            f"there is no resident key file {host.key_file}, and this restore can't make "
            "it. If this host never had resident keys, or you restore them or start them "
            "again afterwards, add --without-resident-keys"
        )
    print("warning: restoring without a resident key file", file=sys.stderr)


def put_in_place(host: Host, backup: Path, manifest: dict, database: Path) -> Path | None:
    """Replace ``database`` by ``backup``; returns where the old one is saved.

    At every point the database is the old one with its side files, a link that
    leads nowhere beside a whole ``replaced-*`` copy, or the new one. Running
    the restore again finishes it.
    """
    directory = database.parent
    restoring = beside(database, RESTORING_SUFFIX)
    remove(restoring)
    clear_partials(directory)
    needed = manifest["size"] + MANIFEST_ROOM
    marker = marker_of(database)
    # A copy that a marker names is checked before anything of a set is removed.
    saved = marked_copy(database, marker) if marker else None
    clear_unfinished_sets(directory)
    present = {}
    if marker is not None:
        sync_directory(directory)
    else:
        present = data_digests(database)
        if present and "" not in present:
            files = ", ".join(str(beside(database, suffix)) for suffix in present)
            raise Refused(f"there is no database {database}, but there is {files}: move it away")
        if present == {"": manifest["sha256"]}:
            print("The database already is this backup: nothing to replace.")
            for suffix in SIDE_FILES:
                remove(beside(database, suffix))
            sync_directory(directory)
            return None
        saved = find_saved(database, present) if present else None
        if present and saved is None:
            needed += space_for_copy(database, 2)
    require_space(host, directory, needed)
    if present and saved is None:
        saved = save_present(host, database, present)
    host.reached("saved")
    try:
        if copy_plain(backup, restoring) != manifest["sha256"]:
            raise Refused(f"the copy of {backup} doesn't match its digest")
        host.reached("copied")
        if present:
            sync_directory(directory)
            place_marker(database, saved, backup, manifest)
        host.reached("marked")
        # A side file left beside another database would damage it.
        for suffix in SIDE_FILES:
            remove(beside(database, suffix))
        sync_directory(directory)
        host.reached("cleared")
        os.replace(restoring, database)
        host.reached("renamed")
        sync_directory(directory)
        if marker is not None:
            print(f"An interrupted restore of {marker[2]!r} is over: {backup} is restored.")
    finally:
        remove(restoring)
        remove(beside(database, MARKER_SUFFIX))
    return saved


def restore(host: Host, backup: Path, without_resident_keys: bool) -> Path | None:
    """Put ``backup`` in place of the stopped Gateway's database."""
    require_root(host)
    with provenance_lock(host.provenance_run):
        return restore_stopped(host, backup, without_resident_keys)


def restore_stopped(host: Host, backup: Path, without_resident_keys: bool) -> Path | None:
    """:func:`restore` once no provenance key command can start."""
    require_stopped(host)
    profile = serve_profile(host)
    host.become(host.user)
    require_key_file(host, without_resident_keys)
    database = state_database(host)
    require_plain(database, SIDE_FILES if marker_of(database) else ("", *SIDE_FILES))
    with store_lock(database):
        manifest = check_backup(backup)
        mode = manifest["mode_profile"]["id"]
        if mode != profile:
            raise Refused(f"the backup is of {mode} and {SERVE_UNIT} serves {profile}")
        saved = put_in_place(host, backup, manifest, database)
    report_restore(host, backup, manifest, database)
    return saved


def report_restore(host: Host, backup: Path, manifest: dict, database: Path) -> None:
    print(f"Restored {backup}, made {manifest['created']}. The Gateway is still stopped.")
    if manifest["gateway_sha256"] != sha256(host.binary):
        print(
            "Note: another program than the installed one made this backup. Never open a "
            "database with a program older than the one that last served it."
        )
    earlier = sorted(database.parent.glob("replaced-*.db"))
    if earlier:
        print("Copies of earlier databases, which can bring erased people back:")
        for saved in earlier:
            print(f"  {saved}")
    print(
        "Every erasure and consent withdrawal made after the backup is undone. With\n"
        "resident keys the Gateway asks for some of the erasures again, not for all.\n"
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
