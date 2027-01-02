#!/usr/bin/env python3
"""Test the database tool and the drill's refusals on throwaway databases, without root."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import re
import resource
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import drill_gateway_rollback as drill

tool = drill.tool
RUNBOOK = ROOT / "docs/gateway-operator-runbook.md"
METRICS = ROOT / "apps/piglor-gateway/src/telemetry/metrics.rs"
LOCAL = "gateway-mode-local-v1"
SECRET = b"secret-that-no-backup-may-hold"
BINDING_TABLE = """CREATE TABLE gateway_mode_binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    binding_epoch INTEGER NOT NULL CHECK (binding_epoch >= 1),
    profile_id TEXT NOT NULL,
    profile_digest BLOB NOT NULL CHECK (length(profile_digest) = 32))"""


def open_store(path: Path) -> contextlib.closing:
    return contextlib.closing(sqlite3.connect(path))


def make_database(path: Path, *rows: str, mode: str | None = LOCAL) -> None:
    with open_store(path) as store, store:
        store.execute("PRAGMA journal_mode=WAL")
        store.execute("CREATE TABLE notes (text TEXT)")
        store.executemany("INSERT INTO notes VALUES (?)", [(row,) for row in rows])
        if mode is not None:
            store.execute(BINDING_TABLE)
            store.execute(
                "INSERT INTO gateway_mode_binding VALUES (1, 1, ?, ?)", (mode, bytes(32))
            )


def add_row_and_crash(path: Path, row: str) -> None:
    """A writer that stops without closing, so the row is in the WAL alone."""
    child = os.fork()
    if child == 0:
        store = sqlite3.connect(path)
        store.execute("INSERT INTO notes VALUES (?)", (row,))
        store.commit()
        os._exit(0)
    os.waitpid(child, 0)


def rows(path: Path) -> list[str]:
    """The rows of a database, read from a copy so that reading changes nothing."""
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "copy.db"
        for suffix in ("", "-wal"):
            source = path.with_name(path.name + suffix)
            if source.exists():
                shutil.copyfile(source, copy.with_name(copy.name + suffix))
        with open_store(copy) as store:
            assert store.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            return sorted(row for (row,) in store.execute("SELECT text FROM notes"))


def contents(path: Path) -> bytes | None:
    return path.read_bytes() if path.exists() else None


def forked(run: Callable[[], int]) -> int:
    """The exit code of ``run`` in a child, which ends without any clean-up."""
    child = os.fork()
    if child == 0:
        os._exit(run())
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])


@contextlib.contextmanager
def failing(name: str, at: int, then: Callable[[], None]):
    """Call ``then`` in place of the ``at``-th use of ``os.<name>``; yields the count."""
    real = getattr(os, name)
    calls = [0]

    def call(*arguments, **options):
        calls[0] += 1
        if calls[0] == at:
            then()
        return real(*arguments, **options)

    with mock.patch.object(os, name, call):
        yield calls


def disk_full() -> None:
    raise OSError(errno.ENOSPC, "No space left on device")


def snapshot(directory: Path) -> dict[str, str]:
    return {
        str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


class Systemd:
    """The two ``systemctl`` answers that the tool reads."""

    def __init__(self) -> None:
        self.units = "piglor-gateway.service loaded inactive dead Piglor Gateway\n"
        self.profile = LOCAL

    def __call__(self, *arguments: str) -> str:
        if arguments[0] == "list-units":
            return self.units
        return (
            "{ path=/usr/bin/piglor-gateway ; argv[]=/usr/bin/piglor-gateway serve "
            f"--profile {self.profile} 127.0.0.1:8080 /var/lib/pigloros/gateway.db ; }}\n"
        )


class Installed(unittest.TestCase):
    """A stopped Gateway's files in a temporary directory."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "state"
        self.backups = self.base / "backups"
        credentials = self.base / "credstore.encrypted"
        for directory in (self.state, self.backups, credentials):
            directory.mkdir()
        self.database = self.state / "gateway.db"
        make_database(self.database, "kept")
        self.lock = self.state / "gateway.db.gateway-mode.lock"
        self.lock.touch()
        self.binary = self.base / "piglor-gateway"
        self.binary.write_bytes(b"program")
        self.key_file = self.state / "resident-keys.v1"
        self.key_file.write_bytes(SECRET + b" key")
        self.credential = credentials / "pigloros.resident-keys.cred"
        self.credential.write_bytes(SECRET + b" credential")
        self.systemd = Systemd()
        self.users: list[str] = []
        run = tempfile.TemporaryDirectory()
        self.addCleanup(run.cleanup)
        self.provenance_run = Path(run.name) / "piglor-provenance-keys"

    def host(self, **changes):
        facts = {
            "database": self.database,
            "key_file": self.key_file,
            "binary": self.binary,
            "euid": lambda: 0,
            "become": self.users.append,
            "systemctl": self.systemd,
            "provenance_run": self.provenance_run,
        }
        return tool.Host(**{**facts, **changes})

    def run_tool(self, *arguments, **changes) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = tool.main([str(argument) for argument in arguments], self.host(**changes))
        return status, output.getvalue()

    def passes(self, *arguments, **changes) -> str:
        status, output = self.run_tool(*arguments, **changes)
        self.assertEqual(status, 0, output)
        return output

    def refused(self, why: str, *arguments, **changes) -> None:
        """The command says ``why`` and no file is added, removed or changed."""
        before = snapshot(self.base)
        status, output = self.run_tool(*arguments, **changes)
        self.assertEqual(status, 1, output)
        self.assertIn(why, output)
        self.assertEqual(snapshot(self.base), before)

    def backup(self) -> Path:
        self.passes("back-up", self.backups)
        (backup,) = self.backups.glob("gateway-*.db")
        return backup

    def backup_then_more(self) -> Path:
        """A backup, then a row that only the present database has, in its WAL."""
        backup = self.backup()
        add_row_and_crash(self.database, "later")
        return backup

    def rewrite_manifest_digest(self, backup: Path) -> None:
        path = tool.beside(backup, tool.MANIFEST_SUFFIX)
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest.update(size=backup.stat().st_size, sha256=tool.sha256(backup))
        path.write_text(json.dumps(manifest), encoding="utf-8")


class BackUp(Installed):
    def test_one_private_database_and_its_manifest(self) -> None:
        backup = self.backup()
        manifest_path = tool.beside(backup, tool.MANIFEST_SUFFIX)
        self.assertEqual(sorted(self.backups.iterdir()), [backup, manifest_path])
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(manifest_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(rows(backup), ["kept"])
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["sha256"], tool.sha256(backup))
        self.assertEqual(manifest["gateway_sha256"], tool.sha256(self.binary))
        self.assertEqual(manifest["size"], backup.stat().st_size)
        self.assertEqual(
            manifest["mode_profile"], {"id": LOCAL, "digest": "00" * 32, "binding_epoch": 1}
        )

    def test_a_wal_left_by_a_crash_is_in_the_copy(self) -> None:
        add_row_and_crash(self.database, "in the WAL")
        self.assertGreater(tool.beside(self.database, "-wal").stat().st_size, 0)
        alone = self.base / "alone.db"
        shutil.copyfile(self.database, alone)
        self.assertEqual(rows(alone), ["kept"])
        self.assertEqual(rows(self.backup()), ["in the WAL", "kept"])

    def test_the_service_user_does_the_file_work(self) -> None:
        def become(user: str) -> None:
            self.users.append(user)
            self.assertEqual(list(self.backups.iterdir()), [])

        self.passes("back-up", self.backups, become=become)
        self.assertEqual(self.users, ["pigloros"])

    def test_check_needs_no_root(self) -> None:
        backup = self.backup()
        self.users.clear()
        self.assertIn(LOCAL, self.passes("check", backup, euid=lambda: 1000))
        self.assertEqual(self.users, [])
        self.passes("check", backup)
        self.assertEqual(self.users, ["pigloros"])

    def test_an_answer_of_systemctl_that_cannot_be_read_is_refused(self) -> None:
        for units in ("\n", "piglor-gateway.service loaded\n", "x y z w\n\n"):
            self.systemd.units = units
            self.refused("can't tell what runs", "back-up", self.backups)

    def test_an_execution_mode_of_the_wrong_type_is_refused(self) -> None:
        with open_store(self.database) as store, store:
            store.execute("UPDATE gateway_mode_binding SET profile_digest = ?", ("x" * 32,))
        self.refused("can't be read", "back-up", self.backups)

    def test_an_earlier_partial_manifest_is_removed(self) -> None:
        (self.backups / tool.PARTIAL_MANIFEST).write_text("half", encoding="utf-8")
        self.backup()
        self.assertFalse((self.backups / tool.PARTIAL_MANIFEST).exists())

    def test_the_copy_stays_in_wal_mode(self) -> None:
        self.assertEqual(self.backup().read_bytes()[18:20], b"\x02\x02")

    def test_refusals(self) -> None:
        self.refused("run this as root", "back-up", self.backups, euid=lambda: 1000)
        self.refused("no directory", "back-up", self.base / "absent")
        self.refused("bytes free", "back-up", self.backups, free_bytes=lambda _directory: 10)
        self.refused("no database", "back-up", self.backups, database=self.state / "other.db")

    def test_a_running_unit_is_refused(self) -> None:
        for state in ("active", "activating", "deactivating", "reloading"):
            self.systemd.units = (
                f"piglor-gateway-resident-keys-restore.service loaded {state} x Keys\n"
            )
            self.refused("piglor-gateway-resident-keys-restore", "back-up", self.backups)
        self.systemd.units = "piglor-gateway-trust-clock-reset.service loaded failed failed R\n"
        self.backup()

    def test_a_held_lock_is_refused(self) -> None:
        with tool.store_lock(self.database):
            self.refused("holds the database lock", "back-up", self.backups)

    def test_the_lock_file_is_never_made(self) -> None:
        self.lock.unlink()
        self.refused("start the Gateway once", "back-up", self.backups)

    def test_a_database_no_gateway_served_is_refused(self) -> None:
        self.database.unlink()
        make_database(self.database, "kept", mode=None)
        self.refused("no execution mode", "back-up", self.backups)

    def test_a_damaged_database_is_refused(self) -> None:
        self.database.write_bytes(b"not a database" * 400)
        self.refused("is damaged", "back-up", self.backups)

    def test_a_broken_reference_is_refused(self) -> None:
        with open_store(self.database) as store, store:
            store.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY)")
            store.execute("CREATE TABLE children (parent REFERENCES parents)")
            store.execute("INSERT INTO children VALUES (7)")
        status, output = self.run_tool("back-up", self.backups)
        self.assertEqual(status, 1, output)
        self.assertIn("damaged", output)
        self.assertEqual(list(self.backups.iterdir()), [])


class Restore(Installed):
    def test_puts_the_backup_back_and_keeps_the_present_database(self) -> None:
        backup = self.backup_then_more()
        output = self.passes("restore", backup)
        self.assertEqual(rows(self.database), ["kept"])
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o600)
        (saved,) = self.state.glob("replaced-*.db")
        self.assertEqual(rows(saved), ["kept", "later"])
        for suffix in (*tool.SIDE_FILES, tool.RESTORING_SUFFIX):
            self.assertFalse(tool.beside(self.database, suffix).exists(), suffix)
        self.assertIn("still stopped", output)
        self.assertIn(str(saved), output)
        self.assertNotIn("another program", output)

    def test_notes_a_backup_of_another_program(self) -> None:
        backup = self.backup()
        self.binary.write_bytes(b"older program")
        self.assertIn("another program", self.passes("restore", backup))

    def test_a_host_without_a_database(self) -> None:
        backup = self.backup()
        self.database.unlink()
        self.passes("restore", backup)
        self.assertEqual(rows(self.database), ["kept"])
        self.assertEqual(list(self.state.glob("replaced-*")), [])

    def test_a_damaged_present_database_is_saved_as_it_is(self) -> None:
        backup = self.backup()
        damaged = b"not a database" * 400
        self.database.write_bytes(damaged)
        self.assertIn("saving its files as they are", self.passes("restore", backup))
        (saved,) = self.state.glob("replaced-*.damaged.db")
        self.assertEqual(saved.read_bytes(), damaged)
        self.assertEqual(rows(self.database), ["kept"])

    def test_a_wrong_digest_is_refused(self) -> None:
        backup = self.backup_then_more()
        with backup.open("ab") as appended:
            appended.write(b"x")
        self.refused("size and digest", "restore", backup)
        self.refused("size and digest", "check", backup)

    def test_a_damaged_backup_is_refused(self) -> None:
        with open_store(self.database) as store, store:
            store.executemany("INSERT INTO notes VALUES (?)", [("x" * 500,)] * 100)
        backup = self.backup_then_more()
        damaged = bytearray(backup.read_bytes())
        damaged[4096:12288] = b"\xff" * 8192
        backup.write_bytes(damaged)
        # The manifest agrees with the file, so only the checks can tell.
        self.rewrite_manifest_digest(backup)
        for command in ("restore", "check"):
            status, output = self.run_tool(command, backup)
            self.assertEqual(status, 1, output)
            self.assertRegex(output, "integrity checks|can't be read")
        self.assertIn("later", rows(self.database))
        self.assertEqual(list(self.state.glob("replaced-*")), [])

    def test_another_mode_is_refused(self) -> None:
        backup = self.backup_then_more()
        self.systemd.profile = "gateway-mode-air-gapped-v1"
        self.refused("serves gateway-mode-air-gapped-v1", "restore", backup)

    def test_a_unit_without_a_profile_is_refused(self) -> None:
        backup = self.backup_then_more()
        self.refused("names no --profile", "restore", backup, systemctl=lambda *_arguments: "")

    def test_a_manifest_that_is_not_ours_is_refused(self) -> None:
        backup = self.backup_then_more()
        manifest = tool.beside(backup, tool.MANIFEST_SUFFIX)
        text = manifest.read_text(encoding="utf-8")
        for wrong in ("{", "[]", "{}", text.replace(tool.FORMAT, "another")):
            manifest.write_text(wrong, encoding="utf-8")
            self.refused("isn't a manifest", "restore", backup)
        manifest.unlink()
        self.refused("no manifest", "restore", backup)
        self.refused("no backup", "restore", self.base / "absent.db")

    def test_other_refusals(self) -> None:
        backup = self.backup_then_more()
        self.refused("run this as root", "restore", backup, euid=lambda: 1000)
        self.refused("bytes free", "restore", backup, free_bytes=lambda _directory: 10)
        self.systemd.units = "piglor-gateway.service loaded active running Piglor Gateway\n"
        self.refused("stop these first", "restore", backup)

    def test_a_held_lock_is_refused(self) -> None:
        backup = self.backup_then_more()
        with tool.store_lock(self.database):
            self.refused("holds the database lock", "restore", backup)

    def test_a_running_provenance_key_command_is_refused(self) -> None:
        backup = self.backup_then_more()
        with tool.provenance_lock(self.provenance_run):
            self.refused("a provenance key command is running", "restore", backup)

    def test_without_a_key_file_only_when_told(self) -> None:
        backup = self.backup_then_more()
        self.key_file.unlink()
        self.refused("--without-resident-keys", "restore", backup)
        output = self.passes("restore", "--without-resident-keys", backup)
        self.assertIn("asks for some of the erasures again, not for all", output)
        self.assertEqual(rows(self.database), ["kept"])

    def test_the_service_user_does_the_file_work(self) -> None:
        backup = self.backup_then_more()
        before = snapshot(self.base)

        def become(user: str) -> None:
            self.users.append(user)
            self.assertEqual(snapshot(self.base), before)

        self.users.clear()
        self.passes("restore", backup, become=become)
        self.assertEqual(self.users, ["pigloros"])

    def test_a_stop_after_any_step_keeps_the_old_rows_and_a_second_run_finishes(self) -> None:
        backup = self.backup()
        for step in ("saved", "copied", "marked", "cleared", "renamed"):
            with self.subTest(step):
                # One row in the database file itself, so that it differs from the backup.
                with open_store(self.database) as store, store:
                    store.execute("INSERT INTO notes VALUES (?)", (f"{step} closed",))
                add_row_and_crash(self.database, step)
                present = rows(self.database)
                earlier = set(self.state.glob("replaced-*.db"))
                self.stop_after(step, backup)
                (saved,) = set(self.state.glob("replaced-*.db")) - earlier
                self.assertEqual(rows(saved), present)
                if step in ("saved", "copied"):
                    self.assertEqual(rows(self.database), present)
                elif step == "renamed":
                    self.assertEqual(rows(self.database), ["kept"])
                else:
                    self.assert_unopenable()
                self.assertIn(str(saved), self.passes("restore", backup))
                self.assertEqual(rows(self.database), ["kept"])
                self.assertEqual(len(set(self.state.glob("replaced-*.db")) - earlier), 1)
                self.assert_no_leftovers()

    def stop_after(self, step: str, backup: Path) -> None:
        def reached(done: str) -> None:
            if done == step:
                os._exit(7)

        self.assertEqual(forked(lambda: self.run_tool("restore", backup, reached=reached)[0]), 7)

    def assert_unopenable(self) -> None:
        """SQLite, opening the database as the Gateway does, fails and makes nothing."""
        before = sorted(self.state.iterdir())
        with self.assertRaises(sqlite3.Error):
            with open_store(self.database) as store:
                store.execute("PRAGMA journal_mode=WAL")
        self.assertEqual(sorted(self.state.iterdir()), before)
        self.assertTrue(self.database.is_symlink())

    def assert_no_leftovers(self) -> None:
        self.assertFalse(self.database.is_symlink())
        for pattern in (".gateway-backup.*", "*.restoring", "*.marker.partial"):
            self.assertEqual(list(self.state.glob(pattern)), [], pattern)
        for suffix in tool.SIDE_FILES:
            self.assertFalse(tool.beside(self.database, suffix).exists(), suffix)

    def take(self) -> Path:
        """One more backup."""
        earlier = set(self.backups.glob("gateway-*.db"))
        self.passes("back-up", self.backups)
        (backup,) = set(self.backups.glob("gateway-*.db")) - earlier
        return backup

    def add_row(self, row: str) -> None:
        with open_store(self.database) as store, store:
            store.execute("INSERT INTO notes VALUES (?)", (row,))

    def test_every_database_that_a_restore_replaces_is_saved(self) -> None:
        first = self.take()
        self.add_row("b")
        second = self.take()
        self.add_row("c")
        third = self.take()

        def restore(backup: Path) -> None:
            old = rows(self.database)
            self.passes("restore", backup)
            self.assertIn(old, [rows(path) for path in self.state.glob("replaced-*.db")])

        restore(first)
        add_row_and_crash(self.database, "written")
        restore(second)
        restore(first)
        restore(third)

    def test_a_second_run_with_another_backup_finishes_the_first(self) -> None:
        backup = self.backup_then_more()
        other = self.take()
        self.add_row("latest")
        self.stop_after("marked", backup)
        output = self.passes("restore", other)
        self.assertIn(f"restore of '{backup.name}' is over: {other} is restored", output)
        self.assertEqual(rows(self.database), ["kept", "later"])
        (saved,) = self.state.glob("replaced-*.db")
        self.assertEqual(rows(saved), ["kept", "later", "latest"])

    def test_an_interrupted_restore_is_not_called_over_before_it_is(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("marked", backup)
        # The only rename left is the last one.
        with failing("replace", 1, disk_full):
            status, output = self.run_tool("restore", backup)
        self.assertEqual(status, 1, output)
        self.assertNotIn("is over", output)
        self.assertIn("is over", self.passes("restore", backup))

    def test_a_copy_of_another_name_is_not_reused(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("saved", backup)
        (saved,) = self.state.glob("replaced-*.db")
        renamed = self.state / "replaced-mine.db"
        saved.rename(renamed)
        tool.beside(saved, tool.MANIFEST_SUFFIX).rename(
            tool.beside(renamed, tool.MANIFEST_SUFFIX)
        )
        self.stop_after("marked", backup)
        self.assertNotIn(renamed.name, os.readlink(self.database))
        self.passes("restore", backup)
        self.assertEqual(rows(renamed), ["kept", "later"])

    def test_a_rollback_in_the_runbook_order_records_the_newer_program(self) -> None:
        older = self.binary.read_bytes()
        backup = self.backup_then_more()
        # The newer program served since the backup and is installed during the restore.
        self.binary.write_bytes(b"newer program")
        newer = tool.sha256(self.binary)
        self.assertIn("another program", self.passes("restore", backup))
        (saved,) = self.state.glob("replaced-*.db")
        manifest = json.loads(tool.beside(saved, tool.MANIFEST_SUFFIX).read_text("utf-8"))
        self.assertEqual(manifest["gateway_sha256"], newer)
        self.binary.write_bytes(older)
        self.assertIn("another program", self.passes("restore", saved))

    def test_the_saved_copy_can_be_put_back_after_a_stop(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("cleared", backup)
        (saved,) = self.state.glob("replaced-*.db")
        self.passes("restore", saved)
        self.assertEqual(rows(self.database), ["kept", "later"])
        self.assert_no_leftovers()

    def test_back_up_refuses_an_interrupted_restore(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("marked", backup)
        self.refused("run restore again", "back-up", self.backups)

    def test_a_marker_is_not_trusted(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("marked", backup)
        (saved,) = self.state.glob("replaced-*.db")
        target = os.readlink(self.database)
        digest = tool.digest_of(saved)
        # What the stopped run left half done; a second run removes it first.
        tool.beside(self.database, tool.RESTORING_SUFFIX).unlink()

        def relink(to: str) -> None:
            self.database.unlink()
            self.database.symlink_to(to)

        for wrong in (
            "elsewhere",
            target.replace(saved.name, "gateway.db"),
            target.replace(saved.name, ".."),
            target.replace("restore-interrupted", "another"),
            target + "/more",
        ):
            with self.subTest(wrong):
                relink(wrong)
                self.refused("is a symbolic link", "restore", backup)
        relink(target.replace(digest, "0" * 64))
        self.refused("missing or changed", "restore", backup)
        relink(target)
        saved.write_bytes(saved.read_bytes() + b"x")
        self.refused("missing or changed", "restore", backup)
        saved.unlink()
        self.refused("missing or changed", "restore", backup)

    def test_an_already_restored_database_is_cleaned_up_and_the_copies_named(self) -> None:
        backup = self.backup_then_more()
        self.passes("restore", backup)
        (saved,) = self.state.glob("replaced-*.db")
        for suffix in tool.SIDE_FILES:
            tool.beside(self.database, suffix).touch()
        output = self.passes("restore", backup)
        self.assertIn("already is this backup", output)
        self.assertIn(str(saved), output)
        self.assert_no_leftovers()

    def test_only_the_files_of_an_unfinished_set_are_removed(self) -> None:
        backup = self.backup_then_more()
        unfinished = self.state / "replaced-20260101T000000.000000Z.db"
        damaged = self.state / "replaced-20260102T000000.000000Z.damaged.db"
        removed = [
            tool.beside(unfinished, tool.MANIFEST_SUFFIX),
            tool.beside(unfinished, ".found-wal"),
            tool.beside(damaged, "-wal"),
            tool.beside(damaged, tool.MANIFEST_SUFFIX),
        ]
        complete = self.state / "replaced-20260103T000000.000000Z.db"
        kept = [
            complete,
            tool.beside(complete, tool.MANIFEST_SUFFIX),
            tool.beside(complete, ".found-wal"),
            tool.beside(unfinished, ".gz"),
        ]
        for path in (*removed, *kept):
            path.write_bytes(b"part")
        self.passes("restore", backup)
        self.assertEqual([path for path in removed if path.exists()], [])
        self.assertEqual([path.read_bytes() for path in kept], [b"part"] * len(kept))

    def test_an_earlier_copy_that_changed_is_kept_and_not_reused(self) -> None:
        backup = self.backup_then_more()
        self.stop_after("saved", backup)
        (first,) = self.state.glob("replaced-*.db")
        first.write_bytes(first.read_bytes() + b"x")
        changed = first.read_bytes()
        self.assertNotIn("already saved", self.passes("restore", backup))
        second = sorted(self.state.glob("replaced-*.db"))[1]
        self.assertEqual(rows(second), ["kept", "later"])
        self.assertEqual(first.read_bytes(), changed)

    def test_the_side_files_are_also_kept_as_they_were(self) -> None:
        backup = self.backup_then_more()
        wal = tool.beside(self.database, "-wal").read_bytes()
        self.passes("restore", backup)
        (found,) = self.state.glob("replaced-*.db.found-wal")
        self.assertEqual(found.read_bytes(), wal)

    def test_side_files_without_a_database_are_refused(self) -> None:
        backup = self.backup_then_more()
        self.database.unlink()
        self.refused("move it away", "restore", backup)

    def test_a_damaged_database_is_saved_with_every_side_file(self) -> None:
        backup = self.backup()
        damaged = {
            suffix: f"damaged{suffix} ".encode() * 400 for suffix in ("", *tool.SIDE_FILES)
        }
        for suffix, content in damaged.items():
            tool.beside(self.database, suffix).write_bytes(content)
        self.assertIn("saving its files as they are", self.passes("restore", backup))
        (saved,) = self.state.glob("replaced-*.damaged.db")
        for suffix, content in damaged.items():
            self.assertEqual(tool.beside(saved, suffix).read_bytes(), content, suffix)
        self.assertEqual(rows(self.database), ["kept"])
        self.assert_no_leftovers()

    def test_an_empty_database_with_a_wal_is_saved_as_it_is(self) -> None:
        backup = self.backup()
        self.database.write_bytes(b"")
        tool.beside(self.database, "-wal").write_bytes(b"committed rows" * 100)
        self.passes("restore", backup)
        (saved,) = self.state.glob("replaced-*.damaged.db")
        self.assertEqual(tool.beside(saved, "-wal").read_bytes(), b"committed rows" * 100)

    def test_a_disk_error_while_taking_in_the_wal_changes_nothing(self) -> None:
        with open_store(self.database) as store, store:
            store.executemany("INSERT INTO notes VALUES (?)", [("a" * 1000,)] * 400)
        backup = self.backup()
        for number in range(3):
            add_row_and_crash(self.database, f"{number}" * 60000)
        wal = tool.beside(self.database, "-wal")
        # Room for both copies, and too little for the database with its WAL in it.
        limit = max(self.database.stat().st_size, wal.stat().st_size) + 8192
        before = (self.database.read_bytes(), wal.read_bytes())

        def run() -> int:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
            status, output = self.run_tool("restore", backup)
            return 3 if status == 1 and "warning" not in output else 4

        self.assertEqual(forked(run), 3)
        self.assertEqual((self.database.read_bytes(), wal.read_bytes()), before)
        self.assertEqual(list(self.state.glob("replaced-*")), [])
        self.assertEqual(list(self.state.glob(".gateway-backup.*")), [])

    def test_a_database_that_changes_while_it_is_copied_is_refused(self) -> None:
        backup = self.backup()

        def grow() -> None:
            with self.database.open("ab") as database:
                database.write(b"another writer")

        for command, argument in (("back-up", self.backups), ("restore", backup)):
            with self.subTest(command), failing("fsync", 1, grow):
                status, output = self.run_tool(command, argument)
                self.assertEqual(status, 1, output)
                self.assertIn("changed while it was copied", output)
        self.assertEqual(list(self.state.glob("replaced-*")), [])

    def test_side_files_that_stay_busy_are_refused(self) -> None:
        with open_store(self.database) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT * FROM notes").fetchall()
            with open_store(self.database) as writer, writer:
                writer.execute("INSERT INTO notes VALUES ('later')")
            with self.assertRaisesRegex(tool.Refused, "couldn't all be moved"):
                tool.consolidate(self.database)
            self.assertGreater(tool.beside(self.database, "-wal").stat().st_size, 0)


class Faults(Installed):
    """A full disk, and a power cut, at each call that writes."""

    # The rows before a restore, and those of the backup.
    OLD = ["closed", "kept", "later"]
    NEW = ["kept"]

    def fresh(self) -> Path:
        """A backup, then a row in the database file and one in its WAL alone."""
        for directory in (self.state, self.backups):
            shutil.rmtree(directory)
            directory.mkdir()
        make_database(self.database, "kept")
        self.lock.touch()
        self.key_file.write_bytes(SECRET)
        backup = self.backup()
        with open_store(self.database) as store, store:
            store.execute("INSERT INTO notes VALUES ('closed')")
        add_row_and_crash(self.database, "later")
        return backup

    def uses(self, name: str, command: str, argument: Path) -> int:
        with failing(name, 0, disk_full) as calls:
            self.passes(command, argument)
        return calls[0]

    def copies(self) -> list[list[str]]:
        return [rows(path) for path in self.state.glob("replaced-*.db")]

    def assert_old_or_new_or_unopenable(self) -> None:
        if self.database.is_symlink():
            before = sorted(self.state.iterdir())
            with self.assertRaises(sqlite3.Error):
                with open_store(self.database) as store:
                    store.execute("PRAGMA journal_mode=WAL")
            self.assertEqual(sorted(self.state.iterdir()), before)
        else:
            present = rows(self.database)
            self.assertIn(present, (self.OLD, self.NEW))
            if present == self.OLD:
                return
        self.assertIn(self.OLD, self.copies())

    def assert_a_second_run_finishes(self, backup: Path) -> None:
        self.passes("restore", backup)
        self.assertFalse(self.database.is_symlink())
        for suffix in (*tool.SIDE_FILES, tool.RESTORING_SUFFIX, tool.MARKER_SUFFIX):
            self.assertFalse(tool.beside(self.database, suffix).exists(), suffix)
        self.assertEqual(rows(self.database), self.NEW)
        self.assertIn(self.OLD, self.copies())
        self.assertEqual(list(self.state.glob(".gateway-backup.*")), [])
        self.assert_no_unfinished_set()

    def assert_no_unfinished_set(self) -> None:
        for path in self.state.glob("replaced-*"):
            database = path.name[: path.name.index(".db") + 3]
            self.assertTrue((self.state / database).exists(), path.name)

    def test_a_full_disk_in_a_restore(self) -> None:
        for name in ("write", "fsync", "replace", "symlink"):
            count = self.uses(name, "restore", self.fresh())
            self.assertGreaterEqual(count, 1, name)
            for at in range(1, count + 1):
                with self.subTest(name=name, at=at):
                    backup = self.fresh()
                    with failing(name, at, disk_full):
                        status, output = self.run_tool("restore", backup)
                    self.assertEqual(status, 1, output)
                    self.assertIn("No space left", output)
                    self.assertEqual(list(self.state.glob(".gateway-backup.*")), [])
                    self.assert_no_unfinished_set()
                    self.assert_old_or_new_or_unopenable()
                    self.assert_a_second_run_finishes(backup)

    def test_a_power_cut_in_a_restore(self) -> None:
        for name in ("write", "fsync", "replace", "symlink", "unlink"):
            count = self.uses(name, "restore", self.fresh())
            for at in range(1, count + 1):
                with self.subTest(name=name, at=at):
                    backup = self.fresh()
                    with failing(name, at, lambda: os._exit(7)):
                        code = forked(lambda: self.run_tool("restore", backup)[0])
                    self.assertEqual(code, 7)
                    self.assert_old_or_new_or_unopenable()
                    self.assert_a_second_run_finishes(backup)

    def test_a_stop_while_saving_a_damaged_database(self) -> None:
        damaged = {suffix: f"damaged{suffix} ".encode() * 400 for suffix in ("", *tool.SIDE_FILES)}

        def spoil() -> Path:
            backup = self.fresh()
            for suffix, content in damaged.items():
                tool.beside(self.database, suffix).write_bytes(content)
            return backup

        def whole_sets() -> int:
            sets = list(self.state.glob("replaced-*.damaged.db"))
            for saved in sets:
                for suffix, content in damaged.items():
                    self.assertEqual(tool.beside(saved, suffix).read_bytes(), content, suffix)
            return len(sets)

        for name in ("write", "fsync", "replace", "symlink", "unlink"):
            backup = spoil()
            count = self.uses(name, "restore", backup)
            for at in range(1, count + 1):
                with self.subTest(name=name, at=at):
                    backup = spoil()
                    with failing(name, at, lambda: os._exit(7)):
                        code = forked(lambda: self.run_tool("restore", backup)[0])
                    self.assertEqual(code, 7)
                    if contents(self.database) == damaged[""]:
                        for suffix, content in damaged.items():
                            old = tool.beside(self.database, suffix)
                            self.assertEqual(contents(old), content, suffix)
                    else:
                        self.assertGreaterEqual(whole_sets(), 1)
                    self.passes("restore", backup)
                    self.assertGreaterEqual(whole_sets(), 1)
                    self.assertEqual(rows(self.database), ["kept"])

    def test_a_full_disk_in_a_back_up(self) -> None:
        for name in ("write", "fsync", "replace"):
            self.fresh()
            target = self.base / "more"
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir()
            count = self.uses(name, "back-up", target)
            for at in range(1, count + 1):
                with self.subTest(name=name, at=at):
                    shutil.rmtree(target)
                    target.mkdir()
                    present = snapshot(self.state)
                    with failing(name, at, disk_full):
                        status, output = self.run_tool("back-up", target)
                    self.assertEqual(status, 1, output)
                    self.assertEqual(snapshot(self.state), present)
                    self.assertEqual(list(target.glob(".gateway-backup.*")), [])
                    for backup in target.glob("gateway-*.db"):
                        self.passes("check", backup)


class Links(Installed):
    """A link, a second name or a pipe in place of a file is refused and not followed."""

    def assert_refused_in_place_of(self, path: Path, *commands: str) -> None:
        backup = self.backups / "good.db"
        if not backup.exists():
            made = self.backup()
            made.rename(backup)
            tool.beside(made, tool.MANIFEST_SUFFIX).rename(
                tool.beside(backup, tool.MANIFEST_SUFFIX)
            )
        arguments = {"back-up": self.backups, "restore": backup, "check": backup}
        original = contents(path)
        plants = {
            "symbolic link": lambda: path.symlink_to(self.credential),
            "one name": lambda: path.hardlink_to(self.credential),
            "ordinary file": lambda: os.mkfifo(path),
        }
        for why, plant in plants.items():
            for command in commands:
                with self.subTest(why=why, command=command):
                    path.unlink(missing_ok=True)
                    plant()
                    self.refused(why, command, arguments[command])
                    path.unlink()
        if original is not None:
            path.write_bytes(original)

    def test_the_database(self) -> None:
        self.assert_refused_in_place_of(self.database, "back-up", "restore")

    def test_the_wal(self) -> None:
        self.assert_refused_in_place_of(tool.beside(self.database, "-wal"), "back-up", "restore")

    def test_the_shared_memory_file(self) -> None:
        self.assert_refused_in_place_of(tool.beside(self.database, "-shm"), "back-up", "restore")

    def test_the_journal(self) -> None:
        journal = tool.beside(self.database, "-journal")
        self.assert_refused_in_place_of(journal, "back-up", "restore")

    def test_the_lock_file(self) -> None:
        self.assert_refused_in_place_of(self.lock, "back-up", "restore")

    def test_the_key_file(self) -> None:
        self.assert_refused_in_place_of(self.key_file, "restore")

    def test_the_backup(self) -> None:
        self.assert_refused_in_place_of(self.backups / "good.db", "restore", "check")

    def test_the_manifest(self) -> None:
        manifest = tool.beside(self.backups / "good.db", tool.MANIFEST_SUFFIX)
        self.assert_refused_in_place_of(manifest, "restore", "check")

    def test_a_link_in_place_of_a_copy_in_progress_is_not_written_through(self) -> None:
        backup = self.backup_then_more()
        for name in (".gateway-backup.partial", "gateway.db.restoring"):
            (self.state / name).symlink_to(self.key_file)
        self.passes("restore", backup)
        self.assertEqual(self.key_file.read_bytes(), SECRET + b" key")


class Secrets(Installed):
    def test_no_key_file_or_credential_is_copied(self) -> None:
        backup = self.backup_then_more()
        self.passes("restore", backup)
        holding = [
            path
            for path in sorted(self.base.rglob("*"))
            if path.is_file() and SECRET in path.read_bytes()
        ]
        self.assertEqual(holding, sorted([self.key_file, self.credential]))
        self.assertEqual(self.key_file.read_bytes(), SECRET + b" key")
        self.assertEqual(self.credential.read_bytes(), SECRET + b" credential")


class InstalledHost(unittest.TestCase):
    def test_the_defaults_are_the_installed_host(self) -> None:
        host = tool.Host()
        self.assertEqual(host.database, Path("/var/lib/pigloros/gateway.db"))
        self.assertEqual(host.key_file, Path("/var/lib/pigloros/resident-keys.v1"))
        self.assertEqual(host.binary, Path("/usr/bin/piglor-gateway"))
        self.assertEqual(host.user, "pigloros")
        self.assertIs(host.euid, os.geteuid)
        self.assertIs(host.become, tool.become)
        self.assertIs(host.systemctl, tool.systemctl)

    def test_systemctl_takes_nothing_from_the_caller(self) -> None:
        done = subprocess.CompletedProcess([], 0, "answer", "")
        with mock.patch.object(tool.subprocess, "run", return_value=done) as run:
            self.assertEqual(tool.systemctl("show", "unit"), "answer")
        self.assertEqual(run.call_args.args[0], ["/usr/bin/systemctl", "show", "unit"])
        self.assertEqual(run.call_args.kwargs["env"], {"PATH": "/usr/bin:/bin"})
        done.returncode = 1
        with mock.patch.object(tool.subprocess, "run", return_value=done):
            with self.assertRaises(tool.Refused):
                tool.systemctl("show")

    def test_becoming_the_user_gives_up_every_group_first(self) -> None:
        calls = mock.Mock()
        calls.getpwnam.return_value = mock.Mock(pw_uid=991, pw_gid=992)
        calls.getpwnam.return_value.pw_dir = "/var/lib/pigloros"
        environment = {"TMPDIR": "/elsewhere", "SQLITE_TMPDIR": "/elsewhere", "USER": "root"}
        with mock.patch.dict(os.environ, environment), mock.patch.object(
            tool.pwd, "getpwnam", calls.getpwnam
        ), mock.patch.multiple(
            tool.os,
            setgroups=calls.setgroups,
            setgid=calls.setgid,
            setuid=calls.setuid,
            umask=calls.umask,
        ):
            tool.become("pigloros")
            self.assertEqual(
                dict(os.environ),
                {
                    "HOME": "/var/lib/pigloros",
                    "LOGNAME": "pigloros",
                    "PATH": "/usr/bin:/bin",
                    "USER": "pigloros",
                },
            )
        self.assertEqual(
            calls.mock_calls,
            [
                mock.call.getpwnam("pigloros"),
                mock.call.setgroups([]),
                mock.call.setgid(992),
                mock.call.setuid(991),
                mock.call.umask(0o077),
            ],
        )


def systemctl_answers(**answers):
    """A ``subprocess.run`` that answers each listing with (status, output, complaint)."""

    def run(command: list, **_options):
        status, output, complaint = answers.get(
            command[1].replace("-", "_"), (1 if command[1] == "list-unit-files" else 0, "", "")
        )
        return subprocess.CompletedProcess(command, status, output, complaint)

    return run


class Drill(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()

    def test_an_empty_directory_on_a_bare_host_is_accepted(self) -> None:
        drill.require_bare_host(systemctl_answers(), (self.work / "absent",))
        drill.require_throwaway(self.work)
        drill.require_throwaway(self.work / "new")

    def test_a_real_directory_is_refused(self) -> None:
        (self.work / "gateway.db").touch()
        for work in (self.work, Path("/var/lib/pigloros"), Path("/var/lib/pigloros/drill")):
            with self.subTest(work=work):
                with self.assertRaises(drill.DrillError):
                    drill.require_throwaway(work)

    def test_a_host_that_has_or_may_have_a_gateway_is_refused(self) -> None:
        unit = "piglor-gateway.service enabled enabled\n"
        running = "piglor-gateway-x.service loaded active running x\n"
        hosts = {
            "unit file": {"list_unit_files": (0, unit, "")},
            "transient unit": {"list_units": (0, running, "")},
            "unit files unknown": {"list_unit_files": (1, "", "Failed to connect to bus")},
            "units unknown": {"list_units": (1, "", "")},
        }
        for name, answers in hosts.items():
            with self.subTest(name), self.assertRaises(drill.DrillError):
                drill.require_bare_host(systemctl_answers(**answers), ())
        (self.work / "a-file").touch()
        for state in (self.work, self.work / "a-file/below"):
            with self.subTest(state=state), self.assertRaises(drill.DrillError):
                drill.require_bare_host(systemctl_answers(), (state,))
        self.assertEqual(
            drill.INSTALL_STATE,
            (Path("/var/lib/pigloros"), Path("/var/lib/pigloros-owner-store")),
        )

    def test_a_refused_host_runs_nothing(self) -> None:
        def bare_host() -> None:
            raise drill.DrillError("not bare")

        program = self.work / "program"
        program.touch()
        with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(drill, "rehearse") as run:
            status = drill.main([str(program)] * 3, bare_host=bare_host)
        self.assertEqual(status, 1)
        run.assert_not_called()

    def test_a_failed_step_stops_every_later_claim(self) -> None:
        program = self.work / "program"
        program.touch()
        steps = tuple(
            (name, lambda _rehearsal, passed=passed: (passed, {}))
            for name, passed in (("one", True), ("two", False), ("three", True))
        )
        with mock.patch.object(drill, "STEPS", steps):
            report = drill.rehearse(program, program, self.work / "work", None)
        self.assertEqual([step["result"] for step in report["steps"]], ["pass", "fail", "skipped"])
        self.assertIsNone(report["writes_lost"])
        self.assertEqual(report["prior_program_on_upgraded_database"], "skipped")

    def test_what_shows_that_a_later_write_is_gone(self) -> None:
        for events, preference, passed in (
            (404, 404, True),
            (503, 404, True),
            (503, 503, False),
            (500, 404, False),
            (200, 404, False),
        ):
            client = mock.Mock()
            later = {
                "/events": {"status": events, "sha256": ""},
                "/preference": {"status": preference, "sha256": ""},
            }
            client.answers.side_effect = [{}, later]
            client.request.return_value = (400, b'{"code": "unsupported-version"}')
            work = self.work / f"{events}-{preference}"
            rehearsal = drill.Rehearsal(self.work, self.work, work, None)
            rehearsal.kept, rehearsal.added, rehearsal.before = [], [], {}
            served = mock.Mock(return_value=contextlib.nullcontext(client))
            with self.subTest(work.name), mock.patch.object(drill, "serving", served):
                self.assertEqual(rehearsal.prior_serves_restored()[0], passed)


class Runbook(unittest.TestCase):
    def test_every_metric_is_in_the_runbook(self) -> None:
        name = re.compile(r"piglor_[a-z0-9_]+")
        written = set(name.findall(METRICS.read_text(encoding="utf-8")))
        self.assertIn("piglor_unavailable_total", written)
        explained = set(name.findall(RUNBOOK.read_text(encoding="utf-8")))
        self.assertEqual(written - explained, set())


if __name__ == "__main__":
    unittest.main()
