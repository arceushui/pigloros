#!/usr/bin/env python3
"""Test the database tool and the drill's refusals on throwaway databases, without root."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import drill_gateway_rollback as drill

ROOT = Path(__file__).resolve().parents[1]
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

    def host(self, **changes):
        facts = {
            "database": self.database,
            "key_file": self.key_file,
            "binary": self.binary,
            "euid": lambda: 0,
            "become": self.users.append,
            "systemctl": self.systemd,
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
        self.assertGreater(tool.size_of(tool.beside(self.database, "-wal")), 0)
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
        self.refused("can't be copied", "back-up", self.backups)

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

    def test_without_a_key_file_only_when_told(self) -> None:
        backup = self.backup_then_more()
        self.key_file.unlink()
        self.refused("--without-resident-keys", "restore", backup)
        output = self.passes("restore", "--without-resident-keys", backup)
        self.assertIn("nothing notices", output)
        self.assertEqual(rows(self.database), ["kept"])

    def test_a_stop_after_any_step_leaves_a_whole_database(self) -> None:
        backup = self.backup()
        steps = ("saved", "copied", "cleared", "renamed")
        for step in steps:
            with self.subTest(step):
                add_row_and_crash(self.database, step)
                present = rows(self.database)
                self.stop_after(step, backup)
                expected = ["kept"] if step == "renamed" else present
                self.assertEqual(rows(self.database), expected)
                self.passes("restore", backup)
                self.assertEqual(rows(self.database), ["kept"])
                for pattern in ("*.partial", "*.restoring", "gateway.db-*"):
                    self.assertEqual(list(self.state.glob(pattern)), [], pattern)

    def stop_after(self, step: str, backup: Path) -> None:
        """Restore in a child that ends at once after ``step``, with no clean-up."""

        def reached(done: str) -> None:
            if done == step:
                os._exit(7)

        child = os.fork()
        if child == 0:
            self.run_tool("restore", backup, reached=reached)
            os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 7)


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

    def test_becoming_the_user_gives_up_every_group_first(self) -> None:
        calls = mock.Mock()
        calls.getpwnam.return_value = mock.Mock(pw_uid=991, pw_gid=992)
        with mock.patch.object(tool.pwd, "getpwnam", calls.getpwnam), mock.patch.multiple(
            tool.os,
            setgroups=calls.setgroups,
            setgid=calls.setgid,
            setuid=calls.setuid,
            umask=calls.umask,
        ):
            tool.become("pigloros")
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


class Drill(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def test_an_empty_directory_on_a_bare_host_is_accepted(self) -> None:
        drill.require_throwaway(self.work, "")
        drill.require_throwaway(self.work / "new", "")

    def test_a_real_install_is_refused(self) -> None:
        (self.work / "gateway.db").touch()
        for work, units in (
            (self.work, ""),
            (Path("/var/lib/pigloros"), ""),
            (Path("/var/lib/pigloros/drill"), ""),
            (self.work / "new", "piglor-gateway.service enabled enabled"),
        ):
            with self.subTest(work=work, units=units):
                with self.assertRaises(drill.DrillError):
                    drill.require_throwaway(work, units)


class Runbook(unittest.TestCase):
    def test_every_metric_is_in_the_runbook(self) -> None:
        name = re.compile(r"piglor_[a-z0-9_]+")
        written = set(name.findall(METRICS.read_text(encoding="utf-8")))
        self.assertIn("piglor_unavailable_total", written)
        explained = set(name.findall(RUNBOOK.read_text(encoding="utf-8")))
        self.assertEqual(written - explained, set())


if __name__ == "__main__":
    unittest.main()
