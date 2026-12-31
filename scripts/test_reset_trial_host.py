#!/usr/bin/env python3
"""Tests for `reset_trial_host.py`, on a made-up host."""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import reset_trial_host as reset
from test_epf1_budget_tool import (
    KEY_FILE_ID,
    OTHER_KEY_FILE_ID,
    OTHER_PRINCIPAL,
    authority_state,
    copy_of,
    grant,
    note_key_files,
    provision,
)

ROOT = Path(__file__).resolve().parent.parent
COPY = "/mnt/keys/gateway/resident-keys.v1.copy"
MARK = "/mnt/keys/gateway/resident-keys.v1.place"
ANCHOR = 'policy_id = "trial"\noperator_public_key = "aa"\ndeployment_scope = "local"\n'
PRINCIPAL = (
    f'principal_id = "{reset.TRIAL_PRINCIPAL}"\n'
    f'actor_entity_ids = ["{reset.TRIAL_ACTORS[0]}"]\n'
)


class FakeHost(reset.Host):
    """Credentials hold their plain text; systemd answers from fields."""

    root_user = True
    units = ""
    failing: str | None = None
    attached = True
    status = "Checking key: made-up\n"
    status_code = 0

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.ran: list[tuple[str, ...]] = []

    def is_root(self) -> bool:
        return self.root_user

    def run(self, *command: str) -> tuple[int, str, str]:
        self.ran.append(command)
        if self.failing in command:
            return 1, "", "made-up failure\n"
        if command[0] == "systemd-creds":
            return 0, Path(command[-2]).read_text(encoding="utf-8"), ""
        if command == (reset.KEYS, "status"):
            return self.status_code, self.status, ""
        return 0, self.units if "list-units" in command else "", ""

    def mounted(self, name: str) -> bool:
        return self.attached

    def put(self, name: str, text: str = "x") -> Path:
        path = self.path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


class ResetTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.host = FakeHost(self.base / "host")
        self.anchor = self.base / "release-trust.toml"
        self.anchor.write_text(ANCHOR, encoding="utf-8")
        store = self.host.path("/var/lib/pigloros")
        store.mkdir(parents=True)
        provision(store)
        note_key_files(store, KEY_FILE_ID)
        self.host.put(MARK)
        self.host.path(COPY).write_bytes(copy_of())
        self.host.path(f"{COPY}.new").write_bytes(copy_of())
        for name in (
            "gateway.db-wal",
            "resident-keys.v1",
            "trust-state.db",
            "trust-state.db-wal",
            "trust-policy-genesis.tps1",
        ):
            self.host.put(f"/var/lib/pigloros/{name}")
        for name in reset.CREDENTIALS:
            self.host.put(f"{reset.CREDENTIAL_STORE}/{name}.cred")
        self.host.put(f"{reset.CREDENTIAL_STORE}/{reset.PRINCIPAL_CREDENTIAL}.cred", PRINCIPAL)
        self.host.put(f"{reset.CREDENTIAL_STORE}/{reset.TRUST_CREDENTIAL}.cred", ANCHOR)
        self.host.put(f"{reset.CREDENTIAL_STORE}/pigloros.other.cred")
        for name in (*reset.DROP_INS, "zz-resident-second-place.conf"):
            self.host.put(f"{reset.DROP_IN_DIRECTORY}/{name}")
        for name in reset.OTHER_FILES:
            self.host.put(name)
        self.host.put("/root/prepared/gateway.db")
        self.host.put("/root/final-prepared.partial/resident-keys.v1")
        self.host.put("/root/prepared-notes/notes.txt")
        self.host.put("/root/records/record.json")
        self.host.put(reset.PROGRAM, f"ELF {reset.MEASUREMENT_MARKER} ELF")

    def run_reset(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reset.main(list(arguments), self.host)
        return code, out.getvalue(), err.getvalue()

    def trial(self, *flags: str) -> tuple[int, str, str]:
        return self.run_reset("--trial-release-trust", str(self.anchor), *flags)

    def files(self) -> set[str]:
        return {
            path.relative_to(self.host.root).as_posix()
            for path in self.host.root.rglob("*")
            if path.is_file()
        }

    def test_without_remove_it_only_shows(self) -> None:
        before = self.files()
        code, out, err = self.trial()
        self.assertEqual((0, ""), (code, err))
        self.assertEqual(before, self.files())
        self.assertIn(f"would remove {self.host.path('/var/lib/pigloros/gateway.db')}\n", out)
        self.assertIn("nothing was changed", out)
        self.assertNotIn(("systemctl", "daemon-reload"), self.host.ran)

    def test_the_trial_form_removes_the_trial_state_and_names_what_it_keeps(self) -> None:
        code, out, err = self.trial("--remove")
        self.assertEqual((0, ""), (code, err))
        self.assertEqual(
            {
                "etc/credstore.encrypted/pigloros.other.cred",
                f"{reset.DROP_IN_DIRECTORY[1:]}/zz-resident-second-place.conf",
                "root/prepared-notes/notes.txt",
                "root/records/record.json",
                "usr/bin/piglor-gateway",
                MARK[1:],
            },
            self.files(),
        )
        for name in (
            "pigloros.other.cred",
            "zz-resident-second-place.conf",
            "resident-keys.v1.place",
        ):
            self.assertRegex(out, f"left in place .*{name}")
        self.assertEqual(("systemctl", "daemon-reload"), self.host.ran[-1])
        removed = [line for line in out.splitlines() if line.startswith("removed ")]
        # The copy goes first: only the database shows that it is the trial's.
        self.assertEqual(
            [f"removed {self.host.path(name)}" for name in (COPY, f"{COPY}.new")], removed[:2]
        )
        self.assertTrue(removed[-1].endswith(f"{reset.PRINCIPAL_CREDENTIAL}.cred"))
        self.assertEqual((0, "nothing to remove\n"), self.trial("--remove")[:2])

    def test_a_fresh_start_keeps_the_trust_store_and_the_saved_stores(self) -> None:
        self.host.path(reset.PROGRAM).write_text("a release build", encoding="utf-8")
        code, out, err = self.run_reset("--fresh-start", "--remove")
        self.assertEqual((0, ""), (code, err))
        left = self.files()
        for name in ("trust-state.db", "trust-state.db-wal", "trust-policy-genesis.tps1"):
            self.assertIn(f"var/lib/pigloros/{name}", left)
        self.assertIn(f"etc/credstore.encrypted/{reset.TRUST_CREDENTIAL}.cred", left)
        self.assertIn("root/prepared/gateway.db", left)
        for name in ("gateway.db", "gateway.db-wal", "resident-keys.v1"):
            self.assertNotIn(f"var/lib/pigloros/{name}", left)
        self.assertNotIn(f"etc/credstore.encrypted/{reset.PRINCIPAL_CREDENTIAL}.cred", left)
        self.assertRegex(out, "left in place .*trust-state.db\n")

    def test_saved_stores_go_with_the_flag(self) -> None:
        self.assertEqual(0, self.run_reset("--fresh-start", "--saved-stores", "--remove")[0])
        left = self.files()
        self.assertNotIn("root/prepared/gateway.db", left)
        self.assertNotIn("root/final-prepared.partial/resident-keys.v1", left)
        self.assertIn("root/records/record.json", left)

    def refused(self, reason: str, *arguments: str) -> None:
        before = self.files()
        code, _, err = (
            self.run_reset(*arguments, "--remove") if arguments else self.trial("--remove")
        )
        self.assertEqual(2, code, err)
        self.assertIn(reason, err)
        self.assertEqual(before, self.files())

    def test_it_needs_root_and_a_stopped_gateway(self) -> None:
        self.host.root_user = False
        self.refused("run it as root")
        self.host.root_user = True
        self.host.units = "piglor-gateway.service loaded active running Piglor Gateway\n"
        self.refused("stop these first: piglor-gateway.service")
        self.host.units = ""
        self.host.failing = "list-units"
        self.refused("can't list the Gateway's units: made-up failure")

    def test_another_principal_is_not_trial_state(self) -> None:
        other = PRINCIPAL.replace(reset.TRIAL_ACTORS[0], "01JC0GATEWAYQ0CA1ACT0R0000")
        other_id = PRINCIPAL.replace(reset.TRIAL_PRINCIPAL, "01JC0GATEWAYEXAMPLE0000000")
        credential = self.host.credential(reset.PRINCIPAL_CREDENTIAL)
        for reason, text in (
            ("this is not trial state", other),
            ("this is not trial state", other_id),
            ("this is not trial state", ""),
            ("is not TOML", "{"),
        ):
            credential.write_text(text, encoding="utf-8")
            with self.subTest(reason):
                self.refused(reason)
                self.refused(reason, "--fresh-start")
        credential.unlink()
        self.refused("nothing shows that this state is trial state")
        self.refused("nothing shows that this state is trial state", "--fresh-start")

    def test_a_production_store_under_a_trial_credential_survives(self) -> None:
        store = self.host.path("/var/lib/pigloros")
        (store / "gateway.db-wal").unlink()
        provision(store, authority_state(grant(principal=OTHER_PRINCIPAL)))
        self.refused("another Principal or actor")
        self.refused("another Principal or actor", "--fresh-start")
        # A key file from before the trial setup, and no Principal that says whose it is.
        os.utime(store / "resident-keys.v1", (1, 1))
        provision(store, none=True)
        self.refused("older than the trial setup")
        (store / "gateway.db").unlink()
        self.refused("older than the trial setup", "--fresh-start")

    def test_a_host_with_an_owner_store_is_refused_and_survives(self) -> None:
        owner_store = self.host.path("/var/lib/pigloros-owner-store")
        owner_store.mkdir()
        self.assertEqual(0, self.trial()[0])
        self.host.put("/var/lib/pigloros-owner-store/gateway.db")
        self.refused("a host with an owner store is not a trial host")
        self.refused("a host with an owner store is not a trial host", "--fresh-start")
        shutil.rmtree(owner_store)
        owner_store.write_text("x", encoding="utf-8")
        self.refused("a host with an owner store is not a trial host")

    def test_a_copy_that_is_not_the_trials_is_refused_and_survives(self) -> None:
        for name in (COPY, f"{COPY}.new"):
            with self.subTest(name):
                self.host.path(name).write_bytes(copy_of(OTHER_KEY_FILE_ID))
                self.refused("not provably a copy of the trial's key file")
                self.refused("not provably a copy of the trial's key file", "--fresh-start")
                self.host.path(name).write_bytes(copy_of())
        # Without the database, the key file's age alone would refuse first.
        os.utime(self.host.credential(reset.PRINCIPAL_CREDENTIAL), (1, 1))
        (self.host.path("/var/lib/pigloros") / "gateway.db").unlink()
        self.refused("can't tell whose copy is at")
        self.refused("can't tell whose copy is at", "--fresh-start")

    def test_after_the_switch_to_production_the_new_copy_is_not_removable(self) -> None:
        self.assertEqual(0, self.run_reset("--fresh-start", "--saved-stores", "--remove")[0])
        self.assertFalse(self.host.path(COPY).exists())
        self.assertTrue(self.host.path(MARK).exists())
        # The new store: another Principal, another key file and its copy.
        store = self.host.path("/var/lib/pigloros")
        provision(store, authority_state(grant(principal=OTHER_PRINCIPAL)))
        note_key_files(store, OTHER_KEY_FILE_ID)
        self.host.put("/var/lib/pigloros/resident-keys.v1")
        self.host.path(COPY).write_bytes(copy_of(OTHER_KEY_FILE_ID))
        self.host.put(
            f"{reset.CREDENTIAL_STORE}/{reset.PRINCIPAL_CREDENTIAL}.cred",
            PRINCIPAL.replace(reset.TRIAL_PRINCIPAL, OTHER_PRINCIPAL),
        )
        self.refused("this is not trial state", "--fresh-start")
        self.assertEqual(copy_of(OTHER_KEY_FILE_ID), self.host.path(COPY).read_bytes())

    def test_an_unmounted_second_place_refuses_a_key_file_with_a_backup(self) -> None:
        self.host.attached = False
        reason = "mount it at /mnt/keys/gateway"
        self.refused(reason)
        self.refused(reason, "--fresh-start")
        # A status that didn't end well says nothing, whatever it printed.
        self.host.status = "Backup: none. Set one up with set-up-backup.\n"
        self.host.status_code = 1
        self.refused(reason)
        self.host.status_code = 0
        self.assertEqual(0, self.trial()[0])

    def test_an_unmounted_second_place_does_not_hold_back_a_store_without_copies(self) -> None:
        self.host.attached = False
        self.host.status = "Backup: none. Set one up with set-up-backup.\n"
        self.assertEqual(0, self.trial()[0])
        store = self.host.path("/var/lib/pigloros")
        # A database that notes no key file is not asked about.
        self.host.status = "Checking key: made-up\n"
        note_key_files(store)
        for name in (COPY, f"{COPY}.new"):
            self.host.path(name).unlink()
        self.host.ran.clear()
        self.assertEqual(0, self.trial()[0])
        self.assertNotIn((reset.KEYS, "status"), self.host.ran)
        with contextlib.closing(sqlite3.connect(store / "gateway.db")) as database, database:
            database.execute("DROP TABLE resident_records")
        self.refused("can't read which key files")

    def test_the_real_host_knows_a_mount_point(self) -> None:
        self.assertTrue(reset.Host().mounted("/"))
        (self.base / "not-mounted").mkdir()
        self.assertFalse(reset.Host(self.base).mounted("/not-mounted"))

    def test_a_run_that_lost_the_database_can_be_run_again(self) -> None:
        store = self.host.path("/var/lib/pigloros")
        # The copies go before the database does.
        for name in (COPY, f"{COPY}.new"):
            self.host.path(name).unlink()
        (store / "gateway.db").unlink()
        os.utime(self.host.credential(reset.PRINCIPAL_CREDENTIAL), (1, 1))
        code, _, err = self.trial("--remove")
        self.assertEqual((0, ""), (code, err))
        self.assertEqual([], list(store.iterdir()))

    def test_a_credential_that_does_not_open_is_refused(self) -> None:
        self.host.failing = "decrypt"
        self.refused(f"can't open the credential {reset.PRINCIPAL_CREDENTIAL}")

    def test_the_trial_form_needs_a_provisional_build(self) -> None:
        program = self.host.path(reset.PROGRAM)
        program.write_text("a release build", encoding="utf-8")
        self.refused("is not a build with a provisional release table")
        program.unlink()
        self.refused("is not a build with a provisional release table")

    def test_the_trial_form_needs_the_trial_anchor(self) -> None:
        self.anchor.write_text(ANCHOR.replace("aa", "bb"), encoding="utf-8")
        self.refused(f"{reset.TRUST_CREDENTIAL} is not the anchor of")
        self.anchor.write_text("{", encoding="utf-8")
        self.refused("can't be read")
        self.anchor.unlink()
        self.refused("can't be read")

    def test_a_trust_store_without_its_anchor_credential_is_refused(self) -> None:
        self.host.credential(reset.TRUST_CREDENTIAL).unlink()
        self.refused("there is a trust state store and no credential")
        for name in ("trust-state.db", "trust-state.db-wal"):
            self.host.path(f"/var/lib/pigloros/{name}").unlink()
        self.assertEqual(0, self.trial("--remove")[0])

    def test_a_linked_state_directory_is_refused(self) -> None:
        store = self.host.path("/var/lib/pigloros")
        store.rename(store.with_name("elsewhere"))
        store.symlink_to(store.with_name("elsewhere"))
        self.refused("is a symlink")

    def test_a_link_in_the_state_is_removed_and_not_followed(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "file").write_text("x", encoding="utf-8")
        self.host.path("/var/lib/pigloros/link").symlink_to(outside)
        self.assertEqual(0, self.trial("--remove")[0])
        self.assertTrue((outside / "file").exists())
        self.assertFalse(self.host.path("/var/lib/pigloros/link").is_symlink())

    def test_a_linked_saved_store_is_neither_removed_nor_followed(self) -> None:
        outside = self.base / "elsewhere"
        outside.mkdir()
        (outside / "gateway.db").write_text("x", encoding="utf-8")
        link = self.host.path("/root/linked-prepared")
        link.symlink_to(outside)
        code, out, err = self.trial("--remove")
        self.assertEqual((0, ""), (code, err))
        self.assertTrue(link.is_symlink())
        self.assertTrue((outside / "gateway.db").exists())
        self.assertNotIn("linked-prepared", out)

    def test_a_failed_removal_says_what_is_left(self) -> None:
        database = self.host.path("/var/lib/pigloros/gateway.db")
        removed = reset.remove

        def remove(path: Path) -> None:
            if path == database:
                raise OSError("made-up refusal")
            removed(path)

        with mock.patch.object(reset, "remove", remove):
            code, _, err = self.trial("--remove")
        self.assertEqual(2, code)
        self.assertIn(f"can't remove {database}: made-up refusal; not removed: {database}, ", err)
        self.assertIn(f"{reset.PRINCIPAL_CREDENTIAL}.cred", err)
        self.assertTrue(database.exists())
        self.assertFalse(self.host.path("/root/prepared").exists())

    def test_a_host_without_state_has_nothing_to_remove(self) -> None:
        host = FakeHost(self.base / "empty")
        self.host = host
        self.assertEqual((0, "nothing to remove\n", ""), self.trial("--remove"))

    def test_a_failed_reload_is_reported(self) -> None:
        self.host.failing = "daemon-reload"
        code, _, err = self.trial("--remove")
        self.assertEqual(2, code)
        self.assertIn("removed, but systemctl daemon-reload failed", err)

    def test_the_real_host_runs_commands(self) -> None:
        host = reset.Host()
        self.assertEqual((0, "a\n", ""), host.run("echo", "a"))
        with mock.patch.object(reset.os, "geteuid", return_value=1000):
            self.assertFalse(host.is_root())

    def test_the_trial_principal_is_the_setup_scripts(self) -> None:
        script = (ROOT / "scripts/epf1_budgets/setup-store.sh").read_text(encoding="utf-8")
        self.assertIn(f'principal_id = "{reset.TRIAL_PRINCIPAL}"', script)
        self.assertIn(f'actor_entity_ids = ["{reset.TRIAL_ACTORS[0]}"]', script)
        for credential in ("local-principal", "world-bodies", "gateway-revocation-signer"):
            self.assertIn(f"pigloros.{credential}", script)


if __name__ == "__main__":
    unittest.main()
