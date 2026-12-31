#!/usr/bin/env python3
"""Remove the trial state of the Gateway from a release VM, between two phases.

Usage:
  sudo python3 scripts/reset_trial_host.py --trial-release-trust <release-trust.toml> [--remove]
  sudo python3 scripts/reset_trial_host.py --fresh-start [--saved-stores] [--remove]

Without ``--remove`` it changes nothing and shows what it would remove. Stop the Gateway first.

The first form removes what a qualification build left: everything in the state directory, with
the database, the resident key file and the trial trust state store, the copy of the key file at
the second place, the credentials of the trial, the erasure and registration drop-ins, and the
stores that ``setup-store.sh save`` made under ``/root``. The second form keeps the trust state
store and ``pigloros.release-trust``, so the next start is a new first start under the same trust.
``--saved-stores`` also removes the saved stores, which hold resident key files.

It refuses, and changes nothing, unless the state is trial state:

- the Local Principal credential of this host is that of the workload lists' setup script;
- every grant the store records names that Principal and actor, and a store that records none,
  or no database, has no resident key file older than the credential;
- ``/var/lib/pigloros-owner-store``, if there, is empty;
- a copy at the second place names, in its clear header, a key file that the database notes;
- ``/mnt/keys/gateway`` is a mount point, if the database notes a key file and ``status`` does
  not say that the key file has no backup;
- for the first form also: the installed Gateway was built with a provisional release table,
  and ``pigloros.release-trust``, if there, is the anchor of the named trial file.

Run records are never removed. A key that was made on the host is lost with its credential.
It is run from a copy of the reviewed tree and needs Python 3.12.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from epf1_budget_tool import (
    COPIES,
    CREDENTIAL_STORE,
    DATABASE,
    PRINCIPAL_CREDENTIAL,
    SECOND_PLACE,
    STORE_DIRECTORY,
    TRIAL_ACTORS,
    TRIAL_PRINCIPAL,
    TRUST_FILES,
    UNREADABLE,
    Refused,
    check_trial_state,
    credential_document,
    noted_key_files,
    trial_copies,
)
from release_table import MEASUREMENT_MARKER

PROGRAM = "/usr/bin/piglor-gateway"
KEYS = "/usr/local/sbin/piglor-gateway-resident-keys"
TRUST_CREDENTIAL = "pigloros.release-trust"
# The credentials of the setup, in the order they are removed. The two that show that the
# state is trial state go last, so an interrupted run can be run again.
CREDENTIALS = (
    "pigloros.world-bodies",
    "pigloros.local-erasure-signer",
    "pigloros.local-erasure-bundle",
    "pigloros.local-erasure-bundle-signature",
    "pigloros.gateway-export-signer",
    "pigloros.gateway-revocation-signer",
    "pigloros.resident-keys",
    "pigloros.resident-keys.new",
    "pigloros.resident-keys.old",
    TRUST_CREDENTIAL,
    PRINCIPAL_CREDENTIAL,
)
DROP_IN_DIRECTORY = "/etc/systemd/system/piglor-gateway.service.d"
# No trial setup makes an owner store.
OWNER_STORE_DIRECTORY = "/var/lib/pigloros-owner-store"
DROP_INS = (
    "local-erasure.conf",
    "positive-registration.conf",
    "zz-previews.conf",
    # What an acceptance run that was killed leaves.
    "zz-epf1-acceptance.conf",
)
OTHER_FILES = (
    "/etc/pigloros/resident-keys.credential",
    "/etc/pigloros/resident-keys.credential.new",
    "/root/local-erasure-bundle.elb1",
)
# The trust state store and the genesis record it was provisioned from.
TRUST_STATE = TRUST_FILES | {"trust-policy-genesis.tps1"}
UNIT_PATTERNS = ("piglor-gateway*", "epf1-budget-holder.service")


class Host:
    """The machine that is cleaned."""

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def run(self, *command: str) -> tuple[int, str, str]:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace")
        return done.returncode, done.stdout, done.stderr

    def mounted(self, name: str) -> bool:
        return os.path.ismount(self.path(name))

    def credential(self, name: str) -> Path:
        return self.path(f"{CREDENTIAL_STORE}/{name}.cred")


def refuse_unless_stopped(host: Host) -> None:
    states = "--state=active,activating,deactivating,reloading"
    code, out, err = host.run(
        "systemctl", "list-units", "--no-legend", "--plain", states, *UNIT_PATTERNS
    )
    if code != 0:
        raise Refused(f"can't list the Gateway's units: {err.strip()}")
    running = [line.split()[0] for line in out.splitlines() if line.strip()]
    if running:
        raise Refused(f"stop these first: {', '.join(running)}")


def saved_stores(host: Host) -> list[Path]:
    """The stores under ``/root`` that ``setup-store.sh save`` made, or left unfinished."""
    home = host.path("/root")
    if not home.is_dir():
        return []
    return [
        path
        for path in sorted(home.iterdir())
        if "prepared" in path.name
        and path.is_dir()
        and not path.is_symlink()
        and ((path / "gateway.db").exists() or path.name.endswith(".partial"))
    ]


def state_entries(host: Host, keep: frozenset[str]) -> list[Path]:
    store = host.path(str(STORE_DIRECTORY))
    if store.is_symlink():
        raise Refused(f"{store} is a symlink")
    if not store.is_dir():
        return []
    return [path for path in sorted(store.iterdir()) if path.name not in keep]


def planned(host: Host, fresh_start: bool, stores: bool) -> list[Path]:
    """What a run removes, in the order it removes it."""
    # The copy goes first: only the database shows that it is the trial's.
    copies = [host.path(f"{SECOND_PLACE}/{name}") for name in COPIES]
    found = [path for path in copies if path.exists() or path.is_symlink()]
    found += saved_stores(host) if stores or not fresh_start else []
    found += state_entries(host, TRUST_STATE if fresh_start else frozenset())
    names = [f"{DROP_IN_DIRECTORY}/{name}" for name in DROP_INS]
    paths = [host.path(name) for name in (*names, *OTHER_FILES)]
    paths += [
        host.credential(name)
        for name in CREDENTIALS
        if not (fresh_start and name == TRUST_CREDENTIAL)
    ]
    return found + [path for path in paths if path.exists() or path.is_symlink()]


def refuse_unless_attached(host: Host, store: Path) -> None:
    """Refuse while the disk that may hold a copy of the key file isn't mounted.

    A trial copy left on it would refuse the start of the next store's Gateway.
    """
    if host.mounted(str(SECOND_PLACE)) or not (store / DATABASE).exists():
        return
    try:
        noted = noted_key_files(store)
    except UNREADABLE as error:
        raise Refused(
            f"can't read which key files {store} notes: {type(error).__name__}: {error}"
        ) from error
    if not noted:
        return
    code, out, _ = host.run(KEYS, "status")
    if code != 0 or "Backup: none." not in out:
        raise Refused(
            f"{SECOND_PLACE} is not a mount point, and the key file has, or may have, a backup:"
            f" attach the disk that holds its copies, mount it at {SECOND_PLACE} and run this"
            " again"
        )


def refuse_unless_trial(host: Host, anchor_file: Path | None) -> None:
    """``anchor_file`` is the trial release trust, and ``None`` for a fresh start."""
    owner_store = host.path(OWNER_STORE_DIRECTORY)
    if owner_store.exists() and (not owner_store.is_dir() or any(owner_store.iterdir())):
        raise Refused(f"{owner_store} is not empty: a host with an owner store is not a trial host")
    store = host.path(str(STORE_DIRECTORY))
    check_trial_state(host.run, host.credential(PRINCIPAL_CREDENTIAL), store)
    refuse_unless_attached(host, store)
    trial_copies(host.path(str(SECOND_PLACE)), store)
    if anchor_file is None:
        return
    try:
        anchor = tomllib.loads(anchor_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise Refused(f"the trial release trust {anchor_file} can't be read: {error}") from error
    program = host.path(PROGRAM)
    if not program.is_file() or MEASUREMENT_MARKER.encode() not in program.read_bytes():
        raise Refused(f"{PROGRAM} is not a build with a provisional release table")
    if host.credential(TRUST_CREDENTIAL).exists():
        found = credential_document(
            host.run, host.credential(TRUST_CREDENTIAL), TRUST_CREDENTIAL
        )
        if found != anchor:
            raise Refused(f"{TRUST_CREDENTIAL} is not the anchor of {anchor_file}")
    elif any(host.path(f"{STORE_DIRECTORY}/{name}").exists() for name in TRUST_FILES):
        raise Refused(
            f"there is a trust state store and no credential {TRUST_CREDENTIAL}, so nothing"
            " shows that it is the trial's; remove it by hand"
        )


def left_in_place(host: Host, removed: list[Path]) -> list[Path]:
    """Gateway files a run keeps: the trust state, other credentials and drop-ins, and what
    else is at the second place.
    """
    found = []
    for name, pattern in (
        (str(STORE_DIRECTORY), "*"),
        (CREDENTIAL_STORE, "pigloros.*"),
        (DROP_IN_DIRECTORY, "*"),
        (str(SECOND_PLACE), "*"),
    ):
        found += sorted(host.path(name).glob(pattern))
    return [path for path in found if path not in removed]


def remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def reset(host: Host, options: argparse.Namespace) -> None:
    if not host.is_root():
        raise Refused("run it as root: only root reads the credential store")
    refuse_unless_stopped(host)
    found = planned(host, options.fresh_start, options.saved_stores)
    if not found:
        print("nothing to remove")
        return
    refuse_unless_trial(host, options.trial_release_trust)
    kept = left_in_place(host, found)
    for index, path in enumerate(found):
        if options.remove:
            try:
                remove(path)
            except OSError as error:
                left = ", ".join(str(each) for each in found[index:])
                raise Refused(f"can't remove {path}: {error}; not removed: {left}") from error
        print(f"{'removed' if options.remove else 'would remove'} {path}")
    for path in kept:
        print(f"left in place {path}")
    if not options.remove:
        print("nothing was changed; add --remove to remove it")
        return
    code, _, err = host.run("systemctl", "daemon-reload")
    if code != 0:
        raise Refused(f"removed, but systemctl daemon-reload failed: {err.strip()}")


def main(arguments: list[str], host: Host | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    form = parser.add_mutually_exclusive_group(required=True)
    form.add_argument("--trial-release-trust", type=Path, help="the trial's release trust file")
    form.add_argument("--fresh-start", action="store_true", help="keep the trust state store")
    parser.add_argument(
        "--saved-stores", action="store_true", help="with --fresh-start, remove saved stores too"
    )
    parser.add_argument("--remove", action="store_true", help="remove; without it only show")
    options = parser.parse_args(arguments)
    try:
        reset(host or Host(), options)
    except (Refused, OSError) as error:
        print(f"reset_trial_host.py: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
