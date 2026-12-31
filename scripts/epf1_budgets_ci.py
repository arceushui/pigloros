#!/usr/bin/env python3
"""Prepare and run the EPF1 budget workloads on a throwaway CI runner.

Usage:
  epf1_budgets_ci.py prepare --work D --signer F --row-writer F --evaluator D --notices D
  epf1_budgets_ci.py measure --work D --gateway F --signer F
  epf1_budgets_ci.py parity --work D --gateway F --signer F
  epf1_budgets_ci.py acceptance --work D --gateway F --signer F

``prepare`` runs before the Gateway is built: it makes throwaway keys and trust
records, the Air-Gapped bundle closure and a provisional release table in
``<work>/table``. ``measure`` installs that build in each mode, prepares the
store with ``epf1_budgets/setup-store.sh`` and runs every row of the workload
lists with ``epf1_budget_tool.py``; the records go to ``<work>/records``.
``parity`` installs it again in each mode, prepares the store with
``epf1_parity/setup-store.sh``, runs ``epf1_parity_tool.py`` and judges the two
records in ``<work>/parity-records``; any failure fails the command.
``acceptance`` installs it again in each mode, prepares the store with
``epf1_acceptance/setup-store.sh``, sees ``epf1_acceptance_tool.py`` accept the
host against its own description and refuse an added drop-in, a changed program
and a changed host fact, signs throwaway successor TPS1 files and runs the
tool's negative cases and clean-room client; the records go to
``<work>/acceptance-records``.

Each mode has a second place of its own, a tmpfs at the directory the shipped drop-ins name,
and each prepared store has a backup there that is proven with a throwaway recovery key.
``measure`` ends the Local mode with the switch to production: ``reset_trial_host.py`` removes
the trial state and its copy, and a new store proves a backup under another recovery key.

It installs programs, units and credentials, so it runs only on a throwaway CI
runner with passwordless sudo. Its values are no release evidence.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import epf1_acceptance_tool as acceptance_tool
import epf1_budget_tool as tool
import epf1_parity_tool as parity_tool
import package_gateway
import release_table
from check_epf1_budget_runs import RUNS
from generate_pmf1_golden_vectors import blake3
from check_gateway_restore_systemd import SERVE_UNITS, UNIT, Gateway, logged, reset_host, said
from check_resident_keys_systemd import (
    BINARY,
    CLOSURE_HOME,
    CREDENTIALS,
    DATABASE,
    ROOT,
    SCRIPT,
    SIGNER,
    TYPE_IT,
    UNITS,
    at_terminal,
    check,
    credential,
    exists,
    keys,
    line_after,
    make_recovery_key,
    make_trust,
    root,
    set_up_local_erasure,
    typed,
)

LISTS = ROOT / "scripts/epf1_budgets"
PARITY_PROGRAM = ROOT / "scripts/epf1_parity_tool.py"
ACCEPTANCE_PROGRAM = ROOT / "scripts/epf1_acceptance_tool.py"
# The package that is held to change a host fact.
HELD_PACKAGE = "coreutils"
# How long the short successor lives, past the margin of the host's mode.
EXPIRY_SECONDS = 90
WORKLOADS = ("live", "replay", "deterministic")
MODES = ("local", "air-gapped")
# The first line of each dossier of the provisional table.
PROVISIONAL_DOSSIER = "A provisional record of a measurement run. It approves nothing.\n"
# A label of the throwaway closure, which proves nothing.
CLOSURE_VERSION = "0.0.0"
# The tool needs Python 3.12, which is the system's on the runner.
PYTHON = "/usr/bin/python3"
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
RUN_TIMEOUT = 3600
PLACE = str(tool.SECOND_PLACE)
COPY = f"{PLACE}/{tool.COPY}"
# What the mount table names as the disk of the second place.
PLACE_SOURCE = "piglor-epf1-keys"
# How long a running Gateway may take to confirm its copy.
COPY_SECONDS = 60


def provisional_rows() -> dict:
    """The stand-in EPF1 fields of each row. Every budget is the compiled hard cap."""
    fields = {
        "semantic_version": "1.0.0",
        "architecture_rules": ["x86_64-linux"],
        "numeric_rules": ["ieee754-binary64"],
        "scheduler_driver_order": ["driver-a"],
        "tick_policy": "fixed-tick",
        "schemas_and_upcasters": ["schema-v1"],
        "artifact_rules": [release_table.MEASUREMENT_MARKER],
        "network_allowed": False,
        "capability_ids": [],
        "deterministic_budgets": [tool.HARD_CAPS[name] for name in tool.BUDGETS],
        "allowed_operational_differences": [],
        "minimum_evaluator_version": "1.0.0",
        "maximum_evaluator_version": "1.0.0",
    }
    # A deterministic record is installed only under the Driver order the Gateway runs.
    drivers = {"scheduler_driver_order": list(release_table.LAUNCH_DRIVERS)}
    return {
        name: {**fields, **drivers} if name.startswith("deterministic-") else fields
        for name, _, _ in release_table.ROWS
    }


def write_table(table: Path, tree: str, blob: str, document: bytes, trust: dict) -> None:
    """Write the manifest and the six dossiers of the table that names the EPF1 files."""
    anchors = {
        mode: {
            "policy_id": trust[mode]["policy_id"],
            "operator_public_key": trust[mode]["operator_public_key"],
            "genesis_tps1_digest": trust[mode]["genesis_digest"],
        }
        for mode in MODES
    }
    failure_item = {
        "path": package_gateway.FAILURE_POLICY,
        "git_blob_id": blob,
        "blake3": package_gateway.blake3(document).hex(),
    }
    texts = {name: PROVISIONAL_DOSSIER for name, _, _ in release_table.ROWS}
    release_table.write_table(table, tree, anchors, failure_item, document, texts)


def write_provisional_table(
    writer: str,
    table: Path,
    closure_manifest: bytes,
    tree: str,
    blob: str,
    document: bytes,
    trust: dict,
) -> None:
    """Write the whole provisional table into ``table`` and check it."""
    values = {
        "source_tree_id": tree,
        "air_gapped_closure_digest": package_gateway.blake3(closure_manifest).hex(),
        "failure_policy_digest": package_gateway.blake3(document).hex(),
        "rows": provisional_rows(),
    }
    release_table.write_epf1s(writer, table, values)
    write_table(table, tree, blob, document, trust)
    release_table.check_table(writer, table)


def git(*arguments: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(ROOT), *arguments], check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


def write_measurement_input(
    work: Path, writer: str, notices: Path, evaluator: Path, trust: dict
) -> None:
    """Write ``<work>/closure``, the Air-Gapped bundle closure, and ``<work>/table``, the
    provisional release table of this checkout that names it.

    ``trust`` holds, by mode, the public values of that mode's anchor.
    """
    tree = git("rev-parse", "HEAD^{tree}")
    blob = git("rev-parse", f"HEAD:{package_gateway.FAILURE_POLICY}")
    closure = work / "closure"
    package_gateway.copy_members(ROOT, notices, evaluator, closure)
    package_gateway.write_manifest(closure, CLOSURE_VERSION)
    table = work / "table"
    table.mkdir()
    document = (ROOT / package_gateway.FAILURE_POLICY).read_bytes()
    manifest = (closure / "manifest.json").read_bytes()
    write_provisional_table(writer, table, manifest, tree, blob, document, trust)


def require_ci() -> None:
    check(os.environ.get("CI") == "true", "this runs only on a throwaway CI runner")


def prepare(options: argparse.Namespace) -> None:
    require_ci()
    work = options.work.resolve()
    # The evaluator is packaged and the Gateway built from a source tree without these files.
    check(not work.is_relative_to(ROOT), "the work directory must be outside the source tree")
    work.mkdir(mode=0o700)
    trust = {}
    for mode in MODES:
        (work / mode).mkdir()
        trust[mode] = make_trust(str(options.signer.resolve()), str(work / mode), mode)
    writer = str(options.row_writer.resolve())
    write_measurement_input(work, writer, options.notices, options.evaluator, trust)
    (work / "trust.json").write_text(json.dumps(trust), encoding="utf-8")


def systemd_creds_shim(directory: Path, program: str = "/usr/bin/systemd-creds") -> Path:
    """A ``systemd-creds`` for setup-store.sh that binds to the host key only.

    The hosted runner has no TPM. The script and the hosts it prepares keep
    ``host+tpm2``: the shim is on the PATH of the script's run here and nowhere else.
    """
    directory.mkdir()
    shim = directory / "systemd-creds"
    shim.write_text(
        "#!/usr/bin/env bash\n"
        f'exec {program} "${{@/#--with-key=host+tpm2/--with-key=host}}"\n',
        encoding="ascii",
    )
    shim.chmod(0o755)
    return directory


def setup_store(shim: Path, script: Path, *arguments: str) -> None:
    root("env", f"PATH={shim}:{SYSTEM_PATH}", "bash", str(script), *arguments)


def mount_second_place() -> None:
    """Mount an empty file system of its own where the shipped drop-ins put the second place."""
    options = "mode=0700,uid=pigloros,gid=pigloros"
    root(
        "bash",
        "-c",
        f"mountpoint -q {PLACE} && umount {PLACE}; mkdir -p {PLACE} && "
        f"mount -t tmpfs -o {options} {PLACE_SOURCE} {PLACE}",
    )


def set_up_backup(directory: Path) -> tuple[str, str]:
    """Set the backup up under a throwaway recovery key; returns the checking key and the
    private key.
    """
    public_key, private_key = make_recovery_key(BINARY, str(directory))
    done = keys("set-up-backup", DATABASE, public_key, PLACE, PLACE_SOURCE, PLACE)
    return line_after(done, "Checking key: "), private_key


def await_copy(done, failure: str) -> None:
    """Wait until ``done`` sees what a running Gateway does with its copy."""
    deadline = time.monotonic() + COPY_SECONDS
    while not done():
        check(time.monotonic() < deadline, failure)
        time.sleep(1)


def await_confirmed_copy() -> None:
    """Wait until the running Gateway has written its first copy and confirmed it."""
    await_copy(
        lambda: "Confirmed copy: number" in said(SCRIPT, "status"),
        "the Gateway confirmed no copy at the second place",
    )


def prove_backup(directory: Path, checking_key: str, private_key: str) -> None:
    """Open the copy as the owner does on the offline machine, and enter its check code."""
    opened_copy = directory / tool.COPY
    root("install", "-m", "0600", "-o", str(os.getuid()), COPY, str(opened_copy))
    code, opened = at_terminal(
        [BINARY, "resident-keys", "open-copy", str(opened_copy), checking_key],
        [(TYPE_IT, typed(private_key))],
    )
    check(code == 0, "open-copy failed")
    keys("enter-check-code", DATABASE, line_after(opened, "Check code of this copy: "))


def install(gateway: str, mode: str, closure: Path) -> None:
    """The install of the Gateway README, on a host without a Gateway."""
    reset_host()
    if not said("getent", "passwd", "pigloros"):
        root("useradd", "--system", "--user-group", "--no-create-home", "pigloros")
    mount_second_place()
    units = ROOT / "deploy/systemd"
    root("install", "-m", "0755", gateway, BINARY)
    root("install", "-m", "0755", str(units / "piglor-gateway-resident-keys.sh"), SCRIPT)
    root("install", "-d", "-m", "0700", CREDENTIALS)
    provisioning = sorted(str(path) for path in units.glob("piglor-gateway-*.service"))
    root("install", "-m", "0644", *provisioning, UNITS)
    root("install", "-m", "0644", str(units / SERVE_UNITS[mode][0]), f"{UNITS}/{UNIT}")
    root("install", "-m", "0644", str(units / "journald@pigloros.conf"), "/etc/systemd/")
    if mode == "air-gapped":
        installed = f"{CLOSURE_HOME}/closure"
        root("install", "-d", "-m", "0755", CLOSURE_HOME)
        root("cp", "-r", str(closure), installed)
        root("chmod", "-R", "u=rwX,go=rX", installed)
        root(BINARY, "verify-bundle", installed)
    root("systemctl", "daemon-reload")


def install_drop_ins(paths: list[str]) -> None:
    """Install the serve unit's drop-ins that a workload list names for a row."""
    directory = f"{UNITS}/{UNIT}.d"
    root("rm", "-rf", directory)
    root("mkdir", "-p", directory)
    for path in paths:
        # The Air-Gapped files are installed under the names of the Local ones.
        name = Path(path).name.removeprefix("air-gapped-")
        root("install", "-m", "0644", str(ROOT / path), f"{directory}/{name}")
    root("systemctl", "daemon-reload")


def rows_of(mode: str) -> list[tuple[Path, str, dict]]:
    """Each workload list with each of its rows that runs on a host in ``mode``."""
    rows = []
    for workload in WORKLOADS:
        path = LISTS / f"{workload}.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        rows += [
            (path, row, chosen)
            for row, chosen in document["rows"].items()
            if tool.air_gapped(int(row)) == (mode == "air-gapped")
        ]
    return rows


def prepare_store(
    host: Gateway, signer: str, directory: Path, shim: Path, trust: dict, script: Path,
    prepared: Path, trust_state: bool = True,
) -> Path:
    """The preparation of the README beside the workload lists, with the setup
    ``script``; writes its files into ``directory`` and saves the store as ``prepared``.
    """
    # The first start creates the store and binds it to the mode.
    host.start()
    host.stop()
    setup_store(shim, script, "principal")
    set_up_local_erasure(
        signer, str(directory), mode=host.mode, principal=None, trust=trust[host.mode],
        trust_state=trust_state,
    )
    keys("switch-on", DATABASE)
    seed = directory / SIGNER
    seed.write_bytes(os.urandom(32))
    credential(SIGNER, str(seed))
    setup_store(shim, script, "consent")
    checking_key, private_key = set_up_backup(directory)
    path, _, chosen = rows_of(host.mode)[0]
    erasure = [each for each in chosen["drop_ins"] if each.endswith("local-erasure.conf")]
    check(len(erasure) == 1, f"{path} names no erasure drop-in")
    install_drop_ins(erasure)
    host.start()
    check(host.answer(200, "GET", "/v1/session")["consents"], "no consent was recorded")
    await_confirmed_copy()
    host.stop()
    prove_backup(directory, checking_key, private_key)
    setup_store(shim, script, "save", str(prepared))
    return prepared


def start_registered(host: Gateway, drop_ins: list[str]) -> None:
    """Install the drop-ins of a list and see that they register; leaves the Gateway stopped."""
    install_drop_ins(drop_ins)
    # Without registration every list would be refused.
    host.start()
    logged(UNIT, "registration is active")
    host.stop()


def run_rows(host: Gateway, prepared: Path, records: Path) -> None:
    """Every row of the mode, ``RUNS`` times; the records are judged afterwards."""
    for path, row, chosen in rows_of(host.mode):
        start_registered(host, chosen["drop_ins"])
        command = ["sudo", PYTHON, str(ROOT / "scripts/epf1_budget_tool.py"), "run"]
        command += ["--list", str(path), "--row", row, "--prepared", str(prepared)]
        command += ["--records", str(records), "--replace-store", "--origin", "ci"]
        for _ in range(RUNS):
            done = subprocess.run(command, timeout=RUN_TIMEOUT)
            print(f"{path.name} row {row}: exit {done.returncode}", flush=True)


def switch_to_production(
    host: Gateway, signer: str, directory: Path, shim: Path, trust: dict
) -> None:
    """The switch after the final runs: the reset removes the trial copy with the trial state,
    and a new store then proves a backup under another recovery key.
    """
    # A trial copy at the second place, as a served trial host has one. The restored key file
    # already notes a confirmed copy, so only the file shows that this one is written.
    host.start()
    await_copy(lambda: exists(COPY), "the Gateway wrote no copy to the second place")
    host.stop()
    reset = [PYTHON, str(ROOT / "scripts/reset_trial_host.py")]
    root(*reset, "--fresh-start", "--saved-stores", "--remove")
    check(not exists(COPY), "the reset left the trial copy at the second place")
    directory.mkdir()
    prepare_store(
        host, signer, directory, shim, trust, LISTS / "setup-store.sh",
        Path(f"/root/switched-prepared-{host.mode}"), trust_state=False,
    )
    check(exists(COPY), "the new store has no copy at the second place")


@contextlib.contextmanager
def installed_builds(options: argparse.Namespace, records: str, shim: str):
    """The inputs of a command that installs the build, and its evidence afterwards.

    Yields the work directory, the signer, the trust records, the new records
    directory, the ``systemd-creds`` shim and each mode with its installed host.
    """
    require_ci()
    work = options.work.resolve()
    gateway = str(options.gateway.resolve())
    trust = json.loads((work / "trust.json").read_text(encoding="utf-8"))
    made = work / records
    made.mkdir()
    creds = systemd_creds_shim(work / shim)
    actor = json.loads((LISTS / "live.json").read_text(encoding="utf-8"))["variables"]["actor"]

    def hosts():
        for mode in MODES:
            install(gateway, mode, work / "closure")
            yield Gateway(mode, actor)

    try:
        yield work, str(options.signer.resolve()), trust, made, creds, hosts()
    finally:
        root("chown", "-R", f"{os.getuid()}:{os.getgid()}", str(made))
        # The serve unit logs to a journal namespace of its own.
        root(
            "journalctl", "--no-pager", "--boot", "--namespace=*", "--unit=piglor-gateway*",
            "--lines=1000",
        )


def measure(options: argparse.Namespace) -> None:
    with installed_builds(options, "records", "shim") as built:
        work, signer, trust, records, shim, hosts = built
        # The tool refuses to measure with swap on.
        root("swapoff", "-a")
        for host in hosts:
            prepared = prepare_store(
                host, signer, work / host.mode, shim, trust,
                LISTS / "setup-store.sh", Path(f"/root/prepared-{host.mode}"),
            )
            run_rows(host, prepared, records)
            if host.mode == "local":
                switch_to_production(host, signer, work / "switch", shim, trust)


def run_parity(host: Gateway, prepared: Path, table: Path, records: Path) -> int:
    """The release parity program on one host; returns its exit status."""
    plan, row = parity_tool.plans_of(host.mode)["fork"]
    start_registered(host, plan["rows"][str(row)]["drop_ins"])
    command = ["sudo", PYTHON, str(PARITY_PROGRAM), "run", "--mode", host.mode]
    command += ["--prepared", str(prepared), "--release-table", str(table)]
    command += ["--records", str(records), "--replace-store", "--origin", "ci"]
    done = subprocess.run(command, timeout=RUN_TIMEOUT)
    print(f"parity {host.mode}: exit {done.returncode}", flush=True)
    return done.returncode


def parity(options: argparse.Namespace) -> None:
    with installed_builds(options, "parity-records", "parity-shim") as built:
        work, signer, trust, records, shim, hosts = built
        statuses = []
        for host in hosts:
            # The signer refuses to replace the bundle signature that ``measure`` wrote.
            directory = work / f"parity-{host.mode}"
            directory.mkdir()
            prepared = prepare_store(
                host, signer, directory, shim, trust,
                parity_tool.ROOT / parity_tool.DIRECTORY / "setup-store.sh",
                Path(f"/root/parity-prepared-{host.mode}"),
            )
            statuses.append(run_parity(host, prepared, work / "table", records))
    # The records are the runner's own by now.
    found = sorted(str(path) for path in records.glob("*.json"))
    judged = subprocess.run([PYTHON, str(PARITY_PROGRAM), "judge", *found], timeout=RUN_TIMEOUT)
    check(not any(statuses) and judged.returncode == 0, "the release parity program did not pass")


def check_approval(host: Gateway, records: Path) -> None:
    """The host is accepted against its own description, and each change refused by name."""
    approved = records / f"approved-{host.mode}.json"
    program = ["sudo", PYTHON, str(ACCEPTANCE_PROGRAM)]
    # The Air-Gapped network facts are read from inside the running service.
    host.start()
    command = [*program, "describe", "--mode", host.mode, "--out", str(approved)]
    subprocess.run(command, check=True, timeout=RUN_TIMEOUT)
    command = [*program, "check", "--approved", str(approved), "--records", str(records)]

    def accepted() -> None:
        check(
            subprocess.run(command, timeout=RUN_TIMEOUT).returncode == 0,
            "the host was not accepted against its own description",
        )

    def refused(what: str, line: str) -> None:
        done = subprocess.run(command, capture_output=True, text=True, timeout=RUN_TIMEOUT)
        print(done.stdout, end="", flush=True)
        check(done.returncode == 1 and line in done.stdout, f"{what} was not refused by its name")

    accepted()
    added = f"{UNITS}/{UNIT}.d/zz-unapproved.conf"
    source = records.parent / f"unapproved-{host.mode}.conf"
    source.write_text("[Service]\nNice=5\n", encoding="ascii")
    root("install", "-m", "0644", str(source), added)
    root("systemctl", "daemon-reload")
    refused("an added drop-in", f"unit file {added} is only in the second")
    root("rm", added)
    root("systemctl", "daemon-reload")
    program_bytes = Path(BINARY).read_bytes()
    original = records.parent / f"program-{host.mode}"
    original.write_bytes(program_bytes)
    changed = records.parent / f"changed-program-{host.mode}"
    # Bytes after the end of a program do not change what it does.
    changed.write_bytes(program_bytes + b"\0")
    root("install", "-m", "0755", str(changed), BINARY)
    refused("a changed program", f"the program {BINARY}: not the approved one")
    root("install", "-m", "0755", str(original), BINARY)
    root("apt-mark", "hold", HELD_PACKAGE)
    refused("a changed host fact", "fact held_packages differs")
    root("apt-mark", "unhold", HELD_PACKAGE)
    accepted()
    host.stop()


def sign_successors(signer: str, keys_of: Path, table: Path, mode: str, directory: Path) -> Path:
    """Throwaway successors of the genesis TPS1, signed with the job's operator key.

    Returns the inputs file of the acceptance tool. A release host is given
    successors that were signed elsewhere.
    """
    live = blake3((table / f"live-{mode}.epf1").read_bytes()).hex()
    margin = acceptance_tool.DRIFT_MARGIN[mode]

    def sign(name: str, seconds: int, *revoked: str) -> str:
        valid = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + seconds))
        command = [signer, "trust-snapshot", "--operator-key", str(keys_of / "operator.seed")]
        command += ["--policy-id", "pigloros-local", "--epoch", "2"]
        command += ["--previous", str(keys_of / "genesis.tps1"), "--valid-through", valid]
        command += [*revoked, "--out", str(directory / f"{name}.tps1")]
        subprocess.run(command, check=True, timeout=RUN_TIMEOUT)
        return valid

    sign("revoked", 30 * 86400, "--revoked-artifact", live)
    sign("stale", 30 * 86400)
    valid_through = sign("expired", margin + EXPIRY_SECONDS)
    inputs = {name: {"file": f"{name}.tps1"} for name in ("revoked", "stale", "expired")}
    inputs["expired"]["valid_through"] = valid_through
    target = directory / "successors.json"
    target.write_text(
        json.dumps({"format": acceptance_tool.FORMAT, **inputs}), encoding="utf-8"
    )
    return target


def other_closure(closure: Path, target: Path) -> Path:
    """A whole closure with another manifest than the one the table's records name."""
    shutil.copytree(closure, target)
    (target / package_gateway.MANIFEST).unlink()
    (target / package_gateway.CLOSURE_SBOM).unlink()
    package_gateway.write_manifest(target, "0.0.1")
    return target


def acceptance(options: argparse.Namespace) -> None:
    with installed_builds(options, "acceptance-records", "acceptance-shim") as built:
        work, signer, trust, records, shim, hosts = built
        statuses = []
        for host in hosts:
            directory = work / f"acceptance-{host.mode}"
            directory.mkdir()
            prepared = prepare_store(
                host, signer, directory, shim, trust,
                ROOT / "scripts/epf1_acceptance/setup-store.sh",
                Path(f"/root/acceptance-prepared-{host.mode}"),
            )
            plan, row = parity_tool.plans_of(host.mode)["replay"]
            start_registered(host, plan["rows"][str(row)]["drop_ins"])
            check_approval(host, records)
            # Saved again: the run takes no store that holds more than the prepared one.
            prepared = Path(f"{prepared}-served")
            script = ROOT / "scripts/epf1_acceptance/setup-store.sh"
            setup_store(shim, script, "save", str(prepared))
            command = ["sudo", PYTHON, str(ACCEPTANCE_PROGRAM), "run", "--mode", host.mode]
            command += ["--approved", str(records / f"approved-{host.mode}.json")]
            command += ["--prepared", str(prepared), "--records", str(records)]
            command += ["--replace-store", "--origin", "ci"]
            if host.mode == "air-gapped":
                other = other_closure(work / "closure", directory / "closure-other")
                command += ["--closure-other", str(other)]
            # Signed last: the short successor's time is already running.
            successors = sign_successors(
                signer, work / host.mode, work / "table", host.mode, directory
            )
            command += ["--successors", str(successors)]
            done = subprocess.run(command, timeout=RUN_TIMEOUT)
            print(f"acceptance {host.mode}: exit {done.returncode}", flush=True)
            statuses.append(done.returncode)
    check(not any(statuses), "the release acceptance cases did not pass")


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    before = commands.add_parser("prepare", help="make the build's provisional release table")
    for name in ("--work", "--signer", "--row-writer", "--evaluator", "--notices"):
        before.add_argument(name, type=Path, required=True)
    for command, purpose in (
        ("measure", "install the build and run every row"),
        ("parity", "install the build and run the release parity program"),
        ("acceptance", "install the build and run the release acceptance cases"),
    ):
        after = commands.add_parser(command, help=purpose)
        for name in ("--work", "--gateway", "--signer"):
            after.add_argument(name, type=Path, required=True)
    return parser.parse_args(arguments)


def main(arguments: list[str]) -> None:
    options = parse_arguments(arguments)
    if options.command == "prepare":
        prepare(options)
    elif options.command == "measure":
        measure(options)
    elif options.command == "parity":
        parity(options)
    else:
        acceptance(options)


if __name__ == "__main__":
    main(sys.argv[1:])
