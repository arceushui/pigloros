#!/usr/bin/env python3
"""Rehearse a rollback by restore with two Gateway programs.

    drill_gateway_rollback.py <prior program> <new program> <signer tool>
                              [--work <directory>]

It works on a database of its own, in an empty directory, and prints one JSON
report. The database has an erasure identity and resident keys, without which the
Gateway stores no Preference; the signer tool, ``sign-conformance-report``, signs
its erasure bundle. It needs a host that never had a Gateway, systemd 255 and
Linux 6.4 or newer, and root or passwordless sudo, because the programs run under
transient systemd units. The Gateway keeps its trust state and its key file under
``/var/lib/pigloros`` whatever database it serves: the drill makes that directory
and removes it. It backs up and restores with
``deploy/systemd/piglor-gateway-database.py``. The prior program must be a build
that puts a store version in its database, has resident keys and has the export
signer.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_STATE = (Path("/var/lib/pigloros"), Path("/var/lib/pigloros-owner-store"))
REAL_STATE = (*INSTALL_STATE, Path("/var/lib/private"))
PROFILE = "gateway-mode-local-v1"
SERVE_UNIT = "piglor-gateway"
BUNDLE_ROOT = "erasure-bundle/local"
ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
PRINCIPAL = f"""principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["{ACTOR}"]
operations = ["session.read", "timeline.create", "timeline.events.read", \
"timeline.signals.append", "preference.create", "preference.read"]
"""
# A Timeline, a signal on it and a Preference.
WRITES = 3
APPEND_ONLY = "python3 scripts/check_gateway_contract.py --append-only origin/main"
LIMITS = (
    "Shows that the v1 reads made with these two programs are the same after a rollback by "
    "restore. Doesn't show that the prior program can read newer data, that nothing is "
    "lost, or anything about routes that answer 409."
)


def load_database_tool():
    path = ROOT / "deploy/systemd/piglor-gateway-database.py"
    spec = importlib.util.spec_from_file_location("gateway_database", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


sys.dont_write_bytecode = True
tool = load_database_tool()

import check_resident_keys_systemd as keys_drill  # noqa: E402


class DrillError(Exception):
    """A refusal or a failed step."""


def gateway_units(run: Callable, command: str, *options: str) -> str:
    """What one ``systemctl`` listing says about Gateway units; refuses if it failed."""
    done = run(
        ["/usr/bin/systemctl", command, "--no-legend", *options, "piglor-gateway*"],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    found, complaint = done.stdout.strip(), done.stderr.strip()
    # list-unit-files exits 1, silently, when nothing matches.
    nothing = command == "list-unit-files" and done.returncode == 1 and not (found or complaint)
    if done.returncode != 0 and not nothing:
        raise DrillError(f"systemctl {command} failed, so the host can't be checked: {complaint}")
    return found


def require_bare_host(run: Callable = subprocess.run, state: tuple = INSTALL_STATE) -> None:
    """Refuse a host that has, or may have, a Gateway."""
    installed = gateway_units(run, "list-unit-files")
    loaded = gateway_units(run, "list-units", "--all", "--plain")
    if installed or loaded:
        raise DrillError("this host has a Gateway unit: use a throwaway host")
    for path in state:
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise DrillError(f"{path} can't be checked: {error}") from None
        raise DrillError(f"{path} exists: use a throwaway host")


def require_throwaway(work: Path) -> None:
    """Refuse a directory that could hold a real install."""
    resolved = work.resolve()
    if any(resolved == real or real in resolved.parents for real in REAL_STATE):
        raise DrillError(f"{work} belongs to a real install")
    if resolved.exists() and (not resolved.is_dir() or any(resolved.iterdir())):
        raise DrillError(f"{work} isn't an empty directory")


def as_root(*command: str) -> list[str]:
    return [*([] if os.geteuid() == 0 else ["sudo"]), *command]


def unit_command(
    unit: str, program: Path, credentials: dict, arguments: tuple, *properties: str
) -> list[str]:
    """``program`` as this user under a transient unit that holds ``credentials``."""
    return as_root(
        "systemd-run",
        f"--unit={unit}",
        "--collect",
        "--wait",
        "--pipe",
        "--quiet",
        f"--property=User={pwd.getpwuid(os.getuid()).pw_name}",
        *(f"--property={entry}" for entry in properties),
        *(f"--property=LoadCredential={name}:{path}" for name, path in credentials.items()),
        "--",
        str(program),
        *map(str, arguments),
    )


class KeyedHost:
    """What serving a throwaway database with resident keys takes of this host."""

    def __init__(self, signer: Path, work: Path) -> None:
        self.signer = signer
        self.secrets = work / "credentials"
        self.ready = False
        self.made_trust_state = False

    def credentials(self, *names: str) -> dict:
        return {name: self.secrets / name for name in names}

    def run_unit(self, unit: str, program: Path, names: tuple, *arguments: object) -> None:
        """A command that accepts only its own unit's credentials."""
        command = unit_command(unit, program, self.credentials(*names), arguments)
        subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=sys.stderr)

    def sign(self, *arguments: object) -> str:
        """The last word that the signer tool prints."""
        command = [str(self.signer), *map(str, arguments)]
        done = subprocess.run(command, check=True, capture_output=True, text=True)
        return done.stdout.split()[-1]

    def sign_with_passphrase(self, prompts: tuple, *arguments: object) -> str:
        command = [str(self.signer), *map(str, arguments)]
        answers = [(prompt, keys_drill.passphrase) for prompt in prompts]
        code, output = keys_drill.at_terminal(command, answers)
        if code != 0:
            raise DrillError(f"{arguments[0]} failed: {output[-300:]}")
        return output

    def trust_anchor(self, bundle_key: Path, genesis: Path) -> str:
        """Makes the bundle key and the genesis trust policy; returns the anchor."""
        output = self.sign_with_passphrase(
            ("New passphrase: ", "Repeat the new passphrase: "),
            "generate-key",
            "--out",
            bundle_key,
        )
        bundle_root = output.split("public-key ")[1].split()[0]
        # A release trust credential refuses the repository's public test keys.
        operator_seed = self.secrets / "operator.seed"
        operator_seed.write_text(f"{os.urandom(32).hex()}\n", encoding="ascii")
        valid_through = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
        genesis_digest = self.sign(
            "trust-snapshot",
            *("--operator-key", operator_seed),
            *("--bundle-root", f"{BUNDLE_ROOT}={bundle_root}"),
            *("--policy-id", "pigloros-local", "--epoch", "1"),
            *("--valid-through", valid_through, "--out", genesis),
        )
        operator = self.sign("public-key", "--key", operator_seed)
        return (
            'policy_id = "pigloros-local"\n'
            f'operator_public_key = "{operator}"\n'
            f'genesis_digest = "{genesis_digest}"\n'
            'deployment_scope = "local"\n'
        )

    def set_up(self, program: Path, database: Path) -> None:
        """Gives the database a Principal, an erasure identity and resident keys."""
        self.secrets.mkdir(mode=0o700)
        owner = str(os.getuid())
        directory = str(INSTALL_STATE[0])
        subprocess.run(as_root("install", "-d", "-m", "0700", "-o", owner, directory), check=True)
        self.made_trust_state = True
        bundle_key, genesis = self.secrets / "bundle.pem", self.secrets / "genesis.tps1"
        for name, content in (
            ("pigloros.release-trust", self.trust_anchor(bundle_key, genesis).encode()),
            ("pigloros.local-erasure-signer", os.urandom(32)),
            ("pigloros.gateway-export-signer", os.urandom(32)),
            ("pigloros.local-principal", PRINCIPAL.encode()),
            ("pigloros.resident-keys", os.urandom(32)),
        ):
            (self.secrets / name).write_bytes(content)
        bundle = self.secrets / "pigloros.local-erasure-bundle"
        self.run_unit(
            "piglor-gateway-trust-state-provision",
            program,
            ("pigloros.release-trust",),
            "provision-trust-state",
            genesis,
        )
        self.run_unit(
            "piglor-gateway-local-principal-provision",
            program,
            ("pigloros.local-principal",),
            "provision-local-principal",
            database,
        )
        self.run_unit(
            "piglor-gateway-local-erasure-provision",
            program,
            ("pigloros.local-erasure-signer", "pigloros.release-trust"),
            "provision-local-erasure",
            database,
            *("--issued-by", BUNDLE_ROOT, "--signer-owner", "pigloros.local-erasure-signer"),
            *("--out", bundle),
        )
        self.sign_with_passphrase(
            ("Passphrase: ",),
            "sign-erasure-bundle",
            *("--bundle", bundle, "--key", bundle_key),
            *("--out", self.secrets / "pigloros.local-erasure-bundle-signature"),
        )
        self.run_unit(
            "piglor-gateway-export-signer-provision",
            program,
            ("pigloros.gateway-export-signer",),
            "provision-export-signer",
            database,
        )
        self.run_unit(
            "piglor-gateway-resident-keys-switch-on",
            program,
            ("pigloros.resident-keys",),
            *("resident-keys", "switch-on", database),
        )
        self.ready = True

    def serve_command(self, program: Path, port: int, database: Path) -> list[str]:
        arguments = ("serve", "--profile", PROFILE, f"127.0.0.1:{port}", database)
        credentials = {}
        # Only the serve before the set-up, which binds the database, has no keys.
        if self.ready:
            arguments += ("--require-local-erasure", "--require-export-signer")
            names = (*keys_drill.ERASURE_CREDENTIALS, "pigloros.resident-keys")
            credentials = self.credentials(*names)
        runtime = ("RuntimeDirectory=pigloros", "RuntimeDirectoryMode=0750")
        return unit_command(SERVE_UNIT, program, credentials, arguments, *runtime)

    def stop(self, process: subprocess.Popen) -> None:
        unit = f"{SERVE_UNIT}.service"
        # A unit that already ended is gone, and there is nothing to say about that.
        subprocess.run(as_root("systemctl", "stop", unit), capture_output=True, check=False)
        try:
            process.wait(60)
        except subprocess.TimeoutExpired:
            subprocess.run(as_root("systemctl", "kill", "--signal=KILL", unit), check=False)
            process.wait()

    def clean_up(self) -> None:
        if self.made_trust_state:
            subprocess.run(as_root("rm", "-rf", str(INSTALL_STATE[0])), check=True)


class Client:
    """The public API of a served Gateway."""

    def __init__(self, port: int) -> None:
        self.port = port

    def request(
        self, method: str, path: str, body: dict | None = None, key: str | None = None
    ) -> tuple[int, bytes]:
        headers = {"x-piglor-actor-entity": ACTOR}
        if body is not None:
            headers["content-type"] = "application/json"
        if key is not None:
            headers["Idempotency-Key"] = key
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(method, path, body and json.dumps(body), headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def created(self, path: str, body: dict, key: str | None = None) -> dict:
        status, answer = self.request("POST", path, body, key)
        if status != 201:
            raise DrillError(f"POST {path} answered {status}: {answer[:200]!r}")
        return json.loads(answer)

    def write(self, label: str) -> list[str]:
        """Make the writes of one round; returns the paths that read them."""
        timeline = self.created("/v1/timelines", {"name": f"drill-{label}"})
        signal = {"entity_id": ACTOR, "dimension": "trust", "value": 0.5}
        self.created(f"/v1/timelines/{timeline['id']}/signals", signal)
        preference = self.created(
            "/v1/preferences",
            {"schema_version": 1, "weights": [{"dimension": "nature", "weight_micro": 800000}]},
            key=f"drill-{label}",
        )
        return [
            f"/v1/timelines/{timeline['id']}/events",
            f"/v1/preferences/{preference['id']}/revisions/1",
        ]

    def answers(self, paths: list[str]) -> dict:
        answers = {}
        for path in paths:
            status, body = self.request("GET", path)
            answers[path] = {"status": status, "sha256": hashlib.sha256(body).hexdigest()}
        return answers


def all_read(answers: dict) -> bool:
    return all(answer["status"] == 200 for answer in answers.values())


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_until_healthy(process: subprocess.Popen, client: Client, log: Path) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log.read_text(errors="replace")[-500:]
            raise DrillError(f"the program exited {process.returncode}: {tail}")
        with contextlib.suppress(OSError, http.client.HTTPException):
            if client.request("GET", "/health")[0] == 200:
                return
        time.sleep(0.2)
    raise DrillError("the program didn't become healthy in 60 seconds")


@contextlib.contextmanager
def serving(program: Path, database: Path, log: Path, host: KeyedHost) -> Iterator[Client]:
    """Serve ``database`` with ``program`` until the block ends."""
    port = free_port()
    with log.open("ab") as output:
        process = subprocess.Popen(
            host.serve_command(program, port, database),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=output,
        )
        try:
            client = Client(port)
            wait_until_healthy(process, client, log)
            yield client
        finally:
            host.stop(process)
    if process.returncode != 0:
        raise DrillError(f"{program} exited {process.returncode} when stopped")


def drill_host(database: Path, program: Path):
    """The database tool's view of the throwaway database: no root, no units."""

    def systemctl(*arguments: str) -> str:
        return "" if arguments[0] == "list-units" else f"serve --profile {PROFILE}"

    return tool.Host(
        database=database,
        # The program keeps it there, whatever database it serves.
        key_file=INSTALL_STATE[0] / "resident-keys.v1",
        binary=program,
        euid=lambda: 0,
        become=lambda _user: None,
        systemctl=systemctl,
        provenance_run=database.parent / "provenance-keys",
    )


class Rehearsal:
    """The steps of one drill; each returns whether it passed and what it saw."""

    def __init__(self, prior: Path, new: Path, work: Path, host: KeyedHost) -> None:
        self.prior, self.new, self.work, self.host = prior, new, work, host
        self.database = work / "state/gateway.db"
        self.log = work / "gateway.log"
        self.digests: dict = {}
        self.contract_version = None
        for directory in ("state", "backups", "upgraded"):
            (work / directory).mkdir(mode=0o700, parents=True)

    def serving(self, program: Path) -> contextlib.AbstractContextManager:
        return serving(program, self.database, self.log, self.host)

    def prior_serves(self) -> tuple[bool, dict]:
        # A first serve binds the database, which provisioning needs.
        with self.serving(self.prior):
            pass
        self.host.set_up(self.prior, self.database)
        with self.serving(self.prior) as client:
            self.kept = ["/v1/session", *client.write("before")]
            self.before = client.answers(self.kept)
            session = json.loads(client.request("GET", "/v1/session")[1])
            self.contract_version = session.get("contract", {}).get("contract_version")
        return all_read(self.before), {"answers": self.before}

    def back_up(self) -> tuple[bool, dict]:
        host = drill_host(self.database, self.prior)
        self.backup = tool.back_up(host, self.work / "backups")
        self.digests["before"] = tool.check_backup(self.backup)["mode_profile"]["digest"]
        return True, {}

    def new_serves(self) -> tuple[bool, dict]:
        with self.serving(self.new) as client:
            seen = client.answers(self.kept)
            self.added = client.write("after")
            added = client.answers(self.added)
        self.upgraded = tool.back_up(
            drill_host(self.database, self.new), self.work / "upgraded"
        )
        self.digests["upgraded"] = tool.check_backup(self.upgraded)["mode_profile"]["digest"]
        return seen == self.before and all_read(added), {"answers": {**seen, **added}}

    def restore(self) -> tuple[bool, dict]:
        # As in the runbook: restore while the new program is still the installed one.
        host = drill_host(self.database, self.new)
        with contextlib.redirect_stdout(sys.stderr):
            tool.restore(host, self.backup, without_resident_keys=False)
        return True, {}

    def prior_serves_restored(self) -> tuple[bool, dict]:
        with self.serving(self.prior) as client:
            seen = client.answers(self.kept)
            gone = client.answers(self.added)
            status, body = client.request("GET", "/v2/session")
        refused = (status, json.loads(body).get("code")) == (400, "unsupported-version")
        # A Gateway answers 503, not 404, for the Events of a Timeline it doesn't
        # have, so the missing Preference is what shows that the writes are gone.
        statuses = {answer["status"] for answer in gone.values()}
        lost = 404 in statuses and statuses <= {404, 503}
        answers = {**seen, **gone, "/v2/session": {"status": status}}
        return seen == self.before and lost and refused, {"answers": answers}

    def prior_on_upgraded(self) -> str:
        """For information: whether the prior program opens the newer database."""
        # In place of the restored one: the key file stays beside it and is never copied.
        try:
            with contextlib.redirect_stdout(sys.stderr):
                host = drill_host(self.database, self.prior)
                tool.restore(host, self.upgraded, without_resident_keys=False)
        except FAILURES as error:
            print(f"the upgraded database wasn't put back: {error}", file=sys.stderr)
            return "not tried"
        opened = False
        try:
            with self.serving(self.prior):
                opened = True
        except DrillError as error:
            print(f"the prior program on the upgraded database: {error}", file=sys.stderr)
        return "opened" if opened else "refused"


FAILURES = (
    AssertionError,  # from the terminal that the signer tool is driven through
    DrillError,
    tool.Refused,
    OSError,
    ValueError,
    http.client.HTTPException,
    subprocess.SubprocessError,
)

STEPS = (
    ("prior program serves and takes writes", Rehearsal.prior_serves),
    ("back up", Rehearsal.back_up),
    ("new program serves the same database", Rehearsal.new_serves),
    ("restore the backup", Rehearsal.restore),
    ("prior program serves the restored database", Rehearsal.prior_serves_restored),
)


def rehearse(prior: Path, new: Path, work: Path, host: KeyedHost) -> dict:
    """Run every step; after one that didn't pass, the rest are skipped and nothing is claimed."""
    rehearsal = Rehearsal(prior, new, work, host)
    steps = []
    stopped = False
    for name, action in STEPS:
        step = {"step": name, "result": "skipped"}
        steps.append(step)
        if stopped:
            continue
        try:
            passed, seen = action(rehearsal)
        except FAILURES as error:
            step.update(result="fail", error=str(error))
            stopped = True
        else:
            step.update(result="pass" if passed else "fail", **seen)
            stopped = not passed
    upgraded = "skipped" if stopped else rehearsal.prior_on_upgraded()
    programs = {"prior": tool.sha256(prior), "new": tool.sha256(new)}
    return {
        "drill": "gateway-rollback",
        "result": "pass" if all(step["result"] == "pass" for step in steps) else "fail",
        "programs": programs,
        "same-program": programs["prior"] == programs["new"],
        "mode_profile_digests": rehearsal.digests,
        "contract_version": rehearsal.contract_version,
        "steps": steps,
        "writes_lost": None if stopped else WRITES,
        "prior_program_on_upgraded_database": upgraded,
        "also_run": APPEND_ONLY,
        "limits": LIMITS,
    }


def main(argv: list[str] | None = None, bare_host: Callable[[], None] = require_bare_host) -> int:
    parser = argparse.ArgumentParser(description="Rehearse a rollback by restore.")
    parser.add_argument("prior", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("signer", type=Path, help="sign-conformance-report")
    parser.add_argument("--work", type=Path, help="an empty directory; default: a new one")
    arguments = parser.parse_args(argv)
    prior, new = arguments.prior.resolve(), arguments.new.resolve()
    signer = arguments.signer.resolve()
    try:
        for program in (prior, new, signer):
            if not program.is_file():
                raise DrillError(f"there is no program {program}")
        bare_host()
        if arguments.work is not None:
            require_throwaway(arguments.work)
        work = arguments.work or Path(tempfile.mkdtemp(prefix="gateway-rollback-drill-"))
        print(f"working in {work.resolve()}", file=sys.stderr)
        host = KeyedHost(signer, work.resolve())
        try:
            report = rehearse(prior, new, work.resolve(), host)
        finally:
            host.clean_up()
    except (DrillError, OSError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
