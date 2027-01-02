#!/usr/bin/env python3
"""Run the shipped resident key script and its units under real systemd.

Usage: check_resident_keys_systemd.py <piglor-gateway> <resident_drill_copy>
<sign-conformance-report>

It installs the program and creates users, mounts and credentials, so it runs
only on a throwaway CI runner with passwordless sudo.
"""

import json
import os
import pathlib
import pty
import select
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BINARY = "/usr/bin/piglor-gateway"
SCRIPT = "/usr/local/sbin/piglor-gateway-resident-keys"
STATE = "/var/lib/pigloros"
DATABASE = f"{STATE}/gateway.db"
KEY_FILE = f"{STATE}/resident-keys.v1"
CREDENTIALS = "/etc/credstore.encrypted"
FINAL = f"{CREDENTIALS}/pigloros.resident-keys.cred"
NEW = f"{CREDENTIALS}/pigloros.resident-keys.new.cred"
OLD = f"{CREDENTIALS}/pigloros.resident-keys.old.cred"
NOTE = "/etc/pigloros/resident-keys.credential"
PLACE = "/mnt/drill-keys"
SOURCE = "drill-place"
UNIT = "piglor-gateway-resident-keys"
UNITS = "/etc/systemd/system"
PRINCIPAL_UNIT = "piglor-gateway-local-principal-provision"
# Where the Air-Gapped unit looks for its bundle closure, and the small one the drills put there.
CLOSURE_HOME = "/usr/share/pigloros"
CLOSURE_FIXTURE = ROOT / "apps/piglor-gateway/tests/data/air_gapped_closure"
MANIFEST = "manifest.json"
ACTOR = "01JC0GATEWAYQ0CA1ACT0R0000"
SIGNER = "pigloros.gateway-revocation-signer"
# What the Local Principal's unit holds once keys are on.
PRINCIPAL_CREDENTIALS = (
    "pigloros.local-principal",
    SIGNER,
    "pigloros.resident-keys",
    "pigloros.local-erasure-bundle",
    "pigloros.local-erasure-bundle-signature",
    "pigloros.release-trust",
)
PASSPHRASE = "drill"
ERASURE_CREDENTIALS = (
    "pigloros.local-erasure-bundle",
    "pigloros.local-erasure-bundle-signature",
    "pigloros.local-erasure-signer",
    "pigloros.release-trust",
    "pigloros.gateway-export-signer",
)
LOCAL_PRINCIPAL = f"""\
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["{ACTOR}"]
operations = ["session.read", "timeline.create", "timeline.signals.append"]

[consent]
subject_entity_id = "{ACTOR}"
grantee_entity_id = "{ACTOR}"

[[consent.grants]]
purpose = "operation"
data_categories = ["timeline"]
export_permitted = false
"""
TYPE_IT = "Type the private recovery key (spaces don't matter): "
TIMEOUT = 300


def check(condition: bool, what: str) -> None:
    if not condition:
        raise AssertionError(what)


def run(*command: str, **options) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, timeout=TIMEOUT, **options)


def root(*command: str, **options) -> subprocess.CompletedProcess:
    return run("sudo", *command, **options)


def exists(path: str) -> bool:
    return subprocess.run(["sudo", "test", "-e", path], timeout=TIMEOUT).returncode == 0


def digest(path: str) -> str:
    return root("sha256sum", path, capture_output=True, text=True).stdout.split()[0]


def keys(*arguments: str, code: int = 0) -> str:
    """The output of the shipped script, run without a terminal."""
    done = subprocess.run(
        ["sudo", SCRIPT, *arguments],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    output = done.stdout + done.stderr
    print(f"$ {' '.join(arguments)}\n{output}[exit {done.returncode}]", flush=True)
    check(done.returncode == code, f"{arguments} exited {done.returncode}, not {code}")
    return output


def at_terminal(command: list[str], answers: list) -> tuple[int, str]:
    """Runs a command on a pseudo-terminal and answers its prompts in turn.

    An answer is the prompt to wait for and a function of the output so far
    that returns what to type.
    """
    child, terminal = pty.fork()
    if child == 0:
        os.execvp(command[0], command)
    output = b""
    seen = 0
    waiting = list(answers)
    deadline = time.monotonic() + TIMEOUT
    while True:
        check(time.monotonic() < deadline, f"{command[-1]}: the terminal stayed open")
        if not select.select([terminal], [], [], 1)[0]:
            continue
        try:
            chunk = os.read(terminal, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            break
        output += chunk
        while waiting and waiting[0][0].encode() in output[seen:]:
            prompt, reply = waiting.pop(0)
            seen = output.index(prompt.encode(), seen) + len(prompt)
            os.write(terminal, reply(output.decode(errors="replace")))
    _, status = os.waitpid(child, 0)
    os.close(terminal)
    check(not waiting, f"{command[-1]}: a prompt never came")
    return os.waitstatus_to_exitcode(status), output.decode(errors="replace").replace("\r\n", "\n")


def typed(line: str):
    return lambda _output: f"{line}\n".encode()


def line_after(output: str, label: str) -> str:
    found = [line for line in output.splitlines() if line.startswith(label)]
    check(len(found) == 1, f"expected one line starting with {label!r}")
    return found[0].removeprefix(label)


def install(gateway: str) -> None:
    check(os.environ.get("CI") == "true", "this drill runs only on a CI runner")
    for path in (BINARY, SCRIPT, STATE, FINAL):
        check(not exists(path), f"{path} is there already: this isn't a fresh runner")
    root("useradd", "--system", "--user-group", "--no-create-home", "pigloros")
    root("install", "-m", "0755", gateway, BINARY)
    root("install", "-m", "0755", str(ROOT / "deploy/systemd/piglor-gateway-resident-keys.sh"), SCRIPT)
    root("mkdir", "-p", PLACE)
    root("mount", "-t", "tmpfs", "-o", "mode=0700,uid=pigloros,gid=pigloros", SOURCE, PLACE)


def install_closure() -> None:
    """Puts the drills' bundle closure where the Air-Gapped unit looks for it."""
    closure = f"{CLOSURE_HOME}/closure"
    root("install", "-d", "-m", "0755", CLOSURE_HOME, closure)
    for name in (MANIFEST, "notice.txt"):
        root("install", "-m", "0644", str(CLOSURE_FIXTURE / name), f"{closure}/{name}")


def gateway_command(*run_options: str, erasure: bool) -> list[str]:
    """The Gateway as its unit runs it, with the runtime directory."""
    command = [
        "systemd-run",
        "--unit=piglor-gateway",
        "--collect",
        "--service-type=exec",
        *run_options,
        "-pUser=pigloros",
        "-pStateDirectory=pigloros",
        "-pStateDirectoryMode=0700",
        "-pRuntimeDirectory=pigloros",
        "-pRuntimeDirectoryMode=0750",
        "-pKillSignal=SIGINT",
    ]
    options = []
    if erasure:
        for name in (*ERASURE_CREDENTIALS, "pigloros.resident-keys"):
            command.append(f"-pLoadCredentialEncrypted={name}:{CREDENTIALS}/{name}.cred")
        options += ["--require-local-erasure", "--require-export-signer"]
    serve = ["serve", "--profile", "gateway-mode-local-v1", "127.0.0.1:18480", DATABASE]
    return [*command, "--", BINARY, *serve, *options]


def start_gateway(*, erasure: bool) -> None:
    root(*gateway_command(erasure=erasure))
    probe = "exec 3<>/dev/tcp/127.0.0.1/18480"
    for _ in range(120):
        if subprocess.run(["bash", "-c", probe], capture_output=True).returncode == 0:
            return
        time.sleep(0.5)
    raise AssertionError("the Gateway didn't listen")


def stop_gateway() -> None:
    root("systemctl", "stop", "piglor-gateway.service")


def passphrase(_output: str) -> bytes:
    # The prompt comes before the terminal stops echoing.
    time.sleep(0.5)
    return f"{PASSPHRASE}\n".encode()


def credential(name: str, source: str) -> None:
    target = f"{CREDENTIALS}/{name}.cred"
    root("systemd-creds", "encrypt", f"--name={name}", "--with-key=host", source, target)


def make_trust(signer_tool: str, work: str, mode: str) -> dict:
    """The operator key, erasure bundle key, genesis TPS1 and release anchor of
    one run, for one deployment scope: ``local`` or ``air-gapped``.
    """
    root_id = {"local": "erasure-bundle/local", "air-gapped": "erasure-bundle/airgap"}[mode]

    def tool(*arguments: str) -> str:
        return run(signer_tool, *arguments, capture_output=True, text=True).stdout.split()[-1]

    # A key of this run: the Gateway refuses the public test keys.
    operator_seed = f"{work}/operator.seed"
    pathlib.Path(operator_seed).write_text(f"{os.urandom(32).hex()}\n", encoding="ascii")
    bundle_key = f"{work}/bundle.pem"
    code, output = at_terminal(
        [signer_tool, "generate-key", "--out", bundle_key],
        [("New passphrase: ", passphrase), ("Repeat the new passphrase: ", passphrase)],
    )
    check(code == 0, "generate-key failed")
    bundle_root = output.split("public-key ")[1].split()[0]
    genesis = f"{work}/genesis.tps1"
    valid_through = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 30 * 86400))
    genesis_digest = tool(
        "trust-snapshot",
        *("--operator-key", operator_seed),
        *("--bundle-root", f"{root_id}={bundle_root}"),
        *("--policy-id", "pigloros-local", "--epoch", "1"),
        *("--valid-through", valid_through, "--out", genesis),
    )
    operator_public_key = tool("public-key", "--key", operator_seed)
    anchor = (
        'policy_id = "pigloros-local"\n'
        f'operator_public_key = "{operator_public_key}"\n'
        f'genesis_digest = "{genesis_digest}"\n'
        f'deployment_scope = "{mode}"\n'
    )
    if mode == "air-gapped":
        # The one value an Air-Gapped anchor may hold.
        anchor += "drift_margin_seconds = 86400\n"
    return {
        "root_id": root_id,
        "bundle_key": bundle_key,
        "genesis": genesis,
        "genesis_digest": genesis_digest,
        "policy_id": "pigloros-local",
        "operator_public_key": operator_public_key,
        "anchor": anchor,
    }


def set_up_local_erasure(
    signer_tool: str,
    work: str,
    *,
    mode: str = "local",
    principal: str | None = LOCAL_PRINCIPAL,
    trust: dict | None = None,
    trust_state: bool = True,
) -> None:
    """Gives the database an erasure identity as an operator does, with the
    shipped units, and leaves the credentials that serving under it needs.
    ``mode`` is the deployment scope of the host: ``local`` or ``air-gapped``.
    ``principal`` is ``None`` on a host whose Local Principal is provisioned
    already, and ``trust`` holds what ``make_trust`` made before this call.
    ``trust_state`` is false on a host that keeps its trust state store.
    """
    trust = trust or make_trust(signer_tool, work, mode)
    credentials = [
        ("pigloros.release-trust", trust["anchor"].encode()),
        ("pigloros.local-erasure-signer", os.urandom(32)),
        ("pigloros.gateway-export-signer", os.urandom(32)),
    ]
    steps = ["local-erasure", "export-signer"]
    if principal is not None:
        credentials.append(("pigloros.local-principal", principal.encode()))
        steps.insert(0, "local-principal")
    if trust_state:
        steps.insert(0, "trust-state")
    root("mkdir", "-p", "-m", "0700", CREDENTIALS)
    for name, content in credentials:
        source = pathlib.Path(work, name)
        source.write_bytes(content)
        credential(name, str(source))

    state_file = f"{STATE}/trust-policy-genesis.tps1"
    genesis = trust["genesis"]
    root("install", "-m", "0600", "-o", "pigloros", "-g", "pigloros", genesis, state_file)
    provisioning = [f"piglor-gateway-{step}-provision.service" for step in steps]
    for unit in provisioning:
        root("install", "-m", "0644", str(ROOT / "deploy/systemd" / unit), f"{UNITS}/{unit}")
    if mode == "air-gapped":
        drop_in = f"{UNITS}/piglor-gateway-local-erasure-provision.service.d"
        source = pathlib.Path(work, "erasure-root.conf")
        source.write_text(f"[Service]\nEnvironment=PIGLOR_ERASURE_ROOT={trust['root_id']}\n")
        root("mkdir", "-p", drop_in)
        root("install", "-m", "0644", str(source), f"{drop_in}/erasure-root.conf")
    root("systemctl", "daemon-reload")
    for unit in provisioning:
        root("systemctl", "start", unit)

    bundle, signature = f"{work}/bundle.elb1", f"{work}/bundle.elb1s"
    written = f"{STATE}/local-erasure-bundle.elb1"
    root("install", "-m", "0600", "-o", str(os.getuid()), written, bundle)
    code, _ = at_terminal(
        [
            signer_tool,
            "sign-erasure-bundle",
            *("--bundle", bundle, "--key", trust["bundle_key"], "--out", signature),
        ],
        [("Passphrase: ", passphrase)],
    )
    check(code == 0, "sign-erasure-bundle failed")
    credential("pigloros.local-erasure-bundle", bundle)
    credential("pigloros.local-erasure-bundle-signature", signature)


def seal_copy(sealer: str) -> None:
    """Puts a copy of the key file at the second place, as the Gateway will."""
    copy = f"{PLACE}/resident-keys.v1.copy"
    root(
        "bash",
        "-c",
        'set -o pipefail; systemd-creds decrypt --name=pigloros.resident-keys "$1" - | "$2" "$3" "$4"',
        "seal",
        FINAL,
        sealer,
        KEY_FILE,
        copy,
    )
    root("chown", "pigloros:pigloros", copy)
    root("chmod", "0600", copy)


def make_recovery_key(gateway: str, work: str) -> tuple[str, str]:
    """The public key and, as shown in groups, the private key."""
    public_file = f"{work}/recovery.pub"
    shown = {}

    def written_down(output: str) -> bytes:
        text = output.replace("\r\n", "\n")
        start = text.index("reach it.\n") + len("reach it.\n")
        shown["key"] = text[start : text.index("Press Enter")].strip()
        return b"\n"

    code, _ = at_terminal(
        [gateway, "resident-keys", "make-recovery-key", public_file],
        [
            ("Press Enter when you have written it down. ", written_down),
            (TYPE_IT, lambda _output: f"{shown['key']}\n".encode()),
        ],
    )
    # The output holds the private key, so it isn't printed.
    check(code == 0, "make-recovery-key failed")
    return pathlib.Path(public_file).read_text().strip(), shown["key"]


def restore(checking_key: str, answers: list, code: int) -> str:
    command = ["sudo", SCRIPT, "restore", DATABASE, PLACE, checking_key, "none"]
    status, output = at_terminal(command, answers)
    print(f"$ restore\n{output}[exit {status}]", flush=True)
    check(status == code, f"restore exited {status}, not {code}")
    return output


def check_note() -> None:
    # The runner has no TPM.
    check(root("cat", NOTE, capture_output=True, text=True).stdout == "host\n", "wrong note")


def switching_on(signer_tool: str, work: str) -> None:
    # A first serve binds the database, which provisioning needs.
    start_gateway(erasure=False)
    stop_gateway()
    check("all of /" in keys("show-second-place", DATABASE, "/", code=1), "/ was taken")
    check("can't reach" in keys("show-second-place", DATABASE, "//home", code=1), "/home was taken")
    missing = keys("switch-on", f"{STATE}/absent.db", code=1)
    check("There is no database" in missing and not exists(NEW), "a wrong database path went on")
    refused = keys("switch-on", DATABASE, code=80)
    check("the database has no erasure identity" in refused, "no reason for the refusal")
    check(not any(map(exists, (KEY_FILE, FINAL, NEW, OLD, NOTE))), "a refusal left something")

    set_up_local_erasure(signer_tool, work)
    keys("switch-on", DATABASE)
    check(exists(KEY_FILE) and exists(FINAL), "no key file or credential")
    check(not exists(NEW) and not exists(OLD), "a temporary credential is left")
    check_note()
    owner = root("stat", "-c", "%U %a", KEY_FILE, capture_output=True, text=True).stdout
    check(owner == "pigloros 600\n", f"the key file is {owner}")

    before = (digest(KEY_FILE), digest(FINAL))
    keys("switch-on", DATABASE, code=80)
    check(before == (digest(KEY_FILE), digest(FINAL)), "a second switch-on changed something")
    check(not exists(NEW) and not exists(OLD), "a temporary credential is left")


def consents() -> list:
    request = urllib.request.Request(
        "http://127.0.0.1:18480/v1/session", headers={"x-piglor-actor-entity": ACTOR}
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return json.load(response)["consents"]


def post(path: str, body: dict) -> dict:
    """The answer of a write that must be accepted."""
    request = urllib.request.Request(
        f"http://127.0.0.1:18480{path}",
        data=json.dumps(body).encode(),
        headers={"x-piglor-actor-entity": ACTOR, "content-type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        check(response.status == 201, f"{path} answered {response.status}")
        return json.load(response)


def writing_under_the_key() -> None:
    """The shipped build stores a signal of a person who has a key."""
    timeline = post("/v1/timelines", {"name": "drill"})
    signal = {"entity_id": ACTOR, "dimension": "trust", "value": 0.5, "subject": "drill"}
    post(f"/v1/timelines/{timeline['id']}/signals", signal)


def recording_consents(work: str) -> None:
    """Once keys are on, a second run of the shipped unit records the consent
    that the first one left waiting. It is refused while the Gateway runs.
    """
    seed = pathlib.Path(work, SIGNER)
    seed.write_bytes(os.urandom(32))
    credential(SIGNER, str(seed))

    # Starting the unit would stop the Gateway, so the program runs under the
    # unit's name instead.
    unit = f"{PRINCIPAL_UNIT}.service"
    root("rm", f"{UNITS}/{unit}")
    root("systemctl", "daemon-reload")
    start_gateway(erasure=True)
    check(consents() == [], "a consent was recorded before the second run")
    loaded = [
        f"-pLoadCredentialEncrypted={name}:{CREDENTIALS}/{name}.cred"
        for name in PRINCIPAL_CREDENTIALS
    ]
    refused = subprocess.run(
        [
            "sudo", "systemd-run", f"--unit={PRINCIPAL_UNIT}", "--collect", "--wait", "--pipe",
            "-pUser=pigloros", "-pStateDirectory=pigloros", "-pStateDirectoryMode=0700",
            *loaded,
            "--", BINARY, "provision-local-principal", DATABASE,
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    check(refused.returncode != 0, "consents were recorded while the Gateway ran")
    check("stop the Gateway" in refused.stdout + refused.stderr, "no reason for the refused run")
    stop_gateway()

    root("install", "-m", "0644", str(ROOT / "deploy/systemd" / unit), f"{UNITS}/{unit}")
    root("systemctl", "daemon-reload")
    root("systemctl", "start", unit)
    start_gateway(erasure=True)
    check(len(consents()) == 1, "the Session lists no consent")
    writing_under_the_key()
    stop_gateway()


def stopped_before_step_3() -> None:
    """The new credential and the note still have their temporary names."""
    final = digest(FINAL)
    root("mv", FINAL, NEW)
    root("mv", NOTE, f"{NOTE}.new")

    # One that doesn't open is removed only on the operator's word. The key
    # file is healthy, so agreeing that it is unreadable is refused.
    root("cp", NEW, f"{NEW}.kept")
    root("bash", "-c", 'echo garbage >"$1"', "break", NEW)
    command = ("start-again-without-old-file", DATABASE)
    check("--new-credential-is-lost" in keys(*command, code=1), "the script went on")
    check(exists(NEW), "a credential was removed unasked")
    root("mv", f"{NEW}.kept", NEW)

    finished = keys(*command, code=81)
    check("An earlier run was finished" in finished, "the earlier run wasn't named")
    check(exists(FINAL) and not exists(NEW) and not exists(OLD), "step 3 didn't run")
    check(exists(KEY_FILE) and digest(FINAL) == final, "finishing lost the key or its file")
    check_note()
    check("The key file was read." in keys("status"), "status didn't read the key file")

    # With the present credential in place, a lost new one is made again.
    before = (digest(KEY_FILE), digest(FINAL))
    root("bash", "-c", 'echo garbage >"$1"', "break", NEW)
    keys("--new-credential-is-lost", *command, "unreadable", code=80)
    check(not exists(NEW) and not exists(OLD), "a refusal left a credential")
    check(before == (digest(KEY_FILE), digest(FINAL)), "a refusal changed something")


def one_command_at_a_time() -> None:
    lock = f"/run/{UNIT}/lock"
    busy = subprocess.run(
        ["sudo", "flock", lock, SCRIPT, "confirm-database", DATABASE],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    check(busy.returncode == 1, f"a second command exited {busy.returncode}")
    check("Another resident key command is running." in busy.stderr, "the lock wasn't named")
    root("flock", lock, SCRIPT, "status")


def while_the_town_runs() -> None:
    refused = subprocess.run(
        ["sudo", *gateway_command("--wait", "--pipe", erasure=False)],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    check(refused.returncode != 0, "a serve without Local erasure ran")
    reason = "serves only with --require-local-erasure"
    check(reason in refused.stdout + refused.stderr, "no reason for the refused serve")

    start_gateway(erasure=True)
    status = keys("status")
    running = "The key file is in use. The status that the Gateway wrote at "
    check(running in status, "status didn't read what the Gateway wrote")
    check("Credential binding: not bound" in status, "status lacks the binding")
    check("New erasure requests: accepted" in status, "status lacks the erasure state")
    refused = keys("start-again-without-old-file", DATABASE, code=1)
    check("Stop the Gateway first" in refused, "a running Gateway wasn't refused")
    check(not exists(NEW), "a credential was made while the Gateway ran")
    refused = keys("confirm-database", DATABASE, code=1)
    check("Stop the Gateway first" in refused, "a running Gateway wasn't refused")
    active = subprocess.run(["systemctl", "is-active", "--quiet", "piglor-gateway.service"])
    check(active.returncode == 0 and exists("/run/pigloros"), "status disturbed the Gateway")
    stop_gateway()


def backing_up(gateway: str, sealer: str, work: str) -> str:
    """Sets up the backup and proves a copy; returns the private key."""
    public_key, private_key = make_recovery_key(gateway, work)
    found = keys("show-second-place", DATABASE, PLACE)
    check(f"Source: {SOURCE}\nMounted at: {PLACE}\n" in found, "the units see another mount")
    set_up = keys("set-up-backup", DATABASE, public_key, PLACE, SOURCE, PLACE)
    checking_key = line_after(set_up, "Checking key: ")

    seal_copy(sealer)
    copy = f"{work}/resident-keys.v1.copy"
    root("install", "-m", "0600", "-o", str(os.getuid()), f"{PLACE}/resident-keys.v1.copy", copy)
    code, opened = at_terminal(
        [gateway, "resident-keys", "open-copy", copy, checking_key],
        [(TYPE_IT, typed(private_key))],
    )
    check(code == 0, "open-copy failed")
    keys("enter-check-code", DATABASE, line_after(opened, "Check code of this copy: "))
    check("Check code: entered" in keys("status"), "the code wasn't noted")

    same = keys("change-recovery-key", DATABASE, public_key)
    check("That is the present recovery key." in same, "the same key changed something")
    confirmed = keys("confirm-database", DATABASE)
    check("confirmed: 0 handed-out keys" in confirmed, "unexpected unknown keys")
    started = keys("start-again", DATABASE)
    check("a new key file under the same file key." in started, "not started again")
    check(line_after(started, "Checking key: ") == checking_key, "the checking key changed")
    # The next serve notes the new file in the database. A restore of its copy
    # without a receipt is refused while the database notes another file last.
    start_gateway(erasure=True)
    stop_gateway()
    return private_key


def key_digest() -> str:
    """Of the key that the present credential holds, which isn't printed."""
    command = 'set -o pipefail; systemd-creds decrypt --name=pigloros.resident-keys "$1" - | sha256sum'
    return root("bash", "-c", command, "digest", FINAL, capture_output=True, text=True).stdout


def an_old_credential_of_an_earlier_run() -> None:
    """It becomes the present one again, whether that is broken or absent. One
    that doesn't open is kept until the operator says that it is lost.
    """
    refused = ("start-again-without-old-file", DATABASE, "unreadable")
    present = key_digest()
    saved = f"{FINAL}.saved"
    root("cp", "-p", FINAL, saved)
    check(exists(OLD), "no old credential to start from")

    root("bash", "-c", 'echo garbage >"$1"', "break", FINAL)
    keys("--credential-is-lost", *refused, code=80)
    check(key_digest() == present, "the old credential didn't become the present one")
    check_note()
    check(not exists(NEW) and not exists(OLD), "a refusal left a credential")

    # The same with no present credential, which needs no word of the operator.
    command = (
        'set -o pipefail; systemd-creds decrypt --name=pigloros.resident-keys "$1" - | '
        'systemd-creds encrypt --name=pigloros.resident-keys.old --with-key=host - "$2"'
    )
    root("bash", "-c", command, "copy", FINAL, OLD)
    root("rm", FINAL)
    keys(*refused, code=80)
    check(key_digest() == present, "the old credential didn't become the present one")
    check_note()
    check(not exists(NEW) and not exists(OLD), "a refusal left a credential")

    root("rm", FINAL)
    root("bash", "-c", 'echo garbage >"$1"', "break", OLD)
    old = digest(OLD)
    check("--credential-is-lost" in keys(*refused, code=1), "the script went on")
    keys("--credential-is-lost", *refused, code=80)
    check(digest(OLD) == old, "a refusal lost the old credential")
    check(not exists(FINAL) and not exists(NEW), "a refusal left a credential")
    check(not exists(KEY_FILE), "a refusal wrote a key file")
    root("rm", OLD)
    root("mv", saved, FINAL)


def restoring(sealer: str, private_key: str) -> None:
    status = keys("status")
    checking_key = line_after(status, "Checking key: ")
    seal_copy(sealer)
    # The key file is lost.
    root("rm", KEY_FILE)
    final = digest(FINAL)

    refused = subprocess.run(
        ["sudo", SCRIPT, "restore", DATABASE, PLACE, checking_key, "none"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT,
    )
    check(refused.returncode == 1 and not exists(NEW), "a restore ran without a terminal")

    restore(checking_key, [(TYPE_IT, typed("wrong"))] * 3, 80)
    check(not any(map(exists, (KEY_FILE, NEW, OLD))), "a refused restore left something")
    check(digest(FINAL) == final, "a refused restore changed the credential")

    # A signal stops the program while the key is being typed. systemd calls
    # that a success; the script must not.
    def stop_the_unit(_output: str) -> bytes:
        time.sleep(1)
        root("systemctl", "kill", "--signal=HUP", f"{UNIT}-restore.service")
        return b""

    half = private_key[: len(private_key) // 2]
    answers = [(TYPE_IT, lambda _output: half.encode()), ("", stop_the_unit)]
    stopped = restore(checking_key, answers, 1)
    check(half not in stopped, "the recovery key was echoed")
    check(exists(NEW) and exists(OLD), "an unknown outcome dropped a credential")
    check(digest(FINAL) == final and not exists(KEY_FILE), "an unknown outcome changed the host")
    an_old_credential_of_an_earlier_run()

    done = restore(checking_key, [(TYPE_IT, typed(private_key))], 0)
    check(half not in done, "the recovery key was echoed")
    check("The key file is restored from the copy at the second place" in done, "not restored")
    check(exists(KEY_FILE) and not exists(NEW) and not exists(OLD), "step 3 didn't run")
    check(digest(FINAL) != final, "the new credential isn't in place")
    check("without a receipt" in keys("status"), "the restore isn't recorded")

    # A stop before step 3: the new credential still has its temporary name.
    root("mv", FINAL, NEW)
    again = restore(checking_key, [], 0)
    check("so your restore is done." in again, "the earlier restore wasn't finished")
    check(exists(FINAL) and not exists(NEW), "step 3 didn't run")


def starting_again_without_a_credential(public_file: str) -> None:
    public_key = pathlib.Path(public_file).read_text().strip()
    root("bash", "-c", 'echo garbage >"$1"', "break", FINAL)
    check("doesn't open" in keys("status", code=1), "a broken credential wasn't named")
    key_file = digest(KEY_FILE)
    command = ("start-again-without-old-file", DATABASE, public_key)
    check("--credential-is-lost" in keys(*command, code=1), "the script went on")
    keys("--credential-is-lost", *command, code=80)
    check(digest(KEY_FILE) == key_file and not exists(NEW), "a refusal changed something")
    started = keys("--credential-is-lost", *command, "unreadable")
    check("a new key file under the new file key." in started, "not started again")
    check(exists(FINAL) and not exists(NEW) and not exists(OLD), "step 3 didn't run")
    keys("status")


def main() -> None:
    gateway, sealer, signer_tool = (
        str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:4]
    )
    install(gateway)
    with tempfile.TemporaryDirectory() as work:
        private_key = ""
        try:
            switching_on(signer_tool, work)
            recording_consents(work)
            stopped_before_step_3()
            one_command_at_a_time()
            while_the_town_runs()
            private_key = backing_up(gateway, sealer, work)
            restoring(sealer, private_key)
            starting_again_without_a_credential(f"{work}/recovery.pub")
        finally:
            # The shipped serve unit logs to a journal namespace of its own,
            # which a read of every journal covers too.
            every_journal = "--namespace=*"
            journal = root(
                "journalctl", "--no-pager", "--boot", every_journal,
                capture_output=True, text=True,
            ).stdout
            half = private_key[: len(private_key) // 2]
            for form in (half, private_key.replace(" ", "")):
                check(not form or form not in journal, "the recovery key is in the journal")
            units = root(
                "journalctl", "--no-pager", "--boot", every_journal, "--unit=piglor-gateway*",
                capture_output=True, text=True,
            ).stdout
            print(units, flush=True)
    print("resident key drill passed")


if __name__ == "__main__":
    main()
