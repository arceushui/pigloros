#!/usr/bin/env python3
"""Check where the shipped serve units put the log lines and the metrics file.

Usage: check_gateway_telemetry_systemd.py <piglor-gateway>
<fork_admission_drill_credentials>

For the Local and the Air-Gapped unit, without a drop-in and with the Fork
drop-in: a line arrives in the Gateway's own journal and not in the normal one,
and the metrics file appears. It installs the program, a user and credentials
and removes them again, so it runs only on a throwaway CI runner with
passwordless sudo.
"""

import os
import pathlib
import pwd
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "deploy/systemd"
BINARY = "/usr/bin/piglor-gateway"
STATE = "/var/lib/pigloros"
CREDENTIALS = "/etc/credstore.encrypted"
UNITS = "/etc/systemd/system"
UNIT = "piglor-gateway.service"
PROVISION = "piglor-gateway-fork-admission-provision.service"
DROP_IN = f"{UNITS}/{UNIT}.d/local-fork-admission.conf"
JOURNAL_CONF = "/etc/systemd/journald@pigloros.conf"
METRICS = "/run/pigloros/gateway.metrics.v1"
ADDRESS = "http://127.0.0.1:8080"
LINE = "piglor-gateway v=1 "
FORK_CREDENTIALS = {
    "pigloros.fork-admission-auth": "FACR1.cbor",
    "pigloros.fork-admission-host-signer": "FAHK1.cbor",
    "pigloros.fork-classifier-profile": "FCP1.cbor",
}
MODES = (
    ("Local", "piglor-gateway.service", "gateway-mode-local-v1"),
    ("Air-Gapped", "air-gapped/piglor-gateway.service", "gateway-mode-air-gapped-v1"),
)
TIMEOUT = 120


def check(condition: bool, what: str) -> None:
    if not condition:
        raise AssertionError(what)


def root(*command: str, **options) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", *command], check=True, timeout=TIMEOUT, **options)


def output(*command: str) -> str:
    return root(*command, capture_output=True, text=True).stdout


def attempt(*command: str) -> str:
    """The output of a command that may fail."""
    done = subprocess.run(["sudo", *command], capture_output=True, text=True, timeout=TIMEOUT)
    return done.stdout


def exists(path: str) -> bool:
    return subprocess.run(["sudo", "test", "-e", path], timeout=TIMEOUT).returncode == 0


def waited(read, wanted: str) -> str:
    """What `read` gives once it holds `wanted`."""
    deadline = time.monotonic() + TIMEOUT
    while True:
        found = read()
        if wanted in found:
            return found
        check(time.monotonic() < deadline, f"never saw {wanted!r}, but: {found!r}")
        time.sleep(0.5)


def install(gateway: str, credentials_tool: str, work: str) -> None:
    check(os.environ.get("CI") == "true", "this check runs only on a CI runner")
    for path in (BINARY, STATE, f"{UNITS}/{UNIT}", JOURNAL_CONF):
        check(not exists(path), f"{path} is there already: this isn't a fresh runner")
    root("useradd", "--system", "--user-group", "--no-create-home", "pigloros")
    root("install", "-m", "0755", gateway, BINARY)
    root("install", "-m", "0644", str(SYSTEMD / JOURNAL_CONF.rsplit("/", 1)[1]), JOURNAL_CONF)
    root("install", "-m", "0644", str(SYSTEMD / PROVISION), f"{UNITS}/{PROVISION}")
    service = str(pwd.getpwnam("pigloros").pw_uid)
    tool = [credentials_tool, str(os.getuid()), service, work]
    subprocess.run(tool, check=True, timeout=TIMEOUT)
    root("mkdir", "-p", "-m", "0700", CREDENTIALS)
    for name, source in FORK_CREDENTIALS.items():
        target = f"{CREDENTIALS}/{name}.cred"
        encrypt = ("systemd-creds", "encrypt", f"--name={name}", "--with-key=host")
        root(*encrypt, f"{work}/{source}", target)


def journal(invocation: str, *namespace: str) -> str:
    match = f"_SYSTEMD_INVOCATION_ID={invocation}"
    return attempt("journalctl", *namespace, "--no-pager", "--output=cat", match)


def serve_and_check(what: str) -> None:
    root("systemctl", "start", UNIT)
    show = ("systemctl", "show", "--value", UNIT)
    pid = output(*show, "--property=MainPID").strip()
    invocation = output(*show, "--property=InvocationID").strip()
    # An Air-Gapped Gateway listens only in the unit's network namespace.
    curl = ("nsenter", "--target", pid, "--net", "curl", "--silent")
    retry = ("--retry", "60", "--retry-delay", "1", "--retry-connrefused")
    root(*curl, "--fail", *retry, f"{ADDRESS}/health", stdout=subprocess.DEVNULL)
    status = ("--output", "/dev/null", "--write-out", "%{http_code}")
    check(output(*curl, *status, f"{ADDRESS}/v1/nowhere") == "404", "no 404")

    refused = f"{LINE}event=request req=1 method=GET route=other status=404"
    waited(lambda: journal(invocation, "--namespace=pigloros"), refused)
    metrics = waited(lambda: attempt("cat", METRICS), "piglor_erasures_unfinished 0\n")
    check('piglor_unavailable_total{reason="erasure-repeat"} 0\n' in metrics, "no reason")
    owner = output("stat", "--format=%U %a", METRICS)
    check(owner == "pigloros 600\n", f"the metrics file is {owner}")

    root("systemctl", "stop", UNIT)
    check(not exists(METRICS), "the metrics file outlived the service")
    root("journalctl", "--sync")
    check(LINE not in journal(invocation), "a line is in the normal journal")
    print(f"{what}: the line is in the Gateway's journal and the file was written", flush=True)


def serve_both_ways(mode: str, unit: str, profile: str, work: str) -> None:
    root("rm", "-rf", STATE)
    root("install", "-m", "0644", str(SYSTEMD / unit), f"{UNITS}/{UNIT}")
    root("systemctl", "daemon-reload")
    serve_and_check(mode)

    root("systemctl", "start", PROVISION)
    shipped = (SYSTEMD / "drop-ins/local-fork-admission.conf").read_text(encoding="utf-8")
    drop_in = pathlib.Path(work, "local-fork-admission.conf")
    # The drop-in serves the Local profile; an Air-Gapped host changes it.
    drop_in.write_text(shipped.replace("gateway-mode-local-v1", profile), encoding="utf-8")
    root("install", "-D", "-m", "0644", str(drop_in), DROP_IN)
    root("systemctl", "daemon-reload")
    serve_and_check(f"{mode} with the Fork drop-in")
    root("rm", DROP_IN)


def remove() -> None:
    attempt("systemctl", "stop", UNIT, PROVISION)
    credentials = [f"{CREDENTIALS}/{name}.cred" for name in FORK_CREDENTIALS]
    units = [f"{UNITS}/{UNIT}", f"{UNITS}/{UNIT}.d", f"{UNITS}/{PROVISION}"]
    root("rm", "-rf", BINARY, STATE, JOURNAL_CONF, *units, *credentials)
    root("systemctl", "daemon-reload")
    root("userdel", "pigloros")


def main() -> None:
    gateway, credentials_tool = (str(pathlib.Path(a).resolve()) for a in sys.argv[1:3])
    with tempfile.TemporaryDirectory() as work:
        install(gateway, credentials_tool, work)
        try:
            for mode, unit, profile in MODES:
                serve_both_ways(mode, unit, profile, work)
        except BaseException:
            units = ("--namespace=*", "--no-pager", "--boot", "--unit=piglor-gateway*")
            print(attempt("journalctl", *units), flush=True)
            raise
        finally:
            remove()
    print("gateway telemetry check passed")


if __name__ == "__main__":
    main()
