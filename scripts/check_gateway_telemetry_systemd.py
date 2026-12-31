#!/usr/bin/env python3
"""Check where the shipped serve units put the log lines and the metrics file.

Usage: check_gateway_telemetry_systemd.py <piglor-gateway>

For the Local and the Air-Gapped unit, without a drop-in and with the Fork
drop-in: a line arrives in the Gateway's own journal and not in the normal one,
and the metrics file appears. A process inside the Local unit reaches the
Gateway, but no address of the runner's network, no other loopback address and
no DNS or D-Bus socket. It installs the program, a user and credentials
and removes them again, so it runs only on a throwaway CI runner with
passwordless sudo.
"""

import contextlib
import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

from check_resident_keys_systemd import CLOSURE_HOME, install_closure

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYSTEMD = ROOT / "deploy/systemd"
# The Fork admission credentials and the two user ids they name; a test in
# pos-crypto keeps them current.
DRILL = ROOT / "crates/pos-crypto/tests/vectors/fork-admission-drill.json"
BINARY = "/usr/bin/piglor-gateway"
STATE = "/var/lib/pigloros"
CREDENTIALS = "/etc/credstore.encrypted"
UNITS = "/etc/systemd/system"
UNIT = "piglor-gateway.service"
PROVISION = "piglor-gateway-fork-admission-provision.service"
DROP_IN = f"{UNITS}/{UNIT}.d/local-fork-admission.conf"
JOURNAL_CONF = "/etc/systemd/journald@pigloros.conf"
METRICS = "/run/pigloros/gateway.metrics.v1"
FORK_SOCKET = "/run/pigloros/fork-admission.sock"
ADDRESS = "http://127.0.0.1:8080"
LINE = "piglor-gateway v=1 "
FORK_CREDENTIALS = {
    "pigloros.fork-admission-auth": "FACR1.cbor",
    "pigloros.fork-admission-host-signer": "FAHK1.cbor",
    "pigloros.fork-classifier-profile": "FCP1.cbor",
}
# Every lasting file and directory that install(), the checks or the Gateway makes.
INSTALLED = (
    BINARY, STATE, CLOSURE_HOME, JOURNAL_CONF,
    *(f"{UNITS}/{name}" for name in (UNIT, f"{UNIT}.d", PROVISION)),
    *(f"{CREDENTIALS}/{name}.cred" for name in FORK_CREDENTIALS),
)
# Each mode's unit, profile, and what its command line adds to the Fork drop-in's.
MODES = (
    ("Local", "piglor-gateway.service", "gateway-mode-local-v1", ""),
    (
        "Air-Gapped",
        "air-gapped/piglor-gateway.service",
        "gateway-mode-air-gapped-v1",
        f" --bundle {CLOSURE_HOME}/closure",
    ),
)
TIMEOUT = 120
# An IPv6 address for the runner, which may have none but loopback.
IPV6 = "fd00:7067::1"
HIDDEN_SOCKETS = ("/run/systemd/resolve/io.systemd.Resolve", "/run/dbus/system_bus_socket")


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
    """Whether anything, also a dangling link, is at the path."""
    test = ["sudo", "test", "-e", path, "-o", "-L", path]
    return subprocess.run(test, timeout=TIMEOUT).returncode == 0


def known(database: str) -> bool:
    """Whether the passwd or group database has the pigloros entry."""
    query = ["getent", database, "pigloros"]
    return subprocess.run(query, capture_output=True, timeout=TIMEOUT).returncode == 0


def waited(read, wanted: str) -> str:
    """What `read` gives once it holds `wanted`."""
    deadline = time.monotonic() + TIMEOUT
    while True:
        found = read()
        if wanted in found:
            return found
        check(time.monotonic() < deadline, f"never saw {wanted!r}, but: {found!r}")
        time.sleep(0.5)


def preflight() -> None:
    """Refuses a host on which removing what install() makes would lose something."""
    check(os.environ.get("CI") == "true", "this check runs only on a CI runner")
    # Without this a refused sudo would read as "nothing is there".
    root("true")
    for path in INSTALLED:
        check(not exists(path), f"{path} is there already: this isn't a fresh runner")
    for database in ("passwd", "group"):
        check(not known(database), f"pigloros is in {database} already")


def install(gateway: str, work: str) -> None:
    drill = json.loads(DRILL.read_text(encoding="utf-8"))
    uid = str(drill["service_uid"])
    account = ("useradd", "--system", "--user-group", "--no-create-home", "--uid", uid)
    root(*account, "pigloros")
    root("install", "-m", "0755", gateway, BINARY)
    root("install", "-m", "0644", str(SYSTEMD / JOURNAL_CONF.rsplit("/", 1)[1]), JOURNAL_CONF)
    root("install", "-m", "0644", str(SYSTEMD / PROVISION), f"{UNITS}/{PROVISION}")
    install_closure()
    root("mkdir", "-p", "-m", "0700", CREDENTIALS)
    for name, source in FORK_CREDENTIALS.items():
        target = f"{CREDENTIALS}/{name}.cred"
        encrypt = ("systemd-creds", "encrypt", f"--name={name}", "--with-key=host")
        plain = pathlib.Path(work, source)
        plain.write_bytes(bytes.fromhex(drill[source]))
        root(*encrypt, str(plain), target)


def journal(invocation: str, *namespace: str) -> str:
    match = f"_SYSTEMD_INVOCATION_ID={invocation}"
    return output("journalctl", *namespace, "--no-pager", "--output=cat", match)


class EveryAddress(http.server.ThreadingHTTPServer):
    """An HTTP server on every IPv4 and IPv6 address of the runner."""

    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


@contextlib.contextmanager
def listening_everywhere():
    """The port of a server that answers on every address."""
    with EveryAddress(("::", 0), http.server.BaseHTTPRequestHandler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_port
        finally:
            server.shutdown()


@contextlib.contextmanager
def ipv6_address():
    address = ("dev", "lo")
    root("ip", "-6", "address", "add", f"{IPV6}/128", *address)
    try:
        yield
    finally:
        root("ip", "-6", "address", "del", f"{IPV6}/128", *address)


def answers(url: str, group: str | None = None) -> bool:
    """Whether the URL gives any HTTP answer, asked from inside a control group if named."""
    join = f"echo $$ > /sys/fs/cgroup{group}/cgroup.procs && " if group else ""
    # The runner's own addresses must not go through a proxy.
    curl = "exec curl --silent --noproxy '*' --max-time 5 --output /dev/null"
    command = ["sudo", "sh", "-ec", f'{join}{curl} "$1"', "sh", url]
    done = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT)
    # Anything but curl's "can't connect" and "timed out" is a broken check.
    check(done.returncode in (0, 7, 28), f"curl {url}: {done.returncode} {done.stderr}")
    return done.returncode == 0


def check_connections(pid: str) -> None:
    """The unit's processes reach the Gateway and nothing that leads off the host."""
    group = output("systemctl", "show", "--value", "--property=ControlGroup", UNIT).strip()
    check(group.endswith(f"/{UNIT}"), f"the unit's control group is {group!r}")
    check(answers(f"{ADDRESS}/health", group), "the unit can't reach its own Gateway")
    own = [address for address in output("hostname", "-I").split() if "." in address]
    check(bool(own), "the runner has no IPv4 address")
    with ipv6_address(), listening_everywhere() as port:
        for host in (*own, "127.0.0.2", f"[{IPV6}]"):
            url = f"http://{host}:{port}/"
            check(answers(url), f"{host} doesn't answer outside the unit")
            check(not answers(url, group), f"the unit reaches {host}")
    for path in HIDDEN_SOCKETS:
        check(exists(path), f"the runner has no {path}")
        inside = ["sudo", "nsenter", "--target", pid, "--mount", "test", "!", "-e", path]
        found = subprocess.run(inside, timeout=TIMEOUT).returncode
        check(found == 0, f"{path} is not hidden in the unit: {found}")


def serve_and_check(what: str, fork: bool, local: bool) -> None:
    root("systemctl", "start", UNIT)
    show = ("systemctl", "show", "--value", UNIT)
    pid = output(*show, "--property=MainPID").strip()
    invocation = output(*show, "--property=InvocationID").strip()
    # An Air-Gapped Gateway listens only in the unit's network namespace.
    curl = ("nsenter", "--target", pid, "--net", "curl", "--silent")
    retry = ("--retry", "60", "--retry-delay", "1", "--retry-connrefused")
    root(*curl, "--fail", *retry, f"{ADDRESS}/health", stdout=subprocess.DEVNULL)
    # The Fork socket is there exactly when the drop-in's command line runs.
    check(exists(FORK_SOCKET) == fork, f"{what}: the Fork socket is wrong")
    if local:
        check_connections(pid)
    status = ("--output", "/dev/null", "--write-out", "%{http_code}")
    check(output(*curl, *status, f"{ADDRESS}/v1/nowhere") == "404", "no 404")

    refused = f"{LINE}event=request req=1 method=GET route=other status=404"
    waited(lambda: journal(invocation, "--namespace=pigloros"), refused)
    reason = 'piglor_unavailable_total{reason="erasure-repeat"} 0\n'
    metrics = waited(lambda: attempt("cat", METRICS), reason)
    # Without Local erasure there is no driver, so neither gauge appears.
    for gauge in ("piglor_erasures_unfinished", "piglor_erasure_oldest_age_seconds"):
        check(gauge not in metrics, f"{gauge} is shown without Local erasure")
    owner = output("stat", "--format=%U %a", METRICS)
    check(owner == "pigloros 600\n", f"the metrics file is {owner}")

    root("systemctl", "stop", UNIT)
    check(not exists(METRICS), "the metrics file outlived the service")
    root("journalctl", "--sync")
    check(LINE not in journal(invocation), "a line is in the normal journal")
    print(f"{what}: the line is in the Gateway's journal and the file was written", flush=True)


def serve_both_ways(mode: str, unit: str, profile: str, bundle: str, work: str) -> None:
    root("rm", "-rf", STATE)
    root("install", "-m", "0644", str(SYSTEMD / unit), f"{UNITS}/{UNIT}")
    root("systemctl", "daemon-reload")
    local = mode == "Local"
    serve_and_check(mode, fork=False, local=local)

    root("systemctl", "start", PROVISION)
    shipped = (SYSTEMD / "drop-ins/local-fork-admission.conf").read_text(encoding="utf-8")
    drop_in = pathlib.Path(work, "local-fork-admission.conf")
    # The drop-in serves the Local profile; an Air-Gapped host changes it and names its bundle.
    fork = "--require-local-fork-authority"
    served = shipped.replace("gateway-mode-local-v1", profile).replace(fork, f"{fork}{bundle}")
    drop_in.write_text(served, encoding="utf-8")
    root("install", "-D", "-m", "0644", str(drop_in), DROP_IN)
    root("systemctl", "daemon-reload")
    serve_and_check(f"{mode} with the Fork drop-in", fork=True, local=local)
    root("rm", DROP_IN)


def remove() -> None:
    """Undoes install() as far as it got."""
    attempt("systemctl", "stop", UNIT, PROVISION)
    root("rm", "-rf", *INSTALLED)
    root("systemctl", "daemon-reload")
    if known("passwd"):
        root("userdel", "pigloros")
    if known("group"):
        root("groupdel", "pigloros")


def main() -> None:
    gateway = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory() as work:
        preflight()
        try:
            install(gateway, work)
            for mode in MODES:
                serve_both_ways(*mode, work)
        except BaseException:
            units = ("--namespace=*", "--no-pager", "--boot", "--unit=piglor-gateway*")
            print(attempt("journalctl", *units), flush=True)
            raise
        finally:
            remove()
    print("gateway telemetry check passed")


if __name__ == "__main__":
    main()
