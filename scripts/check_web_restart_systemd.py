#!/usr/bin/env python3
"""Restart the shipped Gateway and web units under real systemd, in both modes.

Usage: check_web_restart_systemd.py <piglor-gateway> <pos>

It installs a Local host, then an Air-Gapped one. On each it restarts, stops and
kills the Gateway and the web server, and whenever both should be up it asks the
web server with curl for the client's page and a signed-in call.

It creates the pigloros user, installs programs, units and a credential, and
removes them again. It refuses to start if any of them is there already, and
runs only on a throwaway CI runner with passwordless sudo. The host's credential
key, the credential store directory and the journal stay behind.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import tomllib

from check_resident_keys_systemd import CLOSURE_HOME, install_closure

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT_SOURCES = ROOT / "deploy/systemd"
CLIENT_SOURCE = ROOT / "deploy/web/client"
GATEWAY_BINARY = "/usr/bin/piglor-gateway"
POS = "/usr/bin/pos"
STATE = "/var/lib/pigloros"
SHARE = "/usr/share/pigloros-web"
CLIENT = f"{SHARE}/client"
RUNTIME = "/run/pigloros"
CREDENTIAL = "/etc/credstore.encrypted/pigloros.local-principal.cred"
UNITS = "/etc/systemd/system"
GATEWAY = "piglor-gateway.service"
WEB = "piglor-web.service"
PROVISION = "piglor-gateway-local-principal-provision.service"
DROP_IN = f"{WEB}.d/air-gapped.conf"
# Every file and directory that install(), systemd or the Gateway makes.
INSTALLED = (
    GATEWAY_BINARY, POS, SHARE, CLOSURE_HOME, STATE, RUNTIME, CREDENTIAL,
    *(f"{UNITS}/{name}" for name in (GATEWAY, WEB, f"{WEB}.d", PROVISION)),
    # Where enabling the web server links it.
    f"{UNITS}/{GATEWAY}.wants",
)
SUDO = ("sudo", "-n")
PAGE = "http://localhost:8081"
NOT_REACHED = "urn:pigloros:web:v1:problem:gateway-not-reached"
# Each mode's serve unit and its web drop-in, under deploy/systemd.
MODES = {
    "local": (GATEWAY, None),
    "air-gapped": (f"air-gapped/{GATEWAY}", f"web/{DROP_IN}"),
}
TIMEOUT = 120


def check(condition: bool, what: str) -> None:
    if not condition:
        raise AssertionError(what)


def run(*command: str, **options) -> subprocess.CompletedProcess:
    return subprocess.run(command, timeout=TIMEOUT, **options)


def root(*command: str, **options) -> subprocess.CompletedProcess:
    return run(*SUDO, *command, check=True, **options)


def said(*command: str) -> str:
    """The standard output of a command run as root, whatever its exit code."""
    return run(*SUDO, *command, capture_output=True, text=True).stdout.strip()


def read(*command: str) -> str:
    """The standard output of a command run as root, which must succeed."""
    return root(*command, capture_output=True, text=True).stdout.strip()


def main_pid(unit: str) -> str:
    """The unit's main process, "0" when it has none."""
    return read("systemctl", "show", "--property=MainPID", "--value", unit)


def active(unit: str) -> bool:
    return run("systemctl", "is-active", "--quiet", unit).returncode == 0


def network(pid: str) -> str:
    return read("readlink", f"/proc/{pid}/ns/net")


def systemctl(verb: str, unit: str, *options: str) -> None:
    # Many starts in a few seconds would otherwise reach the start limit.
    said("systemctl", "reset-failed", GATEWAY, WEB)
    root("systemctl", verb, *options, unit)


def wait_for(what: str, ready) -> None:
    deadline = time.monotonic() + 30
    while not ready():
        check(time.monotonic() < deadline, f"timed out waiting for {what}")
        time.sleep(0.2)


class Host:
    """One installed host, asked as a browser on it would ask."""

    def __init__(self, mode: str, person: str) -> None:
        self.mode = mode
        self.person = person

    def get(self, path: str) -> tuple[int, bytes]:
        """Status and body; status 0 when nothing answers."""
        enter = []
        if self.mode == "air-gapped":
            # Only the Gateway's network namespace reaches either server.
            enter = ["nsenter", "--target", main_pid(GATEWAY), "--net"]
        headers = ["-H", "Sec-Fetch-Site: same-origin"]
        if path.startswith("/v1/"):
            headers += ["-H", f"x-piglor-actor-entity: {self.person}"]
        done = run(
            *SUDO, *enter, "curl", "--silent", "--max-time", "10", *headers,
            "--write-out", "\n%{http_code}", f"{PAGE}{path}",
            capture_output=True,
        )
        body, _, status = done.stdout.rpartition(b"\n")
        return (int(status) if done.returncode == 0 else 0), body

    def works(self, after: str) -> None:
        """The page loads and a signed-in call passes through to the Gateway."""
        answer = b""

        def signed_in() -> bool:
            nonlocal answer
            status, answer = self.get("/v1/session")
            return status == 200

        wait_for(f"a call {after}", signed_in)
        session = json.loads(answer)
        check(session["mode_profile"]["mode"] == self.mode, f"wrong mode {after}: {session}")
        for path, name in (("/", "index.html"), ("/app.js", "app.js")):
            status, body = self.get(path)
            check(status == 200, f"{path} answered {status} {after}")
            check(body == (CLIENT_SOURCE / name).read_bytes(), f"{path} changed {after}")
        check(self.get("/health")[0] == 200, f"/health failed {after}")
        web = network(main_pid(WEB))
        check(web == network(main_pid(GATEWAY)), f"the servers' networks differ {after}")
        private = web != network("self")
        check(private == (self.mode == "air-gapped"), f"wrong network {after}")
        if private:
            outside = run("curl", "--silent", "--max-time", "5", PAGE, capture_output=True)
            check(outside.returncode != 0, f"the host's network reaches the page {after}")
        print(f"{self.mode}: the page and calls work {after}", flush=True)

    def without_gateway(self, after: str, web: str) -> None:
        """Local keeps serving and says so; Air-Gapped stops with the Gateway."""
        if self.mode == "air-gapped":
            wait_for(f"the web server to stop {after}", lambda: not active(WEB))
            return
        check(active(WEB) and main_pid(WEB) == web, f"the web server was disturbed {after}")
        check(self.get("/")[0] == 200, f"the page is gone {after}")
        status, body = self.get("/v1/session")
        check(status == 502, f"a call answered {status} {after}")
        check(json.loads(body)["type"] == NOT_REACHED, f"wrong problem {after}: {body}")


def check_processes(host: Host, gateway: str, web: str, after: str) -> None:
    """A new Gateway runs; only Air-Gapped also started a new web server."""
    check(main_pid(GATEWAY) not in ("0", gateway), f"no new Gateway {after}")
    check((main_pid(WEB) == web) == (host.mode == "local"), f"wrong web server {after}")


def restart_the_gateway(host: Host) -> None:
    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    systemctl("restart", GATEWAY)
    after = "after the Gateway restarted"
    host.works(after)
    check_processes(host, gateway, web, after)

    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    systemctl("stop", GATEWAY)
    host.without_gateway("after the Gateway stopped", web)
    systemctl("start", GATEWAY)
    after = "after the Gateway stopped and started"
    host.works(after)
    check_processes(host, gateway, web, after)

    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    root("systemctl", "kill", "--signal=KILL", GATEWAY)
    wait_for("the Gateway to die", lambda: not active(GATEWAY))
    host.without_gateway("after the Gateway crashed", web)
    systemctl("start", GATEWAY)
    after = "after the Gateway crashed and started"
    host.works(after)
    check_processes(host, gateway, web, after)


def restart_the_web_server(host: Host) -> None:
    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    systemctl("restart", WEB)
    host.works("after the web server restarted")
    check(main_pid(WEB) not in ("0", web), "the web server did not restart")

    web = main_pid(WEB)
    systemctl("stop", WEB)
    check(not active(WEB), "the web server did not stop")
    systemctl("start", WEB)
    host.works("after the web server stopped and started")
    check(main_pid(WEB) not in ("0", web), "the web server did not start again")

    web = main_pid(WEB)
    said("systemctl", "reset-failed", WEB)
    root("systemctl", "kill", "--signal=KILL", WEB)
    # Restart=on-failure brings it back without an operator.
    wait_for("the web server to return", lambda: main_pid(WEB) not in ("0", web))
    host.works("after the web server crashed")
    check(main_pid(GATEWAY) == gateway, "the web server's restarts restarted the Gateway")


def install(mode: str, gateway: str, pos: str, work: pathlib.Path) -> Host:
    """Sets the host up in the order of the install guides."""
    serve_unit, drop_in = MODES[mode]
    root("useradd", "--system", "--user-group", "--no-create-home", "pigloros")
    root("install", "-m", "0755", gateway, GATEWAY_BINARY)
    root("install", "-m", "0755", pos, POS)
    root("install", "-d", "-m", "0755", SHARE, CLIENT)
    for source in CLIENT_SOURCE.rglob("*"):
        if source.is_file():
            name = source.relative_to(CLIENT_SOURCE).as_posix()
            root("install", "-D", "-m", "0644", str(source), f"{CLIENT}/{name}")
    for source in (serve_unit, PROVISION, f"web/{WEB}"):
        name = pathlib.Path(source).name
        root("install", "-m", "0644", str(UNIT_SOURCES / source), f"{UNITS}/{name}")
    if drop_in:
        root("install", "-D", "-m", "0644", str(UNIT_SOURCES / drop_in), f"{UNITS}/{DROP_IN}")
        install_closure()
    root("systemctl", "daemon-reload")

    # The first start binds the database to the mode, which provisioning needs.
    systemctl("start", GATEWAY)
    def healthy() -> bool:
        check(said("systemctl", "is-failed", GATEWAY) != "failed", "the Gateway failed")
        enter = ["nsenter", "--target", main_pid(GATEWAY), "--net"] if drop_in else []
        return "200" == said(
            *enter, "curl", "--silent", "--max-time", "5", "--output", "/dev/null",
            "--write-out", "%{http_code}", "http://127.0.0.1:8080/health",
        )

    wait_for("the store", healthy)
    systemctl("stop", GATEWAY)

    setup = str(work / mode)
    root("mkdir", "-m", "0700", setup)
    root(POS, "web", "setup-files", CLIENT, "--out", setup)
    document = read("cat", f"{setup}/local-principal.toml")
    person = tomllib.loads(document)["actor_entity_ids"][0]
    root("mkdir", "-p", "-m", "0700", str(pathlib.Path(CREDENTIAL).parent))
    root(
        "systemd-creds", "encrypt", "--name=pigloros.local-principal", "--with-key=host",
        f"{setup}/local-principal.toml", CREDENTIAL,
    )
    systemctl("start", PROVISION)
    systemctl("start", GATEWAY)
    systemctl("enable", WEB, "--now")
    return Host(mode, person)


def exists(path: str) -> bool:
    """Whether anything, also a dangling link, is at the path."""
    return run(*SUDO, "test", "-e", path, "-o", "-L", path).returncode == 0


def known(database: str) -> bool:
    """Whether the passwd or group database has the pigloros entry."""
    return run("getent", database, "pigloros", capture_output=True).returncode == 0


def preflight(*binaries: str) -> None:
    """Refuses a host on which removing what install() makes would lose something."""
    for binary in binaries:
        check(os.path.isfile(binary) and os.access(binary, os.X_OK), f"{binary} is not a program")
    # Without this a refused sudo would read as "nothing is there".
    root("true")
    for path in INSTALLED:
        check(not exists(path), f"{path} is there already")
    for database in ("passwd", "group"):
        check(not known(database), f"pigloros is in {database} already")


def remove(setup: str) -> list[str]:
    """Undoes install() as far as it got, trying every step; returns what failed."""
    failed = []

    def attempt(*command: str) -> None:
        try:
            root(*command)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            failed.append(str(error))

    for verb, unit in (("disable", WEB), ("stop", GATEWAY), ("stop", PROVISION)):
        if exists(f"{UNITS}/{unit}"):
            attempt("systemctl", verb, *(["--now"] if verb == "disable" else []), unit)
    # Fails for a unit that systemd has already forgotten, which is no leftover.
    said("systemctl", "reset-failed", GATEWAY, WEB, PROVISION)
    # setup-files wrote into the setup directory as root.
    attempt("rm", "-rf", setup, *INSTALLED)
    attempt("systemctl", "daemon-reload")
    if known("passwd"):
        attempt("userdel", "pigloros")
    if known("group"):
        attempt("groupdel", "pigloros")
    return failed


def main() -> None:
    check(os.environ.get("CI") == "true", "this check runs only on a CI runner")
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <piglor-gateway> <pos>")
    gateway, pos = (str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:])
    preflight(gateway, pos)
    with tempfile.TemporaryDirectory() as temporary:
        work = pathlib.Path(temporary)
        for mode in MODES:
            try:
                host = install(mode, gateway, pos, work)
                host.works("on a new host")
                restart_the_gateway(host)
                restart_the_web_server(host)
            except BaseException:
                print(said(
                    "journalctl", "--no-pager", "--boot", "--namespace=*",
                    "--lines=500", "--unit=piglor-*",
                ), flush=True)
                raise
            finally:
                # Printed here so that it never takes the first error's place.
                failed = remove(str(work / mode))
                for failure in failed:
                    print(f"cleanup failed: {failure}", flush=True)
            check(not failed, f"{mode}: the host was not cleaned up")
    print("web restart check passed")


if __name__ == "__main__":
    main()
