#!/usr/bin/env python3
"""Restart the shipped Gateway and web units under real systemd, in both modes.

Usage: check_web_restart_systemd.py <piglor-gateway> <pos>

It installs a Local host, then an Air-Gapped one, and after each restart, stop
and crash asks the web server for the client's page and a signed-in call. It
creates a user and installs units and credentials, then removes them, so it
runs only on a throwaway CI runner with passwordless sudo.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT_SOURCES = ROOT / "deploy/systemd"
CLIENT_SOURCE = ROOT / "deploy/web/client"
GATEWAY_BINARY = "/usr/bin/piglor-gateway"
POS = "/usr/bin/pos"
STATE = "/var/lib/pigloros"
SHARE = "/usr/share/pigloros-web"
CLIENT = f"{SHARE}/client"
CREDENTIAL = "/etc/credstore.encrypted/pigloros.local-principal.cred"
UNITS = "/etc/systemd/system"
GATEWAY = "piglor-gateway.service"
WEB = "piglor-web.service"
PROVISION = "piglor-gateway-local-principal-provision.service"
DROP_IN = f"{WEB}.d/air-gapped.conf"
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
    return run("sudo", *command, check=True, **options)


def said(*command: str) -> str:
    """The standard output of a command run as root, whatever its exit code."""
    return run("sudo", *command, capture_output=True, text=True).stdout.strip()


def main_pid(unit: str) -> str:
    return said("systemctl", "show", "--property=MainPID", "--value", unit)


def active(unit: str) -> bool:
    return run("systemctl", "is-active", "--quiet", unit).returncode == 0


def network(pid: str) -> str:
    return said("readlink", f"/proc/{pid}/ns/net")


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
            "sudo", *enter, "curl", "--silent", "--max-time", "10", *headers,
            "--write-out", "\n%{http_code}", f"{PAGE}{path}",
            capture_output=True,
        )
        body, _, status = done.stdout.rpartition(b"\n")
        return (int(status) if done.returncode == 0 else 0), body

    def works(self, after: str) -> None:
        """The page loads and a signed-in call passes through to the Gateway."""
        wait_for(f"a call {after}", lambda: self.get("/v1/session")[0] == 200)
        session = json.loads(self.get("/v1/session")[1])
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


def restart_the_gateway(host: Host) -> None:
    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    systemctl("restart", GATEWAY)
    host.works("after the Gateway restarted")
    check(main_pid(GATEWAY) != gateway, "the Gateway did not restart")
    check((main_pid(WEB) == web) == (host.mode == "local"), "wrong web server restart")

    web = main_pid(WEB)
    systemctl("stop", GATEWAY)
    host.without_gateway("after the Gateway stopped", web)
    systemctl("start", GATEWAY)
    host.works("after the Gateway stopped and started")

    web = main_pid(WEB)
    root("systemctl", "kill", "--signal=KILL", GATEWAY)
    wait_for("the Gateway to die", lambda: not active(GATEWAY))
    host.without_gateway("after the Gateway crashed", web)
    systemctl("start", GATEWAY)
    host.works("after the Gateway crashed and started")


def restart_the_web_server(host: Host) -> None:
    gateway, web = main_pid(GATEWAY), main_pid(WEB)
    systemctl("restart", WEB)
    host.works("after the web server restarted")
    check(main_pid(WEB) != web, "the web server did not restart")

    systemctl("stop", WEB)
    check(not active(WEB), "the web server did not stop")
    systemctl("start", WEB)
    host.works("after the web server stopped and started")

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
    for source in CLIENT_SOURCE.iterdir():
        root("install", "-m", "0644", str(source), f"{CLIENT}/{source.name}")
    for source in (serve_unit, PROVISION, f"web/{WEB}"):
        name = pathlib.Path(source).name
        root("install", "-m", "0644", str(UNIT_SOURCES / source), f"{UNITS}/{name}")
    if drop_in:
        root("install", "-D", "-m", "0644", str(UNIT_SOURCES / drop_in), f"{UNITS}/{DROP_IN}")
    root("systemctl", "daemon-reload")

    # The first start binds the database to the mode, which provisioning needs.
    systemctl("start", GATEWAY)
    wait_for("the store", lambda: "200" == said(
        *(["nsenter", "--target", main_pid(GATEWAY), "--net"] if drop_in else []),
        "curl", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}",
        "http://127.0.0.1:8080/health",
    ))
    systemctl("stop", GATEWAY)

    setup = str(work / mode)
    root("mkdir", "-m", "0700", setup)
    root(POS, "web", "setup-files", CLIENT, "--out", setup)
    document = said("cat", f"{setup}/local-principal.toml")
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


def remove() -> None:
    """Leaves the runner without a Gateway, as later checks expect."""
    said("systemctl", "disable", "--now", WEB)
    said("systemctl", "stop", GATEWAY)
    said("systemctl", "reset-failed", GATEWAY, WEB, PROVISION)
    root(
        "rm", "-rf", GATEWAY_BINARY, POS, SHARE, STATE, CREDENTIAL,
        *(f"{UNITS}/{name}" for name in (GATEWAY, WEB, f"{WEB}.d", PROVISION)),
    )
    root("systemctl", "daemon-reload")
    said("userdel", "pigloros")


def main() -> None:
    check(os.environ.get("CI") == "true", "this check runs only on a CI runner")
    gateway, pos = (str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:3])
    for path in (GATEWAY_BINARY, POS, STATE, f"{UNITS}/{GATEWAY}"):
        check(run("sudo", "test", "-e", path).returncode != 0, f"{path} is there already")
    with tempfile.TemporaryDirectory() as temporary:
        work = pathlib.Path(temporary)
        for mode in MODES:
            try:
                host = install(mode, gateway, pos, work)
                host.works("on a new host")
                restart_the_gateway(host)
                restart_the_web_server(host)
            except BaseException:
                for journal in ("--namespace=*", "--system"):
                    print(said(
                        "journalctl", "--no-pager", "--boot", journal,
                        "--unit=piglor-*",
                    ), flush=True)
                raise
            finally:
                remove()
                # setup-files made the directory as root.
                root("rm", "-rf", str(work / mode))
    print("web restart check passed")


if __name__ == "__main__":
    main()
