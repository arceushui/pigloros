#!/usr/bin/env python3
"""Collect the facts of one Gateway host for its release dossiers.

Usage:
  sudo python3 collect_host_facts.py local|air-gapped >facts-<mode>.json
  python3 collect_host_facts.py compare <facts file> <facts file>

Run it on the host, in a VM or on a computer that runs Ubuntu directly. It only
reads: it writes nothing, changes no setting and reads no credential. In
Air-Gapped mode the Gateway service must be running, because the network facts
are read from inside its namespace.

A fact that can't be read is ``null``, is named on standard error, with the
command that gave no answer, and makes the exit status 1. ``make_release_table.py`` refuses such a file.

A value that changes on a host that has not changed, such as the time of day, a
process ID or a traffic counter, is left out. ``compare`` ignores ``collected_at``
and the ``NTPSynchronized`` line of ``clock``, which changes with no change of
configuration, after a boot or on a host without a time source. It names every
other difference and exits with 1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FORMAT = 1
MODES = ("local", "air-gapped")
UNIT = "piglor-gateway.service"
PROGRAM = "/usr/bin/piglor-gateway"
TIMEOUT = 60
# ``timedatectl`` takes one property for each ``-p``: a comma list prints nothing and exits 0.
CLOCK_PROPERTIES = ("Timezone", "LocalRTC", "CanNTP", "NTP", "NTPSynchronized")
SHOW_UNIT = ("systemctl", "show", UNIT, "-p")
# A command's standard output, taken only when it exits with 0.
COMMANDS = {
    "collected_at": ("date", "-u", "+%Y-%m-%dT%H:%M:%SZ"),
    "uname": ("uname", "-a"),
    "machine": ("uname", "-m"),
    "systemd": ("systemctl", "--version"),
    "glibc": ("ldd", "--version"),
    "cpus": ("nproc",),
    "clock": (
        "timedatectl", "show", *(word for name in CLOCK_PROPERTIES for word in ("-p", name))
    ),
    "cgroup_filesystem": ("stat", "-fc", "%T", "/sys/fs/cgroup"),
    # By UUID: the kernel may give a disk another ``/dev`` name at the next boot.
    "data_filesystem": ("findmnt", "-T", "/var/lib", "-o", "UUID,FSTYPE,OPTIONS"),
    # Of the file system that holds the state, so another attached disk does not change it.
    "data_filesystem_bytes": ("findmnt", "-T", "/var/lib", "--bytes", "--noheadings", "-o", "SIZE"),
    # The disk of the copies of the resident key file; no answer while it isn't mounted.
    "second_place": ("findmnt", "--mountpoint", "/mnt/keys/gateway", "-o", "UUID,FSTYPE,OPTIONS"),
    "swap": ("swapon", "--show=NAME,TYPE,SIZE,PRIO"),
    "held_packages": ("apt-mark", "showhold"),
    "unit": ("systemctl", "cat", UNIT),
}
# These answer through a non-zero exit status too, so any output counts.
ANSWERS = {
    "virtualisation": ("systemd-detect-virt",),
    "automatic_updates": (
        "systemctl", "is-enabled", "unattended-upgrades.service", "apt-daily.timer",
        "apt-daily-upgrade.timer",
    ),
    "tpm2": ("systemd-creds", "has-tpm2"),
}
UNIT_PROPERTIES = (
    "FragmentPath,DropInPaths,User,ExecStart,PrivateNetwork,NoNewPrivileges,"
    "CapabilityBoundingSet,AmbientCapabilities,RestrictAddressFamilies,InaccessiblePaths,"
    "TriggeredBy,JoinsNamespaceOf,ProtectSystem"
)
# The files of `/proc/<pid>/net` that the no-network-path predicate reads.
NET_FILES = ("dev", "route", "ipv6_route", "if_inet6", "fib_trie", "igmp", "igmp6")
# Those that don't exist where IPv6 is off; they count as empty there.
IPV6_FILES = ("ipv6_route", "if_inet6", "igmp6")
STATUS_LINES = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")
# Facts that a healthy host may answer with nothing.
MAY_BE_EMPTY = frozenset(
    {"swap", "held_packages", *(f"net_{name}" for name in IPV6_FILES)}
)
FACTS = (
    *COMMANDS, *ANSWERS, "os_release", "memory", "unit_properties", "unit_sha256",
)
AIR_GAPPED_FACTS = (*(f"net_{name}" for name in NET_FILES), "ipv6", "process_status")
# The fact and the clock line that can differ between two collections of an unchanged host.
NOT_COMPARED = "collected_at"
NOT_COMPARED_CLOCK = "NTPSynchronized="
# What ``systemctl show`` says of one run of a command, not of the unit.
RUN_STATE = re.compile(
    r" ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=\d+ ; code=\S+ ; status=\S+"
)


class Host:
    """The machine that is described."""

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def run(self, command: tuple[str, ...]) -> tuple[int, str]:
        try:
            done = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=TIMEOUT,
                env={**os.environ, "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""
        return done.returncode, done.stdout

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def read(self, name: str) -> bytes | None:
        try:
            return self.path(name).read_bytes()
        except OSError:
            return None


def required(mode: str) -> tuple[str, ...]:
    """The facts a dossier of a host in ``mode`` holds."""
    return (*FACTS, *AIR_GAPPED_FACTS) if mode == "air-gapped" else FACTS


def text(data: bytes | None) -> str | None:
    return None if data is None else data.decode("utf-8", errors="replace").strip()


def output(host: Host, command: tuple[str, ...]) -> str | None:
    code, out = host.run(command)
    return out.strip() if code == 0 else None


def named(name: str) -> str:
    """The fact ``name``, with the command that answers it where one command does."""
    commands = {
        **COMMANDS,
        **ANSWERS,
        "unit_properties": (*SHOW_UNIT, UNIT_PROPERTIES),
        "gateway_version": (PROGRAM, "version"),
    }
    command = commands.get(name)
    return f"{name}: no answer from {' '.join(command)}" if command else name


def lines(data: str | None, names: tuple[str, ...]) -> str | None:
    """The ``name: value`` lines of ``data`` with these names, if every name is there."""
    if data is None:
        return None
    found = {line.split(":")[0]: line for line in data.splitlines()}
    return "\n".join(found[name] for name in names) if set(names) <= set(found) else None


def uncounted_interfaces(table: str) -> str:
    """``/proc/net/dev``, in its own layout, without the traffic counters."""
    rows = table.splitlines()
    return "\n".join([*rows[:2], *(f"{row.split(':')[0].strip()}:" for row in rows[2:])])


def uncounted_routes(table: str) -> str:
    """``/proc/net/ipv6_route`` without its reference and use counts."""
    rows = (line.split() for line in table.splitlines())
    return "\n".join(" ".join((*row[:6], *row[8:])) for row in rows)


# The files of `/proc/<pid>/net` that hold counters beside what the predicate reads.
STABLE_FORMS = {"dev": uncounted_interfaces, "ipv6_route": uncounted_routes}


def file_sha256(host: Host, name: str) -> str | None:
    data = host.read(name) if name else None
    return None if data is None else hashlib.sha256(data).hexdigest()


def unit_facts(host: Host) -> dict[str, str | None]:
    fragment = output(host, (*SHOW_UNIT, "FragmentPath", "--value"))
    properties = output(host, (*SHOW_UNIT, UNIT_PROPERTIES))
    return {
        "unit_properties": None if properties is None else RUN_STATE.sub("", properties),
        "unit_sha256": file_sha256(host, fragment or ""),
    }


def namespace_facts(host: Host) -> dict[str, str | None]:
    """The inputs of the no-network-path predicate, from inside the running service."""
    pid = output(host, (*SHOW_UNIT, "MainPID", "--value"))
    if pid is None or not pid.isdigit() or int(pid) == 0:
        return dict.fromkeys(AIR_GAPPED_FACTS)
    ipv6 = host.path("/proc/sys/net/ipv6").exists()
    facts: dict[str, str | None] = {
        f"net_{name}": text(host.read(f"/proc/{pid}/net/{name}")) for name in NET_FILES
    }
    for name, stable in STABLE_FORMS.items():
        found = facts[f"net_{name}"]
        facts[f"net_{name}"] = None if found is None else stable(found)
    if not ipv6:
        facts.update({f"net_{name}": facts[f"net_{name}"] or "" for name in IPV6_FILES})
    facts["ipv6"] = "present" if ipv6 else "absent"
    facts["process_status"] = lines(text(host.read(f"/proc/{pid}/status")), STATUS_LINES)
    return facts


def collect(host: Host, mode: str) -> dict:
    facts = {name: output(host, command) for name, command in COMMANDS.items()}
    for name, command in ANSWERS.items():
        facts[name] = host.run(command)[1].strip()
    facts["os_release"] = text(host.read("/etc/os-release"))
    facts["memory"] = lines(text(host.read("/proc/meminfo")), ("MemTotal", "SwapTotal"))
    facts.update(unit_facts(host))
    if mode == "air-gapped":
        facts.update(namespace_facts(host))
    # For the final-binary check; in no dossier, because the binary holds each dossier's digest.
    facts["gateway_sha256"] = file_sha256(host, PROGRAM)
    facts["gateway_version"] = output(host, (PROGRAM, "version"))
    for name, value in facts.items():
        if value == "" and name not in MAY_BE_EMPTY:
            facts[name] = None
    return {"format": FORMAT, "mode": mode, "facts": facts}


def comparable(name: str, value: object) -> object:
    """``value`` of the fact ``name`` without what is recorded and not compared."""
    if name != "clock" or not isinstance(value, str):
        return value
    return [line for line in value.splitlines() if not line.startswith(NOT_COMPARED_CLOCK)]


def differences(first: dict, second: dict) -> list[str]:
    """Where two sets of facts, each by name, differ.

    ``collected_at`` and the ``NTPSynchronized`` line of ``clock`` are ignored.
    """
    found = []
    for name in sorted((set(first) | set(second)) - {NOT_COMPARED}):
        if name not in second:
            found.append(f"{name} is only in the first")
        elif name not in first:
            found.append(f"{name} is only in the second")
        elif comparable(name, first[name]) != comparable(name, second[name]):
            found.append(f"{name} differs")
    return found


def load(path: Path) -> dict:
    """The facts of a collected file, with its format and mode among them."""
    found = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(found, dict) or not isinstance(found.get("facts"), dict):
        raise ValueError("not a file of this collector")
    return {**found["facts"], "format": found.get("format"), "mode": found.get("mode")}


def compare(first: Path, second: Path) -> int:
    try:
        found = differences(load(first), load(second))
    except (OSError, ValueError) as error:
        print(f"collect_host_facts.py: can't compare: {error}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    if not found:
        print(f"the two collections differ in {NOT_COMPARED} and NTPSynchronized at most")
    return 1 if found else 0


def main(arguments: list[str], host: Host | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "mode", choices=(*MODES, "compare"), help="the Gateway mode this host runs, or compare"
    )
    parser.add_argument("files", nargs="*", type=Path, help="the two files to compare")
    options = parser.parse_args(arguments)
    mode = options.mode
    if len(options.files) != (2 if mode == "compare" else 0):
        parser.error("compare takes two facts files, and a mode takes none")
    if mode == "compare":
        return compare(*options.files)
    found = collect(host or Host(), mode)
    print(json.dumps(found, indent=2, sort_keys=True))
    missing = [name for name in required(mode) if found["facts"].get(name) is None]
    for name in missing:
        print(f"missing fact: {named(name)}", file=sys.stderr)
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
