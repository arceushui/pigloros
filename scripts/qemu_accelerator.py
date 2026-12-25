#!/usr/bin/env python3
"""Select and verify the accelerator of the non-interference and plugin guests.

The producers select once, before boot, and record the choice. The evidence
checkers require the record, QEMU's argv, its supplementary groups and its
`query-kvm` answer to agree.

KVM is usable when a process with the user and groups QEMU gets can open
/dev/kvm read-write and create a virtual machine through it.

Usage: qemu_accelerator.py ARCHITECTURE EVENT UID GID
       qemu_accelerator.py probe DEVICE
"""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys


DEVICE = "/dev/kvm"
RECORD = "qemu-accelerator.json"
EVENTS = ("pull_request", "schedule", "workflow_dispatch")
KVM_USABLE = "kvm-usable"
ABSENT = "dev-kvm-absent"
CANNOT_OPEN = "dev-kvm-cannot-be-opened"
NO_VM = "no-vm-can-be-created"
UNUSABLE = (ABSENT, CANNOT_OPEN, NO_VM)
DAILY_RUN = "daily-tcg-run"
EXTRA_RUN = "extra-tcg-run"
AARCH64 = "aarch64"
KVM_CREATE_VM = 0xAE01
PROBE_EXIT = {0: KVM_USABLE, 3: CANNOT_OPEN, 4: NO_VM}


class AcceleratorError(ValueError):
    """The accelerator evidence is missing, inconsistent or not allowed."""


def fixed_reason(architecture: str, event: str) -> str | None:
    """Return why this run must use TCG whatever the runner offers, if it must."""
    if architecture == "aarch64":
        return AARCH64
    return {"schedule": DAILY_RUN, "workflow_dispatch": EXTRA_RUN}.get(event)


def probe_device(device: str) -> int:
    """Open the device and create one empty virtual machine, as QEMU would."""
    try:
        kvm = os.open(device, os.O_RDWR)
    except OSError as error:
        print(f"qemu-accelerator: cannot open {device}: {error}", file=sys.stderr)
        return 3
    try:
        os.close(fcntl.ioctl(kvm, KVM_CREATE_VM, 0))
    except OSError as error:
        print(f"qemu-accelerator: cannot create a VM through {device}: {error}", file=sys.stderr)
        return 4
    finally:
        os.close(kvm)
    return 0


def probe(uid: int, gid: int, group: int | None, device: str) -> str:
    """Probe the device with exactly the user and groups QEMU is started with."""
    groups = "--clear-groups" if group is None else f"--groups={group}"
    command = ["sudo", "-n", "setpriv", f"--reuid={uid}", f"--regid={gid}", groups, "--",
               sys.executable, "-I", os.path.abspath(__file__), "probe", device]
    status = subprocess.run(command, check=False).returncode
    if status not in PROBE_EXIT:
        raise AcceleratorError(f"the KVM probe could not run (exit status {status})")
    return PROBE_EXIT[status]


def select(architecture: str, event: str, uid: int, gid: int, device: str = DEVICE,
           probe=probe, status=os.stat) -> dict:
    """Return the record of the one accelerator choice for this run."""
    if event not in EVENTS:
        raise AcceleratorError(f"unsupported event: {event!r}")

    def record(reason: str, group: int | None = None) -> dict:
        accelerator = "kvm" if reason == KVM_USABLE else "tcg"
        return {"accelerator": accelerator, "architecture": architecture, "event": event,
                "group": group, "reason": reason}

    fixed = fixed_reason(architecture, event)
    if fixed is not None:
        return record(fixed)
    try:
        info = status(device)
    except FileNotFoundError:
        return record(ABSENT)
    reason = probe(uid, gid, None, device)
    # Only the device's own group is added to QEMU, and never root's.
    if reason == CANNOT_OPEN and info.st_gid != 0:
        reason = probe(uid, gid, info.st_gid, device)
        return record(reason, info.st_gid if reason == KVM_USABLE else None)
    return record(reason)


def warning(record: dict) -> str | None:
    """Return the job warning for a pull request that fell back to TCG."""
    if record["reason"] not in UNUSABLE:
        return None
    return f"::warning::KVM is not usable ({record['reason']}): this guest runs under TCG."


def unique_keys(pairs: list[tuple[str, object]]) -> dict:
    payload = dict(pairs)
    if len(payload) != len(pairs):
        raise AcceleratorError(f"duplicate JSON key in {[key for key, _ in pairs]}")
    return payload


def json_object(name: str, text: str) -> dict:
    try:
        payload = json.loads(text, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as error:
        raise AcceleratorError(f"invalid JSON in {name}: {error}") from error
    if not isinstance(payload, dict):
        raise AcceleratorError(f"expected a JSON object in {name}")
    return payload


def check_record(text: str, architecture: str, event: str) -> str:
    """Require an allowed record for this run and return its accelerator."""
    if event not in EVENTS:
        raise AcceleratorError(f"unsupported event: {event!r}")
    payload = json_object(RECORD, text)
    if set(payload) != {"accelerator", "architecture", "event", "group", "reason"}:
        raise AcceleratorError(f"unexpected fields in {RECORD}: {sorted(payload)}")
    accelerator, reason, group = payload["accelerator"], payload["reason"], payload["group"]
    if payload["architecture"] != architecture or payload["event"] != event:
        raise AcceleratorError(f"{RECORD} is not for a {event} run on {architecture}: {payload}")
    if accelerator not in ("tcg", "kvm"):
        raise AcceleratorError(f"unknown accelerator recorded: {accelerator!r}")
    fixed = fixed_reason(architecture, event)
    if fixed is not None:
        allowed = accelerator == "tcg" and reason == fixed
    elif accelerator == "kvm":
        allowed = reason == KVM_USABLE
    else:
        allowed = reason in UNUSABLE
    if not allowed:
        raise AcceleratorError(
            f"a {event} run on {architecture} may not record {accelerator!r} because {reason!r}"
        )
    if group is not None and (accelerator != "kvm" or type(group) is not int or group <= 0):
        raise AcceleratorError(f"unexpected supplementary group recorded: {group!r}")
    return accelerator


def check_argv(args: list[str], accelerator: str) -> None:
    """Require exactly one `-accel` naming the recorded accelerator and no other choice."""
    selected = []
    for index, arg in enumerate(args):
        flag = arg[1:] if arg.startswith("--") else arg
        value = args[index + 1] if index + 1 < len(args) else ""
        if flag == "-enable-kvm":
            raise AcceleratorError("QEMU argv contains -enable-kvm")
        if flag == "-accel":
            selected.append(value)
        if flag in ("-machine", "-M") and ("kvm" in value.lower() or "accel" in value.lower()):
            raise AcceleratorError(f"QEMU {flag} selects an accelerator: {value!r}")
    if selected != [accelerator]:
        raise AcceleratorError(
            f"QEMU argv must have exactly '-accel {accelerator}', not {selected!r}"
        )


def check_query_kvm(text: str, accelerator: str) -> None:
    payload = json_object("qemu-query-kvm.json", text)
    answer = payload.get("return")
    enabled = answer.get("enabled") if isinstance(answer, dict) else None
    if type(enabled) is not bool or enabled != (accelerator == "kvm"):
        raise AcceleratorError(f"QEMU did not report {accelerator} (query-kvm returned {payload!r})")


def check_groups(status: str, group: int | None) -> None:
    """Require QEMU's `Groups:` line to hold exactly the recorded group, or nothing."""
    expected = [] if group is None else [str(group)]
    fields = status.split()
    if fields[:1] != ["Groups:"] or fields[1:] != expected:
        raise AcceleratorError(f"QEMU's supplementary groups are not {expected}: {status!r}")


def check(record_text: str, args: list[str], status_text: str, query_text: str,
          architecture: str, event: str) -> str:
    accelerator = check_record(record_text, architecture, event)
    check_groups(status_text, json_object(RECORD, record_text)["group"])
    check_argv(args, accelerator)
    check_query_kvm(query_text, accelerator)
    return accelerator


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "probe":
        return probe_device(argv[1])
    if len(argv) != 4 or not argv[2].isdigit() or not argv[3].isdigit():
        print(__doc__.rsplit("Usage: ", 1)[1].strip(), file=sys.stderr)
        return 2
    try:
        record = select(argv[0], argv[1], int(argv[2]), int(argv[3]))
    except (AcceleratorError, OSError) as error:
        print(f"qemu-accelerator: {error}", file=sys.stderr)
        return 1
    message = warning(record)
    if message is not None:
        print(message, file=sys.stderr)
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
