#!/usr/bin/env python3
"""Select and verify the accelerator of the non-interference and plugin guests.

The producers select once, before boot, and record the choice. The evidence
checkers require the record, QEMU's argv and QEMU's `query-kvm` answer to agree.

Usage: qemu_accelerator.py ARCHITECTURE EVENT UID GID
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys


DEVICE = "/dev/kvm"
RECORD = "qemu-accelerator.json"
EVENTS = ("pull_request", "schedule", "workflow_dispatch")
KVM_USABLE = "dev-kvm-usable"
NOT_PULL_REQUEST = "not-a-pull-request"
NOT_X86_64 = "architecture-not-x86_64"
ABSENT = "dev-kvm-absent"
NOT_A_DEVICE = "dev-kvm-not-a-character-device"
CANNOT_OPEN = "dev-kvm-cannot-be-opened"
UNUSABLE = (ABSENT, NOT_A_DEVICE, CANNOT_OPEN)


class AcceleratorError(ValueError):
    """The accelerator evidence is missing, inconsistent or not allowed."""


def fixed_reason(architecture: str, event: str) -> str | None:
    """Return why this run must use TCG whatever the runner offers, if it must."""
    if architecture != "x86_64":
        return NOT_X86_64
    if event != "pull_request":
        return NOT_PULL_REQUEST
    return None


def opens(uid: int, gid: int, group: int | None, device: str) -> bool:
    """Open the device read-write with exactly the identity QEMU is started with."""
    groups = "--clear-groups" if group is None else f"--groups={group}"
    command = ["sudo", "-n", "setpriv", f"--reuid={uid}", f"--regid={gid}", groups, "--",
               "sh", "-c", 'exec 3<>"$1"', "probe", device]
    return subprocess.run(command, check=False).returncode == 0


def select(architecture: str, event: str, uid: int, gid: int, device: str = DEVICE,
           probe=opens, status=os.stat) -> dict:
    """Return the record of the one accelerator choice for this run."""
    if event not in EVENTS:
        raise AcceleratorError(f"unsupported event: {event!r}")

    def record(accelerator: str, reason: str, group: int | None = None) -> dict:
        return {"accelerator": accelerator, "architecture": architecture, "event": event,
                "group": group, "reason": reason}

    reason = fixed_reason(architecture, event)
    if reason is not None:
        return record("tcg", reason)
    try:
        info = status(device)
    except FileNotFoundError:
        return record("tcg", ABSENT)
    if not stat.S_ISCHR(info.st_mode):
        return record("tcg", NOT_A_DEVICE)
    if probe(uid, gid, None, device):
        return record("kvm", KVM_USABLE)
    # Only the device's own group is added to QEMU, and never root's.
    if info.st_gid != 0 and probe(uid, gid, info.st_gid, device):
        return record("kvm", KVM_USABLE, info.st_gid)
    return record("tcg", CANNOT_OPEN)


def json_object(name: str, text: str) -> dict:
    try:
        payload = json.loads(text)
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


def check(record_text: str, args: list[str], query_text: str, architecture: str,
          event: str) -> str:
    accelerator = check_record(record_text, architecture, event)
    check_argv(args, accelerator)
    check_query_kvm(query_text, accelerator)
    return accelerator


def main(argv: list[str]) -> int:
    if len(argv) != 4 or not argv[2].isdigit() or not argv[3].isdigit():
        print(__doc__.rsplit("Usage: ", 1)[1].strip(), file=sys.stderr)
        return 2
    try:
        record = select(argv[0], argv[1], int(argv[2]), int(argv[3]))
    except (AcceleratorError, OSError) as error:
        print(f"qemu-accelerator: {error}", file=sys.stderr)
        return 1
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
