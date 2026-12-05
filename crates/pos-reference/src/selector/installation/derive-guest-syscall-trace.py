#!/usr/bin/env python3
"""Resolve syscall numbers in a captured guest audit trace to names.

Two commands, both reproducible from this directory alone:

    derive-guest-syscall-trace.py table ARCH UNISTD_HEADER > syscall-table-ARCH.txt
    derive-guest-syscall-trace.py trace ARCH > guest-syscall-trace-ARCH.txt

`table` runs once, on the kernel's own syscall table: `unistd_64.h` of x86_64 (`asm/unistd_64.h`
of linux-libc-dev) or `asm-generic/unistd.h` for aarch64, which uses the generic table. The
source files are named, with their SHA-256, in `syscall-table-sources.txt`. It prints one
`<number> <name>` line per call, excluding `__NR_syscalls` because it is a count and resolving the
aarch64 `fstatat` alias to the 64-bit native name `newfstatat`. A number the header names twice
(the generic header's preprocessor branches, such as 84) is printed with both names joined by `|`,
and `trace` refuses a traced number that is ambiguous.

`trace` reads `guest-syscall-audit-ARCH.txt` (the raw `guest/daemon/start/audit-syscalls` of an
evidence-lane run whose guest SCS1 allowed every syscall and whose audit rule recorded each syscall
number of the attempt unit's processes: one `<number> <command>` line per distinct pair) and
`syscall-table-ARCH.txt`, and prints the sorted, distinct names. The `auditctl` lines are the audit
rule's own process and are left out. An empty or malformed line, or a number the table lacks, fails.

The allow-lists are checked against the trace, systemd's default sets and the extras by
`the_guest_allow_lists_are_exactly_the_reviewed_sets` in
`apps/pos-sandboxd/tests/provider_process_creation_public.rs`, and the trace files are checked
against this script by `scripts/test_derive_guest_syscall_trace.py`.
"""

from __future__ import annotations

import pathlib
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from typing import NoReturn

DIRECTORY = pathlib.Path(__file__).resolve().parent
AUDIT_OWN_COMMAND = "auditctl"
DEFINE = re.compile(r"^#define\s+__NR(?:3264)?_(\w+)\s+([0-9]+)\s*$")
ARCHITECTURES = ("x86_64", "aarch64")


def fail(message: str) -> NoReturn:
    """Stop with `message` on standard error and a failing status."""
    sys.exit(f"derive-guest-syscall-trace: {message}")


def read_lines(path: str | pathlib.Path) -> list[str]:
    """The lines of the file at `path`."""
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


def parse_table(lines: Iterable[str], architecture: str | None = None) -> dict[int, str]:
    """The `{number: name}` table for an architecture's effective syscall names."""
    names: dict[int, set[str]] = {}
    for line in lines:
        match = DEFINE.match(line)
        if match is not None:
            name = match.group(1)
            if name == "syscalls":
                continue
            if architecture == "aarch64" and name == "fstatat":
                name = "newfstatat"
            names.setdefault(int(match.group(2)), set()).add(name)
    return {number: "|".join(sorted(found)) for number, found in names.items()}


def read_table(path: str | pathlib.Path) -> dict[int, str]:
    """The `{number: name}` of a `<number> <name>` table file."""
    numbers = {}
    for line in read_lines(path):
        number, _, name = line.partition(" ")
        if not (number.isascii() and number.isdigit()) or not name or " " in name:
            fail(f"{path}: malformed table line {line!r}")
        if int(number) in numbers:
            fail(f"{path}: number {number} twice")
        numbers[int(number)] = name
    return numbers


def parse_audit(lines: Iterable[str]) -> list[tuple[int, str]]:
    """The `(number, command)` of each `<number> <command>` audit line."""
    pairs = []
    for line in lines:
        number, _, command = line.partition(" ")
        if not (number.isascii() and number.isdigit()) or not command.strip():
            fail(f"malformed audit line {line!r}")
        pairs.append((int(number), command.strip()))
    return pairs


def trace_names(pairs: Iterable[tuple[int, str]], numbers: Mapping[int, str]) -> list[str]:
    """The sorted, distinct names of `pairs`, without the audit rule's own process."""
    names = set()
    for number, command in pairs:
        if command == AUDIT_OWN_COMMAND:
            continue
        if number not in numbers:
            fail(f"syscall number {number} is not in the table")
        if "|" in numbers[number]:
            fail(f"syscall number {number} is ambiguous: {numbers[number]}")
        names.add(numbers[number])
    return sorted(names)


def derive(architecture: str) -> list[str]:
    """The trace names of `architecture`, from the files of this directory."""
    pairs = parse_audit(read_lines(DIRECTORY / f"guest-syscall-audit-{architecture}.txt"))
    return trace_names(pairs, read_table(DIRECTORY / f"syscall-table-{architecture}.txt"))


def main(arguments: Sequence[str]) -> None:
    """Run `table` or `trace`."""
    if len(arguments) == 3 and arguments[0] == "table" and arguments[1] in ARCHITECTURES:
        table = parse_table(read_lines(arguments[2]), arguments[1])
        print("\n".join(f"{number} {table[number]}" for number in sorted(table)))
    elif len(arguments) == 2 and arguments[0] == "trace" and arguments[1] in ARCHITECTURES:
        print("\n".join(derive(arguments[1])))
    else:
        fail("usage: table ARCH UNISTD_HEADER | trace ARCH")


if __name__ == "__main__":
    main(sys.argv[1:])
