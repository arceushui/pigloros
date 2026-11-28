"""Resolve the syscall numbers of an audit trace to names (ADR-069 R17, #444).

Usage: derive-guest-syscall-trace.py ARCH AUDIT_FILE UNISTD_HEADER > guest-syscall-trace-ARCH.txt

AUDIT_FILE is `guest/daemon/start/audit-syscalls` of the diagnostics artifact of an evidence-lane
run whose guest SCS1 allowed every syscall and whose audit rule recorded each syscall number of
the attempt unit's processes (one line per distinct `<number> <command>`, `guest-syscall-audit-*.txt`
here). UNISTD_HEADER is the kernel's own table: `/usr/include/x86_64-linux-gnu/asm/unistd_64.h` for
x86_64, `/usr/include/asm-generic/unistd.h` for aarch64 (which uses the generic table). The `auditctl`
lines are the audit rule's own process and are left out. The names are printed sorted, one per line.

The check that the allow-lists hold every traced name, and every name the `terminal-hold` mode needs,
is the `the_guest_allow_lists_cover_the_trace_and_the_terminal_hold` test of
`apps/pos-sandboxd/tests/provider_process_creation_public.rs`.
"""

import re
import sys

_architecture, audit_file, header = sys.argv[1:4]
numbers = {}
pattern = re.compile(r"#\s*define\s+__NR(?:3264)?_(\w+)\s+(?:\(__NR_arch_specific_syscall \+ )?(\d+)")
for line in open(header):
    match = pattern.match(line)
    if match and match.group(1) not in ("syscalls", "arch_specific_syscall"):
        numbers.setdefault(int(match.group(2)), match.group(1))
names = set()
for line in open(audit_file):
    number, _, command = line.strip().partition(" ")
    if command == "auditctl":
        continue
    names.add(numbers[int(number)])
print("\n".join(sorted(names)))
