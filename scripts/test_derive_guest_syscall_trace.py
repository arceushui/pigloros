#!/usr/bin/env python3
"""Verify pinned syscall tables and re-derive names from captured guest traces.

The exact table bytes and derived traces are pinned. The derivation's own refusals (an unknown or
ambiguous number, a malformed line) are exercised too.
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
DIRECTORY = ROOT / "crates/pos-reference/src/selector/installation"
SCRIPT = DIRECTORY / "derive-guest-syscall-trace.py"
TABLE_SHA256 = {
    "x86_64": "9c6d45e4065d9699172d58ca040098e9cd6447425bd015921e97caa76d6c101d",
    "aarch64": "1916e95ef88c46183abf3082279d0741ca4d2b1c67561c544727f6918be5e7b6",
}
SPEC = importlib.util.spec_from_file_location("derive_guest_syscall_trace", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {SCRIPT}")
DERIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DERIVE)


def read_table_of(text: str) -> dict:
    """The table the derivation reads from a file holding `text`."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "table.txt"
        path.write_text(text)
        return DERIVE.read_table(path)


def names(file: str, justified: bool = False) -> set:
    """The distinct names of a data file; a justified file needs `name # why` on every line."""
    found = []
    for line in (DIRECTORY / file).read_text().splitlines():
        name, separator, why = line.partition(" # ")
        assert name and " " not in name, (file, line)
        assert not justified or (separator and why.strip()), (file, line)
        found.append(name)
    assert len(found) == len(set(found)), file
    return set(found)


class DeriveGuestSyscallTrace(unittest.TestCase):
    def test_the_committed_syscall_tables_match_their_pinned_bytes(self) -> None:
        for architecture, expected in TABLE_SHA256.items():
            contents = (DIRECTORY / f"syscall-table-{architecture}.txt").read_bytes()
            self.assertEqual(hashlib.sha256(contents).hexdigest(), expected, architecture)

    def test_the_committed_trace_names_are_the_derivation_of_the_raw_trace(self) -> None:
        for architecture in DERIVE.ARCHITECTURES:
            committed = (DIRECTORY / f"guest-syscall-trace-{architecture}.txt").read_text()
            derived = "\n".join(DERIVE.derive(architecture)) + "\n"
            self.assertEqual(committed, derived, architecture)

    def test_the_raw_trace_holds_the_audit_rules_own_process(self) -> None:
        for architecture in DERIVE.ARCHITECTURES:
            raw = DERIVE.read_lines(DIRECTORY / f"guest-syscall-audit-{architecture}.txt")
            commands = {command for _, command in DERIVE.parse_audit(raw)}
            self.assertIn("auditctl", commands, architecture)

    def test_the_committed_tables_are_whole_and_name_the_traced_calls(self) -> None:
        for architecture in DERIVE.ARCHITECTURES:
            table = DERIVE.read_table(DIRECTORY / f"syscall-table-{architecture}.txt")
            self.assertGreater(len(table), 250, architecture)
            self.assertEqual(table[0], "io_setup" if architecture == "aarch64" else "read")

    def test_a_number_with_two_names_is_ambiguous_and_the_trace_refuses_it(self) -> None:
        table = DERIVE.parse_table(
            [
                "#define __NR_a 1",
                "#define __NR3264_b 2",
                "#define __NR_c 2",
                "#define x 3",
                "#define __NR_non_ascii ١٢",
                "#define __NR_superscript ²",
            ]
        )
        self.assertEqual(table, {1: "a", 2: "b|c"})
        with self.assertRaises(SystemExit):
            DERIVE.trace_names([(2, "launcher")], table)

    def test_aarch64_table_uses_the_native_fstatat_name_and_excludes_the_count(self) -> None:
        table = DERIVE.parse_table(
            ["#define __NR3264_fstatat 79", "#define __NR_syscalls 449"], "aarch64"
        )
        self.assertEqual(table, {79: "newfstatat"})

    def test_names_are_sorted_and_distinct_without_the_audit_rules_process(self) -> None:
        table = {1: "write", 2: "read", 3: "close"}
        pairs = [(1, "a"), (2, "a"), (1, "b"), (3, "auditctl")]
        self.assertEqual(DERIVE.trace_names(pairs, table), ["read", "write"])

    def test_an_unknown_number_fails(self) -> None:
        with self.assertRaises(SystemExit):
            DERIVE.trace_names([(9, "launcher")], {1: "read"})

    def test_a_malformed_audit_line_fails(self) -> None:
        for line in ["", "12", "12 ", "x launcher", " 12 launcher", "١٢ launcher", "² launcher"]:
            with self.subTest(line=line), self.assertRaises(SystemExit):
                DERIVE.parse_audit([line])

    def test_trailing_whitespace_of_an_audit_line_is_ignored(self) -> None:
        parsed = DERIVE.parse_audit(["12 launcher  ", "5 a b "])
        self.assertEqual(parsed, [(12, "launcher"), (5, "a b")])

    def test_a_table_with_a_number_twice_fails(self) -> None:
        with self.assertRaises(SystemExit):
            read_table_of("1 read\n1 write\n")

    def test_the_guest_allow_lists_are_exactly_the_reviewed_sets(self) -> None:
        """The same arithmetic as the Rust test of that name, so it is pinned without a build."""
        hold = {"clock_nanosleep", "exit_group", "execve"}
        default = names("guest-syscalls-systemd-default.txt")
        for architecture in DERIVE.ARCHITECTURES:
            trace = names(f"guest-syscall-trace-{architecture}.txt")
            extras = names(f"guest-syscalls-extras-{architecture}.txt", justified=True)
            omitted = names(f"guest-syscalls-omitted-{architecture}.txt", justified=True)
            self.assertLessEqual(omitted, default, architecture)
            others = trace | (default - omitted)
            self.assertTrue(extras.isdisjoint(others | omitted), architecture)
            listed = names(f"guest-syscalls-{architecture}.txt")
            self.assertEqual(listed, others | extras, architecture)
            self.assertLessEqual(hold, listed, architecture)

    def test_a_malformed_table_line_fails(self) -> None:
        for line in ["", "12", "12 a b", "x read", "١٢ read", "² read"]:
            with self.subTest(line=line), self.assertRaises(SystemExit):
                read_table_of(line + "\n")


if __name__ == "__main__":
    unittest.main()
