#!/usr/bin/env python3
"""Tests for the host facts collector, on a made-up host."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import collect_host_facts as facts
import make_release_table as make

UNIT_PATH = "/usr/lib/systemd/system/piglor-gateway.service"
PID = "42"
STATUS = "Name:\tpiglor-gateway\n" + "".join(f"{name}:\t0\n" for name in facts.STATUS_LINES)


class FakeHost(facts.Host):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.answers: dict[tuple[str, ...], tuple[int, str]] = {}
        for name, command in facts.COMMANDS.items():
            self.answers[command] = (0, f"{name} output\n")
        for name, command in facts.ANSWERS.items():
            self.answers[command] = (1, f"{name} answer\n")
        self.answers[(facts.PROGRAM, "version")] = (0, "piglor-gateway 0.0.0\n")
        show = ("systemctl", "show", facts.UNIT, "-p")
        self.answers[(*show, "FragmentPath", "--value")] = (0, f"{UNIT_PATH}\n")
        self.answers[(*show, facts.UNIT_PROPERTIES)] = (0, f"FragmentPath={UNIT_PATH}\n")
        self.answers[(*show, "MainPID", "--value")] = (0, f"{PID}\n")
        self.ran: list[tuple[str, ...]] = []

    def run(self, command: tuple[str, ...]) -> tuple[int, str]:
        self.ran.append(command)
        return self.answers[command]

    def put(self, name: str, text: str) -> None:
        path = self.path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.host = FakeHost(Path(directory.name))
        self.host.put("/etc/os-release", "ID=ubuntu\n")
        self.host.put("/proc/meminfo", "MemTotal: 8 kB\nMemFree: 1 kB\nSwapTotal: 0 kB\n")
        self.host.put(UNIT_PATH, "[Service]\n")
        self.host.put("/proc/sys/net/ipv6/conf", "")
        for name in facts.NET_FILES:
            self.host.put(f"/proc/{PID}/net/{name}", f"{name} table\n")
        self.host.put(f"/proc/{PID}/status", STATUS)

    def collect(self, mode: str) -> tuple[int, dict, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = facts.main([mode], self.host)
        return code, json.loads(out.getvalue()), err.getvalue()

    def test_every_required_fact_is_read(self) -> None:
        for mode in facts.MODES:
            with self.subTest(mode=mode):
                code, found, err = self.collect(mode)
                self.assertEqual((0, ""), (code, err))
                self.assertEqual((facts.FORMAT, mode), (found["format"], found["mode"]))
                values = found["facts"]
                self.assertLessEqual(set(facts.required(mode)), set(values))
                self.assertEqual("MemTotal: 8 kB\nSwapTotal: 0 kB", values["memory"])
                self.assertEqual("virtualisation answer", values["virtualisation"])
                self.assertEqual(
                    hashlib.sha256(b"[Service]\n").hexdigest(), values["unit_sha256"]
                )
                self.assertIsNone(values["gateway_sha256"])
                self.assertEqual(mode == "air-gapped", "net_dev" in values)
                self.assertEqual([], make.fact_problems(found, mode))

    def test_it_only_reads(self) -> None:
        self.collect("air-gapped")
        verbs = {command[1] for command in self.host.ran if command[0] == "systemctl"}
        self.assertEqual({"--version", "cat", "show", "is-enabled"}, verbs)

    def test_a_fact_that_cannot_be_read_is_named(self) -> None:
        self.host.answers[facts.COMMANDS["cpus"]] = (1, "")
        self.host.answers[facts.ANSWERS["tpm2"]] = (127, "")
        self.host.path("/etc/os-release").unlink()
        self.host.path("/proc/meminfo").write_text("MemTotal: 8 kB\n", encoding="utf-8")
        self.host.path(UNIT_PATH).unlink()
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        for name in ("cpus", "tpm2", "os_release", "memory", "unit_sha256"):
            self.assertIsNone(found["facts"][name])
            self.assertIn(f"missing fact: {name}\n", err)

    def test_a_command_that_fails_is_missing_whatever_it_printed(self) -> None:
        for name in ("cpus", "swap"):
            self.host.answers[facts.COMMANDS[name]] = (1, f"{name} output before the failure\n")
        self.host.answers[(facts.PROGRAM, "version")] = (1, "a usage message\n")
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        for name in ("cpus", "swap"):
            self.assertIsNone(found["facts"][name])
            self.assertIn(f"missing fact: {name}\n", err)
        self.assertIsNone(found["facts"]["gateway_version"])

    def test_no_swap_and_no_held_package_are_answers(self) -> None:
        for name in ("swap", "held_packages"):
            self.host.answers[facts.COMMANDS[name]] = (0, "")
        code, found, _ = self.collect("local")
        self.assertEqual(0, code)
        self.assertEqual(("", ""), (found["facts"]["swap"], found["facts"]["held_packages"]))

    def test_an_air_gapped_host_needs_the_running_service(self) -> None:
        self.host.answers[("systemctl", "show", facts.UNIT, "-p", "MainPID", "--value")] = (0, "0")
        code, _, err = self.collect("air-gapped")
        self.assertEqual(1, code)
        for name in facts.AIR_GAPPED_FACTS:
            self.assertIn(f"missing fact: {name}\n", err)

    def test_a_host_with_ipv6_off_has_empty_ipv6_tables(self) -> None:
        for name in facts.IPV6_FILES:
            self.host.path(f"/proc/{PID}/net/{name}").unlink()
        self.host.path("/proc/sys/net/ipv6/conf").unlink()
        self.host.path("/proc/sys/net/ipv6").rmdir()
        code, found, _ = self.collect("air-gapped")
        self.assertEqual(0, code)
        self.assertEqual("absent", found["facts"]["ipv6"])
        self.assertEqual([""] * 3, [found["facts"][f"net_{n}"] for n in facts.IPV6_FILES])

    def test_an_unread_ipv6_table_is_missing_where_ipv6_is_on(self) -> None:
        self.host.path(f"/proc/{PID}/net/if_inet6").unlink()
        code, _, err = self.collect("air-gapped")
        self.assertEqual(1, code)
        self.assertIn("missing fact: net_if_inet6\n", err)

    def test_the_real_host_takes_a_failing_command_as_it_is(self) -> None:
        host = facts.Host()
        self.assertEqual(127, host.run(("/no/such/program",))[0])
        self.assertEqual((0, "C\n"), host.run(("sh", "-c", "echo $LC_ALL")))
        with mock.patch.object(facts, "TIMEOUT", 0.01):
            self.assertEqual(127, host.run(("sleep", "5"))[0])


if __name__ == "__main__":
    unittest.main()
